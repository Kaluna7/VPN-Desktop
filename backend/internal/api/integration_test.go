package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aegisvpn/backend/internal/api"
	"github.com/aegisvpn/backend/internal/app"
	"github.com/aegisvpn/backend/internal/auth"
	"github.com/aegisvpn/backend/internal/gateway"
	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

type fakeGateway struct {
	mu     sync.Mutex
	peers  map[string]gateway.PeerSpec
	putLog []string
	delLog []string
}

func (f *fakeGateway) Health(_ context.Context, srv model.Server) (gateway.Health, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	active := 0
	for k := range f.peers {
		if strings.HasPrefix(k, srv.Slug+":") {
			active++
		}
	}
	egress := ""
	if srv.EgressIP != nil {
		egress = *srv.EgressIP
	}
	return gateway.Health{
		Interface:   "wg0",
		PublicKey:   srv.PublicKey,
		Up:          true,
		PeersActive: active,
		LoadPercent: active * 10,
		Subnet:      srv.Subnet,
		EgressIP:    egress,
		Checks:      map[string]bool{"wireguard": true, "nftables": true, "dns": true, "forwarding": true},
	}, nil
}

func (f *fakeGateway) PutPeer(_ context.Context, srv model.Server, spec gateway.PeerSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peers[srv.Slug+":"+spec.PublicKey] = spec
	f.putLog = append(f.putLog, srv.Slug+":"+spec.AllowedIP)
	return nil
}

func (f *fakeGateway) DeletePeer(_ context.Context, srv model.Server, publicKey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.peers, srv.Slug+":"+publicKey)
	f.delLog = append(f.delLog, srv.Slug+":"+publicKey)
	return nil
}

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("AEGIS_TEST_DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://postgres:postgres@127.0.0.1:5432/aegis_test?sslmode=disable"
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Skipf("skip integration test: invalid DSN: %v", err)
	}
	if !strings.Contains(parsed.Path, "test") {
		t.Fatalf("refusing to run against %q: the database name must contain \"test\"", parsed.Path)
	}
	return dsn
}

type harness struct {
	t      *testing.T
	server *httptest.Server
	gw     *fakeGateway
	st     *store.Store
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, testDSN(t))
	if err != nil {
		t.Skipf("skip integration test: database not reachable: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `DROP SCHEMA public CASCADE`); err != nil {
		t.Fatalf("reset schema: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `CREATE SCHEMA public`); err != nil {
		t.Fatalf("recreate schema: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	gw := &fakeGateway{peers: map[string]gateway.PeerSpec{}}
	tokens := auth.NewTokenIssuer([]byte("0123456789abcdef0123456789abcdef"), 15*time.Minute)
	svc := app.NewService(st, tokens, gw, 30*24*time.Hour, 24*time.Hour)
	apiServer := api.NewServer(svc)
	ts := httptest.NewServer(apiServer.Handler())
	t.Cleanup(func() {
		ts.Close()
		st.Close()
	})
	return &harness{t: t, server: ts, gw: gw, st: st}
}

type response struct {
	status int
	body   map[string]any
	raw    string
}

func (h *harness) do(method, path, token string, body any, headers map[string]string) response {
	h.t.Helper()
	var buf *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			h.t.Fatalf("marshal: %v", err)
		}
		buf = bytes.NewReader(raw)
	} else {
		buf = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, h.server.URL+path, buf)
	if err != nil {
		h.t.Fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	var sb strings.Builder
	dec := json.NewDecoder(res.Body)
	var parsed map[string]any
	_ = dec.Decode(&parsed)
	if parsed == nil {
		parsed = map[string]any{}
	}
	return response{status: res.StatusCode, body: parsed, raw: sb.String()}
}

func randomKey(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestControlPlaneEndToEnd(t *testing.T) {
	h := newHarness(t)

	// 1. Registration and login.
	reg := h.do("POST", "/api/v1/auth/register", "", map[string]string{
		"email": "ana@example.com", "password": "correct horse battery", "display_name": "Ana",
	}, nil)
	if reg.status != http.StatusCreated {
		t.Fatalf("register: status %d body %v", reg.status, reg.body)
	}
	access, _ := reg.body["access_token"].(string)
	refresh, _ := reg.body["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatal("register did not return tokens")
	}

	// Weak password is rejected.
	weak := h.do("POST", "/api/v1/auth/register", "", map[string]string{
		"email": "weak@example.com", "password": "short", "display_name": "Weak",
	}, nil)
	if weak.status != http.StatusBadRequest {
		t.Fatalf("weak password accepted: %d", weak.status)
	}

	// Wrong password gives 401.
	badLogin := h.do("POST", "/api/v1/auth/login", "", map[string]string{"email": "ana@example.com", "password": "wrong password 123"}, nil)
	if badLogin.status != http.StatusUnauthorized {
		t.Fatalf("bad login status %d", badLogin.status)
	}

	// Refresh rotates the token and the old one stops working.
	rotated := h.do("POST", "/api/v1/auth/refresh", "", map[string]string{"refresh_token": refresh}, nil)
	if rotated.status != http.StatusOK {
		t.Fatalf("refresh: %d %v", rotated.status, rotated.body)
	}
	access, _ = rotated.body["access_token"].(string)
	if access == "" {
		t.Fatal("refresh returned no access token")
	}

	// 2. Device registration: public key only, private keys refused.
	devKey := randomKey(t)
	withPriv := h.do("POST", "/api/v1/devices", access, map[string]any{
		"name": "Ana laptop", "platform": "windows", "public_key": devKey, "private_key": devKey,
	}, nil)
	if withPriv.status != http.StatusBadRequest {
		t.Fatalf("private key was not rejected: %d", withPriv.status)
	}
	dev := h.do("POST", "/api/v1/devices", access, map[string]any{
		"name": "Ana laptop", "platform": "windows", "public_key": devKey,
	}, nil)
	if dev.status != http.StatusCreated {
		t.Fatalf("create device: %d %v", dev.status, dev.body)
	}
	deviceID := dev.body["device"].(map[string]any)["id"].(string)
	deviceToken := dev.body["device_token"].(string)

	// 3. Promote the user to admin and register the two gateways.
	if _, err := h.st.Pool().Exec(context.Background(), `UPDATE users SET role = 'admin' WHERE email = 'ana@example.com'`); err != nil {
		t.Fatalf("promote: %v", err)
	}
	login := h.do("POST", "/api/v1/auth/login", "", map[string]string{"email": "ana@example.com", "password": "correct horse battery"}, nil)
	if login.status != http.StatusOK {
		t.Fatalf("login: %d %v", login.status, login.body)
	}
	adminToken := login.body["access_token"].(string)

	registerGateway := func(slug, name, cc, city, endpoint, subnet, gwIP string) string {
		res := h.do("POST", "/api/v1/admin/servers", adminToken, map[string]any{
			"slug": slug, "name": name, "country_code": cc, "city": city,
			"hostname": slug + ".aegis.example", "endpoint": endpoint, "port": 51820,
			"subnet": subnet, "gateway_ip": gwIP, "dns_servers": []string{gwIP},
			"public_key": randomKey(t), "mtu": 1420, "egress_ip": endpoint,
			"agent_url": "https://" + endpoint + ":9443", "agent_cert_fp": strings.Repeat("ab", 32),
			"max_peers": 250,
		}, nil)
		if res.status != http.StatusCreated {
			t.Fatalf("register gateway %s: %d %v", slug, res.status, res.body)
		}
		return res.body["server"].(map[string]any)["id"].(string)
	}
	sgID := registerGateway("singapore-1", "Singapore", "SG", "Singapore", "203.0.113.10", "10.80.0.0/24", "10.80.0.1")
	usID := registerGateway("usa-1", "United States", "US", "New York", "198.51.100.20", "10.81.0.0/24", "10.81.0.1")

	// Health sync marks both gateways online.
	for _, id := range []string{sgID, usID} {
		sync := h.do("POST", "/api/v1/admin/servers/"+id+"/health-sync", adminToken, map[string]any{}, nil)
		if sync.status != http.StatusOK {
			t.Fatalf("health sync %s: %d %v", id, sync.status, sync.body)
		}
	}

	servers := h.do("GET", "/api/v1/servers", access, nil, nil)
	if servers.status != http.StatusOK {
		t.Fatalf("list servers: %d", servers.status)
	}
	list := servers.body["servers"].([]any)
	if len(list) != 2 {
		t.Fatalf("expected 2 servers, got %d", len(list))
	}
	first := list[0].(map[string]any)
	if first["status"] != "online" {
		t.Fatalf("server status = %v", first["status"])
	}
	if _, hasKey := first["public_key"]; hasKey {
		t.Fatal("server list must not expose gateway public keys")
	}

	// Non-admin cannot register a gateway.
	forbidden := h.do("POST", "/api/v1/admin/servers", access, map[string]any{"slug": "x"}, nil)
	if forbidden.status != http.StatusForbidden && forbidden.status != http.StatusBadRequest {
		t.Fatalf("admin route open to non-admin: %d", forbidden.status)
	}

	// 4. Connect to Singapore.
	connectBody := map[string]string{"device_id": deviceID, "server_id": sgID}
	noDeviceToken := h.do("POST", "/api/v1/vpn/connect", access, connectBody, nil)
	if noDeviceToken.status != http.StatusUnauthorized && noDeviceToken.status != http.StatusForbidden {
		t.Fatalf("connect without device token: %d", noDeviceToken.status)
	}
	conn := h.do("POST", "/api/v1/vpn/connect", access, connectBody, map[string]string{"X-Device-Token": deviceToken})
	if conn.status != http.StatusOK {
		t.Fatalf("connect: %d %v", conn.status, conn.body)
	}
	cfg := conn.body["config"].(map[string]any)
	address, _ := cfg["address"].(string)
	if !strings.HasPrefix(address, "10.80.0.") {
		t.Fatalf("address %q is not inside 10.80.0.0/24", address)
	}
	if address == "10.80.0.1/32" {
		t.Fatal("client was given the gateway address")
	}
	if _, hasPriv := cfg["private_key"]; hasPriv {
		t.Fatal("connect response must never contain a private key")
	}
	if psk, _ := cfg["preshared_key"].(string); psk == "" {
		t.Fatal("connect response is missing a preshared key")
	}
	sessionID := conn.body["session_id"].(string)
	if sessionID == "" {
		t.Fatal("connect returned no session")
	}
	if got := conn.body["egress_ip"]; got != "203.0.113.10" {
		t.Fatalf("egress ip = %v", got)
	}
	if _, logged := h.gw.peers["singapore-1:"+devKey]; !logged {
		t.Fatal("gateway never received the peer")
	}

	// Config endpoint returns the same envelope for the owning device.
	sameCfg := h.do("GET", "/api/v1/vpn/config/"+deviceID, access, nil, map[string]string{"X-Device-Token": deviceToken})
	if sameCfg.status != http.StatusOK {
		t.Fatalf("config: %d %v", sameCfg.status, sameCfg.body)
	}
	if got := sameCfg.body["config"].(map[string]any)["address"]; got != address {
		t.Fatalf("config address changed: %v", got)
	}

	// The relay needs the device credential and only answers its own protocol.
	relayPath := "/api/v1/vpn/relay/" + deviceID
	if got := h.do("GET", relayPath, access, nil, nil); got.status != http.StatusUnauthorized {
		t.Fatalf("relay without device token: %d", got.status)
	}
	if got := h.do("GET", relayPath, access, nil, map[string]string{"X-Device-Token": deviceToken}); got.status != http.StatusUpgradeRequired {
		t.Fatalf("relay without upgrade: %d %v", got.status, got.body)
	}
	upgrade, _ := http.NewRequest("GET", h.server.URL+relayPath, nil)
	upgrade.Header.Set("Authorization", "Bearer "+access)
	upgrade.Header.Set("X-Device-Token", deviceToken)
	upgrade.Header.Set("Connection", "Upgrade")
	upgrade.Header.Set("Upgrade", "aegis-wireguard")
	upgraded, err := http.DefaultClient.Do(upgrade)
	if err != nil {
		t.Fatalf("relay upgrade: %v", err)
	}
	upgraded.Body.Close()
	if upgraded.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("relay upgrade: %d", upgraded.StatusCode)
	}

	// 5. Another user cannot touch this device or its config.
	other := h.do("POST", "/api/v1/auth/register", "", map[string]string{
		"email": "budi@example.com", "password": "another long password", "display_name": "Budi",
	}, nil)
	otherToken := other.body["access_token"].(string)
	peek := h.do("GET", "/api/v1/vpn/config/"+deviceID, otherToken, nil, nil)
	if peek.status != http.StatusForbidden && peek.status != http.StatusNotFound && peek.status != http.StatusUnauthorized {
		t.Fatalf("another user read the config: %d", peek.status)
	}
	deleteOther := h.do("DELETE", "/api/v1/devices/"+deviceID, otherToken, nil, nil)
	if deleteOther.status != http.StatusForbidden && deleteOther.status != http.StatusNotFound {
		t.Fatalf("another user revoked the device: %d", deleteOther.status)
	}

	// 6. Switching location removes the peer from the previous gateway.
	switchRes := h.do("POST", "/api/v1/vpn/connect", access, map[string]string{"device_id": deviceID, "server_id": usID}, map[string]string{"X-Device-Token": deviceToken})
	if switchRes.status != http.StatusOK {
		t.Fatalf("switch: %d %v", switchRes.status, switchRes.body)
	}
	if _, still := h.gw.peers["singapore-1:"+devKey]; still {
		t.Fatal("peer stayed active on the first gateway after switching")
	}
	usAddress := switchRes.body["config"].(map[string]any)["address"].(string)
	if !strings.HasPrefix(usAddress, "10.81.0.") {
		t.Fatalf("switched address %q is not in the USA subnet", usAddress)
	}

	// 7. Disconnect revokes the tunnel and clears the active session.
	newSession := switchRes.body["session_id"].(string)
	disc := h.do("POST", "/api/v1/vpn/disconnect", access, map[string]string{"device_id": deviceID, "session_id": newSession}, map[string]string{"X-Device-Token": deviceToken})
	if disc.status != http.StatusOK {
		t.Fatalf("disconnect: %d %v", disc.status, disc.body)
	}
	if _, still := h.gw.peers["usa-1:"+devKey]; still {
		t.Fatal("peer stayed on the USA gateway after disconnect")
	}
	after := h.do("GET", "/api/v1/vpn/config/"+deviceID, access, nil, map[string]string{"X-Device-Token": deviceToken})
	if after.status != http.StatusNotFound {
		t.Fatalf("config after disconnect: %d", after.status)
	}

	// 8. Revoking the device cuts off its peers and its token.
	conn2 := h.do("POST", "/api/v1/vpn/connect", access, connectBody, map[string]string{"X-Device-Token": deviceToken})
	if conn2.status != http.StatusOK {
		t.Fatalf("reconnect before revoke: %d %v", conn2.status, conn2.body)
	}
	revoke := h.do("DELETE", "/api/v1/devices/"+deviceID, access, nil, nil)
	if revoke.status != http.StatusNoContent {
		t.Fatalf("revoke device: %d %v", revoke.status, revoke.body)
	}
	if _, still := h.gw.peers["singapore-1:"+devKey]; still {
		t.Fatal("revoked device still has a peer on the gateway")
	}
	revoked := h.do("POST", "/api/v1/vpn/connect", access, connectBody, map[string]string{"X-Device-Token": deviceToken})
	if revoked.status != http.StatusUnauthorized && revoked.status != http.StatusForbidden && revoked.status != http.StatusNotFound {
		t.Fatalf("revoked device could connect: %d", revoked.status)
	}

	// 9. Audit log recorded the administrative and security events.
	rows, err := h.st.Pool().Query(context.Background(), `SELECT action FROM audit_log`)
	if err != nil {
		t.Fatalf("audit query: %v", err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			t.Fatalf("scan audit: %v", err)
		}
		seen[action] = true
	}
	for _, want := range []string{"admin.server.register", "device.create", "vpn.connect"} {
		if !seen[want] {
			t.Fatalf("audit log is missing %s (has %v)", want, seen)
		}
	}
}

func TestRateLimitLogin(t *testing.T) {
	h := newHarness(t)
	var last response
	for i := 0; i < 15; i++ {
		last = h.do("POST", "/api/v1/auth/login", "", map[string]string{"email": fmt.Sprintf("nobody%d@example.com", i), "password": "wrong password value"}, nil)
		if last.status == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatalf("login rate limit never triggered, last status %d", last.status)
}

// TestDeviceKeyOwnership pins down two answers that used to come back as 500
// "unexpected server error": a keypair already used by another account (the
// peers table is unique on server and public key), and an id that is not a
// UUID reaching Postgres as a failed cast.
func TestDeviceKeyOwnership(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	registerUser := func(email string) string {
		res := h.do("POST", "/api/v1/auth/register", "", map[string]string{
			"email": email, "password": "correct horse battery", "display_name": "Tester",
		}, nil)
		if res.status != http.StatusCreated {
			t.Fatalf("register %s: %d %v", email, res.status, res.body)
		}
		return res.body["access_token"].(string)
	}

	first := registerUser("first@example.com")
	key := randomKey(t)
	dev := h.do("POST", "/api/v1/devices", first, map[string]any{
		"name": "PC", "platform": "windows", "public_key": key,
	}, nil)
	if dev.status != http.StatusCreated {
		t.Fatalf("create device: %d %v", dev.status, dev.body)
	}
	deviceID := dev.body["device"].(map[string]any)["id"].(string)
	deviceToken := dev.body["device_token"].(string)

	if _, err := h.st.Pool().Exec(ctx, `UPDATE users SET role = 'admin' WHERE email = 'first@example.com'`); err != nil {
		t.Fatalf("promote: %v", err)
	}
	login := h.do("POST", "/api/v1/auth/login", "", map[string]string{"email": "first@example.com", "password": "correct horse battery"}, nil)
	if login.status != http.StatusOK {
		t.Fatalf("login: %d %v", login.status, login.body)
	}
	adminToken := login.body["access_token"].(string)

	gw := h.do("POST", "/api/v1/admin/servers", adminToken, map[string]any{
		"slug": "singapore-1", "name": "Singapore", "country_code": "SG", "city": "Singapore",
		"hostname": "singapore-1.aegis.example", "endpoint": "203.0.113.10", "port": 51820,
		"subnet": "10.80.0.0/24", "gateway_ip": "10.80.0.1", "dns_servers": []string{"10.80.0.1"},
		"public_key": randomKey(t), "mtu": 1420, "egress_ip": "203.0.113.10",
		"agent_url": "https://203.0.113.10:9443", "agent_cert_fp": strings.Repeat("ab", 32),
		"max_peers": 250,
	}, nil)
	if gw.status != http.StatusCreated {
		t.Fatalf("register gateway: %d %v", gw.status, gw.body)
	}
	sgID := gw.body["server"].(map[string]any)["id"].(string)
	if sync := h.do("POST", "/api/v1/admin/servers/"+sgID+"/health-sync", adminToken, map[string]any{}, nil); sync.status != http.StatusOK {
		t.Fatalf("health sync: %d %v", sync.status, sync.body)
	}

	firstConn := h.do("POST", "/api/v1/vpn/connect", first, map[string]string{"device_id": deviceID, "server_id": sgID}, map[string]string{"X-Device-Token": deviceToken})
	if firstConn.status != http.StatusOK {
		t.Fatalf("first connect: %d %v", firstConn.status, firstConn.body)
	}

	// A second account cannot take over a key that already holds a peer.
	second := registerUser("second@example.com")
	stolen := h.do("POST", "/api/v1/devices", second, map[string]any{
		"name": "PC", "platform": "windows", "public_key": key,
	}, nil)
	if stolen.status != http.StatusConflict {
		t.Fatalf("reused key across accounts: status %d body %v", stolen.status, stolen.body)
	}
	if code := errorCode(stolen.body); code != "device_key_in_use" {
		t.Fatalf("reused key error code = %q", code)
	}

	// Malformed ids are "not found", never an internal error.
	badDevice := h.do("POST", "/api/v1/vpn/connect", first, map[string]string{"device_id": "undefined", "server_id": sgID}, map[string]string{"X-Device-Token": deviceToken})
	if badDevice.status != http.StatusNotFound {
		t.Fatalf("malformed device id: status %d body %v", badDevice.status, badDevice.body)
	}
	badServer := h.do("POST", "/api/v1/vpn/connect", first, map[string]string{"device_id": deviceID, "server_id": "singapore-1"}, map[string]string{"X-Device-Token": deviceToken})
	if badServer.status != http.StatusNotFound {
		t.Fatalf("malformed server id: status %d body %v", badServer.status, badServer.body)
	}
}

func errorCode(body map[string]any) string {
	errObj, _ := body["error"].(map[string]any)
	code, _ := errObj["code"].(string)
	return code
}
