package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aegisvpn/gateway-agent/internal/config"
	"github.com/aegisvpn/gateway-agent/internal/wg"
)

const testSecret = "0123456789abcdef0123456789abcdef"

type fakeDevice struct {
	mu      sync.Mutex
	pubKey  string
	peers   []wg.Peer
	failSet bool
}

func (f *fakeDevice) PublicKey(context.Context) (string, error) { return f.pubKey, nil }

func (f *fakeDevice) Peers(context.Context) ([]wg.Peer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]wg.Peer(nil), f.peers...), nil
}

func (f *fakeDevice) SetPeer(_ context.Context, spec wg.PeerSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSet {
		return context.DeadlineExceeded
	}
	for i := range f.peers {
		if f.peers[i].PublicKey == spec.PublicKey {
			f.peers[i].AllowedIPs = spec.AllowedIP + "/32"
			return nil
		}
	}
	f.peers = append(f.peers, wg.Peer{PublicKey: spec.PublicKey, AllowedIPs: spec.AllowedIP + "/32"})
	return nil
}

func (f *fakeDevice) RemovePeer(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.peers {
		if f.peers[i].PublicKey == key {
			f.peers = append(f.peers[:i], f.peers[i+1:]...)
			return nil
		}
	}
	return nil
}

type fakeChecker struct{}

func (fakeChecker) InterfaceUp(context.Context, string) bool        { return true }
func (fakeChecker) IPForwarding() bool                              { return true }
func (fakeChecker) FirewallLoaded(context.Context, string) bool     { return true }
func (fakeChecker) ServiceActive(context.Context, string) bool      { return true }
func (fakeChecker) CPUPercent() int                                 { return 12 }

func testConfig() config.Config {
	return config.Config{
		HMACSecret: testSecret,
		Iface:      "wg0",
		Subnet:     netip.MustParsePrefix("10.80.0.0/24"),
		GatewayIP:  netip.MustParseAddr("10.80.0.1"),
		EgressIP:   "203.0.113.10",
		MaxPeers:   2,
		NFTRule:    "inet aegis",
		DNSService: "unbound",
	}
}

func key(b byte) string {
	raw := bytes.Repeat([]byte{b}, 32)
	return base64.StdEncoding.EncodeToString(raw)
}

func signedRequest(t *testing.T, method, path string, body []byte, ts int64, secret string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	// The signature covers the path only; the query string travels unsigned.
	signPath := path
	if i := strings.IndexByte(signPath, '?'); i >= 0 {
		signPath = signPath[:i]
	}
	nl := []byte{10}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write(nl)
	mac.Write([]byte(method))
	mac.Write(nl)
	mac.Write([]byte(signPath))
	mac.Write(nl)
	mac.Write(body)
	req.Header.Set("X-Aegis-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Aegis-Signature", hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func newTestServer(t *testing.T) (*Server, *fakeDevice) {
	t.Helper()
	dev := &fakeDevice{pubKey: key(9)}
	srv := New(testConfig(), dev, fakeChecker{})
	srv.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	return srv, dev
}

func peerBody(pub, psk, ip string) []byte {
	b, _ := json.Marshal(peerRequest{PublicKey: pub, PresharedKey: psk, AllowedIP: ip, Description: "laptop"})
	return b
}

func TestAuthRejectsBadSignature(t *testing.T) {
	srv, _ := newTestServer(t)
	req := signedRequest(t, http.MethodPut, "/v1/peers", peerBody(key(1), key(2), "10.80.0.10"), 1_700_000_000, "wrong-secret-0000000000000000")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d: %s", rec.Code, rec.Body)
	}
}

func TestAuthRejectsStaleTimestamp(t *testing.T) {
	srv, _ := newTestServer(t)
	req := signedRequest(t, http.MethodGet, "/v1/health", nil, 1_700_000_000-120, testSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}

func TestAuthRejectsReplay(t *testing.T) {
	srv, _ := newTestServer(t)
	req := signedRequest(t, http.MethodGet, "/v1/health", nil, 1_700_000_000, testSecret)
	first := httptest.NewRecorder()
	srv.Handler().ServeHTTP(first, req)
	if first.Code != http.StatusOK {
		t.Fatalf("first request: want 200, got %d", first.Code)
	}
	replay := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replay, req)
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed request: want 401, got %d", replay.Code)
	}
}

func TestPutPeerRejectsAddressOutsideSubnet(t *testing.T) {
	srv, _ := newTestServer(t)
	req := signedRequest(t, http.MethodPut, "/v1/peers", peerBody(key(1), key(2), "10.81.0.10"), 1_700_000_000, testSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", rec.Code, rec.Body)
	}
}

func TestPutPeerRejectsGatewayAndBroadcast(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, ip := range []string{"10.80.0.1", "10.80.0.0", "10.80.0.255"} {
		req := signedRequest(t, http.MethodPut, "/v1/peers", peerBody(key(1), key(2), ip), 1_700_000_000, testSecret)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ip %s: want 400, got %d", ip, rec.Code)
		}
	}
}

func TestPutPeerRejectsMalformedKeys(t *testing.T) {
	srv, _ := newTestServer(t)
	req := signedRequest(t, http.MethodPut, "/v1/peers", peerBody("c2hvcnQ=", key(2), "10.80.0.10"), 1_700_000_000, testSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", rec.Code)
	}
}

func TestPutPeerRejectsDuplicateAddress(t *testing.T) {
	srv, _ := newTestServer(t)
	first := signedRequest(t, http.MethodPut, "/v1/peers", peerBody(key(1), key(2), "10.80.0.10"), 1_700_000_000, testSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, first)
	if rec.Code != http.StatusOK {
		t.Fatalf("first peer: want 200, got %d: %s", rec.Code, rec.Body)
	}
	second := signedRequest(t, http.MethodPut, "/v1/peers", peerBody(key(3), key(4), "10.80.0.10"), 1_700_000_001, testSecret)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, second)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("duplicate address: want 409, got %d", rec2.Code)
	}
}

func TestPutPeerRespectsCapacity(t *testing.T) {
	srv, _ := newTestServer(t)
	ts := int64(1_700_000_000)
	for i, ip := range []string{"10.80.0.10", "10.80.0.11", "10.80.0.12"} {
		body := peerBody(key(byte(10+i)), key(byte(20+i)), ip)
		req := signedRequest(t, http.MethodPut, "/v1/peers", body, ts+int64(i), testSecret)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		want := http.StatusOK
		if i == 2 {
			want = http.StatusConflict
		}
		if rec.Code != want {
			t.Fatalf("peer %d: want %d, got %d: %s", i, want, rec.Code, rec.Body)
		}
	}
}

func TestPutPeerIsIdempotentForSameKey(t *testing.T) {
	srv, dev := newTestServer(t)
	for i := 0; i < 3; i++ {
		body := peerBody(key(1), key(2), "10.80.0.10")
		req := signedRequest(t, http.MethodPut, "/v1/peers", body, 1_700_000_000+int64(i), testSecret)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("update %d: want 200, got %d", i, rec.Code)
		}
	}
	peers, _ := dev.Peers(context.Background())
	if len(peers) != 1 {
		t.Fatalf("want 1 peer after updates, got %d", len(peers))
	}
}

func TestDeletePeerRemovesIt(t *testing.T) {
	srv, dev := newTestServer(t)
	put := signedRequest(t, http.MethodPut, "/v1/peers", peerBody(key(1), key(2), "10.80.0.10"), 1_700_000_000, testSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, put)
	if rec.Code != http.StatusOK {
		t.Fatalf("put: want 200, got %d", rec.Code)
	}
	del := signedRequest(t, http.MethodDelete, "/v1/peers?public_key="+key(1), nil, 1_700_000_005, testSecret)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, del)
	if rec2.Code != http.StatusOK {
		t.Fatalf("delete: want 200, got %d: %s", rec2.Code, rec2.Body)
	}
	peers, _ := dev.Peers(context.Background())
	if len(peers) != 0 {
		t.Fatalf("want peer removed, got %d", len(peers))
	}
}

func TestDeletePeerValidatesKey(t *testing.T) {
	srv, _ := newTestServer(t)
	del := signedRequest(t, http.MethodDelete, "/v1/peers?public_key=nope", nil, 1_700_000_005, testSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, del)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d", rec.Code)
	}
}

func TestHealthReportsState(t *testing.T) {
	srv, dev := newTestServer(t)
	dev.peers = []wg.Peer{{PublicKey: key(1), AllowedIPs: "10.80.0.10/32"}}
	req := signedRequest(t, http.MethodGet, "/v1/health", nil, 1_700_000_000, testSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	var got healthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Up || got.PeersActive != 1 || got.Subnet != "10.80.0.0/24" || got.PublicKey != key(9) || got.LoadPercent != 12 {
		t.Fatalf("unexpected health: %+v", got)
	}
	for _, name := range []string{"interface", "peers", "ip_forward", "firewall", "dns_service"} {
		if !got.Checks[name] {
			t.Fatalf("check %s should be true: %+v", name, got.Checks)
		}
	}
}
