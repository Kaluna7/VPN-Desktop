// Command aegis-dev provisions a local development stack for the desktop
// client: a development certificate authority, gateway certificates, WireGuard
// public keys, shared secrets, the two gateway rows in the control plane
// database and the env files the control plane and the two gateway agents start
// from.
//
// It is a development tool. The gateways it registers run the in-memory
// dataplane (AGENT_DEV=1), which provisions peers and reports health for real
// but never touches wireguard, nftables or traffic. See docs/DEV-LOCAL.md.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aegisvpn/backend/internal/model"
	"github.com/aegisvpn/backend/internal/store"
)

const usage = `aegis-dev provisions a local development stack.

  aegis-dev provision [-dir DIR] [-database URL] [-egress IP] [-endpoint IP]
                      [-port N] [-api-listen HOST:PORT] [-sg-agent HOST:PORT]
                      [-us-agent HOST:PORT]

It writes certificates, gateway keys and env files under -dir (default: the
system temp directory in aegis-dev) and registers the Singapore and United
States gateways in the control plane database.`

type gatewaySpec struct {
	Slug        string
	Name        string
	CountryCode string
	City        string
	Hostname    string
	Subnet      string
	GatewayIP   string
	AgentListen string
	MaxPeers    int
}

type options struct {
	Dir        string
	Database   string
	EgressIP   string
	Endpoint   string
	Port       int
	APIListen  string
	SGAgent    string
	USAgent    string
	MaxPeers   int
	HealthTick string
}

type secrets struct {
	JWTSigningKey string `json:"jwt_signing_key"`
	HMACSecret    string `json:"gateway_hmac_secret"`
}

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "aegis-dev:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "provision" {
		return errors.New(usage)
	}
	opts := defaultOptions()
	fs := flag.NewFlagSet("provision", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.Dir, "dir", opts.Dir, "directory for certificates, keys and env files")
	fs.StringVar(&opts.Database, "database", opts.Database, "control plane database URL")
	fs.StringVar(&opts.EgressIP, "egress", opts.EgressIP, "gateway egress IPv4 (detected when empty)")
	fs.StringVar(&opts.Endpoint, "endpoint", opts.Endpoint, "gateway endpoint the client dials")
	fs.IntVar(&opts.Port, "port", opts.Port, "gateway WireGuard UDP port")
	fs.StringVar(&opts.APIListen, "api-listen", opts.APIListen, "control plane listen address")
	fs.StringVar(&opts.SGAgent, "sg-agent", opts.SGAgent, "Singapore agent listen address")
	fs.StringVar(&opts.USAgent, "us-agent", opts.USAgent, "United States agent listen address")
	if err := fs.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w\n\n%s", err, usage)
	}
	return provision(context.Background(), opts, out)
}

func defaultOptions() options {
	return options{
		Dir:        filepath.Join(os.TempDir(), "aegis-dev"),
		Database:   strings.TrimSpace(os.Getenv("DATABASE_URL")),
		Endpoint:   "127.0.0.1",
		Port:       51820,
		APIListen:  "127.0.0.1:18080",
		SGAgent:    "127.0.0.1:9443",
		USAgent:    "127.0.0.1:9444",
		MaxPeers:   250,
		HealthTick: "10",
	}
}

func provision(ctx context.Context, opts options, out io.Writer) error {
	if strings.TrimSpace(opts.Database) == "" {
		return errors.New("a database URL is required: pass -database or set DATABASE_URL")
	}
	if ip := net.ParseIP(opts.Endpoint); ip == nil || ip.To4() == nil {
		return fmt.Errorf("-endpoint must be an IPv4 address, got %q", opts.Endpoint)
	}
	certsDir := filepath.Join(opts.Dir, "certs")
	envDir := filepath.Join(opts.Dir, "env")
	for _, dir := range []string{certsDir, envDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}

	sec, err := loadOrCreateSecrets(filepath.Join(opts.Dir, "secrets.json"))
	if err != nil {
		return err
	}
	ca, err := ensureCA(certsDir)
	if err != nil {
		return fmt.Errorf("development CA: %w", err)
	}
	if _, _, _, err := ensureLeaf(certsDir, ca, leafRequest{Name: "control-plane", Client: true}); err != nil {
		return fmt.Errorf("control plane certificate: %w", err)
	}

	// The egress IP is what the desktop compares the probed public address
	// against after connecting. A dev gateway shares the host's uplink, so the
	// host's own public address is the honest value to register.
	egress := strings.TrimSpace(opts.EgressIP)
	if egress == "" {
		egress = detectEgressIP(ctx)
	}
	if egress != "" {
		if ip := net.ParseIP(egress); ip == nil || ip.To4() == nil {
			return fmt.Errorf("-egress must be an IPv4 address, got %q", egress)
		}
	}

	gateways := []gatewaySpec{
		{
			Slug:        "singapore",
			Name:        "Singapore",
			CountryCode: "SG",
			City:        "Singapore",
			Hostname:    "singapore.gateway.dev",
			Subnet:      "10.80.0.0/24",
			GatewayIP:   "10.80.0.1",
			AgentListen: opts.SGAgent,
			MaxPeers:    opts.MaxPeers,
		},
		{
			Slug:        "usa",
			Name:        "United States",
			CountryCode: "US",
			City:        "New York",
			Hostname:    "usa.gateway.dev",
			Subnet:      "10.81.0.0/24",
			GatewayIP:   "10.81.0.1",
			AgentListen: opts.USAgent,
			MaxPeers:    opts.MaxPeers,
		},
	}

	st, err := store.Open(ctx, opts.Database)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}

	gatewayKeys, err := loadOrCreateGatewayKeys(filepath.Join(opts.Dir, "gateway-keys.json"), gateways)
	if err != nil {
		return err
	}

	for _, gw := range gateways {
		_, _, cert, err := ensureLeaf(certsDir, ca, leafRequest{
			Name:     gw.Slug,
			Server:   true,
			DNSNames: []string{"localhost"},
			IPs:      []net.IP{net.ParseIP("127.0.0.1")},
		})
		if err != nil {
			return fmt.Errorf("%s certificate: %w", gw.Slug, err)
		}
		link := store.ServerLink{
			Endpoint:    opts.Endpoint,
			Port:        opts.Port,
			PublicKey:   gatewayKeys[gw.Slug],
			AgentURL:    "https://" + gw.AgentListen,
			AgentCertFP: fingerprint(cert),
			EgressIP:    stringPtr(egress),
		}
		srv := model.Server{
			Slug:        gw.Slug,
			Name:        gw.Name,
			CountryCode: gw.CountryCode,
			City:        gw.City,
			Hostname:    gw.Hostname,
			Endpoint:    link.Endpoint,
			Port:        link.Port,
			Subnet:      gw.Subnet,
			GatewayIP:   gw.GatewayIP,
			DNSServers:  []string{gw.GatewayIP},
			PublicKey:   link.PublicKey,
			MTU:         1420,
			EgressIP:    link.EgressIP,
			AgentURL:    link.AgentURL,
			AgentCertFP: link.AgentCertFP,
			MaxPeers:    gw.MaxPeers,
			Status:      model.ServerOffline,
			StatusField: "active",
		}
		existing, err := st.ServerBySlug(ctx, gw.Slug)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if _, err := st.CreateServer(ctx, srv); err != nil {
				return fmt.Errorf("register %s gateway: %w", gw.Slug, err)
			}
		case err != nil:
			return fmt.Errorf("read %s gateway: %w", gw.Slug, err)
		default:
			if err := st.UpdateServerLink(ctx, existing.ID, link); err != nil {
				return fmt.Errorf("update %s gateway: %w", gw.Slug, err)
			}
			if existing.StatusField != "active" {
				if err := st.UpdateServerStatus(ctx, existing.ID, existing.Status, "active"); err != nil {
					return fmt.Errorf("enable %s gateway: %w", gw.Slug, err)
				}
			}
		}
	}

	if err := writeAPIEnv(envDir, opts, sec, certsDir); err != nil {
		return err
	}
	for _, gw := range gateways {
		if err := writeGatewayEnv(envDir, gw, opts, sec, certsDir, gatewayKeys[gw.Slug], egress); err != nil {
			return err
		}
	}
	if err := writeDesktopEnv(envDir, opts); err != nil {
		return err
	}

	fmt.Fprintf(out, "Development stack provisioned in %s\n", opts.Dir)
	fmt.Fprintf(out, "  control plane   http://%s/api/v1  (env %s)\n", opts.APIListen, filepath.Join(envDir, "api.env"))
	for _, gw := range gateways {
		fmt.Fprintf(out, "  %-15s https://%s  subnet %s  (env %s)\n", gw.Slug, gw.AgentListen, gw.Subnet, filepath.Join(envDir, gw.Slug+".env"))
	}
	fmt.Fprintf(out, "  desktop         AEGIS_API_URL=http://%s/api/v1  (env %s)\n", opts.APIListen, filepath.Join(envDir, "desktop.env"))
	if egress == "" {
		fmt.Fprintln(out, "  note            public IP could not be detected; the egress check is skipped until a gateway reports one")
	} else {
		fmt.Fprintf(out, "  egress IP       %s\n", egress)
	}
	return nil
}

func stringPtr(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// detectEgressIP asks a public "what is my IP" service for the host address.
// An offline machine simply gets an empty value.
func detectEgressIP(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "AegisVPN-dev/0.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return ""
	}
	ip := strings.TrimSpace(string(body))
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
		return parsed.String()
	}
	return ""
}

func loadOrCreateSecrets(path string) (secrets, error) {
	if raw, err := os.ReadFile(path); err == nil {
		var sec secrets
		if err := json.Unmarshal(raw, &sec); err != nil {
			return secrets{}, fmt.Errorf("read %s: %w", path, err)
		}
		if len(sec.JWTSigningKey) >= 32 && len(sec.HMACSecret) >= 16 {
			return sec, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return secrets{}, err
	}

	jwt := make([]byte, 48)
	hmacSecret := make([]byte, 32)
	if _, err := rand.Read(jwt); err != nil {
		return secrets{}, err
	}
	if _, err := rand.Read(hmacSecret); err != nil {
		return secrets{}, err
	}
	sec := secrets{
		JWTSigningKey: base64.StdEncoding.EncodeToString(jwt),
		HMACSecret:    hex.EncodeToString(hmacSecret),
	}
	raw, err := json.MarshalIndent(sec, "", "  ")
	if err != nil {
		return secrets{}, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return secrets{}, err
	}
	return sec, nil
}

// loadOrCreateGatewayKeys keeps one WireGuard public key per gateway stable
// across runs, so an existing server row keeps matching its agent.
func loadOrCreateGatewayKeys(path string, gateways []gatewaySpec) (map[string]string, error) {
	keys := map[string]string{}
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &keys); err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	changed := false
	for _, gw := range gateways {
		if model.ValidWireGuardKey(keys[gw.Slug]) {
			continue
		}
		pub, err := newWireGuardPublicKey()
		if err != nil {
			return nil, err
		}
		keys[gw.Slug] = pub
		changed = true
	}
	if !changed {
		return keys, nil
	}
	raw, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	return keys, nil
}

type envPair struct {
	Key   string
	Value string
}

func writeEnvFile(path string, pairs []envPair) error {
	var b strings.Builder
	for _, p := range pairs {
		if strings.ContainsAny(p.Value, "\r\n") {
			return fmt.Errorf("%s: value of %s must be a single line", path, p.Key)
		}
		fmt.Fprintf(&b, "%s=%s\n", p.Key, p.Value)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func writeAPIEnv(envDir string, opts options, sec secrets, certsDir string) error {
	return writeEnvFile(filepath.Join(envDir, "api.env"), []envPair{
		{Key: "DATABASE_URL", Value: opts.Database},
		{Key: "API_LISTEN_ADDR", Value: opts.APIListen},
		{Key: "JWT_SIGNING_KEY", Value: sec.JWTSigningKey},
		{Key: "GATEWAY_CA_FILE", Value: filepath.Join(certsDir, "ca.crt")},
		{Key: "GATEWAY_CLIENT_CERT_FILE", Value: filepath.Join(certsDir, "control-plane.crt")},
		{Key: "GATEWAY_CLIENT_KEY_FILE", Value: filepath.Join(certsDir, "control-plane.key")},
		{Key: "GATEWAY_HMAC_SECRET", Value: sec.HMACSecret},
		{Key: "HEALTH_INTERVAL", Value: opts.HealthTick},
	})
}

func writeGatewayEnv(envDir string, gw gatewaySpec, opts options, sec secrets, certsDir, publicKey, egress string) error {
	return writeEnvFile(filepath.Join(envDir, gw.Slug+".env"), []envPair{
		{Key: "AGENT_LISTEN", Value: gw.AgentListen},
		{Key: "AGENT_TLS_CERT", Value: filepath.Join(certsDir, gw.Slug+".crt")},
		{Key: "AGENT_TLS_KEY", Value: filepath.Join(certsDir, gw.Slug+".key")},
		{Key: "AGENT_CLIENT_CA", Value: filepath.Join(certsDir, "ca.crt")},
		{Key: "AGENT_HMAC_SECRET", Value: sec.HMACSecret},
		{Key: "AGENT_WG_INTERFACE", Value: "wg0"},
		{Key: "AGENT_SUBNET", Value: gw.Subnet},
		{Key: "AGENT_GATEWAY_IP", Value: gw.GatewayIP},
		{Key: "AGENT_EGRESS_IP", Value: egress},
		{Key: "AGENT_MAX_PEERS", Value: fmt.Sprintf("%d", gw.MaxPeers)},
		{Key: "AGENT_DEV", Value: "1"},
		{Key: "AGENT_DEV_PUBLIC_KEY", Value: publicKey},
	})
}

func writeDesktopEnv(envDir string, opts options) error {
	return writeEnvFile(filepath.Join(envDir, "desktop.env"), []envPair{
		{Key: "AEGIS_API_URL", Value: "http://" + opts.APIListen + "/api/v1"},
		{Key: "VITE_DEV_SERVER_URL", Value: "http://localhost:5173"},
	})
}
