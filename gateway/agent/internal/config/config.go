package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Listen     string
	TLSCert    string
	TLSKey     string
	ClientCA   string
	HMACSecret string
	Iface      string
	Subnet     netip.Prefix
	GatewayIP  netip.Addr
	EgressIP   string
	MaxPeers   int
	NFTRule    string
	DNSService string
	// Dev replaces the WireGuard/nftables dataplane with the in-memory one from
	// internal/devplane. Only AGENT_DEV=1 turns it on; see docs/DEV-LOCAL.md.
	Dev          bool
	DevPublicKey string
}

func Load() (Config, error) {
	cfg := Config{
		Listen:     envOr("AGENT_LISTEN", "0.0.0.0:9443"),
		TLSCert:    os.Getenv("AGENT_TLS_CERT"),
		TLSKey:     os.Getenv("AGENT_TLS_KEY"),
		ClientCA:   os.Getenv("AGENT_CLIENT_CA"),
		HMACSecret: os.Getenv("AGENT_HMAC_SECRET"),
		Iface:      envOr("AGENT_WG_INTERFACE", "wg0"),
		EgressIP:   strings.TrimSpace(os.Getenv("AGENT_EGRESS_IP")),
		NFTRule:    envOr("AGENT_NFT_TABLE", "inet aegis"),
		DNSService: envOr("AGENT_DNS_SERVICE", "unbound"),
	}
	if cfg.TLSCert == "" || cfg.TLSKey == "" || cfg.ClientCA == "" {
		return Config{}, errors.New("AGENT_TLS_CERT, AGENT_TLS_KEY and AGENT_CLIENT_CA are required")
	}
	if len(cfg.HMACSecret) < 16 {
		return Config{}, errors.New("AGENT_HMAC_SECRET must be at least 16 characters")
	}
	subnet, err := netip.ParsePrefix(strings.TrimSpace(os.Getenv("AGENT_SUBNET")))
	if err != nil || !subnet.Addr().Is4() || subnet.Addr() != subnet.Masked().Addr() {
		return Config{}, errors.New("AGENT_SUBNET must be an IPv4 network such as 10.80.0.0/24")
	}
	cfg.Subnet = subnet
	gw, err := netip.ParseAddr(strings.TrimSpace(os.Getenv("AGENT_GATEWAY_IP")))
	if err != nil || !gw.Is4() || !subnet.Contains(gw) {
		return Config{}, errors.New("AGENT_GATEWAY_IP must be inside AGENT_SUBNET")
	}
	cfg.GatewayIP = gw
	if cfg.EgressIP != "" {
		if _, err := netip.ParseAddr(cfg.EgressIP); err != nil {
			return Config{}, errors.New("AGENT_EGRESS_IP must be an IP address")
		}
	}
	maxPeers := 250
	if raw := strings.TrimSpace(os.Getenv("AGENT_MAX_PEERS")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 10000 {
			return Config{}, errors.New("AGENT_MAX_PEERS must be between 1 and 10000")
		}
		maxPeers = n
	}
	cfg.MaxPeers = maxPeers
	if v := strings.TrimSpace(os.Getenv("AGENT_DEV")); v == "1" || strings.EqualFold(v, "true") {
		cfg.Dev = true
		cfg.DevPublicKey = strings.TrimSpace(os.Getenv("AGENT_DEV_PUBLIC_KEY"))
		if cfg.DevPublicKey == "" {
			return Config{}, errors.New("AGENT_DEV_PUBLIC_KEY is required when AGENT_DEV is enabled")
		}
	}
	return cfg, nil
}

func envOr(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func (c Config) String() string {
	return fmt.Sprintf("listen=%s iface=%s subnet=%s gateway=%s", c.Listen, c.Iface, c.Subnet, c.GatewayIP)
}
