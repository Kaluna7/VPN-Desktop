package app

import (
	"net/netip"
	"net/url"
	"strings"

	"github.com/aegisvpn/backend/internal/gateway"
	"github.com/aegisvpn/backend/internal/model"
)

type ServerInput struct {
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	CountryCode string   `json:"country_code"`
	City        string   `json:"city"`
	Hostname    string   `json:"hostname"`
	Endpoint    string   `json:"endpoint"`
	Port        int      `json:"port"`
	Subnet      string   `json:"subnet"`
	GatewayIP   string   `json:"gateway_ip"`
	DNSServers  []string `json:"dns_servers"`
	PublicKey   string   `json:"public_key"`
	MTU         int      `json:"mtu"`
	EgressIP    string   `json:"egress_ip"`
	AgentURL    string   `json:"agent_url"`
	AgentCertFP string   `json:"agent_cert_fp"`
	RelayURL    string   `json:"relay_url"` // optional HTTPS relay next to the gateway
	MaxPeers    int      `json:"max_peers"`
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		ok := r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func (in *ServerInput) normalizeAndValidate() error {
	in.Slug = trimLower(in.Slug)
	if !model.ValidSlug(in.Slug) {
		return invalid("slug", "slug must be lowercase letters, digits and dashes")
	}
	in.Name = strings.TrimSpace(in.Name)
	in.City = strings.TrimSpace(in.City)
	if in.Name == "" || len([]rune(in.Name)) > 60 {
		return invalid("name", "name must be 1 to 60 characters")
	}
	if in.City == "" || len([]rune(in.City)) > 60 {
		return invalid("city", "city must be 1 to 60 characters")
	}
	in.CountryCode = strings.ToUpper(strings.TrimSpace(in.CountryCode))
	if len(in.CountryCode) != 2 {
		return invalid("country_code", "country_code must be a 2-letter ISO code")
	}
	in.Hostname = trimLower(in.Hostname)
	if !validHostname(in.Hostname) {
		return invalid("hostname", "hostname is invalid")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(in.Endpoint))
	if err != nil || !addr.Is4() {
		return invalid("endpoint", "endpoint must be an IPv4 address")
	}
	in.Endpoint = addr.String()
	if in.Port == 0 {
		in.Port = 51820
	}
	if in.Port < 1 || in.Port > 65535 {
		return invalid("port", "port must be between 1 and 65535")
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(in.Subnet))
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 30 || prefix.Addr() != prefix.Masked().Addr() {
		return invalid("subnet", "subnet must be a valid IPv4 network such as 10.80.0.0/24")
	}
	in.Subnet = prefix.String()
	gwAddr, err := netip.ParseAddr(strings.TrimSpace(in.GatewayIP))
	if err != nil || !gwAddr.Is4() || !prefix.Contains(gwAddr) {
		return invalid("gateway_ip", "gateway_ip must be inside the subnet")
	}
	in.GatewayIP = gwAddr.String()
	if len(in.DNSServers) == 0 {
		in.DNSServers = []string{in.GatewayIP}
	}
	for i, d := range in.DNSServers {
		dnsAddr, derr := netip.ParseAddr(strings.TrimSpace(d))
		if derr != nil || !dnsAddr.Is4() {
			return invalid("dns_servers", "every dns server must be an IPv4 address")
		}
		in.DNSServers[i] = dnsAddr.String()
	}
	if !model.ValidWireGuardKey(in.PublicKey) {
		return invalid("public_key", "public_key must be a 32-byte X25519 key in standard base64")
	}
	if in.MTU == 0 {
		in.MTU = 1420
	}
	if in.MTU < 1280 || in.MTU > 1500 {
		return invalid("mtu", "mtu must be between 1280 and 1500")
	}
	if in.EgressIP != "" {
		egress, eerr := netip.ParseAddr(strings.TrimSpace(in.EgressIP))
		if eerr != nil || !egress.Is4() {
			return invalid("egress_ip", "egress_ip must be an IPv4 address")
		}
		in.EgressIP = egress.String()
	}
	u, err := url.Parse(strings.TrimSpace(in.AgentURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return invalid("agent_url", "agent_url must be an https URL")
	}
	in.AgentURL = strings.TrimRight(u.String(), "/")
	fp := gateway.NormalizeFingerprint(in.AgentCertFP)
	if len(fp) != 64 || strings.Trim(fp, "0123456789abcdef") != "" {
		return invalid("agent_cert_fp", "agent_cert_fp must be the 64-character sha256 fingerprint")
	}
	in.AgentCertFP = fp
	if raw := strings.TrimSpace(in.RelayURL); raw != "" {
		ru, rerr := url.Parse(raw)
		if rerr != nil || ru.Scheme != "https" || ru.Hostname() == "" || ru.RawQuery != "" || ru.Fragment != "" {
			return invalid("relay_url", "relay_url must be an https URL")
		}
		in.RelayURL = strings.TrimRight(ru.String(), "/")
	} else {
		in.RelayURL = ""
	}
	if in.MaxPeers == 0 {
		in.MaxPeers = 250
	}
	if in.MaxPeers < 1 || in.MaxPeers > 10000 {
		return invalid("max_peers", "max_peers must be between 1 and 10000")
	}
	return nil
}
