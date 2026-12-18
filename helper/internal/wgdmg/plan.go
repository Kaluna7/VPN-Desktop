// Package wgdmg runs the tunnel on macOS with wireguard-go alone: it starts the
// userspace daemon, configures it over the wg UAPI socket and installs the
// address, routes and DNS itself. No WireGuard app and no wg-quick needed.
package wgdmg

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/aegisvpn/helper/internal/wireguard"
)

// Peer is the single peer a client config carries.
type Peer struct {
	PublicKey  string
	Preshared  string
	Endpoint   string
	AllowedIPs []string
	Keepalive  int
}

// Config is the parsed client tunnel configuration.
type Config struct {
	PrivateKey string
	Address    string
	DNS        []string
	MTU        int
	Peer       Peer
}

// ParseConfig reads the rendered [Interface] and [Peer] sections. Unknown keys
// are rejected rather than ignored, so a config that would mean something else
// on another WireGuard implementation can never be started.
func ParseConfig(text string) (Config, error) {
	var cfg Config
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			// The line may hold a key: never repeat it in an error that gets logged.
			if lower := strings.ToLower(line); strings.Contains(lower, "privatekey") || strings.Contains(lower, "presharedkey") {
				return Config{}, errors.New("unreadable key line in config")
			}
			return Config{}, fmt.Errorf("unreadable config line %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.PrivateKey = value
			case "address":
				cfg.Address = value
			case "dns":
				for _, d := range strings.Split(value, ",") {
					cfg.DNS = append(cfg.DNS, strings.TrimSpace(d))
				}
			case "mtu":
				n, err := strconv.Atoi(value)
				if err != nil {
					return Config{}, fmt.Errorf("mtu %q is not a number", value)
				}
				cfg.MTU = n
			default:
				return Config{}, fmt.Errorf("unsupported interface key %q", key)
			}
		case "peer":
			switch key {
			case "publickey":
				cfg.Peer.PublicKey = value
			case "presharedkey":
				cfg.Peer.Preshared = value
			case "endpoint":
				cfg.Peer.Endpoint = value
			case "allowedips":
				for _, cidr := range strings.Split(value, ",") {
					if cidr = strings.TrimSpace(cidr); cidr != "" {
						cfg.Peer.AllowedIPs = append(cfg.Peer.AllowedIPs, cidr)
					}
				}
			case "persistentkeepalive":
				n, err := strconv.Atoi(value)
				if err != nil {
					return Config{}, fmt.Errorf("persistent keepalive %q is not a number", value)
				}
				cfg.Peer.Keepalive = n
			default:
				return Config{}, fmt.Errorf("unsupported peer key %q", key)
			}
		default:
			return Config{}, fmt.Errorf("config key %q outside a section", key)
		}
	}
	if cfg.PrivateKey == "" || cfg.Address == "" || cfg.Peer.PublicKey == "" || cfg.Peer.Endpoint == "" {
		return Config{}, errors.New("config is missing interface or peer values")
	}
	if len(cfg.Peer.AllowedIPs) == 0 {
		return Config{}, errors.New("config has no allowed ips")
	}
	return cfg, nil
}

// Summary describes the config for the log. It names the peer by its public
// key and never includes the private or preshared key.
func (c Config) Summary() string {
	mtu := "default"
	if c.MTU > 0 {
		mtu = strconv.Itoa(c.MTU)
	}
	return fmt.Sprintf("endpoint=%s peer=%s address=%s dns=%s mtu=%s allowed_ips=%s keepalive=%d preshared=%t",
		c.Peer.Endpoint, c.Peer.PublicKey, c.Address, strings.Join(c.DNS, ","), mtu,
		strings.Join(c.Peer.AllowedIPs, ","), c.Peer.Keepalive, c.Peer.Preshared != "")
}

// HostAddress is the address part of the interface Address ("10.2.0.2/32").
func (c Config) HostAddress() string {
	return strings.TrimSpace(strings.Split(c.Address, "/")[0])
}

// IfaceHasAddress reports whether "ifconfig <iface>" lists ip as an IPv4
// address of the interface.
func IfaceHasAddress(ifconfigOut, ip string) bool {
	for _, line := range strings.Split(ifconfigOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "inet" && fields[1] == ip {
			return true
		}
	}
	return false
}

// ProbeAddrs picks public addresses whose route must point into the tunnel
// once its routes are in: one in each half of a split default route. The
// endpoint is skipped, because it is pinned outside the tunnel on purpose.
func ProbeAddrs(routes []string, endpoint string) []string {
	var out []string
	for _, r := range routes {
		var probe string
		switch r {
		case "0.0.0.0/1":
			probe = "1.1.1.1"
		case "128.0.0.0/1":
			probe = "208.67.222.222"
		default:
			continue
		}
		if probe == endpoint {
			continue
		}
		out = append(out, probe)
	}
	return out
}

// UAPIKey converts a base64 WireGuard key to the hex form wg UAPI speaks.
func UAPIKey(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("key is not base64: %w", err)
	}
	if len(raw) != 32 {
		return "", errors.New("wireguard key must be 32 bytes")
	}
	return hex.EncodeToString(raw), nil
}

// SetRequest builds the UAPI "set=1" payload for the configured peer.
func SetRequest(c Config) (string, error) {
	priv, err := UAPIKey(c.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	peerKey, err := UAPIKey(c.Peer.PublicKey)
	if err != nil {
		return "", fmt.Errorf("peer public key: %w", err)
	}
	lines := []string{"set=1", "private_key=" + priv, "listen_port=0", "replace_peers=true", "public_key=" + peerKey}
	if c.Peer.Preshared != "" {
		psk, err := UAPIKey(c.Peer.Preshared)
		if err != nil {
			return "", fmt.Errorf("preshared key: %w", err)
		}
		lines = append(lines, "preshared_key="+psk)
	}
	lines = append(lines, "endpoint="+c.Peer.Endpoint)
	for _, cidr := range c.Peer.AllowedIPs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return "", fmt.Errorf("allowed ip %q: %w", cidr, err)
		}
		lines = append(lines, "allowed_ip="+cidr)
	}
	if c.Peer.Keepalive > 0 {
		lines = append(lines, "persistent_keepalive_interval="+strconv.Itoa(c.Peer.Keepalive))
	}
	return strings.Join(lines, "\n") + "\n\n", nil
}

// RoutesFor turns AllowedIPs into the routes to add. A default route becomes
// the two /1 halves, the usual trick that keeps the system default (and with
// it the route to the gateway endpoint) in place.
func RoutesFor(allowedIPs []string) ([]string, error) {
	out := make([]string, 0, len(allowedIPs))
	for _, raw := range allowedIPs {
		ip, network, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("allowed ip %q: %w", raw, err)
		}
		ones, bits := network.Mask.Size()
		if ones == 0 {
			if ip.To4() != nil && bits == 32 {
				out = append(out, "0.0.0.0/1", "128.0.0.0/1")
				continue
			}
			if ip.To4() == nil && bits == 128 {
				out = append(out, "::/1", "8000::/1")
				continue
			}
		}
		out = append(out, network.String())
	}
	if len(out) == 0 {
		return nil, errors.New("no allowed ips")
	}
	return out, nil
}

// ParseUAPI reads a wg UAPI "get=1" reply into the status the desktop expects.
func ParseUAPI(name, out string) (wireguard.Status, error) {
	st := wireguard.Status{Present: true, Name: name}
	peer := -1
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line == "errno=0" || line == "errno=1" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "listen_port":
			n, err := strconv.Atoi(value)
			if err != nil {
				return wireguard.Status{}, fmt.Errorf("listen port %q: %w", value, err)
			}
			st.ListenPort = n
		case "public_key":
			st.Peers = append(st.Peers, wireguard.Peer{PublicKey: value})
			peer = len(st.Peers) - 1
		case "endpoint", "last_handshake_time_sec", "rx_bytes", "tx_bytes":
			if peer < 0 {
				return wireguard.Status{}, errors.New("peer field before public key in uapi reply")
			}
			p := &st.Peers[peer]
			switch key {
			case "endpoint":
				p.Endpoint = value
			case "last_handshake_time_sec", "rx_bytes", "tx_bytes":
				n, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return wireguard.Status{}, fmt.Errorf("%s %q: %w", key, value, err)
				}
				switch key {
				case "last_handshake_time_sec":
					p.LatestHandshake = n
				case "rx_bytes":
					p.RxBytes = n
				case "tx_bytes":
					p.TxBytes = n
				}
			}
		}
	}
	return st, nil
}

// RestoreArgs builds the networksetup call that puts a saved setting back.
// networksetup prints one server per line and wants each as its own argument;
// "Empty" is its word for "nothing configured".
func RestoreArgs(flag, service, saved string) []string {
	values := strings.Fields(saved)
	if len(values) == 0 {
		values = []string{"Empty"}
	}
	return append([]string{flag, service}, values...)
}

// SavedDNS is the value to put back later for a service whose DNS reads
// before. A value that is the tunnel's own resolver was left behind by an
// earlier tunnel; putting it back would keep the machine without name
// resolution after the VPN is off, so it counts as nothing configured.
func SavedDNS(before string, tunnelServers []string) string {
	for _, value := range strings.Fields(before) {
		for _, server := range tunnelServers {
			if value == server {
				return "Empty"
			}
		}
	}
	return before
}

// Route is where the kernel sends packets for an address.
type Route struct {
	Gateway   string
	Interface string
}

// ParseRoute reads "route -n get". A directly connected network prints a link
// description instead of a gateway address, which counts as no gateway.
func ParseRoute(out string) Route {
	var r Route
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "gateway":
			address, _, _ := strings.Cut(value, "%")
			if net.ParseIP(address) != nil {
				r.Gateway = value
			}
		case "interface":
			r.Interface = value
		}
	}
	return r
}

// NetService is one entry of networksetup -listnetworkserviceorder.
type NetService struct {
	Name    string
	Port    string // the hardware port, e.g. "Wi-Fi" or "Ethernet"
	Device  string // e.g. "en0"; empty for services such as other VPNs
	Enabled bool
}

// ParseServiceOrder reads networksetup -listnetworkserviceorder, which prints
// each service as "(1) Wi-Fi" ("(*) Name" when disabled) followed by
// "(Hardware Port: Wi-Fi, Device: en0)".
func ParseServiceOrder(out string) []NetService {
	var services []NetService
	var cur *NetService
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "(") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "(Hardware Port:"); ok {
			if cur == nil {
				continue
			}
			rest = strings.TrimSuffix(rest, ")")
			if i := strings.LastIndex(rest, ", Device:"); i >= 0 {
				cur.Port = strings.TrimSpace(rest[:i])
				cur.Device = strings.TrimSpace(rest[i+len(", Device:"):])
			} else {
				cur.Port = strings.TrimSpace(rest)
			}
			services = append(services, *cur)
			cur = nil
			continue
		}
		end := strings.Index(line, ") ")
		if end < 0 {
			continue
		}
		tag, name := line[1:end], strings.TrimSpace(line[end+2:])
		if name == "" {
			continue
		}
		if tag != "*" {
			if _, err := strconv.Atoi(tag); err != nil {
				continue
			}
		}
		cur = &NetService{Name: name, Enabled: tag != "*"}
	}
	return services
}

// HardwareServices are the enabled services backed by a network device, in
// service order. Services without a device, such as other VPN apps, have no
// DNS of the machine's own to change, and networksetup can hang on them.
func HardwareServices(services []NetService) []string {
	var names []string
	for _, s := range services {
		if s.Enabled && s.Device != "" {
			names = append(names, s.Name)
		}
	}
	return names
}

// RestoreOrder sorts services so the ones the machine reaches the internet
// through (Wi-Fi, Ethernet) are put back first; the rest follow by name.
func RestoreOrder(names []string) []string {
	rank := func(name string) int {
		lower := strings.ToLower(name)
		switch {
		case strings.Contains(lower, "wi-fi"), strings.Contains(lower, "wifi"), strings.Contains(lower, "airport"):
			return 0
		case strings.Contains(lower, "ethernet"), strings.Contains(lower, "lan"):
			return 1
		}
		return 2
	}
	out := append([]string(nil), names...)
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i]), rank(out[j]); ri != rj {
			return ri < rj
		}
		return out[i] < out[j]
	})
	return out
}
