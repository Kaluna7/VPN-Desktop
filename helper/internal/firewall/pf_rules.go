package firewall

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// interfacePattern is deliberately narrow: the interface name lands in a pf
// ruleset, so it may only be the utun interface macOS created for the tunnel.
var interfacePattern = regexp.MustCompile(`^utun[0-9]{1,3}$`)

// PFRules renders the pf ruleset of the macOS kill switch. It mirrors the
// Windows one: loopback, DHCP, the gateway endpoint and the tunnel interface
// are allowed out, everything else is dropped. With a relay its TCP connection
// is allowed too.
func PFRules(iface, endpointIP string, endpointPort, relayPort int, controlIP string, controlPort int) (string, error) {
	if !interfacePattern.MatchString(iface) {
		return "", errors.New("tunnel interface must be a utun device")
	}
	ip := net.ParseIP(strings.TrimSpace(endpointIP))
	if ip == nil || ip.To4() == nil {
		return "", errors.New("endpoint_ip must be an IPv4 address")
	}
	if endpointPort < 1 || endpointPort > 65535 {
		return "", errors.New("endpoint_port out of range")
	}
	if relayPort < 0 || relayPort > 65535 {
		return "", errors.New("relay_port out of range")
	}
	var control net.IP
	if strings.TrimSpace(controlIP) != "" {
		control = net.ParseIP(strings.TrimSpace(controlIP))
		if control == nil || control.To4() == nil {
			return "", errors.New("control_ip must be an IPv4 address")
		}
		if controlPort < 1 || controlPort > 65535 {
			return "", errors.New("control_port out of range")
		}
	}
	lines := []string{
		"# Aegis VPN kill switch. Generated, do not edit.",
		"set skip on lo0",
		"pass out quick on lo0 all",
		fmt.Sprintf("pass out quick on %s all", iface),
		fmt.Sprintf("pass in quick on %s all", iface),
		fmt.Sprintf("pass out quick proto udp from any to %s port %d", ip.String(), endpointPort),
		"pass out quick proto udp from any port 68 to any port 67",
	}
	if relayPort > 0 {
		// The relay connects before these rules load. pf would refuse a
		// connection whose start it never saw, hence no state in both directions.
		lines = append(lines,
			fmt.Sprintf("pass out quick proto tcp from any to %s port %d no state", ip.String(), relayPort),
			fmt.Sprintf("pass in quick proto tcp from %s port %d to any no state", ip.String(), relayPort),
		)
	}
	if control != nil {
		// The control plane over HTTPS only: tokens and sessions, never tunnel
		// traffic. Stateful, since the app opens these connections after arming.
		lines = append(lines, fmt.Sprintf("pass out quick proto tcp from any to %s port %d", control.String(), controlPort))
	}
	lines = append(lines, "block drop out all", "block drop in all")
	return strings.Join(lines, "\n") + "\n", nil
}
