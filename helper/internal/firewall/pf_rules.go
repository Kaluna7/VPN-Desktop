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
// are allowed out, everything else is dropped.
func PFRules(iface, endpointIP string, endpointPort int) (string, error) {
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
	lines := []string{
		"# Aegis VPN kill switch. Generated, do not edit.",
		"set skip on lo0",
		"pass out quick on lo0 all",
		fmt.Sprintf("pass out quick on %s all", iface),
		fmt.Sprintf("pass in quick on %s all", iface),
		fmt.Sprintf("pass out quick proto udp from any to %s port %d", ip.String(), endpointPort),
		"pass out quick proto udp from any port 68 to any port 67",
		"block drop out all",
		"block drop in all",
	}
	return strings.Join(lines, "\n") + "\n", nil
}
