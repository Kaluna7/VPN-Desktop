package model

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	emailPattern   = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	slugPattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,28}[a-z0-9])?$`)
	platformValues = map[string]bool{"windows": true, "linux": true, "macos": true, "android": true, "ios": true}
)

// ValidWireGuardKey ensures s is a 32-byte key in standard base64, which is the
// only form the WireGuard tools accept.
func ValidWireGuardKey(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	if len(raw) != 32 {
		return false
	}
	// Reject non-canonical encodings that decode to the same bytes.
	return base64.StdEncoding.EncodeToString(raw) == s
}

func ValidEmail(s string) bool {
	return len(s) <= 254 && emailPattern.MatchString(s)
}

func ValidPlatform(s string) bool {
	return platformValues[s]
}

func ValidSlug(s string) bool {
	return slugPattern.MatchString(s)
}

// NextFreeIP picks the lowest unused host address in subnet, skipping the
// network address, the gateway and the broadcast address.
func NextFreeIP(subnet, gatewayIP string, used []string) (string, error) {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", fmt.Errorf("invalid subnet %q: %w", subnet, err)
	}
	if prefix.Addr() != prefix.Masked().Addr() {
		return "", fmt.Errorf("subnet %q has host bits set", subnet)
	}
	if !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return "", errors.New("subnet must be an IPv4 network no larger than /30")
	}
	gw, err := netip.ParseAddr(gatewayIP)
	if err != nil {
		return "", fmt.Errorf("invalid gateway ip %q: %w", gatewayIP, err)
	}
	if !prefix.Contains(gw) {
		return "", errors.New("gateway ip is outside the subnet")
	}

	taken := make(map[netip.Addr]bool, len(used)+1)
	taken[gw] = true
	for _, u := range used {
		addr, err := netip.ParseAddr(strings.TrimSpace(u))
		if err != nil {
			return "", fmt.Errorf("invalid used address %q: %w", u, err)
		}
		taken[addr] = true
	}

	broadcast := lastAddrIP(prefix)
	for addr := prefix.Masked().Addr().Next(); addr.Compare(broadcast) < 0; addr = addr.Next() {
		if !taken[addr] {
			return addr.String(), nil
		}
	}
	return "", errors.New("subnet is exhausted")
}

func lastAddrIP(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	base := binary.BigEndian.Uint32(b[:])
	last := base | (0xFFFFFFFF >> uint(p.Bits()))
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], last)
	return netip.AddrFrom4(out)
}
