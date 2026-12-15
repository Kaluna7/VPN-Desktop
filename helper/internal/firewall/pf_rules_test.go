package firewall

import (
	"strings"
	"testing"
)

func TestPFRulesAllowOnlyTunnelEndpointAndDHCP(t *testing.T) {
	rules, err := PFRules("utun4", "203.0.113.10", 51820)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{
		"pass out quick on utun4 all",
		"pass in quick on utun4 all",
		"pass out quick proto udp from any to 203.0.113.10 port 51820",
		"pass out quick proto udp from any port 68 to any port 67",
		"block drop out all",
		"block drop in all",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("rules are missing %q:\n%s", want, rules)
		}
	}
	// The blocks must come last, or they would shadow the passes above.
	if strings.Index(rules, "block drop out all") < strings.Index(rules, "pass out quick on utun4 all") {
		t.Fatalf("block must follow the allow rules:\n%s", rules)
	}
}

func TestPFRulesRejectBadInput(t *testing.T) {
	cases := []struct {
		iface string
		ip    string
		port  int
	}{
		{"en0", "203.0.113.10", 51820},
		{"utun4 all\nblock drop out all", "203.0.113.10", 51820},
		{"utun4", "not-an-ip", 51820},
		{"utun4", "203.0.113.10", 0},
	}
	for _, c := range cases {
		if _, err := PFRules(c.iface, c.ip, c.port); err == nil {
			t.Fatalf("expected %+v to be rejected", c)
		}
	}
}
