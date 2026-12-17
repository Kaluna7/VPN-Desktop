package firewall

import (
	"strings"
	"testing"
)

func TestPFRulesAllowOnlyTunnelEndpointAndDHCP(t *testing.T) {
	rules, err := PFRules("utun4", "203.0.113.10", 51820, 0, "", 0)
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
		if _, err := PFRules(c.iface, c.ip, c.port, 0, "", 0); err == nil {
			t.Fatalf("expected %+v to be rejected", c)
		}
	}
}

func TestPFRulesAllowTheRelayOnlyWhenUsed(t *testing.T) {
	without, _ := PFRules("utun4", "203.0.113.10", 51820, 0, "", 0)
	if strings.Contains(without, "proto tcp") {
		t.Fatalf("no relay, no TCP rule:\n%s", without)
	}
	with, err := PFRules("utun4", "203.0.113.10", 51820, 443, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"pass out quick proto tcp from any to 203.0.113.10 port 443 no state",
		"pass in quick proto tcp from 203.0.113.10 port 443 to any no state",
	} {
		if at := strings.Index(with, want); at < 0 || at > strings.Index(with, "block drop out all") {
			t.Fatalf("missing or after the block: %q\n%s", want, with)
		}
	}
}

func TestPFRulesAllowTheControlPlaneOnlyWhenAsked(t *testing.T) {
	with, err := PFRules("utun4", "203.0.113.10", 51820, 0, "198.51.100.4", 443)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	want := "pass out quick proto tcp from any to 198.51.100.4 port 443"
	if !strings.Contains(with, want) || strings.Index(with, want) > strings.Index(with, "block drop out all") {
		t.Fatalf("control plane rule missing or after the block:\n%s", with)
	}
	without, _ := PFRules("utun4", "203.0.113.10", 51820, 0, "", 0)
	if strings.Contains(without, "198.51.100.4") {
		t.Fatal("control plane allowed without being asked")
	}
	for _, bad := range []struct {
		ip   string
		port int
	}{{"not-an-ip", 443}, {"198.51.100.4", 0}, {"2001:db8::1", 443}} {
		if _, err := PFRules("utun4", "203.0.113.10", 51820, 0, bad.ip, bad.port); err == nil {
			t.Fatalf("expected %v to be rejected", bad)
		}
	}
}
