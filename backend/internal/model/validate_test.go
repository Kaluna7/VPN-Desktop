package model

import (
	"encoding/base64"
	"testing"
)

func key(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestValidWireGuardKey(t *testing.T) {
	if !ValidWireGuardKey(key(7)) {
		t.Fatal("valid key rejected")
	}
	cases := map[string]string{
		"empty":     "",
		"short":     base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"not b64":   "this is not base64 !!!",
		"wrong len": base64.StdEncoding.EncodeToString(make([]byte, 33)),
	}
	for name, in := range cases {
		if ValidWireGuardKey(in) {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestNextFreeIP(t *testing.T) {
	ip, err := NextFreeIP("10.80.0.0/24", "10.80.0.1", []string{"10.80.0.2", "10.80.0.4"})
	if err != nil {
		t.Fatalf("next free: %v", err)
	}
	if ip != "10.80.0.3" {
		t.Fatalf("expected 10.80.0.3, got %s", ip)
	}

	// A /30 holds exactly two hosts: the gateway and one client.
	ip, err = NextFreeIP("10.81.0.0/30", "10.81.0.1", nil)
	if err != nil {
		t.Fatalf("next free in /30: %v", err)
	}
	if ip != "10.81.0.2" {
		t.Fatalf("expected 10.81.0.2, got %s", ip)
	}
}

func TestNextFreeIRejectsBadSubnets(t *testing.T) {
	if _, err := NextFreeIP("10.82.0.0/30", "10.82.0.1", []string{"10.82.0.2"}); err == nil {
		t.Fatal("expected exhaustion error")
	}
	if _, err := NextFreeIP("10.83.0.0/24", "10.99.0.1", nil); err == nil {
		t.Fatal("expected gateway-outside-subnet error")
	}
	if _, err := NextFreeIP("10.84.0.5/24", "10.84.0.1", nil); err == nil {
		t.Fatal("expected host-bits error")
	}
}
