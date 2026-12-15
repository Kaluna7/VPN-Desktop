package wireguard

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// keyA is base64 of 32 zero bytes; keyB is base64 of 32 0x42 bytes.
const keyA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

var keyB = strings.Repeat("QkJC", 10) + "QkI="

func validConfig() string {
	return strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + keyA,
		"Address = 10.80.0.2/32",
		"DNS = 10.80.0.1",
		"MTU = 1420",
		"",
		"[Peer]",
		"PublicKey = " + keyB,
		"PresharedKey = " + keyB,
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"Endpoint = 203.0.113.10:51820",
		"PersistentKeepalive = 25",
	}, "\n")
}

func TestValidateConfigAcceptsClientTunnel(t *testing.T) {
	if err := ValidateConfig(validConfig()); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
}

func TestValidateConfigRejectsCommandHooks(t *testing.T) {
	cases := []string{
		"PostUp = netsh advfirewall set allprofiles state off",
		"PreUp = powershell -enc AAAA",
		"PostDown = del C:/Windows/System32/drivers/etc/hosts",
		"SaveConfig = true",
	}
	for _, line := range cases {
		cfg := strings.Replace(validConfig(), "[Peer]", line+"\n[Peer]", 1)
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected %q to be rejected", line)
		}
	}
}

func TestValidateConfigRejectsUnknownKeysAndBadKeys(t *testing.T) {
	bad := strings.Replace(validConfig(), "MTU = 1420", "PreShared = x", 1)
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("expected unknown key to be rejected")
	}
	short := strings.Replace(validConfig(), keyA, "AAAA", 1)
	if err := ValidateConfig(short); err == nil {
		t.Fatal("expected short key to be rejected")
	}
	noPeer := strings.Split(validConfig(), "[Peer]")[0]
	if err := ValidateConfig(noPeer); err == nil {
		t.Fatal("expected missing peer to be rejected")
	}
	if err := ValidateConfig(""); err == nil {
		t.Fatal("expected empty config to be rejected")
	}
}

func TestValidateName(t *testing.T) {
	for _, ok := range []string{"aegis", "aegis-1", "t0"} {
		if err := ValidateName(ok); err != nil {
			t.Fatalf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Aegis", "aegis 1", "../x", "aegis.conf", strings.Repeat("a", 40)} {
		if err := ValidateName(bad); err == nil {
			t.Fatalf("%q should be rejected", bad)
		}
	}
}

func TestParseDump(t *testing.T) {
	out := strings.Join([]string{
		keyA + "\t" + keyA + "\t51820\toff",
		keyB + "\t(none)\t203.0.113.10:51820\t10.80.0.2/32\t1700000000\t2048\t1024\t25",
	}, "\n")
	st, err := ParseDump(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !st.Present || st.ListenPort != 51820 || len(st.Peers) != 1 {
		t.Fatalf("unexpected status: %+v", st)
	}
	p := st.Peers[0]
	if p.PublicKey != keyB || p.LatestHandshake != 1700000000 || p.RxBytes != 2048 || p.TxBytes != 1024 {
		t.Fatalf("unexpected peer: %+v", p)
	}
	if _, err := ParseDump(""); err == nil {
		t.Fatal("expected empty dump to fail")
	}
	if _, err := ParseDump("a\tb\tnotaport\tc"); err == nil {
		t.Fatal("expected bad port to fail")
	}
}

func TestStatusReportsAbsentWhenInterfaceMissing(t *testing.T) {
	m := NewManager(t.TempDir(), "wireguard.exe", "wg.exe", fakeRunner{err: errNotFound{}})
	st, err := m.Status(t.Context(), "aegis")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Present {
		t.Fatal("interface must be reported absent")
	}
}

type fakeRunner struct {
	out  string
	err  error
	last []string
}

// scriptedRunner fails the first n installs with the error Windows returns
// while a removed tunnel service is still being deleted, then succeeds.
type scriptedRunner struct {
	failInstalls int
	installs     int
}

func (r *scriptedRunner) Run(_ context.Context, _ string, args ...string) (string, error) {
	if len(args) > 0 && args[0] == "/installtunnelservice" {
		r.installs++
		if r.installs <= r.failInstalls {
			return "", errors.New("wireguard.exe /installtunnelservice: exit status 1: Tunnel already installed and running")
		}
	}
	return "", nil
}

func TestInstallRetriesWhileOldServiceIsStillBeingRemoved(t *testing.T) {
	runner := &scriptedRunner{failInstalls: 2}
	m := NewManager(t.TempDir(), "wireguard.exe", "wg.exe", runner)
	if err := m.Install(t.Context(), "aegis", validConfig()); err != nil {
		t.Fatalf("install should succeed once the service manager catches up: %v", err)
	}
	if runner.installs != 3 {
		t.Fatalf("expected 3 install attempts, got %d", runner.installs)
	}
}

func TestInstallReportsOtherFailuresAtOnce(t *testing.T) {
	m := NewManager(t.TempDir(), "wireguard.exe", "wg.exe", fakeRunner{err: errors.New("wireguard.exe /installtunnelservice: access denied")})
	if err := m.Install(t.Context(), "aegis", validConfig()); err == nil {
		t.Fatal("expected install failure to be reported")
	}
}

func (f fakeRunner) Run(_ context.Context, exe string, args ...string) (string, error) {
	return f.out, f.err
}

type errNotFound struct{}

func (errNotFound) Error() string { return "not found" }
