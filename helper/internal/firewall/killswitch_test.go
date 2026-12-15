package firewall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const netshPolicyOutput = `
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
LocalFirewallRules                    N/A (GPO-store only)
LocalConSecRules                      N/A (GPO-store only)
InboundUserNotification               Enable
RemoteManagement                      Disable
UnicastResponseToMulticast            Enable

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,BlockOutbound
`

func TestParsePolicies(t *testing.T) {
	pol, err := ParsePolicies(netshPolicyOutput)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if pol["domain"] != "BlockInbound,AllowOutbound" || pol["private"] != "BlockInbound,AllowOutbound" || pol["public"] != "BlockInbound,BlockOutbound" {
		t.Fatalf("unexpected policies: %+v", pol)
	}
	if _, err := ParsePolicies("garbage"); err == nil {
		t.Fatal("expected garbage to fail")
	}
}

type recordingRunner struct {
	calls []string
	out   string
}

func (r *recordingRunner) Run(_ context.Context, exe string, args ...string) (string, error) {
	r.calls = append(r.calls, strings.Join(append([]string{exe}, args...), " "))
	if len(args) > 1 && args[0] == "advfirewall" && args[1] == "show" {
		return r.out, nil
	}
	return "", nil
}

func TestArmAndDisarmRestoresPolicy(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "killswitch.json")
	r := &recordingRunner{out: netshPolicyOutput}
	k := NewKeeper(state, r)

	if err := k.Arm(context.Background(), ArmParams{EndpointIP: "203.0.113.10", EndpointPort: 51820, TunnelName: "aegis"}); err != nil {
		t.Fatalf("arm: %v", err)
	}
	if !k.Armed() {
		t.Fatal("keeper must report armed")
	}
	var hasBlockPolicy, hasEndpointAllow, hasLoopbackAllow, hasTunnelAllow bool
	scan := func() {
		for _, c := range r.calls {
			switch {
			case strings.Contains(c, "firewallpolicy blockinbound,blockoutbound"):
				hasBlockPolicy = true
			case strings.Contains(c, "remoteip=203.0.113.10") && strings.Contains(c, "remoteport=51820"):
				hasEndpointAllow = true
			case strings.Contains(c, "remoteip=127.0.0.1"):
				hasLoopbackAllow = true
			case strings.Contains(c, "-InterfaceAlias aegis"):
				hasTunnelAllow = true
			}
		}
	}
	scan()
	// The adapter rule arrives from a goroutine; give it a moment to land.
	for deadline := time.Now().Add(2 * time.Second); !hasTunnelAllow && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		scan()
	}
	if !hasBlockPolicy || !hasEndpointAllow || !hasLoopbackAllow || !hasTunnelAllow {
		t.Fatalf("missing expected rules: %v", r.calls)
	}

	r.calls = nil
	if err := k.Disarm(context.Background()); err != nil {
		t.Fatalf("disarm: %v", err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("state file must be removed after disarm")
	}
	restored := 0
	for _, c := range r.calls {
		if strings.Contains(c, "set domainprofile firewallpolicy BlockInbound,AllowOutbound") {
			restored++
		}
		if strings.Contains(c, "set publicprofile firewallpolicy BlockInbound,BlockOutbound") {
			restored++
		}
	}
	if restored != 2 {
		t.Fatalf("original policies not restored: %v", r.calls)
	}
}

func TestArmRejectsBadInput(t *testing.T) {
	k := NewKeeper(filepath.Join(t.TempDir(), "s.json"), &recordingRunner{out: netshPolicyOutput})
	cases := []ArmParams{
		{EndpointIP: "example.com", EndpointPort: 51820, TunnelName: "aegis"},
		{EndpointIP: "203.0.113.10", EndpointPort: 0, TunnelName: "aegis"},
		{EndpointIP: "203.0.113.10", EndpointPort: 51820, TunnelName: "aegis;calc"},
	}
	for _, c := range cases {
		if err := k.Arm(context.Background(), c); err == nil {
			t.Fatalf("expected %+v to be rejected", c)
		}
	}
	if k.Armed() {
		t.Fatal("rejected arm must not create state")
	}
}

func TestArmTwiceKeepsOriginalPolicy(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	r := &recordingRunner{out: netshPolicyOutput}
	k := NewKeeper(state, r)
	ctx := context.Background()
	p := ArmParams{EndpointIP: "203.0.113.10", EndpointPort: 51820, TunnelName: "aegis"}
	if err := k.Arm(ctx, p); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	r.out = strings.ReplaceAll(netshPolicyOutput, "BlockInbound,AllowOutbound", "BlockInbound,BlockOutbound")
	if err := k.Arm(ctx, p); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("arming twice must not overwrite the saved original policy")
	}
}

// The netsh in Windows 10/11 accepts neither group= nor interface= on
// "add rule", so passing them failed with "'group' is not a valid argument"
// and the kill switch could never arm. The adapter rule goes through
// New-NetFirewallRule instead.
func TestArmOnlyUsesSupportedNetshParameters(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	r := &recordingRunner{out: netshPolicyOutput}
	k := NewKeeper(state, r)
	p := ArmParams{EndpointIP: "203.0.113.10", EndpointPort: 51820, TunnelName: "aegis"}

	if err := k.Arm(context.Background(), p); err != nil {
		t.Fatalf("arm: %v", err)
	}
	// The adapter rule is added from a goroutine once the tunnel exists; the
	// fake runner succeeds at once, so it lands within the first poll or two.
	var sawInterfaceRule bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !sawInterfaceRule {
		for _, c := range r.calls {
			if strings.Contains(c, "-InterfaceAlias aegis") {
				sawInterfaceRule = true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, c := range r.calls {
		if strings.HasPrefix(c, "netsh.exe") && strings.Contains(c, "add rule") {
			if strings.Contains(c, "group=") || strings.Contains(c, "interface=") {
				t.Fatalf("unsupported netsh parameter in %q", c)
			}
		}
		if strings.HasPrefix(c, "netsh.exe") && strings.Contains(c, "::1") {
			t.Fatalf("netsh cannot filter IPv6 addresses: %q", c)
		}
	}
	if !sawInterfaceRule {
		t.Fatalf("tunnel adapter rule was never added: %v", r.calls)
	}
}

// With the state file gone the armed policy can outlive the record of the
// original one; repair then falls back to the standard policy.
func TestEnsureOutboundAllowedRestoresStandardPolicy(t *testing.T) {
	r := &recordingRunner{out: netshPolicyOutput}
	k := NewKeeper(filepath.Join(t.TempDir(), "s.json"), r)

	if err := k.EnsureOutboundAllowed(context.Background()); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	var restored bool
	for _, c := range r.calls {
		if strings.Contains(c, "set allprofiles firewallpolicy blockinbound,allowoutbound") {
			restored = true
		}
	}
	if !restored {
		t.Fatalf("standard outbound policy not restored: %v", r.calls)
	}
}

// netsh "delete rule" has no group= parameter either, so a deletion that passed
// one failed the same way and left the kill switch on.
func TestDeleteRulesRemovesEachRuleByName(t *testing.T) {
	r := &recordingRunner{out: netshPolicyOutput}
	k := NewKeeper(filepath.Join(t.TempDir(), "killswitch.json"), r)

	if err := k.deleteRules(context.Background()); err != nil {
		t.Fatalf("deleteRules: %v", err)
	}
	if len(r.calls) != len(ruleNames) {
		t.Fatalf("want %d delete calls, got %d: %v", len(ruleNames), len(r.calls), r.calls)
	}
	for i, call := range r.calls {
		if strings.Contains(call, "group=") {
			t.Fatalf("netsh delete rule has no group parameter: %q", call)
		}
		if !strings.Contains(call, "firewall delete rule name="+ruleNames[i]) {
			t.Fatalf("call %d does not delete %q: %q", i, ruleNames[i], call)
		}
	}
}
