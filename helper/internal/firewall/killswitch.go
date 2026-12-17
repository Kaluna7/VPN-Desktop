// Package firewall implements the fail-closed kill switch using Windows
// Defender Firewall (netsh advfirewall). While armed the default outbound
// action is Block and only a short allow list may leave the machine:
// loopback, DHCP, the VPN endpoint and the tunnel adapter itself.
package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	RuleGroup = "Aegis VPN Kill Switch"

	ruleEndpoint  = "Aegis KS Endpoint"
	ruleLoopback4 = "Aegis KS Loopback v4"
	ruleDHCP      = "Aegis KS DHCP"
	ruleTunnel    = "Aegis KS Tunnel"
)

// ruleNames are the rules Arm installs. This netsh build accepts neither
// group= (add or delete) nor interface= on "add rule", so rules carry no group
// and each one is removed by its own name. There is no IPv6 loopback rule:
// Windows Defender Firewall refuses loopback addresses in a rule (::1 fails
// with "unspecified, multicast, broadcast, or loopback IPv6 address"), and
// loopback traffic never reaches the blocking policy.
var ruleNames = []string{ruleEndpoint, ruleLoopback4, ruleDHCP, ruleTunnel}

var profiles = []string{"domain", "private", "public"}

type Runner interface {
	Run(ctx context.Context, exe string, args ...string) (string, error)
}

type State struct {
	Policies map[string]string `json:"policies"`
}

type ArmParams struct {
	EndpointIP   string `json:"endpoint_ip"`
	EndpointPort int    `json:"endpoint_port"`
	TunnelName   string `json:"tunnel_name"`
	AllowControl string `json:"allow_control,omitempty"`
	// RelayPort is the TCP port of the HTTPS relay on EndpointIP, 0 without one.
	RelayPort int `json:"relay_port,omitempty"`
	// ControlIP and ControlPort let the app reach its own control plane over
	// HTTPS while armed (macOS): a reconnect needs a fresh token and session,
	// and access tokens last minutes. Empty means not allowed.
	ControlIP   string `json:"control_ip,omitempty"`
	ControlPort int    `json:"control_port,omitempty"`
}

type Keeper struct {
	StatePath string
	Runner    Runner
}

func NewKeeper(statePath string, r Runner) *Keeper {
	return &Keeper{StatePath: statePath, Runner: r}
}

func (k *Keeper) netsh(ctx context.Context, args ...string) (string, error) {
	full := append([]string{"advfirewall"}, args...)
	return k.Runner.Run(ctx, "netsh.exe", full...)
}

var policyValue = regexp.MustCompile(`(?im)^Firewall Policy\s+(\S+)\s*$`)
var tunnelNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ParsePolicies reads the inbound/outbound pairs from
// `netsh advfirewall show allprofiles firewallpolicy`.
func ParsePolicies(out string) (map[string]string, error) {
	result := map[string]string{}
	blocks := strings.Split(out, "Profile Settings")
	if len(blocks) < 2 {
		return nil, errors.New("unexpected netsh policy output")
	}
	idx := 0
	for i := 0; i < len(blocks)-1; i++ {
		head := blocks[i]
		fields := strings.Fields(strings.TrimSpace(head))
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[len(fields)-1])
		if name != "domain" && name != "private" && name != "public" {
			continue
		}
		body := blocks[i+1]
		m := policyValue.FindStringSubmatch(body)
		if m == nil {
			return nil, fmt.Errorf("missing policy value for %s profile", name)
		}
		result[name] = m[1]
		idx++
	}
	if idx != 3 {
		return nil, errors.New("could not read all three firewall profiles")
	}
	return result, nil
}

func (k *Keeper) readPolicies(ctx context.Context) (map[string]string, error) {
	out, err := k.netsh(ctx, "show", "allprofiles", "firewallpolicy")
	if err != nil {
		return nil, fmt.Errorf("read firewall policy: %w", err)
	}
	return ParsePolicies(out)
}

func (k *Keeper) setPolicy(ctx context.Context, policy string) error {
	_, err := k.netsh(ctx, "set", "allprofiles", "firewallpolicy", policy)
	return err
}

func (k *Keeper) deleteRules(ctx context.Context) error {
	for _, name := range ruleNames {
		_, err := k.netsh(ctx, "firewall", "delete", "rule", "name="+name)
		if err != nil && !strings.Contains(strings.ToLower(err.Error()), "no rules match") {
			return err
		}
	}
	return nil
}

func (k *Keeper) addRule(ctx context.Context, name string, extra ...string) error {
	args := []string{"firewall", "add", "rule", "name=" + name, "dir=out", "action=allow", "profile=any", "enable=yes"}
	args = append(args, extra...)
	_, err := k.netsh(ctx, args...)
	return err
}

// addRulePS adds an outbound allow rule through the NetSecurity module. netsh
// covers neither an IPv6 address (its ip arguments are IPv4 only) nor a named
// adapter (only interfacetype=), so those rules come from here instead.
// name is one of the constants above and extra is built from them; single
// quotes are stripped from every extra argument as a guard, because the value
// is interpolated into a script.
func (k *Keeper) addRulePS(ctx context.Context, name string, extra ...string) error {
	clean := make([]string, 0, len(extra))
	for _, arg := range extra {
		clean = append(clean, strings.NewReplacer("'", "", `"`, "").Replace(arg))
	}
	// A retry may add the same rule twice; removing it first keeps one copy.
	script := fmt.Sprintf(
		"$ErrorActionPreference='Stop'; Remove-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue; New-NetFirewallRule -DisplayName '%s' -Group '%s' -Direction Outbound -Action Allow -Profile Any -Enabled True %s | Out-Null",
		name, name, RuleGroup, strings.Join(clean, " "),
	)
	_, err := k.Runner.Run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	return err
}

// addInterfaceRule allows outbound traffic on the tunnel adapter.
func (k *Keeper) addInterfaceRule(ctx context.Context, name, iface string) error {
	return k.addRulePS(ctx, name, "-InterfaceAlias", "'"+iface+"'")
}

// EnsureOutboundAllowed is the last resort of the repair command: when the
// armed policy is still in place but the saved original was lost, the machine
// gets the standard policy back instead of staying unable to reach anything.
func (k *Keeper) EnsureOutboundAllowed(ctx context.Context) error {
	pol, err := k.readPolicies(ctx)
	if err != nil {
		return err
	}
	for _, profile := range profiles {
		if strings.Contains(strings.ToLower(pol[profile]), "blockoutbound") {
			return k.setPolicy(ctx, "blockinbound,allowoutbound")
		}
	}
	return nil
}

func (k *Keeper) Armed() bool {
	_, err := os.Stat(k.StatePath)
	return err == nil
}

// Arm records the current policy, installs the allow list and then blocks
// everything else outbound. If a state file already exists the previous
// policy is kept, so arming twice never forgets the original settings.
func (k *Keeper) Arm(ctx context.Context, p ArmParams) error {
	ip := net.ParseIP(strings.TrimSpace(p.EndpointIP))
	if ip == nil || ip.To4() == nil {
		return errors.New("endpoint_ip must be an IPv4 address")
	}
	if p.EndpointPort < 1 || p.EndpointPort > 65535 {
		return errors.New("endpoint_port out of range")
	}
	if !tunnelNamePattern.MatchString(p.TunnelName) {
		return errors.New("tunnel name must be lowercase letters, digits and dashes")
	}
	if !k.Armed() {
		pol, err := k.readPolicies(ctx)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(State{Policies: pol})
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(k.StatePath), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(k.StatePath, raw, 0o600); err != nil {
			return fmt.Errorf("save firewall state: %w", err)
		}
	}
	if err := k.deleteRules(ctx); err != nil {
		return fmt.Errorf("reset kill switch rules: %w", err)
	}
	port := fmt.Sprintf("%d", p.EndpointPort)
	rules := []struct {
		name  string
		extra []string
	}{
		{ruleEndpoint, []string{"protocol=UDP", "remoteip=" + ip.String(), "remoteport=" + port}},
		{ruleLoopback4, []string{"protocol=any", "remoteip=127.0.0.1", "localip=127.0.0.1"}},
		{ruleDHCP, []string{"protocol=UDP", "localport=68", "remoteport=67"}},
	}
	for _, r := range rules {
		if err := k.addRule(ctx, r.name, r.extra...); err != nil {
			return fmt.Errorf("add rule %s: %w", r.name, err)
		}
	}
	if err := k.setPolicy(ctx, "blockinbound,blockoutbound"); err != nil {
		return fmt.Errorf("enable block policy: %w", err)
	}
	// The adapter allow rule can only be added once WireGuard has created the
	// tunnel, which happens just after Arm returns. Retry in the background so
	// the caller is not blocked and the rule lands as soon as the adapter
	// exists; without it the block policy would drop traffic inside the tunnel.
	go k.awaitAdapter(p.TunnelName)
	return nil
}

func (k *Keeper) awaitAdapter(iface string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		if err := k.addInterfaceRule(ctx, ruleTunnel, iface); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Disarm removes the rules and restores the policy captured at arm time.
func (k *Keeper) Disarm(ctx context.Context) error {
	raw, err := os.ReadFile(k.StatePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return k.deleteRules(ctx)
		}
		return fmt.Errorf("read firewall state: %w", err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("parse firewall state: %w", err)
	}
	if err := k.deleteRules(ctx); err != nil {
		return fmt.Errorf("delete kill switch rules: %w", err)
	}
	for _, profile := range profiles {
		policy := st.Policies[profile]
		if policy == "" {
			continue
		}
		if _, err := k.netsh(ctx, "set", profile+"profile", "firewallpolicy", policy); err != nil {
			return fmt.Errorf("restore %s firewall policy: %w", profile, err)
		}
	}
	if err := os.Remove(k.StatePath); err != nil {
		return err
	}
	return nil
}
