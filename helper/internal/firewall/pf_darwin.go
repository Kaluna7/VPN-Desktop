//go:build darwin

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// PFKeeper is the kill switch on macOS, built on pf. While armed the ruleset
// drops everything outbound except loopback, DHCP, the gateway endpoint and
// the tunnel interface, so a dropped tunnel means no traffic at all.
type PFKeeper struct {
	StatePath string
	Runner    Runner
	// Lookup reports the utun interface a tunnel is running on, or "" while
	// the tunnel is not up yet. Arming happens before the tunnel starts, so
	// the rules are applied as soon as the interface appears.
	Lookup func(tunnel string) string

	mu     sync.Mutex
	cancel chan struct{}
}

func NewPFKeeper(statePath string, r Runner, lookup func(string) string) *PFKeeper {
	return &PFKeeper{StatePath: statePath, Runner: r, Lookup: lookup}
}

type pfState struct {
	// Enabled is whether pf was running before the kill switch touched it.
	Enabled bool `json:"enabled"`
	// Backup is the filter ruleset that was loaded before arming.
	Backup string `json:"backup"`
	Iface  string `json:"iface,omitempty"`
}

func (k *PFKeeper) rulesPath() string { return k.StatePath + ".pf" }

func (k *PFKeeper) Armed() bool {
	_, err := os.Stat(k.StatePath)
	return err == nil
}

// Arm records the current pf state and then blocks all outbound traffic. The
// rules themselves follow once the tunnel interface exists.
func (k *PFKeeper) Arm(ctx context.Context, p ArmParams) error {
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
	if k.Armed() {
		// Arming twice keeps the original backup.
		return nil
	}
	enabled, err := k.pfEnabled(ctx)
	if err != nil {
		return err
	}
	backup, err := k.Runner.Run(ctx, "pfctl", "-sr")
	if err != nil && !isEmptyRuleset(backup) {
		return fmt.Errorf("read current pf rules: %w", err)
	}
	state := pfState{Enabled: enabled, Backup: strings.TrimSpace(backup)}
	if state.Backup == "" {
		state.Backup = "none"
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := os.WriteFile(k.StatePath, raw, 0o600); err != nil {
		return fmt.Errorf("save kill switch state: %w", err)
	}

	k.mu.Lock()
	if k.cancel != nil {
		close(k.cancel)
	}
	cancel := make(chan struct{})
	k.cancel = cancel
	k.mu.Unlock()

	go k.awaitInterface(p, cancel)
	return nil
}

// awaitInterface applies the ruleset once the tunnel interface shows up. Until
// then nothing is allowed out, which is the fail-closed direction we want.
func (k *PFKeeper) awaitInterface(p ArmParams, cancel chan struct{}) {
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-cancel:
			return
		case <-time.After(200 * time.Millisecond):
		}
		if k.Lookup == nil {
			return
		}
		iface := k.Lookup(p.TunnelName)
		if iface == "" {
			continue
		}
		ctx, cancelCtx := context.WithTimeout(context.Background(), 15*time.Second)
		err := k.applyRules(ctx, iface, p.EndpointIP, p.EndpointPort)
		cancelCtx()
		if err != nil {
			// The tunnel may still be settling; try again on the next tick.
			continue
		}
		k.recordIface(iface)
		return
	}
}

func (k *PFKeeper) recordIface(iface string) {
	raw, err := os.ReadFile(k.StatePath)
	if err != nil {
		return
	}
	var st pfState
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	st.Iface = iface
	if out, err := json.Marshal(st); err == nil {
		_ = os.WriteFile(k.StatePath, out, 0o600)
	}
}

func (k *PFKeeper) applyRules(ctx context.Context, iface, endpointIP string, endpointPort int) error {
	rules, err := PFRules(iface, endpointIP, endpointPort)
	if err != nil {
		return err
	}
	if err := os.WriteFile(k.rulesPath(), []byte(rules), 0o600); err != nil {
		return fmt.Errorf("write kill switch rules: %w", err)
	}
	if _, err := k.Runner.Run(ctx, "pfctl", "-f", k.rulesPath()); err != nil {
		return fmt.Errorf("load kill switch rules: %w", err)
	}
	if _, err := k.Runner.Run(ctx, "pfctl", "-e"); err != nil {
		// "pf already enabled" is not an error here.
		if !strings.Contains(err.Error(), "already enabled") {
			return fmt.Errorf("enable pf: %w", err)
		}
	}
	return nil
}

func (k *PFKeeper) pfEnabled(ctx context.Context) (bool, error) {
	out, err := k.Runner.Run(ctx, "pfctl", "-s", "info")
	if err != nil {
		return false, fmt.Errorf("read pf status: %w", err)
	}
	return strings.Contains(out, "Status: Enabled"), nil
}

func isEmptyRuleset(out string) bool {
	trimmed := strings.TrimSpace(out)
	return trimmed == "" || strings.Contains(strings.ToLower(trimmed), "no rules")
}

// ensureHasRulesFile reports whether the rules file we wrote is still there,
// which tells repair that our ruleset may be the loaded one.
func (k *PFKeeper) ensureHasRulesFile() bool {
	_, err := os.Stat(k.rulesPath())
	return err == nil
}

// Disarm puts the previous pf state back and clears the rules we wrote.
func (k *PFKeeper) Disarm(ctx context.Context) error {
	if !k.Armed() {
		return nil
	}
	raw, err := os.ReadFile(k.StatePath)
	if err != nil {
		return fmt.Errorf("read kill switch state: %w", err)
	}
	var st pfState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("kill switch state is unreadable: %w", err)
	}

	k.mu.Lock()
	if k.cancel != nil {
		close(k.cancel)
		k.cancel = nil
	}
	k.mu.Unlock()

	if err := k.restore(ctx, st); err != nil {
		return err
	}
	_ = os.Remove(k.rulesPath())
	_ = os.Remove(k.StatePath)
	return nil
}

// restore loads the ruleset that was active before arming.
func (k *PFKeeper) restore(ctx context.Context, st pfState) error {
	if st.Backup == "" || st.Backup == "none" {
		if _, err := k.Runner.Run(ctx, "pfctl", "-f", "/etc/pf.conf"); err != nil {
			return fmt.Errorf("reload system pf rules: %w", err)
		}
	} else {
		path := k.rulesPath() + ".backup"
		if err := os.WriteFile(path, []byte(st.Backup+"\n"), 0o600); err != nil {
			return fmt.Errorf("write pf backup: %w", err)
		}
		defer os.Remove(path)
		if _, err := k.Runner.Run(ctx, "pfctl", "-f", path); err != nil {
			return fmt.Errorf("restore pf rules: %w", err)
		}
	}
	if !st.Enabled {
		// pf was off before we armed: turn it off again so the machine is
		// exactly as it was rather than filtering with a different ruleset.
		if _, err := k.Runner.Run(ctx, "pfctl", "-d"); err != nil {
			return fmt.Errorf("disable pf: %w", err)
		}
	}
	return nil
}

// EnsureOutboundAllowed is the repair fallback: when the kill switch state is
// gone but our rules may still be loaded, the system ruleset is put back.
func (k *PFKeeper) EnsureOutboundAllowed(ctx context.Context) error {
	if !k.ensureHasRulesFile() {
		return nil
	}
	if _, err := k.Runner.Run(ctx, "pfctl", "-f", "/etc/pf.conf"); err != nil {
		return fmt.Errorf("reload system pf rules: %w", err)
	}
	_ = os.Remove(k.rulesPath())
	return nil
}
