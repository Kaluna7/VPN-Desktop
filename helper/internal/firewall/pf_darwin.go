//go:build darwin

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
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

	// mu also covers applying rules, so a late apply can never land after
	// Disarm has put the system rules back.
	mu     sync.Mutex
	cancel chan struct{}
}

func NewPFKeeper(statePath string, r Runner, lookup func(string) string) *PFKeeper {
	return &PFKeeper{StatePath: statePath, Runner: r, Lookup: lookup}
}

type pfState struct {
	// Enabled is whether pf was running before the kill switch touched it.
	Enabled bool `json:"enabled"`
}

func (k *PFKeeper) rulesPath() string { return k.StatePath + ".pf" }

func (k *PFKeeper) Armed() bool {
	_, err := os.Stat(k.StatePath)
	return err == nil
}

// systemRules is what macOS loads at boot. Restoring this file is safer than
// replaying "pfctl -sr" output, which mixes in warnings pf cannot parse back.
const systemRules = "/etc/pf.conf"

// Arm records the current pf state and starts watching for the tunnel
// interface: the blocking rules are loaded as soon as it exists. Arming again
// keeps the recorded state and follows the new endpoint.
func (k *PFKeeper) Arm(ctx context.Context, p ArmParams) error {
	ip := net.ParseIP(strings.TrimSpace(p.EndpointIP))
	if ip == nil || ip.To4() == nil {
		return errors.New("endpoint_ip must be an IPv4 address")
	}
	if p.EndpointPort < 1 || p.EndpointPort > 65535 {
		return errors.New("endpoint_port out of range")
	}
	if p.RelayPort < 0 || p.RelayPort > 65535 {
		return errors.New("relay_port out of range")
	}
	if !tunnelNamePattern.MatchString(p.TunnelName) {
		return errors.New("tunnel name must be lowercase letters, digits and dashes")
	}
	// Refuse bad values now: the rules are only rendered once the tunnel
	// interface exists, where an error would leave the switch half armed.
	if _, err := PFRules("utun0", p.EndpointIP, p.EndpointPort, p.RelayPort, p.ControlIP, p.ControlPort); err != nil {
		return err
	}
	if !k.Armed() {
		enabled, err := k.pfEnabled(ctx)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(pfState{Enabled: enabled})
		if err != nil {
			return err
		}
		if err := os.WriteFile(k.StatePath, raw, 0o600); err != nil {
			return fmt.Errorf("save kill switch state: %w", err)
		}
	}

	k.mu.Lock()
	k.stopWatching()
	cancel := make(chan struct{})
	k.cancel = cancel
	k.mu.Unlock()

	go k.followInterface(p, cancel)
	return nil
}

// stopWatching ends the interface watcher; the caller holds mu.
func (k *PFKeeper) stopWatching() {
	if k.cancel != nil {
		close(k.cancel)
		k.cancel = nil
	}
}

// followInterface loads the rules for the interface the tunnel runs on, and
// again whenever a restarted tunnel comes back on a different one.
func (k *PFKeeper) followInterface(p ArmParams, cancel chan struct{}) {
	if k.Lookup == nil {
		return
	}
	applied := ""
	lastError := ""
	for {
		select {
		case <-cancel:
			return
		case <-time.After(200 * time.Millisecond):
		}
		iface := k.Lookup(p.TunnelName)
		if iface == "" || iface == applied {
			continue
		}
		k.mu.Lock()
		if k.cancel != cancel {
			k.mu.Unlock()
			return
		}
		ctx, cancelCtx := context.WithTimeout(context.Background(), 15*time.Second)
		err := k.applyRules(ctx, iface, p)
		cancelCtx()
		k.mu.Unlock()
		if err != nil {
			// The tunnel may still be settling; try again on the next tick.
			if err.Error() != lastError {
				lastError = err.Error()
				log.Printf("kill switch rules on %s: %v", iface, err)
			}
			continue
		}
		applied = iface
	}
}

func (k *PFKeeper) applyRules(ctx context.Context, iface string, p ArmParams) error {
	rules, err := PFRules(iface, p.EndpointIP, p.EndpointPort, p.RelayPort, p.ControlIP, p.ControlPort)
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
		// A half written file must not keep the machine offline: the system
		// rules with pf off is the macOS default.
		log.Printf("kill switch state is unreadable, restoring the macOS default: %v", err)
		st = pfState{}
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	k.stopWatching()
	if err := k.restore(ctx, st); err != nil {
		return err
	}
	_ = os.Remove(k.rulesPath())
	_ = os.Remove(k.StatePath)
	return nil
}

// restore puts the system ruleset back and leaves pf on or off as it was.
func (k *PFKeeper) restore(ctx context.Context, st pfState) error {
	if _, err := k.Runner.Run(ctx, "pfctl", "-f", systemRules); err != nil {
		return fmt.Errorf("reload system pf rules: %w", err)
	}
	if st.Enabled {
		return nil
	}
	// The attempt may have ended before the rules were loaded, in which case pf
	// was never switched on and has nothing to switch off.
	if _, err := k.Runner.Run(ctx, "pfctl", "-d"); err != nil && !strings.Contains(err.Error(), "not enabled") {
		return fmt.Errorf("disable pf: %w", err)
	}
	return nil
}

// EnsureOutboundAllowed is the repair fallback: when the kill switch state is
// gone but our rules may still be loaded, the system ruleset is put back.
func (k *PFKeeper) EnsureOutboundAllowed(ctx context.Context) error {
	if !k.ensureHasRulesFile() {
		return nil
	}
	if _, err := k.Runner.Run(ctx, "pfctl", "-f", systemRules); err != nil {
		return fmt.Errorf("reload system pf rules: %w", err)
	}
	_ = os.Remove(k.rulesPath())
	return nil
}
