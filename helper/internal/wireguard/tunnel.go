// Package wireguard manages WireGuard for Windows tunnels through the official
// wireguard.exe and wg.exe binaries. Arguments are always passed as an array.
package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

const (
	// installWait bounds how long Install waits for a removed tunnel service to
	// disappear from the service manager before giving up.
	installWait          = 15 * time.Second
	installRetryInterval = 300 * time.Millisecond
)

// forbiddenKeys are directives WireGuard for Windows executes as SYSTEM.
// A tunnel config must never carry them.
var forbiddenKeys = []string{"preup", "postup", "predown", "postdown", "saveconfig"}

type Peer struct {
	PublicKey       string `json:"public_key"`
	Endpoint        string `json:"endpoint"`
	LatestHandshake int64  `json:"latest_handshake"`
	RxBytes         int64  `json:"rx_bytes"`
	TxBytes         int64  `json:"tx_bytes"`
}

type Status struct {
	Present    bool   `json:"present"`
	Name       string `json:"name"`
	ListenPort int    `json:"listen_port"`
	Peers      []Peer `json:"peers"`
}

type Runner interface {
	Run(ctx context.Context, exe string, args ...string) (string, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, exe string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", filepath.Base(exe), strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return errors.New("tunnel name must be lowercase letters, digits and dashes")
	}
	return nil
}

// ValidateConfig rejects anything that is not a plain client tunnel config.
func ValidateConfig(cfg string) error {
	if len(cfg) == 0 || len(cfg) > 8192 {
		return errors.New("config must be between 1 and 8192 bytes")
	}
	if strings.ContainsRune(cfg, 0) {
		return errors.New("config contains a null byte")
	}
	lower := strings.ToLower(cfg)
	for _, key := range forbiddenKeys {
		if strings.Contains(lower, key+" ") || strings.Contains(lower, key+"=") {
			return fmt.Errorf("config must not contain %s", strings.ToUpper(key))
		}
	}
	var hasInterface, hasPeer, hasPrivate, hasAddress, hasPublic, hasEndpoint bool
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch strings.ToLower(line) {
			case "[interface]":
				hasInterface = true
			case "[peer]":
				hasPeer = true
			default:
				return fmt.Errorf("unexpected section %q", line)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("malformed line %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "privatekey":
			if !validKey(value) {
				return errors.New("PrivateKey must be a 32-byte base64 key")
			}
			hasPrivate = true
		case "address":
			if value == "" {
				return errors.New("Address must not be empty")
			}
			hasAddress = true
		case "publickey":
			if !validKey(value) {
				return errors.New("PublicKey must be a 32-byte base64 key")
			}
			hasPublic = true
		case "presharedkey":
			if !validKey(value) {
				return errors.New("PresharedKey must be a 32-byte base64 key")
			}
		case "endpoint":
			if value == "" {
				return errors.New("Endpoint must not be empty")
			}
			hasEndpoint = true
		case "allowedips", "dns", "mtu", "persistentkeepalive", "listenport":
			// expected client keys
		default:
			return fmt.Errorf("unsupported config key %q", key)
		}
	}
	if !hasInterface || !hasPeer || !hasPrivate || !hasAddress || !hasPublic || !hasEndpoint {
		return errors.New("config is missing a required section or key")
	}
	return nil
}

func validKey(k string) bool {
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil || len(raw) != 32 {
		return false
	}
	return base64.StdEncoding.EncodeToString(raw) == k
}

type Manager struct {
	Dir        string
	WireGuard  string
	WG         string
	Runner     Runner
}

func NewManager(dir, wireguardExe, wgExe string, r Runner) *Manager {
	return &Manager{Dir: dir, WireGuard: wireguardExe, WG: wgExe, Runner: r}
}

func (m *Manager) configPath(name string) string {
	return filepath.Join(m.Dir, name+".conf")
}

// Install writes the config and asks the WireGuard tunnel service to run it.
func (m *Manager) Install(ctx context.Context, name, cfg string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return fmt.Errorf("create tunnel directory: %w", err)
	}
	path := m.configPath(name)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		return fmt.Errorf("write tunnel config: %w", err)
	}
	// Remove a stale service first so install is idempotent. Windows removes the
	// tunnel service asynchronously, so an install issued right after the
	// uninstall can still find the old service and refuse with "already
	// installed and running". Retry until the service manager has caught up.
	_, _ = m.Runner.Run(ctx, m.WireGuard, "/uninstalltunnelservice", name)
	deadline := time.Now().Add(installWait)
	for {
		_, err := m.Runner.Run(ctx, m.WireGuard, "/installtunnelservice", path)
		if err == nil {
			return nil
		}
		if !strings.Contains(strings.ToLower(err.Error()), "already installed") || time.Now().After(deadline) {
			return fmt.Errorf("install tunnel service: %w", err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("install tunnel service: %w", ctx.Err())
		case <-time.After(installRetryInterval):
		}
	}
}

func (m *Manager) Remove(ctx context.Context, name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	_, err := m.Runner.Run(ctx, m.WireGuard, "/uninstalltunnelservice", name)
	_ = os.Remove(m.configPath(name))
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "not found") {
		return fmt.Errorf("uninstall tunnel service: %w", err)
	}
	return nil
}

func (m *Manager) Status(ctx context.Context, name string) (Status, error) {
	if err := ValidateName(name); err != nil {
		return Status{}, err
	}
	out, err := m.Runner.Run(ctx, m.WG, "show", name, "dump")
	if err != nil {
		return Status{Present: false, Name: name}, nil
	}
	st, perr := ParseDump(out)
	if perr != nil {
		return Status{}, perr
	}
	st.Name = name
	return st, nil
}

// ParseDump reads `wg show <iface> dump`: interface line first, then peers.
func ParseDump(out string) (Status, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return Status{}, errors.New("empty wg dump")
	}
	head := strings.Split(lines[0], "\t")
	if len(head) < 4 {
		return Status{}, errors.New("unexpected wg dump header")
	}
	port, err := strconv.Atoi(head[2])
	if err != nil {
		return Status{}, fmt.Errorf("parse listen port: %w", err)
	}
	st := Status{Present: true, ListenPort: port, Peers: []Peer{}}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 8 {
			return Status{}, errors.New("unexpected wg dump peer line")
		}
		hs, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil {
			return Status{}, fmt.Errorf("parse handshake: %w", err)
		}
		rx, err := strconv.ParseInt(f[5], 10, 64)
		if err != nil {
			return Status{}, fmt.Errorf("parse rx: %w", err)
		}
		tx, err := strconv.ParseInt(f[6], 10, 64)
		if err != nil {
			return Status{}, fmt.Errorf("parse tx: %w", err)
		}
		st.Peers = append(st.Peers, Peer{
			PublicKey:       f[0],
			Endpoint:        f[2],
			LatestHandshake: hs,
			RxBytes:         rx,
			TxBytes:         tx,
		})
	}
	return st, nil
}
