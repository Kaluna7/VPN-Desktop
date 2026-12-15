//go:build darwin

// aegis-helper is the privileged partner of the desktop client on macOS. It
// runs as a LaunchDaemon, owns the wireguard-go tunnels and the pf kill
// switch, and answers a fixed set of operations on a unix socket.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/aegisvpn/helper/internal/devplane"
	"github.com/aegisvpn/helper/internal/firewall"
	"github.com/aegisvpn/helper/internal/rpc"
	"github.com/aegisvpn/helper/internal/sock"
	"github.com/aegisvpn/helper/internal/wgdmg"
	"github.com/aegisvpn/helper/internal/wireguard"
)

const (
	launchLabel = "com.aegisvpn.helper"
	plistPath   = "/Library/LaunchDaemons/" + launchLabel + ".plist"
	// installDir holds the helper and wireguard-go, both root owned.
	installDir = "/usr/local/libexec/aegis-vpn"
	// killSwitchIdle is how long the kill switch may stay armed without a
	// client. The app talks to the helper every few seconds, so silence means
	// it crashed or was killed.
	killSwitchIdle = 60 * time.Second
)

func programData() string {
	return "/Library/Application Support/AegisVPN"
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("must be run as root (use sudo)")
	}
	return nil
}

func run(ctx context.Context) error {
	if err := requireRoot(); err != nil {
		return err
	}
	dir := programData()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	runner := wireguard.ExecRunner{}
	manager := wgdmg.NewManager(filepath.Join(dir, "tunnels"), installDir, runner)
	keeper := firewall.NewPFKeeper(filepath.Join(dir, "killswitch.state.json"), runner, manager.Iface)
	// A previous run may have died while armed and left the machine offline.
	if keeper.Armed() {
		recoverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := keeper.Disarm(recoverCtx); err != nil {
			cancel()
			return fmt.Errorf("restore packet filter after unclean shutdown: %w", err)
		}
		cancel()
		log.Print("restored packet filter left armed by a previous run")
	}
	handler := &rpc.Handler{Tunnels: manager, Firewall: keeper}
	lastSeen := &atomic.Int64{}
	lastSeen.Store(time.Now().UnixNano())
	handler.Activity = func() { lastSeen.Store(time.Now().UnixNano()) }
	go guardKillSwitch(ctx, keeper, lastSeen)
	return serve(ctx, handler)
}

// guardKillSwitch releases the kill switch once no client has talked to the
// helper for a while: fail-closed must never mean offline forever.
func guardKillSwitch(ctx context.Context, keeper *firewall.PFKeeper, lastSeen *atomic.Int64) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !keeper.Armed() || time.Since(time.Unix(0, lastSeen.Load())) < killSwitchIdle {
				continue
			}
			disarmCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := keeper.Disarm(disarmCtx); err != nil {
				log.Printf("kill switch watchdog: release failed: %v", err)
			} else {
				log.Printf("kill switch released: no client for %s", killSwitchIdle)
			}
			cancel()
		}
	}
}

// runDev serves the same socket with the in-memory dataplane: nothing on the
// host is created, changed or routed.
func runDev(ctx context.Context) error {
	log.Print("aegis-helper development mode: tunnels and the kill switch are simulated")
	return serve(ctx, &rpc.Handler{
		Tunnels:  devplane.NewManager(),
		Firewall: devplane.NewKeeper(),
		Dev:      true,
	})
}

func serve(ctx context.Context, handler *rpc.Handler) error {
	srv, err := sock.Listen(handler)
	if err != nil {
		return fmt.Errorf("listen on helper socket: %w", err)
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Print("aegis-helper ready")
	return srv.Serve()
}

func plist() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>` + launchLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + filepath.Join(installDir, "aegis-helper") + `</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ProcessType</key><string>Background</string>
</dict>
</plist>
`
}

// installService copies the helper (and wireguard-go when it was shipped next
// to it) into place and registers the LaunchDaemon.
func installService() error {
	if err := requireRoot(); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", installDir, err)
	}
	target := filepath.Join(installDir, "aegis-helper")
	if err := copyFile(self, target, 0o755); err != nil {
		return fmt.Errorf("install helper: %w", err)
	}
	// wireguard-go ships beside the helper in the installer payload.
	src := filepath.Join(filepath.Dir(self), "wireguard-go")
	if _, err := os.Stat(src); err == nil {
		if err := copyFile(src, filepath.Join(installDir, "wireguard-go"), 0o755); err != nil {
			return fmt.Errorf("install wireguard-go: %w", err)
		}
	} else if _, err := os.Stat(filepath.Join(installDir, "wireguard-go")); err != nil {
		return fmt.Errorf("wireguard-go is missing from %s", installDir)
	}
	if err := os.WriteFile(plistPath, []byte(plist()), 0o644); err != nil {
		return fmt.Errorf("write LaunchDaemon: %w", err)
	}
	// Replace a previous registration; bootout fails harmlessly when absent.
	_ = exec.Command("launchctl", "bootout", "system/"+launchLabel).Run()
	if out, err := exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("load LaunchDaemon: %w: %s", err, out)
	}
	if out, err := exec.Command("launchctl", "kickstart", "-k", "system/"+launchLabel).CombinedOutput(); err != nil {
		return fmt.Errorf("start helper: %w: %s", err, out)
	}
	return nil
}

func uninstallService() error {
	if err := requireRoot(); err != nil {
		return err
	}
	_ = exec.Command("launchctl", "bootout", "system/"+launchLabel).Run()
	_ = os.Remove(plistPath)
	// Never leave a machine offline after the helper is gone.
	return repairCmd()
}

// repairCmd releases everything a previous run may have left behind, so a
// machine stuck without internet is recovered with one command.
func repairCmd() error {
	if err := requireRoot(); err != nil {
		return err
	}
	dir := programData()
	runner := wireguard.ExecRunner{}
	manager := wgdmg.NewManager(filepath.Join(dir, "tunnels"), installDir, runner)
	keeper := firewall.NewPFKeeper(filepath.Join(dir, "killswitch.state.json"), runner, manager.Iface)
	if err := keeper.Disarm(context.Background()); err != nil {
		return fmt.Errorf("release kill switch: %w", err)
	}
	if err := keeper.EnsureOutboundAllowed(context.Background()); err != nil {
		return fmt.Errorf("restore packet filter: %w", err)
	}
	if err := manager.Remove(context.Background(), "aegis"); err != nil {
		return fmt.Errorf("remove tunnel: %w", err)
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	// Write next to the target and rename, so a running binary is replaced
	// atomically instead of being truncated underneath its own process.
	tmp := dst + ".tmp" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, raw, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "install":
		if err := installService(); err != nil {
			log.Fatal(err)
		}
		return
	case "uninstall":
		if err := uninstallService(); err != nil {
			log.Fatal(err)
		}
		return
	case "repair":
		if err := repairCmd(); err != nil {
			log.Fatal(err)
		}
		return
	case "console":
		if err := run(context.Background()); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}
		return
	case "dev":
		if err := runDev(context.Background()); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}
		return
	case "run":
		if err := run(context.Background()); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}
		return
	default:
		fmt.Fprintln(os.Stderr, "usage: aegis-helper [install|uninstall|repair|console|dev]")
		os.Exit(2)
	}
}
