//go:build windows

// aegis-helper is the privileged helper service. It is the only component that
// touches WireGuard tunnel services and Windows Firewall, and it exposes a
// fixed set of operations over a restricted named pipe.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/aegisvpn/helper/internal/devplane"
	"github.com/aegisvpn/helper/internal/firewall"
	"github.com/aegisvpn/helper/internal/pipe"
	"github.com/aegisvpn/helper/internal/rpc"
	"github.com/aegisvpn/helper/internal/wireguard"
)

const serviceName = "AegisVpnHelper"

const serviceDescription = "Aegis VPN privileged helper: manages WireGuard tunnels and the kill switch for the desktop client."

func programData() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "AegisVPN")
}

func wireGuardPaths() (string, string, error) {
	base := filepath.Join(os.Getenv("ProgramFiles"), "WireGuard")
	wg := filepath.Join(base, "wireguard.exe")
	wgExe := filepath.Join(base, "wg.exe")
	for _, p := range []string{wg, wgExe} {
		if _, err := os.Stat(p); err != nil {
			return "", "", fmt.Errorf("WireGuard for Windows is not installed (missing %s)", p)
		}
	}
	return wg, wgExe, nil
}

type serviceHandler struct {
	handle func(context.Context) error
}

func (s *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- s.handle(ctx) }()

	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-errCh:
			if err != nil {
				log.Printf("helper stopped with error: %v", err)
				changes <- svc.Status{State: svc.Stopped}
				return false, 1
			}
			changes <- svc.Status{State: svc.Stopped}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				return false, 0
			}
		}
	}
}

func run(ctx context.Context) error {
	wgExe, wgTool, err := wireGuardPaths()
	if err != nil {
		return err
	}
	dir := programData()
	runner := wireguard.ExecRunner{}
	keeper := firewall.NewKeeper(filepath.Join(dir, "killswitch.state.json"), runner)
	// A previous run may have died while the kill switch was armed and left
	// the machine locked down. Restore the original policy before serving.
	if keeper.Armed() {
		recoverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := keeper.Disarm(recoverCtx); err != nil {
			cancel()
			return fmt.Errorf("restore firewall after unclean shutdown: %w", err)
		}
		cancel()
		log.Print("restored firewall policy left armed by a previous run")
	}
	handler := &rpc.Handler{
		Tunnels:  wireguard.NewManager(filepath.Join(dir, "tunnels"), wgExe, wgTool, runner),
		Firewall: keeper,
	}
	lastSeen := &atomic.Int64{}
	lastSeen.Store(time.Now().UnixNano())
	handler.Activity = func() { lastSeen.Store(time.Now().UnixNano()) }
	go guardKillSwitch(ctx, keeper, lastSeen, killSwitchIdle)
	return serve(ctx, handler)
}

// killSwitchIdle is how long the kill switch may stay armed without any client
// traffic. The connected client talks to the helper every few seconds, so a
// silent pipe means the app crashed or was killed.
const killSwitchIdle = 60 * time.Second

// guardKillSwitch releases the kill switch once no client has talked to the
// helper for idle. Fail-closed must never mean offline forever.
func guardKillSwitch(ctx context.Context, keeper *firewall.Keeper, lastSeen *atomic.Int64, idle time.Duration) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !keeper.Armed() || time.Since(time.Unix(0, lastSeen.Load())) < idle {
				continue
			}
			disarmCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := keeper.Disarm(disarmCtx); err != nil {
				log.Printf("kill switch watchdog: release failed: %v", err)
			} else {
				log.Printf("kill switch released: no client for %s", idle)
			}
			cancel()
		}
	}
}

// runDev serves the same pipe with the in-memory dataplane: nothing on the
// host is created, changed or routed. It is meant for development machines.
func runDev(ctx context.Context) error {
	log.Print("aegis-helper development mode: tunnels and the kill switch are simulated, the host is not modified")
	return serve(ctx, &rpc.Handler{
		Tunnels:  devplane.NewManager(),
		Firewall: devplane.NewKeeper(),
		Dev:      true,
	})
}

func serve(ctx context.Context, handler *rpc.Handler) error {
	srv, err := pipe.Listen(handler)
	if err != nil {
		return fmt.Errorf("listen on helper pipe: %w", err)
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Print("aegis-helper ready")
	return srv.Serve()
}

func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as administrator): %w", err)
	}
	defer m.Disconnect()
	if old, err := m.OpenService(serviceName); err == nil {
		_, _ = old.Control(svc.Stop)
		if derr := old.Delete(); derr != nil {
			old.Close()
			return fmt.Errorf("remove previous service: %w", derr)
		}
		old.Close()
		time.Sleep(500 * time.Millisecond)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:      "Aegis VPN Helper",
		Description:      serviceDescription,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
	}, "run")
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	if err := s.Start(); err != nil {
		s.Close()
		return fmt.Errorf("start service: %w", err)
	}
	s.Close()
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service: %w", err)
	}
	_, _ = s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		s.Close()
		return fmt.Errorf("delete service: %w", err)
	}
	s.Close()
	// Never leave a machine locked down by an uninstalled helper.
	keeper := firewall.NewKeeper(filepath.Join(programData(), "killswitch.state.json"), wireguard.ExecRunner{})
	if keeper.Armed() {
		_ = keeper.Disarm(context.Background())
	}
	return nil
}

// repairCmd releases everything a previous run may have left behind, so a
// machine stuck without internet is recovered with one elevated command.
func repairCmd() error {
	base := programData()
	runner := wireguard.ExecRunner{}
	keeper := firewall.NewKeeper(filepath.Join(base, "killswitch.state.json"), runner)
	hadState := keeper.Armed()
	if err := keeper.Disarm(context.Background()); err != nil {
		return fmt.Errorf("release kill switch: %w", err)
	}
	if !hadState {
		// Without the saved original policy the block may outlive the state
		// file; the standard policy is the only sane thing left to restore.
		if err := keeper.EnsureOutboundAllowed(context.Background()); err != nil {
			return fmt.Errorf("restore outbound policy: %w", err)
		}
	}
	wgExe, wgTool, err := wireGuardPaths()
	if err != nil {
		// Without WireGuard nothing tunnel related can be left behind.
		return nil
	}
	m := wireguard.NewManager(filepath.Join(base, "tunnels"), wgExe, wgTool, runner)
	if err := m.Remove(context.Background(), "aegis"); err != nil {
		return fmt.Errorf("remove tunnel: %w", err)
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
		// Foreground mode for development; requires an elevated shell.
		if err := run(context.Background()); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}
		return
	case "dev":
		// Foreground mode that never touches the host: no tunnel service and no
		// firewall rule. See docs/DEV-LOCAL.md.
		if err := runDev(context.Background()); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}
		return
	case "run":
		if err := svc.Run(serviceName, &serviceHandler{handle: run}); err != nil {
			log.Fatalf("service run failed: %v", err)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: aegis-helper [install|uninstall|repair|console|dev]")
		os.Exit(2)
	}
}
