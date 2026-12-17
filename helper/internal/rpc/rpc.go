// Package rpc implements the request handling behind the helper's named pipe.
// Every operation is a fixed command; nothing here executes a caller supplied
// command line.
package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/aegisvpn/helper/internal/firewall"
	"github.com/aegisvpn/helper/internal/relay"
	"github.com/aegisvpn/helper/internal/wireguard"
)

// Version is reported by ping. Raise it when the desktop needs a newer helper:
// on macOS the app then replaces the installed one. Keep HELPER_VERSION in
// desktop/electron/tunnel/controller.ts and the smoke test equal to it.
const Version = 6

type Request struct {
	ID     string          `json:"id"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
}

type Response struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Tunnels is the tunnel surface the RPC layer drives. The production
// implementation is *wireguard.Manager; devplane.Manager replaces it when the
// helper runs in development mode.
type Tunnels interface {
	Install(ctx context.Context, name, cfg string) error
	Remove(ctx context.Context, name string) error
	Status(ctx context.Context, name string) (wireguard.Status, error)
}

// RelayTunnels is implemented where a tunnel can also run through the HTTPS
// relay; ping tells the desktop whether that is the case.
type RelayTunnels interface {
	InstallRelay(ctx context.Context, name, cfg string, target relay.Target) error
}

// Firewall is the kill switch surface the RPC layer drives.
type Firewall interface {
	Arm(ctx context.Context, p firewall.ArmParams) error
	Disarm(ctx context.Context) error
	Armed() bool
}

type Handler struct {
	Tunnels  Tunnels
	Firewall Firewall
	// Dev is reported to the desktop so it can label a simulated tunnel.
	Dev bool
	// Activity is called on every request. The service uses it to tell a
	// living client from a crashed one before keeping the kill switch armed.
	Activity func()
}

type installParams struct {
	Name   string `json:"name"`
	Config string `json:"config"`
	// Relay carries the tunnel over HTTPS when set.
	Relay *relay.Target `json:"relay,omitempty"`
}

type nameParams struct {
	Name string `json:"name"`
}

type removeParams struct {
	Name string `json:"name"`
	// Reason says why the app closes the tunnel; it only goes to the log.
	Reason string `json:"reason,omitempty"`
}

// cleanReason keeps a caller supplied reason to one short printable line.
func cleanReason(reason string) string {
	out := make([]rune, 0, len(reason))
	for _, r := range reason {
		if len(out) >= 200 {
			break
		}
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return "no reason given"
	}
	return string(out)
}

type killSwitchStatus struct {
	Armed bool `json:"armed"`
}

func (h *Handler) Handle(ctx context.Context, req Request) Response {
	resp := Response{ID: req.ID}
	if h.Activity != nil {
		h.Activity()
	}
	result, err := h.dispatch(ctx, req)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	resp.OK = true
	resp.Result = result
	return resp
}

func (h *Handler) dispatch(ctx context.Context, req Request) (any, error) {
	switch req.Op {
	case "ping":
		_, relays := h.Tunnels.(RelayTunnels)
		return map[string]any{"version": Version, "armed": h.Firewall.Armed(), "dev": h.Dev, "relay": relays}, nil

	case "tunnel.install":
		var p installParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, errors.New("invalid params")
		}
		if err := h.install(ctx, p); err != nil {
			log.Printf("tunnel.install %q failed: %v", p.Name, err)
			return nil, err
		}
		return map[string]any{"installed": true}, nil

	case "tunnel.remove":
		var p removeParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, errors.New("invalid params")
		}
		log.Printf("tunnel.remove %q: %s", p.Name, cleanReason(p.Reason))
		if err := h.Tunnels.Remove(ctx, p.Name); err != nil {
			return nil, err
		}
		return map[string]any{"removed": true}, nil

	case "tunnel.status":
		var p nameParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, errors.New("invalid params")
		}
		return h.Tunnels.Status(ctx, p.Name)

	case "killswitch.arm":
		var p firewall.ArmParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, errors.New("invalid params")
		}
		if err := h.Firewall.Arm(ctx, p); err != nil {
			log.Printf("killswitch.arm failed: %v", err)
			return nil, err
		}
		return killSwitchStatus{Armed: true}, nil

	case "killswitch.disarm":
		if err := h.Firewall.Disarm(ctx); err != nil {
			log.Printf("killswitch.disarm failed: %v", err)
			return nil, err
		}
		return killSwitchStatus{Armed: false}, nil

	case "killswitch.status":
		return killSwitchStatus{Armed: h.Firewall.Armed()}, nil

	default:
		return nil, fmt.Errorf("unknown operation %q", req.Op)
	}
}

func (h *Handler) install(ctx context.Context, p installParams) error {
	if p.Relay == nil {
		return h.Tunnels.Install(ctx, p.Name, p.Config)
	}
	relays, ok := h.Tunnels.(RelayTunnels)
	if !ok {
		return errors.New("this helper has no relay support")
	}
	return relays.InstallRelay(ctx, p.Name, p.Config, *p.Relay)
}
