// Package wg drives a WireGuard interface through the official wg tool.
// Arguments are passed as an array and never through a shell.
package wg

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

type PeerSpec struct {
	PublicKey    string
	AllowedIP    string
	PresharedKey string
	Description  string
}

type Peer struct {
	PublicKey     string
	Endpoint      string
	AllowedIPs    string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

type Device interface {
	PublicKey(ctx context.Context) (string, error)
	Peers(ctx context.Context) ([]Peer, error)
	SetPeer(ctx context.Context, spec PeerSpec) error
	RemovePeer(ctx context.Context, publicKey string) error
}

type CLI struct {
	iface string
}

func NewCLI(iface string) *CLI { return &CLI{iface: iface} }

func (c *CLI) run(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "wg", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("wg %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errBuf.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func (c *CLI) PublicKey(ctx context.Context) (string, error) {
	return c.run(ctx, "", "show", c.iface, "public-key")
}

// Peers parses `wg show <iface> dump`. The first line describes the interface.
func (c *CLI) Peers(ctx context.Context) ([]Peer, error) {
	out, err := c.run(ctx, "", "show", c.iface, "dump")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(out, "\n")
	peers := make([]Peer, 0, len(lines))
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 8 {
			return nil, fmt.Errorf("unexpected wg dump line %d", i)
		}
		handshake, err := parseSeconds(f[4])
		if err != nil {
			return nil, fmt.Errorf("peer %d handshake: %w", i, err)
		}
		peers = append(peers, Peer{
			PublicKey:     f[0],
			Endpoint:      f[2],
			AllowedIPs:    f[3],
			LastHandshake: handshake,
			RxBytes:       parseInt(f[5]),
			TxBytes:       parseInt(f[6]),
		})
	}
	return peers, nil
}

// SetPeer creates or updates a peer. The preshared key goes through stdin so it
// never appears in the process list.
func (c *CLI) SetPeer(ctx context.Context, spec PeerSpec) error {
	allowed := spec.AllowedIP
	if !strings.Contains(allowed, "/") {
		allowed += "/32"
	}
	_, err := c.run(ctx, spec.PresharedKey+"\n",
		"set", c.iface, "peer", spec.PublicKey,
		"preshared-key", "/dev/stdin",
		"allowed-ips", allowed,
	)
	return err
}

func (c *CLI) RemovePeer(ctx context.Context, publicKey string) error {
	_, err := c.run(ctx, "", "set", c.iface, "peer", publicKey, "remove")
	return err
}

func parseSeconds(v string) (time.Time, error) {
	var secs int64
	for _, r := range v {
		if r < '0' || r > '9' {
			return time.Time{}, fmt.Errorf("not a unix timestamp: %q", v)
		}
		secs = secs*10 + int64(r-'0')
	}
	if secs == 0 {
		return time.Time{}, nil
	}
	return time.Unix(secs, 0).UTC(), nil
}

func parseInt(v string) int64 {
	var n int64
	for _, r := range v {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int64(r-'0')
	}
	return n
}
