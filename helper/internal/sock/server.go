//go:build darwin

// Package sock exposes the helper RPC on a unix socket every local user may
// connect to. The operations behind it are fixed and each one validates its
// input, so the socket mode is the only access control needed.
package sock

import (
	"net"
	"os"

	"github.com/aegisvpn/helper/internal/rpc"
	"github.com/aegisvpn/helper/internal/rpcserver"
)

// Path is where the privileged daemon listens and the desktop client dials.
const Path = "/var/run/aegis-vpn-helper.sock"

func Listen(h *rpc.Handler) (*rpcserver.Server, error) {
	// A socket left behind by a killed daemon would make Listen fail.
	if err := os.Remove(Path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", Path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(Path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return rpcserver.New(ln, h), nil
}
