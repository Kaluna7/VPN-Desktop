//go:build windows

// Package pipe exposes the helper RPC on a named pipe with an ACL that only
// admits SYSTEM, Administrators and interactive users.
package pipe

import (
	"github.com/Microsoft/go-winio"

	"github.com/aegisvpn/helper/internal/rpc"
	"github.com/aegisvpn/helper/internal/rpcserver"
)

const (
	PipeName = `\\.\pipe\aegis-vpn-helper`
	// SYSTEM, Administrators and Interactive Users only.
	PipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"
)

func Listen(h *rpc.Handler) (*rpcserver.Server, error) {
	ln, err := winio.ListenPipe(PipeName, &winio.PipeConfig{
		SecurityDescriptor: PipeSDDL,
		MessageMode:        false,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	})
	if err != nil {
		return nil, err
	}
	return rpcserver.New(ln, h), nil
}
