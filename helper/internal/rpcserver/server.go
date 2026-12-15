// Package rpcserver runs the helper's line protocol over any stream listener,
// so the Windows named pipe and the macOS unix socket share one loop: one JSON
// request per line in, one JSON response per line out.
package rpcserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/aegisvpn/helper/internal/rpc"
)

const (
	maxLine = 64 * 1024
	// Removing a tunnel may run several system commands, so a request gets
	// more time than a status poll needs.
	requestTimeout = 60 * time.Second
)

type Server struct {
	ln      net.Listener
	handler *rpc.Handler
	wg      sync.WaitGroup
}

func New(ln net.Listener, h *rpc.Handler) *Server {
	return &Server{ln: ln, handler: h}
}

func (s *Server) Serve() error {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

func (s *Server) Close() error {
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 4096), maxLine)
	enc := json.NewEncoder(conn)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpc.Request
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpc.Response{OK: false, Error: "invalid request"})
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		resp := s.handler.Handle(ctx, req)
		cancel()
		if err := enc.Encode(resp); err != nil {
			if !errors.Is(err, io.ErrClosedPipe) {
				log.Printf("write response: %v", err)
			}
			return
		}
	}
}
