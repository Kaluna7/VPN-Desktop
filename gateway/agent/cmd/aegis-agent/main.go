package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aegisvpn/gateway-agent/internal/agent"
	"github.com/aegisvpn/gateway-agent/internal/config"
	"github.com/aegisvpn/gateway-agent/internal/devplane"
	"github.com/aegisvpn/gateway-agent/internal/wg"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	clientPool, err := loadPool(cfg.ClientCA)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return err
	}

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	}

	srv, err := newAgent(cfg)
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		slog.Info("gateway agent listening", "addr", cfg.Listen, "iface", cfg.Iface, "subnet", cfg.Subnet.String())
		errCh <- httpSrv.ListenAndServeTLS("", "")
	}()

	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdown)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// newAgent picks the dataplane. The dev dataplane keeps peers in memory: it
// never creates an interface, writes a firewall rule or carries traffic. See
// docs/DEV-LOCAL.md.
func newAgent(cfg config.Config) (*agent.Server, error) {
	if !cfg.Dev {
		return agent.New(cfg, wg.NewCLI(cfg.Iface), agent.SystemChecker{}), nil
	}
	dev, err := devplane.NewDevice(cfg.DevPublicKey)
	if err != nil {
		return nil, err
	}
	slog.Warn("development dataplane enabled: peers are kept in memory; no wireguard interface, no firewall rule and no traffic is tunnelled")
	return agent.New(cfg, dev, devplane.NewChecker(dev, cfg.MaxPeers)), nil
}

func loadPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA file contains no certificates")
	}
	return pool, nil
}
