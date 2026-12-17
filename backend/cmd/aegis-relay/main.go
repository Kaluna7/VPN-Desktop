// aegis-relay is the HTTPS relay that runs on a gateway host, behind the host's
// TLS proxy. See internal/edgerelay.
package main

import (
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aegisvpn/backend/internal/edgerelay"
)

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func main() {
	cfg := edgerelay.Config{
		APIURL:   env("RELAY_API_URL", ""),
		Endpoint: env("RELAY_GATEWAY_ENDPOINT", ""),
		Forward:  env("RELAY_FORWARD", "127.0.0.1:51820"),
	}
	listen := env("RELAY_LISTEN", "127.0.0.1:8790")
	if !strings.HasPrefix(cfg.APIURL, "https://") {
		slog.Error("RELAY_API_URL must be the https control plane base, such as https://host/api/v1")
		os.Exit(2)
	}
	if _, _, err := net.SplitHostPort(cfg.Endpoint); err != nil {
		slog.Error("RELAY_GATEWAY_ENDPOINT must be the gateway's public ip:port")
		os.Exit(2)
	}
	if _, _, err := net.SplitHostPort(cfg.Forward); err != nil {
		slog.Error("RELAY_FORWARD must be host:port")
		os.Exit(2)
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           edgerelay.New(cfg).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("aegis-relay listening", "addr", listen, "gateway", cfg.Endpoint, "forward", cfg.Forward)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("aegis-relay stopped", "err", err)
		os.Exit(1)
	}
}
