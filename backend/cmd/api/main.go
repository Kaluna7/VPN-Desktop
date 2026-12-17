package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aegisvpn/backend/internal/api"
	"github.com/aegisvpn/backend/internal/app"
	"github.com/aegisvpn/backend/internal/auth"
	"github.com/aegisvpn/backend/internal/config"
	"github.com/aegisvpn/backend/internal/gateway"
	"github.com/aegisvpn/backend/internal/store"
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := st.Migrate(ctx); err != nil {
		return err
	}

	if err := bootstrapAdmin(ctx, st); err != nil {
		return err
	}

	transport, err := gateway.NewHTTPTransport(cfg.GatewayCAFile, cfg.GatewayCertFile, cfg.GatewayKeyFile, cfg.GatewayHMACSecret, cfg.GatewayTimeout)
	if err != nil {
		return err
	}
	tokens := auth.NewTokenIssuer(cfg.JWTSigningKey, cfg.AccessTTL)
	svc := app.NewService(st, tokens, transport, cfg.RefreshTTL, cfg.DeviceStaleAfter)
	svc.PersonalDir = cfg.PersonalConfigDir

	go background(ctx, cfg.HealthInterval, func(c context.Context) { svc.PollAllHealth(c) })
	go background(ctx, time.Hour, func(c context.Context) {
		if n, err := svc.CleanupStale(c); err != nil {
			slog.Error("stale peer cleanup", "err", err)
		} else if n > 0 {
			slog.Info("stale peer cleanup", "removed", n)
		}
	})

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           api.NewServer(svc).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("api listening", "addr", cfg.Addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// background runs fn immediately and then on every tick until ctx is done.
func background(ctx context.Context, every time.Duration, fn func(context.Context)) {
	fn(ctx)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fn(ctx)
		}
	}
}

// bootstrapAdmin creates the first administrator from environment variables.
// It is a no-op when the variables are unset or the account exists.
func bootstrapAdmin(ctx context.Context, st *store.Store) error {
	email := os.Getenv("ADMIN_BOOTSTRAP_EMAIL")
	password := os.Getenv("ADMIN_BOOTSTRAP_PASSWORD")
	if email == "" || password == "" {
		return nil
	}
	if len(password) < 12 {
		return errors.New("ADMIN_BOOTSTRAP_PASSWORD must be at least 12 characters")
	}
	if _, err := st.UserByEmail(ctx, email); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	u, err := st.CreateUser(ctx, email, hash, "Administrator")
	if err != nil {
		return err
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE users SET role = 'admin' WHERE id = $1`, u.ID); err != nil {
		return err
	}
	slog.Info("bootstrap admin created", "user_id", u.ID)
	return nil
}
