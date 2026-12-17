package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting. Values come from the environment only.
type Config struct {
	Addr              string
	DatabaseURL       string
	JWTSigningKey     []byte
	AccessTTL         time.Duration
	RefreshTTL        time.Duration
	AllowedOrigin     string
	GatewayCAFile     string
	GatewayCertFile   string
	GatewayKeyFile    string
	GatewayHMACSecret string
	GatewayTimeout    time.Duration
	HealthInterval    time.Duration
	DeviceStaleAfter  time.Duration
	// PersonalConfigDir holds <user id>/*.conf; empty turns the feature off.
	PersonalConfigDir string
}

func Load() (Config, error) {
	cfg := Config{
		Addr:              envOr("API_LISTEN_ADDR", "127.0.0.1:8080"),
		DatabaseURL:       strings.TrimSpace(os.Getenv("DATABASE_URL")),
		AllowedOrigin:     strings.TrimSpace(os.Getenv("CORS_ALLOW_ORIGIN")),
		GatewayCAFile:     strings.TrimSpace(os.Getenv("GATEWAY_CA_FILE")),
		GatewayCertFile:   strings.TrimSpace(os.Getenv("GATEWAY_CLIENT_CERT_FILE")),
		GatewayKeyFile:    strings.TrimSpace(os.Getenv("GATEWAY_CLIENT_KEY_FILE")),
		GatewayHMACSecret: strings.TrimSpace(os.Getenv("GATEWAY_HMAC_SECRET")),
		PersonalConfigDir: strings.TrimSpace(os.Getenv("PERSONAL_CONFIG_DIR")),
	}

	key := os.Getenv("JWT_SIGNING_KEY")
	if len(key) < 32 {
		return Config{}, errors.New("JWT_SIGNING_KEY must be set and at least 32 characters")
	}
	cfg.JWTSigningKey = []byte(key)

	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}

	var err error
	if cfg.AccessTTL, err = envDuration("ACCESS_TOKEN_TTL", 15*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.RefreshTTL, err = envDuration("REFRESH_TOKEN_TTL", 720*time.Hour); err != nil {
		return Config{}, err
	}
	if cfg.GatewayTimeout, err = envDuration("GATEWAY_TIMEOUT", 8*time.Second); err != nil {
		return Config{}, err
	}
	if cfg.HealthInterval, err = envDuration("HEALTH_INTERVAL", 30*time.Second); err != nil {
		return Config{}, err
	}
	if cfg.DeviceStaleAfter, err = envDuration("DEVICE_STALE_AFTER", 30*24*time.Hour); err != nil {
		return Config{}, err
	}

	if (cfg.GatewayCAFile == "") != (cfg.GatewayCertFile == "") || (cfg.GatewayCAFile == "") != (cfg.GatewayKeyFile == "") {
		return Config{}, errors.New("GATEWAY_CA_FILE, GATEWAY_CLIENT_CERT_FILE and GATEWAY_CLIENT_KEY_FILE must be set together")
	}
	if cfg.GatewayCAFile == "" {
		return Config{}, fmt.Errorf("gateway mTLS material is required: set GATEWAY_CA_FILE, GATEWAY_CLIENT_CERT_FILE, GATEWAY_CLIENT_KEY_FILE, GATEWAY_HMAC_SECRET")
	}
	if len(cfg.GatewayHMACSecret) < 16 {
		return Config{}, errors.New("GATEWAY_HMAC_SECRET must be set and at least 16 characters")
	}
	return cfg, nil
}

func envOr(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func envDuration(name string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return fallback, nil
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0, fmt.Errorf("%s must be positive", name)
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return d, nil
}
