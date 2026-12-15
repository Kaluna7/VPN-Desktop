// Package gateway talks to the per-location gateway agents over mutual TLS.
// Every request is signed with an HMAC over method, path and body so a stolen
// client certificate alone is not enough to drive a gateway.
package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aegisvpn/backend/internal/model"
)

var (
	ErrUnavailable = errors.New("gateway unavailable")
	ErrCertMismatch = errors.New("gateway certificate fingerprint mismatch")
	ErrRejected    = errors.New("gateway rejected request")
)

type PeerSpec struct {
	PublicKey    string `json:"public_key"`
	AllowedIP    string `json:"allowed_ip"`
	PresharedKey string `json:"preshared_key"`
	Description  string `json:"description,omitempty"`
}

type Health struct {
	Interface   string          `json:"interface"`
	PublicKey   string          `json:"public_key"`
	Up          bool            `json:"up"`
	PeersActive int             `json:"peers_active"`
	LoadPercent int             `json:"load_percent"`
	Subnet      string          `json:"subnet"`
	EgressIP    string          `json:"egress_ip"`
	Checks      map[string]bool `json:"checks"`
}

// Transport is the gateway control surface the service layer depends on.
type Transport interface {
	Health(ctx context.Context, srv model.Server) (Health, error)
	PutPeer(ctx context.Context, srv model.Server, spec PeerSpec) error
	DeletePeer(ctx context.Context, srv model.Server, publicKey string) error
}

type HTTPTransport struct {
	caPool     *x509.CertPool
	clientCert tls.Certificate
	hmacSecret []byte
	timeout    time.Duration

	mu      sync.Mutex
	clients map[string]*http.Client
}

func NewHTTPTransport(caFile, certFile, keyFile, hmacSecret string, timeout time.Duration) (*HTTPTransport, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read gateway CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("gateway CA file contains no certificates")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load gateway client certificate: %w", err)
	}
	return &HTTPTransport{
		caPool:     pool,
		clientCert: cert,
		hmacSecret: []byte(hmacSecret),
		timeout:    timeout,
		clients:    make(map[string]*http.Client),
	}, nil
}

// NormalizeFingerprint turns "AB:CD:..." or "abcd..." into lowercase hex.
func NormalizeFingerprint(fp string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
}

func (t *HTTPTransport) clientFor(srv model.Server) *http.Client {
	key := srv.AgentURL + "|" + NormalizeFingerprint(srv.AgentCertFP)
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.clients[key]; ok {
		return c
	}
	wantFP := NormalizeFingerprint(srv.AgentCertFP)
	pool := t.caPool
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{t.clientCert},
		InsecureSkipVerify: true, // replaced by the explicit verification below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("gateway presented no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse gateway certificate: %w", err)
			}
			inter := x509.NewCertPool()
			for _, raw := range rawCerts[1:] {
				if c, err := x509.ParseCertificate(raw); err == nil {
					inter.AddCert(c)
				}
			}
			if _, err := leaf.Verify(x509.VerifyOptions{
				Roots:         pool,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				return fmt.Errorf("gateway certificate not trusted: %w", err)
			}
			sum := sha256.Sum256(rawCerts[0])
			if hex.EncodeToString(sum[:]) != wantFP {
				return ErrCertMismatch
			}
			return nil
		},
	}
	c := &http.Client{
		Timeout:   t.timeout,
		Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 2},
	}
	t.clients[key] = c
	return c
}

func (t *HTTPTransport) sign(timestamp, method, path string, body []byte) string {
	mac := hmac.New(sha256.New, t.hmacSecret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte("\n"))
	mac.Write([]byte(method))
	mac.Write([]byte("\n"))
	mac.Write([]byte(path))
	mac.Write([]byte("\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (t *HTTPTransport) do(ctx context.Context, srv model.Server, method, path string, query url.Values, payload any) ([]byte, error) {
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("encode gateway request: %w", err)
		}
	}
	target := strings.TrimRight(srv.AgentURL, "/") + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build gateway request: %w", err)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aegis-Timestamp", ts)
	req.Header.Set("X-Aegis-Signature", t.sign(ts, method, path, body))

	resp, err := t.clientFor(srv).Do(req)
	if err != nil {
		if errors.Is(err, ErrCertMismatch) {
			return nil, ErrCertMismatch
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %v", ErrUnavailable, err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: %s", ErrRejected, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: status %d: %s", ErrUnavailable, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (t *HTTPTransport) Health(ctx context.Context, srv model.Server) (Health, error) {
	raw, err := t.do(ctx, srv, http.MethodGet, "/v1/health", nil, nil)
	if err != nil {
		return Health{}, err
	}
	var h Health
	if err := json.Unmarshal(raw, &h); err != nil {
		return Health{}, fmt.Errorf("%w: decode health: %v", ErrUnavailable, err)
	}
	return h, nil
}

func (t *HTTPTransport) PutPeer(ctx context.Context, srv model.Server, spec PeerSpec) error {
	_, err := t.do(ctx, srv, http.MethodPut, "/v1/peers", nil, spec)
	return err
}

func (t *HTTPTransport) DeletePeer(ctx context.Context, srv model.Server, publicKey string) error {
	q := url.Values{}
	q.Set("public_key", publicKey)
	_, err := t.do(ctx, srv, http.MethodDelete, "/v1/peers", q, nil)
	return err
}
