// Package relay is the client end of the HTTPS relay: it gives wireguard-go a
// local UDP endpoint and carries its packets inside a TLS connection to the
// control plane. Some networks let a WireGuard handshake through and then drop
// the data; they cannot tell this connection from any other HTTPS request.
// backend/internal/relay is the other end of the same framing.
package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

const (
	protocol     = "aegis-wireguard"
	maxPacket    = 4096
	dialTimeout  = 15 * time.Second
	writeTimeout = 15 * time.Second
	// readIdle ends a relay that has received nothing for this long. WireGuard
	// re-handshakes about every two minutes, so a live tunnel always receives
	// well within it; a stalled TCP connection would otherwise hang forever.
	readIdle  = 180 * time.Second
	keepAlive = 15 * time.Second
)

// Target is where to connect and as whom. IP is resolved by the caller before
// the tunnel changes DNS; the name in URL is still what TLS verifies.
type Target struct {
	URL         string `json:"url"`
	IP          string `json:"ip"`
	AccessToken string `json:"access_token"`
	DeviceToken string `json:"device_token"`
}

// Validate rejects anything but HTTPS; plain HTTP is for tests on loopback.
func (t Target) Validate() (*url.URL, error) {
	u, err := url.Parse(t.URL)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("relay url is not valid")
	}
	ip := net.ParseIP(t.IP)
	if ip == nil || ip.To4() == nil {
		return nil, errors.New("relay ip must be an IPv4 address")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return nil, errors.New("relay url must use https")
	}
	return u, nil
}

// Port is the TCP port the relay connection uses.
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

// Client is one open relay.
type Client struct {
	// Endpoint is the local address WireGuard uses as its peer endpoint.
	Endpoint string

	udp    *net.UDPConn
	conn   net.Conn
	peer   atomic.Pointer[net.UDPAddr]
	once   sync.Once
	closed atomic.Bool
}

// Open connects to the relay and starts moving packets.
func Open(ctx context.Context, t Target) (*Client, error) {
	u, err := t.Validate()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	raw, err := (&net.Dialer{KeepAlive: keepAlive}).DialContext(ctx, "tcp4", net.JoinHostPort(t.IP, port(u)))
	if err != nil {
		return nil, fmt.Errorf("connect to the relay: %w", err)
	}
	conn := raw
	if u.Scheme == "https" {
		// HTTP/2 has no Upgrade, so only HTTP/1.1 is offered.
		secure := tls.Client(raw, &tls.Config{ServerName: u.Hostname(), NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("secure the relay connection: %w", err)
		}
		conn = secure
	}
	reader, err := upgrade(ctx, conn, u, t)
	if err != nil {
		conn.Close()
		return nil, err
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("open the local relay port: %w", err)
	}
	c := &Client{Endpoint: udp.LocalAddr().String(), udp: udp, conn: conn}
	go c.run("send", c.toRelay)
	go c.run("receive", func() error { return c.fromRelay(reader) })
	return c, nil
}

func upgrade(ctx context.Context, conn net.Conn, u *url.URL, t Target) (*bufio.Reader, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", protocol)
	req.Header.Set("Authorization", "Bearer "+t.AccessToken)
	req.Header.Set("X-Device-Token", t.DeviceToken)
	req.Header.Set("User-Agent", "AegisVPN/0.1")
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("ask for the relay: %w", err)
	}
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, fmt.Errorf("ask for the relay: %w", err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		res.Body.Close()
		return nil, fmt.Errorf("the server refused the relay (HTTP %d)", res.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return reader, nil
}

// run ends the whole relay when one direction ends. The app notices the silent
// tunnel and reconnects with fresh credentials.
func (c *Client) run(direction string, pump func() error) {
	err := pump()
	if !c.closed.Load() {
		log.Printf("relay ended (%s): %v", direction, err)
	}
	c.Close()
}

// Closed reports whether the relay has ended, by Close or because one
// direction failed. A tunnel whose relay is closed carries nothing.
func (c *Client) Closed() bool { return c.closed.Load() }

// Close stops the relay; calling it again does nothing.
func (c *Client) Close() {
	c.once.Do(func() {
		c.closed.Store(true)
		c.conn.Close()
		c.udp.Close()
	})
}

func (c *Client) toRelay() error {
	buf := make([]byte, 2+maxPacket)
	for {
		n, from, err := c.udp.ReadFromUDP(buf[2:])
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		c.peer.Store(from)
		binary.BigEndian.PutUint16(buf, uint16(n))
		_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := c.conn.Write(buf[:2+n]); err != nil {
			return err
		}
	}
}

func (c *Client) fromRelay(r io.Reader) error {
	buf := make([]byte, maxPacket)
	var head [2]byte
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(readIdle))
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(head[:]))
		if n == 0 || n > len(buf) {
			return errors.New("relay packet has an invalid size")
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return err
		}
		if peer := c.peer.Load(); peer != nil {
			_, _ = c.udp.WriteToUDP(buf[:n], peer)
		}
	}
}
