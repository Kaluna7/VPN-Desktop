// Package relay carries WireGuard datagrams inside an HTTPS connection, for
// networks that let the handshake through and then drop the tunnel's data.
// WireGuard still encrypts and authenticates end to end: the relay only moves
// opaque packets. helper/internal/relay is the other end of the same framing.
package relay

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// Protocol is the HTTP Upgrade token both ends agree on.
	Protocol = "aegis-wireguard"
	// maxPacket is far above any WireGuard datagram the clients send.
	maxPacket = 4096
	// idleTimeout is several keepalive intervals (25 s): silence means the
	// client is gone.
	idleTimeout  = 2 * time.Minute
	writeTimeout = 15 * time.Second
)

// Hub keeps one relay per device: a reconnecting device replaces its old one,
// so abandoned connections cannot pile up.
type Hub struct {
	mu     sync.Mutex
	active map[string]net.Conn
}

func NewHub() *Hub { return &Hub{active: map[string]net.Conn{}} }

// Wanted reports whether the request asks for this protocol.
func Wanted(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), Protocol)
}

// Serve takes over the request's connection and moves packets between it and
// the gateway until either side goes away. An error means nothing was sent yet
// and the caller still owns the response.
func (h *Hub) Serve(w http.ResponseWriter, deviceID, gateway string) error {
	udp, err := net.Dial("udp", gateway)
	if err != nil {
		return err
	}
	defer udp.Close()
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return err
	}
	defer conn.Close()
	// The server's request timeouts do not apply to a tunnel.
	_ = conn.SetDeadline(time.Time{})

	h.mu.Lock()
	if old := h.active[deviceID]; old != nil {
		old.Close()
	}
	h.active[deviceID] = conn
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.active[deviceID] == conn {
			delete(h.active, deviceID)
		}
		h.mu.Unlock()
	}()

	_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+Protocol+"\r\n\r\n")
	if err != nil {
		return nil
	}
	go func() {
		defer conn.Close()
		defer udp.Close()
		toGateway(conn, rw.Reader, udp)
	}()
	toClient(conn, udp)
	return nil
}

func toGateway(conn net.Conn, r *bufio.Reader, udp net.Conn) {
	buf := make([]byte, maxPacket)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := readPacket(r, buf)
		if err != nil {
			return
		}
		// UDP may lose a packet; a refused one is the gateway restarting.
		_, _ = udp.Write(buf[:n])
	}
}

func toClient(conn net.Conn, udp net.Conn) {
	buf := make([]byte, 2+maxPacket)
	for {
		n, err := udp.Read(buf[2:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// "Connection refused" from an earlier send: not fatal for UDP.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		binary.BigEndian.PutUint16(buf, uint16(n))
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := conn.Write(buf[:2+n]); err != nil {
			return
		}
	}
}

// readPacket reads one length-prefixed packet into buf.
func readPacket(r io.Reader, buf []byte) (int, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(head[:]))
	if n == 0 || n > len(buf) {
		return 0, errors.New("relay packet has an invalid size")
	}
	return io.ReadFull(r, buf[:n])
}
