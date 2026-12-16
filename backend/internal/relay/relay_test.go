package relay

import (
	"bufio"
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// echoGateway answers every datagram with the same bytes.
func echoGateway(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 5000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

func open(t *testing.T, server *httptest.Server) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: " + Protocol + "\r\n\r\n"))
	r := bufio.NewReader(conn)
	res, err := http.ReadResponse(r, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", res, err)
	}
	return conn, r
}

func TestRelayCarriesPacketsAndKeepsOnePerDevice(t *testing.T) {
	gateway := echoGateway(t)
	hub := NewHub()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := hub.Serve(w, "device", gateway); err != nil {
			t.Errorf("serve: %v", err)
		}
	}))
	// Like production: the tunnel must outlive the request timeouts.
	server.Config.ReadTimeout = 300 * time.Millisecond
	server.Config.WriteTimeout = 300 * time.Millisecond
	server.Start()
	defer server.Close()

	conn, r := open(t, server)
	time.Sleep(500 * time.Millisecond)
	buf := make([]byte, maxPacket)
	for _, size := range []int{32, 1312} {
		packet := bytes.Repeat([]byte{byte(size)}, size)
		_, _ = conn.Write(append([]byte{byte(size >> 8), byte(size)}, packet...))
		n, err := readPacket(r, buf)
		if err != nil || !bytes.Equal(buf[:n], packet) {
			t.Fatalf("size %d came back as %d bytes: %v", size, n, err)
		}
	}

	open(t, server)
	if _, err := readPacket(r, buf); err == nil {
		t.Fatal("the first relay must close when the device opens another")
	}
}
