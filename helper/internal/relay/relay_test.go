package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTargetOnlyAllowsHTTPS(t *testing.T) {
	cases := []struct {
		target Target
		ok     bool
	}{
		{Target{URL: "https://vpn.example.com/relay", IP: "203.0.113.1"}, true},
		{Target{URL: "http://127.0.0.1:8080/relay", IP: "127.0.0.1"}, true},
		{Target{URL: "http://vpn.example.com/relay", IP: "203.0.113.1"}, false},
		{Target{URL: "https://vpn.example.com/relay", IP: "vpn.example.com"}, false},
		{Target{URL: "https:///relay", IP: "203.0.113.1"}, false},
	}
	for _, c := range cases {
		if _, err := c.target.Validate(); (err == nil) != c.ok {
			t.Fatalf("%+v: %v", c.target, err)
		}
	}
}

// The server side echoes the raw stream, so each framed packet comes back.
func relayServer(t *testing.T) Target {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" || r.Header.Get("X-Device-Token") != "device" || r.Header.Get("Upgrade") != protocol {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + protocol + "\r\n\r\n"))
		_, _ = io.Copy(conn, rw)
	}))
	t.Cleanup(server.Close)
	return Target{URL: server.URL + "/relay", IP: "127.0.0.1", AccessToken: "access", DeviceToken: "device"}
}

func TestClientCarriesPacketsBothWays(t *testing.T) {
	client, err := Open(context.Background(), relayServer(t))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := net.Dial("udp", client.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, maxPacket)
	for _, size := range []int{32, 148, 1312} {
		packet := bytes.Repeat([]byte{byte(size)}, size)
		_, _ = conn.Write(packet)
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], packet) {
			t.Fatalf("size %d came back as %d: %v", size, n, err)
		}
	}
}

func TestClientReportsARefusal(t *testing.T) {
	target := relayServer(t)
	target.DeviceToken = "wrong"
	if _, err := Open(context.Background(), target); err == nil {
		t.Fatal("a refused relay must be an error")
	}
}

func TestClosedReportsTheEnd(t *testing.T) {
	client, err := Open(context.Background(), relayServer(t))
	if err != nil {
		t.Fatal(err)
	}
	if client.Closed() {
		t.Fatal("a new relay must not report closed")
	}
	client.Close()
	if !client.Closed() {
		t.Fatal("a closed relay must report closed")
	}
}
