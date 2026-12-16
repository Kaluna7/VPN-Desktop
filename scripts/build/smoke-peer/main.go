// Command smoke-peer is the other end of the tunnel in the macOS smoke test: a
// WireGuard peer in user space that answers pings, so the test can prove that
// data crosses the tunnel and not only the handshake.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// Usage: smoke-peer <port> <private key hex> <client public key hex> <psk hex>
func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: smoke-peer <port> <private hex> <client public hex> <psk hex>")
	}
	tun := tuntest.NewChannelTUN()
	dev := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "peer: "))
	config := fmt.Sprintf("private_key=%s\nlisten_port=%s\npublic_key=%s\npreshared_key=%s\nallowed_ip=0.0.0.0/0\n",
		os.Args[2], os.Args[1], os.Args[3], os.Args[4])
	if err := dev.IpcSet(config); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.ListenAndServe("127.0.0.1:51880", relayTo("127.0.0.1:"+os.Args[1]))) }()
	fmt.Println("ready")
	for packet := range tun.Inbound {
		if reply := echoReply(packet); reply != nil {
			tun.Outbound <- reply
		}
	}
}

// relayTo stands in for the control plane's relay endpoint: length-prefixed
// packets on an upgraded connection, forwarded as datagrams.
func relayTo(peer string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		udp, err := net.Dial("udp", peer)
		if err != nil {
			return
		}
		defer udp.Close()
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: aegis-wireguard\r\n\r\n")
		go func() {
			buf := make([]byte, 4098)
			for {
				n, err := udp.Read(buf[2:])
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(buf, uint16(n))
				_, _ = conn.Write(buf[:2+n])
			}
		}()
		for {
			var head [2]byte
			if _, err := io.ReadFull(rw, head[:]); err != nil {
				return
			}
			packet := make([]byte, binary.BigEndian.Uint16(head[:]))
			if _, err := io.ReadFull(rw, packet); err != nil {
				return
			}
			_, _ = udp.Write(packet)
		}
	}
}

// echoReply turns an IPv4 ICMP echo request into its reply, nil for the rest.
func echoReply(packet []byte) []byte {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 1 {
		return nil
	}
	head := int(packet[0]&0x0f) * 4
	if len(packet) < head+8 || packet[head] != 8 {
		return nil
	}
	reply := append([]byte(nil), packet...)
	copy(reply[12:16], packet[16:20])
	copy(reply[16:20], packet[12:16])
	reply[head] = 0
	// Type 8 became 0, so the checksum grows by 0x0800 in one's complement.
	sum := uint32(binary.BigEndian.Uint16(reply[head+2:])) + 0x0800
	binary.BigEndian.PutUint16(reply[head+2:], uint16(sum+sum>>16))
	return reply
}
