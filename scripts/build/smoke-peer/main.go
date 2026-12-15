// Command smoke-peer is the other end of the tunnel in the macOS smoke test: a
// WireGuard peer in user space that answers pings, so the test can prove that
// data crosses the tunnel and not only the handshake.
package main

import (
	"encoding/binary"
	"fmt"
	"log"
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
	fmt.Println("ready")
	for packet := range tun.Inbound {
		if reply := echoReply(packet); reply != nil {
			tun.Outbound <- reply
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
