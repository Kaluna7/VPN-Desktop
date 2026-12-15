package app

import (
	"github.com/aegisvpn/backend/internal/gateway"
	"github.com/aegisvpn/backend/internal/model"
)

func gatewayPeerSpec(peer model.Peer, device model.Device) gateway.PeerSpec {
	return gateway.PeerSpec{
		PublicKey:    peer.PublicKey,
		AllowedIP:    peer.AssignedIP,
		PresharedKey: peer.PresharedKey,
		Description:  device.Name,
	}
}
