package openvpn

import (
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

type OutboundQueue interface {
	WriteBuffers(buffers []*buf.Buffer)
	Close() error
}

func (s *Server) RouteOutbound(packet []byte) OutboundQueue {
	_, destination := header.IPAddresses(packet)
	if !destination.IsValid() {
		return nil
	}
	return s.routes.Lookup(destination).queue
}
