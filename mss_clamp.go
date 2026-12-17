package openvpn

import "github.com/sagernet/sing-tun/gtcpip/header"

// Upstream gates mss_fixup on the --mssfix option value rather than on the computed frame.mss_fix,
// and casts that signed budget to uint16_t in mss_fixup_ipv4; mss_fixup_ipv6 casts maxmss-20 the
// same way, so the cap is always expressed as an IPv4 MSS.
type mssClamp struct {
	enabled            bool
	maximumSegmentSize uint16
}

func (c mssClamp) ApplyInPlace(packet []byte) {
	if !c.enabled || header.IPPacketLength(packet) != len(packet) {
		return
	}
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if ip.TransportProtocol() != header.TCPProtocolNumber || ip.IsFragment() {
			return
		}
		header.TCP(ip.Payload()).ClampMSS(c.maximumSegmentSize)
	case header.IPv6Version:
		ip := header.IPv6(packet)
		if ip.TransportProtocol() != header.TCPProtocolNumber {
			return
		}
		header.TCP(ip.Payload()).ClampMSS(c.maximumSegmentSize - (header.IPv6MinimumSize - header.IPv4MinimumSize))
	}
}
