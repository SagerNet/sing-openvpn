package openvpn

import (
	"net"
	"strings"

	"github.com/sagernet/sing-tun/gtcpip/header"
	M "github.com/sagernet/sing/common/metadata"
)

func calculateMSSClamp(mssFix uint32, mssFixMode string, dataFraming *dataChannelFraming, codec dataCodec, packetHeaderSize int, outerTransportOverhead int) mssClamp {
	if mssFix == 0 {
		return mssClamp{}
	}
	if mssFixMode == MSSFixModeFixed {
		return mssClamp{enabled: true, maximumSegmentSize: uint16(mssFix - header.IPv4MinimumSize - header.TCPMinimumSize)}
	}
	if mssFixMode == MSSFixModeMTU {
		packetHeaderSize += outerTransportOverhead
	}
	payloadBudget := calculateDataPayloadBudget(
		int(mssFix),
		codec,
		packetHeaderSize,
		header.IPv4MinimumSize+header.TCPMinimumSize+dataFraming.payloadOverhead(),
	)
	return mssClamp{enabled: true, maximumSegmentSize: uint16(payloadBudget)}
}

func openVPNOuterTransportOverhead(protocol string, remoteAddress net.Addr) int {
	ipHeaderSize := header.IPv4MinimumSize
	remoteIP := M.SocksaddrFromNet(remoteAddress).Addr.Unmap()
	if remoteIP.Is6() || (!remoteIP.IsValid() && strings.HasSuffix(protocol, "6")) {
		ipHeaderSize = header.IPv6MinimumSize
	}
	if strings.HasPrefix(protocol, "tcp") {
		return ipHeaderSize + header.TCPMinimumSize
	}
	return ipHeaderSize + header.UDPMinimumSize
}
