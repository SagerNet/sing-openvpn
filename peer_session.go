package openvpn

import (
	"crypto/tls"
	"sync"
	"time"

	"github.com/sagernet/sing-openvpn/proto"
	E "github.com/sagernet/sing/common/exceptions"
)

type tlsPeerSession struct {
	tlsDataChannel
	control tlsPrimaryControlStream
	rekey   tlsRenegotiator

	sessionManager *proto.SessionManager
	protection     tlsControlProtection

	lifecycleAccess sync.Mutex
	closed          bool
	closeOnce       sync.Once
	closeErr        error
}

func newTLSPeerSession(protocol string, handshakeWindow, renegotiationInterval time.Duration, server bool) *tlsPeerSession {
	peer := &tlsPeerSession{}
	peer.dataTransportHeaderSize = dataTransportHeaderSize(protocol)
	peer.rekey = tlsRenegotiator{
		keys:               &peer.keys,
		stream:             &peer.control,
		states:             make(map[uint8]*tlsRenegotiationState),
		handshakeWindow:    handshakeWindow,
		authDeferredWindow: authDeferredExpireWindow(handshakeWindow, renegotiationInterval),
		schedule: tlsRekeySchedule{
			interval: renegotiationInterval,
			server:   server,
			trigger:  peer.rekey.triggerSoftReset,
		},
	}
	return peer
}

// Upstream BUF_SIZE (ssl.c) bounds plaintext control payloads.
func readTLSControlRecord(connection *tls.Conn, deadline time.Time) ([]byte, error) {
	err := connection.SetReadDeadline(deadline)
	if err != nil {
		return nil, err
	}
	buffer := make([]byte, 16384)
	readCount, err := connection.Read(buffer)
	if err != nil {
		return nil, err
	}
	return append([]byte{}, buffer[:readCount]...), nil
}

func (s *tlsPeerSession) close(notify func()) error {
	s.closeOnce.Do(func() {
		s.markClosing()
		s.lifecycleAccess.Lock()
		packetConnection := s.packetConnection
		controlChannel := s.rekey.root
		s.lifecycleAccess.Unlock()
		if notify != nil {
			notify()
		}
		if packetConnection != nil {
			s.closeErr = E.Errors(s.closeErr, packetConnection.Close())
		}
		s.rekey.close()
		if controlChannel != nil {
			s.closeErr = E.Errors(s.closeErr, controlChannel.connection().Close(), controlChannel.Close())
		}
	})
	return s.closeErr
}

func (s *tlsPeerSession) markClosing() {
	s.lifecycleAccess.Lock()
	s.closed = true
	s.lifecycleAccess.Unlock()
	s.stopMessages()
	s.rekey.stop()
}

func (s *tlsPeerSession) installInitialControlChannel(channel *tlsControlChannel, tlsConnection *tls.Conn) bool {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.closed {
		return false
	}
	s.rekey.root = channel
	channel.setTLSConnection(tlsConnection)
	s.control.install(channel, 0)
	channel.loopWaitGroup.Add(2)
	go channel.runReader(s.handleIncomingDataPackets)
	go channel.runSender()
	return true
}

func (s *tlsPeerSession) observeData(readActivity, writeActivity func(), transferred func(int)) {
	s.observers = tlsDataObservers{
		write:         s.rekey.schedule.consumeOutboundRenegotiationBudget,
		readCounter:   s.rekey.schedule.consumeInboundRenegotiationCounter,
		readUsage:     s.rekey.schedule.consumeInboundRenegotiationUsage,
		readActivity:  readActivity,
		writeActivity: writeActivity,
		transferred:   transferred,
	}
}

func (s *tlsPeerSession) installInitialDataCodec(codec dataCodec, cipherName string, renegotiationBytes, renegotiationPackets uint64) {
	keyID := s.sessionManager.CurrentKeyID()
	s.rekey.schedule.budget = newDataRenegotiationBudget(cipherName, renegotiationBytes, renegotiationPackets, keyID)
	s.rekey.schedule.activate(keyID)
	s.keys.activate(tlsSendKey{keyID: keyID, codec: codec, sessionManager: s.sessionManager}, 0)
}

func (s *tlsPeerSession) installPacketConnection(packetConnection proto.PacketConnection) bool {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.closed {
		return false
	}
	s.packetConnection = packetConnection
	return true
}

func (s *tlsPeerSession) writeHandshakePacket(packet *proto.Packet, wrappedClientKey []byte) error {
	rawPacket, err := packet.Bytes()
	if err != nil {
		return err
	}
	rawPacket = s.protection.encodeOutgoingControlPacket(rawPacket)
	rawPacket = appendTLSCryptV2WrappedClientKey(rawPacket, wrappedClientKey, packet.Opcode)
	return s.packetConnection.WritePacket(rawPacket)
}
