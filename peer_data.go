package openvpn

import (
	"bytes"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-openvpn/proto"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type tlsDataChannel struct {
	packetConnection        proto.PacketConnection
	dataTransportHeaderSize int
	localOptionsString      string
	hooks                   tlsPeerHooks
	observers               tlsDataObservers
	keys                    tlsDataKeys
	dataWriteAccess         sync.Mutex

	dataAccess     sync.Mutex
	peerID         *uint32
	messages       *dataChannelMessageSender
	messagesClosed bool
}

type tlsDataObservers struct {
	write         func(keyID uint8, packetID uint32, aeadBlockBytes int, accountedBytes int)
	readCounter   func(keyID uint8, accountedBytes int)
	readUsage     func(keyID uint8, packetID uint32, aeadBlockBytes int)
	readActivity  func()
	writeActivity func()
	transferred   func(payloadBytes int)
}

type tlsPeerHooks struct {
	authenticatedPacket      func() bool
	outgoingDataPayloads     func(payloads [][]byte, codec dataCodec, packetHeaderSize int) [][][]byte
	outgoingDataBuffers      func(payloads []*buf.Buffer, codec dataCodec, packetHeaderSize int) [][]*buf.Buffer
	decodeIncomingFraming    func(payload *buf.Buffer) (*buf.Buffer, bool, error)
	deliverIncomingBuffers   func(payloads []*buf.Buffer, codec dataCodec, packetHeaderSize int)
	incomingPacketHeadroom   func() int
	sessionTerminated        func(err error)
	logDroppedIncomingPacket func(err error)
}

func (s *tlsDataChannel) currentPeerID() *uint32 {
	s.dataAccess.Lock()
	defer s.dataAccess.Unlock()
	if s.peerID == nil {
		return nil
	}
	peerIDCopy := *s.peerID
	return &peerIDCopy
}

func (s *tlsDataChannel) setPeerID(peerID *uint32) {
	s.dataAccess.Lock()
	defer s.dataAccess.Unlock()
	if peerID == nil {
		s.peerID = nil
		return
	}
	peerIDCopy := *peerID
	s.peerID = &peerIDCopy
}

func (s *tlsDataChannel) dataChannelMessages() *dataChannelMessageSender {
	s.dataAccess.Lock()
	defer s.dataAccess.Unlock()
	if s.messagesClosed {
		return nil
	}
	if s.messages == nil {
		s.messages = startDataChannelMessageSender(s.WriteDataPacket)
	}
	return s.messages
}

func (s *tlsDataChannel) stopMessages() {
	s.dataAccess.Lock()
	s.messagesClosed = true
	sender := s.messages
	s.dataAccess.Unlock()
	if sender != nil {
		sender.shutdown()
	}
}

func (s *tlsDataChannel) handleIncomingDataPackets(packets []*proto.Packet) {
	decodedPayloads := make([]*buf.Buffer, 0, len(packets))
	var batchCodec dataCodec
	var batchPacketHeaderSize int
	flushDecodedPayloads := func() {
		if len(decodedPayloads) == 0 {
			return
		}
		s.hooks.deliverIncomingBuffers(decodedPayloads, batchCodec, batchPacketHeaderSize)
		decodedPayloads = decodedPayloads[:0]
	}
	for _, packet := range packets {
		if packet == nil {
			continue
		}
		receiveCodec := s.keys.receiving(packet.KeyID)
		if receiveCodec == nil {
			continue
		}
		packetHeaderSize := s.dataPacketHeaderSize(packet.Opcode)
		if len(decodedPayloads) > 0 && (receiveCodec != batchCodec || packetHeaderSize != batchPacketHeaderSize) {
			flushDecodedPayloads()
		}
		var aadPrefix []byte
		if packet.Opcode == proto.OpcodeDataV2 {
			header := byte((uint8(packet.Opcode) << 3) | (packet.KeyID & 0x07))
			aadPrefix = []byte{header, packet.PeerID[0], packet.PeerID[1], packet.PeerID[2]}
		}
		s.observers.readCounter(packet.KeyID, len(packet.Payload))
		packetID, decodedPayload, err := receiveCodec.DecodeBuffer(aadPrefix, packet.Payload, s.hooks.incomingPacketHeadroom())
		if err != nil {
			if s.hooks.logDroppedIncomingPacket != nil {
				s.hooks.logDroppedIncomingPacket(err)
			}
			// Upstream process_incoming_link_part1 (forward.c) registers SIGUSR1
			// with "Fatal decryption error (process_incoming_link), restarting"
			// whenever openvpn_decrypt fails while
			// link_socket_connection_oriented holds, and the event loop takes
			// that signal before the next packet of the stream reaches it: the
			// client restarts the connection, and multi_process_post closes the
			// server instance together with its socket.  Only the data channel
			// decrypt reaches that test — tls_pre_decrypt empties the buffer
			// both for a control packet and for a data packet whose key id
			// matches no key_state, and openvpn_decrypt reports success for an
			// empty buffer.
			if s.packetConnection.ConnectionOriented() {
				flushDecodedPayloads()
				go s.hooks.sessionTerminated(E.Extend(ErrFatalDecryption, err.Error()))
				return
			}
			continue
		}
		s.observers.readUsage(packet.KeyID, packetID, decodedPayload.Len())
		if authenticatedObserver := s.hooks.authenticatedPacket; authenticatedObserver != nil && !authenticatedObserver() {
			decodedPayload.Release()
			continue
		}
		if s.observers.readActivity != nil {
			s.observers.readActivity()
		}
		// Upstream process_incoming_link_part2 reassembles fragments and
		// decompresses before is_ping_msg and is_occ_msg, and ping.c and occ.c
		// hand their payloads to encrypt_sign with comp_frag enabled, so both
		// carry client data framing.
		if s.hooks.decodeIncomingFraming != nil {
			var framingComplete bool
			var framingErr error
			decodedPayload, framingComplete, framingErr = s.hooks.decodeIncomingFraming(decodedPayload)
			if framingErr != nil {
				if s.hooks.logDroppedIncomingPacket != nil {
					s.hooks.logDroppedIncomingPacket(framingErr)
				}
				continue
			}
			if !framingComplete {
				continue
			}
		}
		// process_incoming_link_part2 tests is_ping_msg, is_occ_msg and the tun
		// write under a single len > 0 guard, so an empty payload reaches
		// neither the tunnel nor the occ handlers.
		if decodedPayload.IsEmpty() {
			decodedPayload.Release()
			continue
		}
		consumed, reply, messageErr := receiveDataChannelMessage(decodedPayload.Bytes(), s.localOptionsString)
		if consumed {
			flushDecodedPayloads()
			if reply != nil {
				messages := s.dataChannelMessages()
				if messages != nil {
					messages.sendOCCMessage(reply)
				}
			}
			decodedPayload.Release()
			if messageErr != nil {
				go s.hooks.sessionTerminated(messageErr)
			}
			continue
		}
		if s.observers.transferred != nil {
			s.observers.transferred(decodedPayload.Len())
		}
		if len(decodedPayloads) == 0 {
			batchCodec = receiveCodec
			batchPacketHeaderSize = packetHeaderSize
		}
		decodedPayloads = append(decodedPayloads, decodedPayload)
	}
	flushDecodedPayloads()
}

func (s *tlsDataChannel) WriteDataPacket(payload []byte) error {
	return s.WriteDataPackets([][]byte{payload})
}

type tlsOutgoingDataPacket struct {
	rawPayload     []byte
	packetID       uint32
	aeadBlockBytes int
	accountedBytes int
}

func (s *tlsDataChannel) WriteDataPackets(payloads [][]byte) error {
	if len(payloads) == 0 {
		return nil
	}
	s.dataWriteAccess.Lock()
	defer s.dataWriteAccess.Unlock()
	return s.writeDataPacketsLocked(payloads)
}

func (s *tlsDataChannel) WriteDataPacketBuffers(payloads []*buf.Buffer) error {
	if len(payloads) == 0 {
		return nil
	}
	s.dataWriteAccess.Lock()
	defer s.dataWriteAccess.Unlock()
	return s.writeDataPacketBuffersLocked(payloads)
}

// Upstream process_explicit_exit_notification_timer_wakeup (forward.c) only
// stamps occ_op on the instance's single outgoing slot and process_outgoing_link
// carries it whenever the link takes it, so an attempt still queued when the
// next tick arrives is left to that tick.  The link write it queues behind
// belongs to another writer and carries no deadline of this one.
func (s *tlsDataChannel) writeDataPacketWithinTick(payload []byte, tick time.Duration) {
	attempt := make(chan struct{})
	go func() {
		defer close(attempt)
		_ = s.WriteDataPacket(payload)
	}()
	timer := time.NewTimer(tick)
	defer timer.Stop()
	select {
	case <-attempt:
	case <-timer.C:
	}
}

// process_incoming_tun (forward.c) reaches encrypt_sign only for a tun buffer
// with len > 0, so an empty payload never becomes a wire packet and never
// consumes an outgoing packet id.
func (s *tlsDataChannel) writeDataPacketsLocked(payloads [][]byte) error {
	payloads = common.Filter(payloads, func(payload []byte) bool {
		return len(payload) > 0
	})
	if len(payloads) == 0 {
		return nil
	}
	key := s.keys.sending()
	sendCodec, currentKeyID := key.codec, key.keyID
	if sendCodec == nil {
		return ErrDataChannelNotReady
	}
	peerID := s.currentPeerID()
	outgoingOpcode := proto.OpcodeDataV1
	if peerID != nil {
		outgoingOpcode = proto.OpcodeDataV2
	}
	packetHeaderSize := s.dataPacketHeaderSize(outgoingOpcode)
	var aadPrefix []byte
	if outgoingOpcode == proto.OpcodeDataV2 {
		header := byte((uint8(outgoingOpcode) << 3) | (currentKeyID & 0x07))
		encodedPeerID := *peerID & 0x00ffffff
		aadPrefix = []byte{
			header,
			byte(encodedPeerID >> 16),
			byte(encodedPeerID >> 8),
			byte(encodedPeerID),
		}
	}
	preparedPayloads := s.hooks.outgoingDataPayloads(payloads, sendCodec, packetHeaderSize)
	preparedPacketCount := 0
	for _, outgoingPayloads := range preparedPayloads {
		preparedPacketCount += len(outgoingPayloads)
	}
	if preparedPacketCount == 0 {
		return nil
	}
	dataPacketIDs, err := key.sessionManager.NewDataPacketIDs(outgoingOpcode, preparedPacketCount)
	if err != nil {
		return err
	}
	encodedPackets := make([]tlsOutgoingDataPacket, 0, preparedPacketCount)
	lastEncodedPacket := make([]int, len(payloads))
	for i := range lastEncodedPacket {
		lastEncodedPacket[i] = -1
	}
	completedPayloads := 0
	var encodeErr error
	dataPacketIndex := 0
	for i, outgoingPayloads := range preparedPayloads {
		for _, outgoingPayload := range outgoingPayloads {
			packetID := uint32(dataPacketIDs[dataPacketIndex])
			dataPacketIndex++
			var encodedPayload []byte
			encodedPayload, encodeErr = sendCodec.Encode(packetID, aadPrefix, outgoingPayload)
			if encodeErr != nil {
				break
			}
			dataPacket := proto.NewPacket(outgoingOpcode, currentKeyID, encodedPayload)
			if outgoingOpcode == proto.OpcodeDataV2 {
				encodedPeerID := *peerID & 0x00ffffff
				dataPacket.PeerID = proto.PeerID{
					byte(encodedPeerID >> 16),
					byte(encodedPeerID >> 8),
					byte(encodedPeerID),
				}
			}
			var rawPacket []byte
			rawPacket, encodeErr = dataPacket.Bytes()
			if encodeErr != nil {
				break
			}
			encodedPackets = append(encodedPackets, tlsOutgoingDataPacket{
				rawPayload:     rawPacket,
				packetID:       packetID,
				aeadBlockBytes: len(encodedPayload) + len(aadPrefix),
				accountedBytes: len(rawPacket),
			})
			lastEncodedPacket[i] = len(encodedPackets) - 1
		}
		if encodeErr != nil {
			break
		}
		completedPayloads++
	}
	rawPackets := make([][]byte, len(encodedPackets))
	for i, encodedPacket := range encodedPackets {
		rawPackets[i] = encodedPacket.rawPayload
	}
	for _, encodedPacket := range encodedPackets {
		s.observers.write(currentKeyID, encodedPacket.packetID, encodedPacket.aeadBlockBytes, encodedPacket.accountedBytes)
	}
	writtenPackets, writeErr := s.packetConnection.WritePackets(rawPackets)
	for i, payload := range payloads[:completedPayloads] {
		if lastEncodedPacket[i] < 0 {
			continue
		}
		if lastEncodedPacket[i] >= writtenPackets {
			break
		}
		if s.observers.writeActivity != nil {
			s.observers.writeActivity()
		}
		if s.observers.transferred != nil && !bytes.Equal(payload, openVPNDataChannelPingPayload) {
			s.observers.transferred(len(payload))
		}
	}
	if writeErr != nil {
		return writeErr
	}
	return encodeErr
}

type tlsOutgoingDataBuffer struct {
	buffer         *buf.Buffer
	packetID       uint32
	aeadBlockBytes int
	accountedBytes int
}

func (s *tlsDataChannel) writeDataPacketBuffersLocked(payloads []*buf.Buffer) error {
	retainedPayloads := payloads[:0]
	for _, payload := range payloads {
		if payload.IsEmpty() {
			payload.Release()
			continue
		}
		retainedPayloads = append(retainedPayloads, payload)
	}
	payloads = retainedPayloads
	if len(payloads) == 0 {
		return nil
	}
	payloadLengths := make([]int, len(payloads))
	payloadPings := make([]bool, len(payloads))
	for i, payload := range payloads {
		payloadLengths[i] = payload.Len()
		payloadPings[i] = bytes.Equal(payload.Bytes(), openVPNDataChannelPingPayload)
	}
	key := s.keys.sending()
	sendCodec, currentKeyID := key.codec, key.keyID
	if sendCodec == nil {
		buf.ReleaseMulti(payloads)
		return ErrDataChannelNotReady
	}
	peerID := s.currentPeerID()
	outgoingOpcode := proto.OpcodeDataV1
	if peerID != nil {
		outgoingOpcode = proto.OpcodeDataV2
	}
	packetHeaderSize := s.dataPacketHeaderSize(outgoingOpcode)
	var aadPrefix []byte
	if outgoingOpcode == proto.OpcodeDataV2 {
		header := byte((uint8(outgoingOpcode) << 3) | (currentKeyID & 0x07))
		encodedPeerID := *peerID & 0x00ffffff
		aadPrefix = []byte{
			header,
			byte(encodedPeerID >> 16),
			byte(encodedPeerID >> 8),
			byte(encodedPeerID),
		}
	}
	preparedPayloads := s.hooks.outgoingDataBuffers(payloads, sendCodec, packetHeaderSize)
	preparedPacketCount := 0
	for _, outgoingPayloads := range preparedPayloads {
		preparedPacketCount += len(outgoingPayloads)
	}
	if preparedPacketCount == 0 {
		return nil
	}
	dataPacketIDs, err := key.sessionManager.NewDataPacketIDs(outgoingOpcode, preparedPacketCount)
	if err != nil {
		for _, outgoingPayloads := range preparedPayloads {
			buf.ReleaseMulti(outgoingPayloads)
		}
		return err
	}
	encodedPackets := make([]tlsOutgoingDataBuffer, 0, preparedPacketCount)
	lastEncodedPacket := make([]int, len(payloads))
	for i := range lastEncodedPacket {
		lastEncodedPacket[i] = -1
	}
	dataPacketIndex := 0
	for i, outgoingPayloads := range preparedPayloads {
		for j, outgoingPayload := range outgoingPayloads {
			packetID := uint32(dataPacketIDs[dataPacketIndex])
			dataPacketIndex++
			requiredHeadroom := packetHeaderSize + 4 + tlsDataAEADTagSize
			if outgoingPayload.Start() < requiredHeadroom || outgoingPayload.FreeLen() < tlsDataAEADTagSize {
				newPayload := buf.NewSize(requiredHeadroom + outgoingPayload.Len() + tlsDataAEADTagSize)
				newPayload.Resize(requiredHeadroom, 0)
				_, _ = newPayload.Write(outgoingPayload.Bytes())
				outgoingPayload.Release()
				outgoingPayload = newPayload
			}
			encodedPayload, encodeErr := sendCodec.EncodeBuffer(packetID, aadPrefix, outgoingPayload)
			if encodeErr != nil {
				buf.ReleaseMulti(outgoingPayloads[j+1:])
				for _, remainingPayloads := range preparedPayloads[i+1:] {
					buf.ReleaseMulti(remainingPayloads)
				}
				for _, encodedPacket := range encodedPackets {
					encodedPacket.buffer.Release()
				}
				return encodeErr
			}
			aeadBlockBytes := encodedPayload.Len() + len(aadPrefix)
			if outgoingOpcode == proto.OpcodeDataV2 {
				copy(encodedPayload.ExtendHeader(len(aadPrefix)), aadPrefix)
			} else {
				encodedPayload.ExtendHeader(1)[0] = byte((uint8(outgoingOpcode) << 3) | (currentKeyID & 0x07))
			}
			encodedPackets = append(encodedPackets, tlsOutgoingDataBuffer{
				buffer:         encodedPayload,
				packetID:       packetID,
				aeadBlockBytes: aeadBlockBytes,
				accountedBytes: encodedPayload.Len(),
			})
			lastEncodedPacket[i] = len(encodedPackets) - 1
		}
	}
	packetBuffers := make([]*buf.Buffer, len(encodedPackets))
	for i, encodedPacket := range encodedPackets {
		packetBuffers[i] = encodedPacket.buffer
	}
	for _, encodedPacket := range encodedPackets {
		s.observers.write(currentKeyID, encodedPacket.packetID, encodedPacket.aeadBlockBytes, encodedPacket.accountedBytes)
	}
	writtenPackets, writeErr := s.packetConnection.WritePacketBuffers(packetBuffers)
	for i := range payloads {
		if lastEncodedPacket[i] < 0 {
			continue
		}
		if lastEncodedPacket[i] >= writtenPackets {
			break
		}
		if s.observers.writeActivity != nil {
			s.observers.writeActivity()
		}
		if s.observers.transferred != nil && !payloadPings[i] {
			s.observers.transferred(payloadLengths[i])
		}
	}
	return writeErr
}

func (s *tlsDataChannel) dataPacketHeaderSize(opcode proto.Opcode) int {
	headerSize := s.dataTransportHeaderSize
	if opcode == proto.OpcodeDataV2 {
		return headerSize + 4
	}
	return headerSize + 1
}

func dataTransportHeaderSize(protocol string) int {
	if strings.HasPrefix(protocol, "tcp") {
		return 2
	}
	return 0
}

func (o ClientOptions) DataPacketHeadroom() (front int, rear int) {
	if o.Mode == ModeStaticKey {
		return 0, 0
	}
	protocol := o.Transport.Protocol
	for _, remote := range o.Transport.Remotes {
		if strings.HasPrefix(remote.Protocol, "tcp") {
			protocol = remote.Protocol
		}
	}
	return tlsDataPacketHeadroom(protocol)
}

func (o ServerOptions) DataPacketHeadroom() (front int, rear int) {
	if o.Mode == ModeStaticKey {
		return 0, 0
	}
	return tlsDataPacketHeadroom(o.Transport.Protocol)
}

func tlsDataPacketHeadroom(protocol string) (int, int) {
	return dataTransportHeaderSize(protocol) + 4 + 4 + tlsDataAEADTagSize, tlsDataAEADTagSize
}
