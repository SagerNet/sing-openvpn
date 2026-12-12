package openvpn

import (
	"cmp"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-openvpn/proto"
	E "github.com/sagernet/sing/common/exceptions"
)

type tlsRenegotiator struct {
	root      *tlsControlChannel
	stream    *tlsPrimaryControlStream
	keys      *tlsDataKeys
	schedule  tlsRekeySchedule
	negotiate func(channel *tlsControlChannel, mustNegotiate time.Time) (dataCodec, error)
	onFailure func(error)
	// Upstream key_state_init (ssl.c) stamps every key_state with
	// must_negotiate = now + session->opt->handshake_window.
	handshakeWindow    time.Duration
	authDeferredWindow time.Duration

	access           sync.Mutex
	closed           bool
	states           map[uint8]*tlsRenegotiationState
	sequence         uint64
	promotedSequence uint64
}

type tlsRenegotiationStatus uint8

const (
	tlsRenegotiationNegotiating tlsRenegotiationStatus = iota
	tlsRenegotiationActive
	tlsRenegotiationLameDuck
)

type tlsRenegotiationState struct {
	keyID              uint8
	sequence           uint64
	mustNegotiate      time.Time
	authDeferredExpire time.Time
	channel            *tlsControlChannel
	done               chan struct{}
	finishOnce         sync.Once

	status      tlsRenegotiationStatus
	expiresAt   time.Time
	expiryTimer *time.Timer
}

// Upstream should_trigger_renegotiation calls key_state_soft_reset and
// keeps the old key serving inbound as a lame duck.
func (s *tlsRenegotiator) triggerSoftReset() {
	if s.keys.current().codec == nil {
		return
	}
	state, created, err := s.beginLocalSoftReset()
	if err != nil {
		return
	}
	if created {
		s.runSoftResetState(state)
	}
	<-state.done
}

// Upstream tls_pre_decrypt keeps every live key_state addressable by key_id.
func (s *tlsRenegotiator) routeControlPacket(packet *proto.Packet) bool {
	if packet.KeyID == 0 {
		return false
	}
	s.access.Lock()
	state := s.states[packet.KeyID]
	s.access.Unlock()
	if state == nil {
		return false
	}
	state.channel.processIncomingControlPacket(packet)
	return true
}

// Upstream process_incoming_link_part2 handles P_CONTROL_SOFT_RESET_V1
// by rekeying in place on the requested key_id.
func (s *tlsRenegotiator) handleIncomingSoftResetPacket(packet *proto.Packet) {
	state, created, err := s.beginSoftReset(packet.KeyID)
	if err != nil {
		return
	}
	state.channel.processIncomingControlPacket(packet)
	if created {
		s.runSoftResetState(state)
	}
}

func (s *tlsRenegotiator) beginLocalSoftReset() (*tlsRenegotiationState, bool, error) {
	s.access.Lock()
	var newest *tlsRenegotiationState
	for _, state := range s.states {
		if state.status == tlsRenegotiationNegotiating && (newest == nil || state.sequence > newest.sequence) {
			newest = state
		}
	}
	s.access.Unlock()
	if newest != nil {
		return newest, false, nil
	}

	primaryKeyID := s.keys.current().keyID
	return s.beginSoftReset(proto.NextKeyID(primaryKeyID))
}

func (s *tlsRenegotiator) beginSoftReset(keyID uint8) (*tlsRenegotiationState, bool, error) {
	if keyID == 0 || keyID > proto.KeyIDMaxValue {
		return nil, false, E.New("tls mode: invalid soft-reset key-id: ", keyID)
	}
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		return nil, false, net.ErrClosed
	}
	var replacedChannel *tlsControlChannel
	if existing := s.states[keyID]; existing != nil {
		primaryKeyID := s.keys.current().keyID
		if existing.status == tlsRenegotiationNegotiating || primaryKeyID == keyID {
			s.access.Unlock()
			return existing, false, nil
		}
		// Upstream P_KEY_ID_MASK cycles renegotiated key ids through 1..7.
		s.removeRenegotiationLocked(existing)
		replacedChannel = existing.channel
	}

	s.sequence++
	stateManager := s.root.sessionManager.NewRenegotiationSessionManager(keyID)
	now := time.Now()
	state := &tlsRenegotiationState{
		keyID:              keyID,
		sequence:           s.sequence,
		mustNegotiate:      now.Add(s.handshakeWindow),
		authDeferredExpire: now.Add(s.authDeferredWindow),
		done:               make(chan struct{}),
		status:             tlsRenegotiationNegotiating,
	}
	state.channel = newTLSControlChannel(
		s.root.packetConnection,
		stateManager,
		s.root.protection,
		nil,
		s.root.activity,
	)
	s.states[keyID] = state
	s.keys.beginHandover()
	s.stream.beginHandover(state.sequence)
	state.channel.loopWaitGroup.Add(1)
	go state.channel.runSender()
	s.access.Unlock()
	if replacedChannel != nil {
		_ = replacedChannel.Close()
	}
	return state, true, nil
}

// An upstream peer runs the new key_state through session_move_pre_start
// whichever side sent the first P_CONTROL_SOFT_RESET_V1, and its
// reliable_get_entry_sequenced hands none of our packets on that key_state to
// TLS before our packet ID 0.
func (s *tlsRenegotiator) runSoftResetState(state *tlsRenegotiationState) {
	var newCodec dataCodec
	err := state.channel.sendInitialSoftReset()
	if err == nil {
		newCodec, err = s.negotiate(state.channel, state.mustNegotiate)
	}
	s.finishSoftReset(state, newCodec, err)
	if err != nil {
		go s.onFailure(err)
	}
}

func (s *tlsRenegotiator) finishSoftReset(state *tlsRenegotiationState, codec dataCodec, err error) {
	if err == nil && codec == nil {
		err = E.New("tls mode: renegotiation completed without a data codec")
	}
	state.finishOnce.Do(func() {
		var channelsToClose []*tlsControlChannel

		s.access.Lock()
		current := s.states[state.keyID]
		if err != nil || current != state {
			s.stream.abortHandover(state.sequence)
			s.removeRenegotiationLocked(state)
			channelsToClose = append(channelsToClose, state.channel)
		} else {
			s.promoteKeyStateLocked(state, codec)
			channelsToClose = append(channelsToClose, s.pruneRenegotiationsLocked(time.Now())...)
		}
		s.access.Unlock()

		close(state.done)
		for _, channel := range channelsToClose {
			_ = channel.Close()
		}
	})
}

// Upstream auth_deferred_expire_window (ssl.c).
func authDeferredExpireWindow(handshakeWindow time.Duration, renegotiationInterval time.Duration) time.Duration {
	if renegotiationInterval > 0 {
		return min(handshakeWindow, renegotiationInterval/2)
	}
	return handshakeWindow
}

func (s *tlsRenegotiator) makeLameDuckLocked(state *tlsRenegotiationState, now time.Time) {
	state.status = tlsRenegotiationLameDuck
	state.expiresAt = now.Add(tlsTransitionWindow)
	s.armKeyStateExpiryLocked(state)
}

func (s *tlsRenegotiator) stageReceiveKey(channel *tlsControlChannel, codec dataCodec) {
	s.access.Lock()
	defer s.access.Unlock()
	state := s.states[channel.sessionManager.CurrentKeyID()]
	if state != nil && state.channel == channel && state.status == tlsRenegotiationNegotiating {
		s.keys.stage(state.keyID, state.sequence, codec)
	}
}

func (s *tlsRenegotiator) promoteKeyStateLocked(state *tlsRenegotiationState, codec dataCodec) {
	if state.sequence <= s.promotedSequence {
		s.makeLameDuckLocked(state, time.Now())
		s.keys.stage(state.keyID, state.sequence, codec)
		s.stream.abortHandover(state.sequence)
		return
	}
	now := time.Now()
	for _, oldState := range s.states {
		if oldState == state || oldState.status != tlsRenegotiationActive {
			continue
		}
		s.makeLameDuckLocked(oldState, now)
	}
	s.promotedSequence = state.sequence
	state.status = tlsRenegotiationActive
	s.keys.activate(tlsSendKey{
		keyID:              state.keyID,
		codec:              codec,
		sessionManager:     state.channel.sessionManager,
		authDeferredExpire: state.authDeferredExpire,
	}, state.sequence)
	s.stream.install(state.channel, state.sequence)
	s.schedule.activate(state.keyID)
}

func (s *tlsRenegotiator) armKeyStateExpiryLocked(state *tlsRenegotiationState) {
	if state.expiryTimer != nil {
		state.expiryTimer.Stop()
	}
	delay := max(time.Until(state.expiresAt), 0)
	state.expiryTimer = time.AfterFunc(delay, func() {
		s.expireKeyState(state)
	})
}

func (s *tlsRenegotiator) expireKeyState(state *tlsRenegotiationState) {
	s.access.Lock()
	if s.states[state.keyID] != state {
		s.access.Unlock()
		return
	}
	if state.status != tlsRenegotiationLameDuck || time.Now().Before(state.expiresAt) {
		s.access.Unlock()
		return
	}
	s.removeRenegotiationLocked(state)
	s.access.Unlock()
	_ = state.channel.Close()
}

func (s *tlsRenegotiator) pruneRenegotiationsLocked(now time.Time) []*tlsControlChannel {
	var completed []*tlsRenegotiationState
	var channelsToClose []*tlsControlChannel
	for _, state := range s.states {
		retiring := state.status == tlsRenegotiationLameDuck
		if retiring && !now.Before(state.expiresAt) {
			s.removeRenegotiationLocked(state)
			channelsToClose = append(channelsToClose, state.channel)
			continue
		}
		if state.status == tlsRenegotiationActive || retiring {
			completed = append(completed, state)
		}
	}
	slices.SortStableFunc(completed, func(left *tlsRenegotiationState, right *tlsRenegotiationState) int {
		return cmp.Compare(left.sequence, right.sequence)
	})
	for len(completed) > tlsKeyScanSize {
		state := completed[0]
		completed = completed[1:]
		s.removeRenegotiationLocked(state)
		channelsToClose = append(channelsToClose, state.channel)
	}
	return channelsToClose
}

func (s *tlsRenegotiator) removeRenegotiationLocked(state *tlsRenegotiationState) {
	if s.states[state.keyID] != state {
		return
	}
	delete(s.states, state.keyID)
	s.keys.discard(state.keyID, state.sequence)
	if state.expiryTimer != nil {
		state.expiryTimer.Stop()
	}
}

func (s *tlsRenegotiator) stop() {
	s.access.Lock()
	s.closed = true
	s.access.Unlock()
}

func (s *tlsRenegotiator) shutdownChannels() {
	s.access.Lock()
	s.closed = true
	for _, state := range s.states {
		state.channel.shutdown()
	}
	s.access.Unlock()
}

func (s *tlsRenegotiator) close() {
	s.access.Lock()
	states := make([]*tlsRenegotiationState, 0, len(s.states))
	for _, state := range s.states {
		s.removeRenegotiationLocked(state)
		s.stream.abortHandover(state.sequence)
		states = append(states, state)
	}
	s.access.Unlock()
	for _, state := range states {
		state.finishOnce.Do(func() {
			close(state.done)
		})
		_ = state.channel.Close()
	}
}

// Upstream process_incoming_link_part2 honors soft reset only after keys
// are generated.
func (s *tlsRenegotiator) handleIncomingSoftReset(packet *proto.Packet) {
	if packet == nil {
		return
	}
	if s.keys.current().codec == nil {
		return
	}
	packetCopy := *packet
	go s.handleIncomingSoftResetPacket(&packetCopy)
}
