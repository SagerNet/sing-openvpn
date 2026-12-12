package openvpn

import (
	"context"
	"crypto/tls"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// Upstream should_trigger_renegotiation/key_state_soft_reset (ssl.c).
func (s *tlsServerSession) runRenegotiationLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.rekey.schedule.checkDeadline(time.Now())
	}
}

// Upstream tls_process reads the client key-method message before the
// server reply during soft-reset renegotiation.
func (s *tlsServerSession) runRenegotiation(channel *tlsControlChannel, mustNegotiate time.Time) (dataCodec, error) {
	tlsConnection := tls.Server(channel, s.server.tlsConfiguration)
	deadlineErr := tlsConnection.SetDeadline(mustNegotiate)
	if deadlineErr != nil {
		return nil, deadlineErr
	}
	handshakeErr := tlsConnection.Handshake()
	if handshakeErr != nil {
		return nil, handshakeErr
	}
	channel.setTLSConnection(tlsConnection)
	certificateIdentityErr := s.verifyLockedCertificateIdentity(tlsConnection)
	if certificateIdentityErr != nil {
		return nil, certificateIdentityErr
	}
	clientKeyMethodRecord, err := readTLSControlRecord(tlsConnection, mustNegotiate)
	if err != nil {
		if E.IsTimeout(err) {
			return nil, ErrHandshakeTimeout
		}
		return nil, err
	}
	clientMessage, err := parseTLSKeyMethod2Payload(clientKeyMethodRecord, false)
	if err != nil {
		return nil, err
	}
	verifyUserPassErr := s.verifyUserPass(s.sessionContext, clientMessage)
	if verifyUserPassErr != nil {
		_, writeErr := tlsConnection.Write(tlsControlStringPayload(buildAuthFailedPayload("invalid credentials")))
		if writeErr != nil {
			return nil, writeErr
		}
		channel.waitForReliableDelivery(serverScheduledExitInterval)
		return nil, verifyUserPassErr
	}
	serverKeySource, err := generateTLSKeyMethodKeySource(false)
	if err != nil {
		return nil, err
	}
	serverKeyMethodPayload, err := buildTLSKeyMethod2Payload(true, tlsKeyMethodMessage{
		OptionsString: s.localOptionsString,
		PeerInfo:      buildTLSServerPeerInfo(s.server.parent.options),
		KeySource:     serverKeySource,
	})
	if err != nil {
		return nil, err
	}
	newCodec, err := s.deriveDataCodec(tlsConnection, clientMessage, serverKeySource)
	if err != nil {
		return nil, err
	}
	s.rekey.stageReceiveKey(channel, newCodec)
	_, writeErr := tlsConnection.Write(serverKeyMethodPayload)
	if writeErr != nil {
		return newCodec, writeErr
	}
	if !channel.waitForReliableDelivery(time.Until(mustNegotiate)) {
		return newCodec, ErrHandshakeTimeout
	}
	_ = tlsConnection.SetDeadline(time.Time{})
	return newCodec, nil
}
