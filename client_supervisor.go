package openvpn

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-openvpn/proto"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	clientReconnectInitialBackoff = time.Second
	clientReconnectMaximumBackoff = 60 * time.Second
)

var errClientSessionConfiguration = E.New("client session configuration error")

type clientSession interface {
	Initialize(ctx context.Context) error
	Start() error
	Done() <-chan error
	WriteDataPackets(packets [][]byte) error
	WriteDataPacketBuffers(packetBuffers []*buf.Buffer) error
	Fail(err error)
	Close() error
	Ready() bool
}

type clientSessionErrorClass int

const (
	clientSessionErrorRetryable clientSessionErrorClass = iota
	clientSessionErrorTerminal
)

func classifyClientSessionError(err error) clientSessionErrorClass {
	if err == nil {
		return clientSessionErrorRetryable
	}
	if errors.Is(err, errClientSessionConfiguration) {
		return clientSessionErrorRetryable
	}
	_, retryableAuthFailure := E.Cast[*AuthFailedTemporaryError](err)
	if retryableAuthFailure {
		return clientSessionErrorRetryable
	}
	_, tokenAuthFailure := E.Cast[*AuthTokenAuthenticationFailedError](err)
	if tokenAuthFailure {
		return clientSessionErrorRetryable
	}
	if terminalError, isTerminalError := E.Cast[interface{ Terminal() bool }](err); isTerminalError && terminalError.Terminal() {
		return clientSessionErrorTerminal
	}
	if E.IsMulti(
		err,
		ErrServerHalt,
		ErrPeerCertificateVerification,
		ErrPeerCertificateRevoked,
		ErrPeerCertificateExtUsage,
		ErrPeerCertificateKeyUsage,
		ErrPeerCertificateNSCertType,
		ErrCRLSignatureInvalid,
		ErrCRLExpired,
		ErrCRLUnavailable,
		ErrCRLIssuerKeyUsage,
		ErrMissingServer,
		ErrUnsupportedProtocol,
		ErrUnsupportedMode,
		ErrMissingStaticKey,
		ErrCompressionNotSupported,
		ErrOptionNotSupported,
		ErrMissingCAOrPeerFingerprint,
		ErrInvalidAllowCompression,
		ErrAllowCompressionConflict,
		ErrPullFilterRejected,
		ErrCompressionPushRejected,
		ErrCipherNegotiationFailed,
		ErrChallengeCanceled,
		ErrPingExitTimeout,
		ErrInactiveTimeout,
		ErrSessionTimeout,
	) {
		return clientSessionErrorTerminal
	}
	_, isUnknownAuthorityError := E.Cast[x509.UnknownAuthorityError](err)
	if isUnknownAuthorityError {
		return clientSessionErrorTerminal
	}
	_, isHostnameError := E.Cast[x509.HostnameError](err)
	if isHostnameError {
		return clientSessionErrorTerminal
	}
	_, isCertificateInvalidError := E.Cast[x509.CertificateInvalidError](err)
	if isCertificateInvalidError {
		return clientSessionErrorTerminal
	}
	return clientSessionErrorRetryable
}

func (c *Client) runSupervisor(ctx context.Context) {
	defer close(c.lifecycle.supervisorDone)
	defer c.closeSupervisorReadableState()
	backoff := clientReconnectInitialBackoff
	firstSession := true
	cursor := clientConnectionCursor{}
	for {
		if ctx.Err() != nil || c.isClosed() {
			return
		}
		if !c.waitResumed(ctx) {
			return
		}
		if c.mode == ModeTLS {
			var previous TunnelConfiguration
			if !firstSession {
				previous = c.tunnel.Load().snapshot()
			}
			err := c.authentication.acquireSessionCredentials(ctx, c.options.Authentication, previous)
			if err != nil {
				if ctx.Err() != nil || c.isClosed() {
					return
				}
				c.setTerminalError(err)
				return
			}
		}
		remote := c.remotes[cursor.remoteIndex]
		remote.addressIndex = cursor.addressIndex
		established, sessionErr := c.runSession(ctx, remote, !firstSession)
		if established {
			firstSession = false
			backoff = clientReconnectInitialBackoff
		}
		if ctx.Err() != nil || c.isClosed() {
			return
		}
		if errors.Is(sessionErr, ErrClientSuspended) || c.isSuspended() {
			backoff = clientReconnectInitialBackoff
			continue
		}
		if sessionErr == nil {
			return
		}
		retryNow, replacementErr := c.authentication.interceptAuthChallenge(ctx, c.options.Authentication, sessionErr)
		if retryNow {
			backoff = clientReconnectInitialBackoff
			continue
		}
		if replacementErr != nil {
			sessionErr = replacementErr
		}
		if classifyClientSessionError(sessionErr) == clientSessionErrorTerminal {
			c.setTerminalError(sessionErr)
			return
		}
		cursor = c.nextConnectionCursor(cursor, sessionErr, established)
		backoff = applyClientSessionErrorBackoff(sessionErr, backoff)
		if c.options.Logger != nil {
			status := " failed; retrying in "
			if established {
				status = " ended; retrying in "
			}
			if errors.Is(sessionErr, errClientSessionConfiguration) {
				c.options.Logger.ErrorContext(ctx, "session with ", remote.address, " over ", remote.remote.Protocol, status, backoff, ": ", sessionErr)
			} else {
				c.options.Logger.DebugContext(ctx, "session with ", remote.address, " over ", remote.remote.Protocol, status, backoff, ": ", sessionErr)
			}
		}
		if !waitClientReconnectBackoff(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, clientReconnectMaximumBackoff)
	}
}

func (c *Client) closeSupervisorReadableState() {
	c.lifecycle.access.Lock()
	if !c.lifecycle.closed && c.lifecycle.terminalError == nil {
		c.lifecycle.closed = true
		c.lifecycle.currentSession = nil
		c.stopDataReadsLocked()
	}
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
}

func waitClientReconnectBackoff(ctx context.Context, backoff time.Duration) bool {
	timer := time.NewTimer(backoff)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func applyClientSessionErrorBackoff(err error, backoff time.Duration) time.Duration {
	temporaryError, retryableAuthFailure := E.Cast[*AuthFailedTemporaryError](err)
	if !retryableAuthFailure || temporaryError.BackoffSeconds == 0 {
		return backoff
	}
	serverBackoff := time.Duration(temporaryError.BackoffSeconds) * time.Second
	return max(backoff, serverBackoff)
}

func (c *Client) runSession(ctx context.Context, remote clientRemote, reconnecting bool) (bool, error) {
	tunnel := c.newTunnel(remote)
	var session clientSession
	var err error
	if c.mode == ModeStaticKey {
		session, err = newStaticKeyClientSession(c.options, remote, tunnel)
	} else {
		session, err = newTLSClient(c.options, &c.authentication, reconnecting, remote, tunnel)
	}
	if err != nil {
		return false, err
	}
	defer func() {
		_ = session.Close()
		tunnel.loops.Wait()
		c.dataPlane.incomingDataPackets.Drain((*buf.Buffer).Release)
		c.clearCurrentSession(session)
	}()
	err = session.Initialize(ctx)
	if err != nil {
		return false, err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = session.Close()
	})
	defer stop()
	if !c.setCurrentSession(ctx, session) {
		return false, ErrClientClosed
	}
	err = session.Start()
	if err != nil {
		return false, err
	}
	if c.options.Logger != nil {
		if reconnecting {
			c.options.Logger.InfoContext(ctx, "tunnel re-established to ", remote.address, " over ", remote.remote.Protocol)
		} else {
			c.options.Logger.InfoContext(ctx, "tunnel established to ", remote.address, " over ", remote.remote.Protocol)
		}
	}
	c.authentication.clearPreviousAuthFailure()
	if c.isSuspended() {
		session.Fail(ErrClientSuspended)
	}
	return true, <-session.Done()
}

func (c *Client) checkSessionMaterial() error {
	if c.mode == ModeStaticKey {
		_, err := loadStaticKeyMaterialFromSource(c.options.StaticKey)
		if err != nil {
			return E.Cause(err, "load static key")
		}
		return nil
	}
	_, _, err := newTLSClientProtection(c.options)
	if err != nil {
		return E.Cause(err, "load control channel key")
	}
	_, err = buildTLSClientConfiguration(c.options)
	if err != nil {
		return E.Cause(err, "load TLS configuration")
	}
	return nil
}

func (c *Client) setCurrentSession(ctx context.Context, session clientSession) bool {
	c.lifecycle.access.Lock()
	if c.lifecycle.closed || ctx.Err() != nil {
		c.lifecycle.access.Unlock()
		return false
	}
	c.lifecycle.currentSession = session
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
	return true
}

func (c *Client) clearCurrentSession(session clientSession) {
	c.lifecycle.access.Lock()
	if c.lifecycle.currentSession == session {
		c.lifecycle.currentSession = nil
	}
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
}

func (c *Client) signalStateChanged() {
	c.lifecycle.access.Lock()
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
}

func (c *Client) signalStateChangedLocked() {
	close(c.lifecycle.stateChanged)
	c.lifecycle.stateChanged = make(chan struct{})
}

func (c *Client) isSuspended() bool {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	return c.lifecycle.resumed != nil
}

func (c *Client) waitResumed(ctx context.Context) bool {
	c.lifecycle.access.Lock()
	resumed := c.lifecycle.resumed
	c.lifecycle.access.Unlock()
	if resumed == nil {
		return true
	}
	select {
	case <-ctx.Done():
		return false
	case <-resumed:
		return true
	}
}

func (c *Client) setTerminalError(err error) {
	c.lifecycle.access.Lock()
	c.lifecycle.terminalError = err
	c.stopDataReadsLocked()
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
}

func (c *Client) readySession() clientSession {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	if c.lifecycle.closed || c.lifecycle.terminalError != nil || c.lifecycle.currentSession == nil || !c.lifecycle.currentSession.Ready() {
		return nil
	}
	return c.lifecycle.currentSession
}

func (c *Client) currentDataReadError() error {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	if c.lifecycle.terminalError != nil {
		return c.lifecycle.terminalError
	}
	if c.lifecycle.closed {
		return ErrClientClosed
	}
	return nil
}

func (c *Client) isClosed() bool {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	return c.lifecycle.closed
}

func (c *Client) stopDataReadsLocked() {
	if c.lifecycle.dataReadStopped {
		return
	}
	close(c.lifecycle.dataReadDone)
	c.lifecycle.dataReadStopped = true
}

type clientRemote struct {
	remote           Remote
	address          string
	transportNetwork string
	addressIndex     int
}

func (r clientRemote) dial(ctx context.Context, transport ClientTransportOptions) (proto.PacketConnection, error) {
	var connection net.Conn
	var err error
	if transport.DialContextWithAddressIndex != nil {
		connection, err = transport.DialContextWithAddressIndex(ctx, r.transportNetwork, r.address, r.addressIndex)
	} else if transport.DialContext != nil {
		connection, err = transport.DialContext(ctx, r.transportNetwork, r.address)
	} else {
		connection, err = (&net.Dialer{}).DialContext(ctx, r.transportNetwork, r.address)
	}
	if err != nil {
		return nil, err
	}
	packetConnection, err := proto.NewPacketConnection(connection, r.remote.Protocol)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}
	return packetConnection, nil
}

func resolveClientRemotes(options *ClientOptions) ([]clientRemote, error) {
	if len(options.Transport.Remotes) == 0 {
		return nil, ErrMissingServer
	}
	globalProtocol, _, err := resolveTransportProtocol(options.Transport.Protocol)
	if err != nil {
		return nil, err
	}
	remotes := make([]clientRemote, 0, len(options.Transport.Remotes))
	for remoteIndex, remote := range options.Transport.Remotes {
		if remote.Host == "" || strings.ContainsAny(remote.Host, " \t\r\n") ||
			strings.HasPrefix(remote.Host, "[") || strings.HasSuffix(remote.Host, "]") {
			return nil, E.Extend(ErrOptionNotSupported, "invalid remote host at index ", remoteIndex)
		}
		if remote.Port == 0 {
			return nil, E.Extend(ErrOptionNotSupported, "empty remote port at index ", remoteIndex)
		}
		protocol := remote.Protocol
		if protocol == "" {
			protocol = globalProtocol
		}
		remoteProtocol, transportNetwork, protocolErr := resolveTransportProtocol(protocol)
		if protocolErr != nil {
			return nil, protocolErr
		}
		remote.Protocol = remoteProtocol
		remotes = append(remotes, clientRemote{
			remote: remote, address: net.JoinHostPort(remote.Host, strconv.Itoa(int(remote.Port))), transportNetwork: transportNetwork,
		})
	}
	if options.Transport.RemoteRandom {
		err = secureShuffleClientRemotes(remotes)
		if err != nil {
			return nil, err
		}
	}
	return remotes, nil
}

func secureShuffleClientRemotes(remotes []clientRemote) error {
	for index := len(remotes) - 1; index > 0; index-- {
		randomIndex, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(index+1)))
		if err != nil {
			return err
		}
		swapIndex := int(randomIndex.Int64())
		remotes[index], remotes[swapIndex] = remotes[swapIndex], remotes[index]
	}
	return nil
}
