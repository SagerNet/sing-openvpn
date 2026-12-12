package openvpn

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-openvpn/proto"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type tlsClient struct {
	*tlsPeerSession
	options        ClientOptions
	authentication *clientAuthenticationSession
	tunnel         *clientTunnel
	remote         clientRemote

	keepalive *tlsClientKeepalive

	wrappedClientKey   []byte
	useActiveAuthToken bool

	// Upstream key_state_soft_reset keeps session->opt->key_type across renegotiations.
	remoteSelectedCipher   string
	remoteSelectedAuth     string
	resendWrappedClientKey bool

	tlsConfiguration *tls.Config

	sessionContext context.Context
	cancelSession  context.CancelFunc
	done           chan error
	doneOnce       sync.Once

	access             sync.Mutex
	ready              bool
	challengeCancelErr error
}

func newTLSClient(
	options ClientOptions,
	authentication *clientAuthenticationSession,
	useActiveAuthToken bool,
	remote clientRemote,
	tunnel *clientTunnel,
) (*tlsClient, error) {
	sessionManager, err := proto.NewSessionManager()
	if err != nil {
		return nil, err
	}
	protection, wrappedClientKey, err := newTLSClientProtection(options)
	if err != nil {
		if !E.IsMulti(err, errClientSessionConfiguration) {
			err = E.Errors(errClientSessionConfiguration, err)
		}
		return nil, err
	}
	client := &tlsClient{
		tlsPeerSession:     newTLSPeerSession(remote.remote.Protocol, options.Timing.HandWindow, options.Timing.RenegotiationInterval, false),
		wrappedClientKey:   wrappedClientKey,
		options:            options,
		authentication:     authentication,
		tunnel:             tunnel,
		remote:             remote,
		useActiveAuthToken: useActiveAuthToken,
		done:               make(chan error, 1),
	}
	client.sessionManager = sessionManager
	client.protection = protection
	client.rekey.negotiate = client.runRenegotiation
	// Upstream tls_multi_process gives up a tls_session once its key_state
	// fails, and tls_pre_decrypt drops later control packets on that session
	// id as stale; an upstream client negotiates a new tls_session instead.
	client.rekey.onFailure = func(err error) {
		client.finish(E.Cause(err, "renegotiate"))
	}
	client.hooks = tlsPeerHooks{
		outgoingDataPayloads: func(payloads [][]byte, codec dataCodec, packetHeaderSize int) [][][]byte {
			return client.tunnel.data.outgoingDataPayloadBatches(payloads, codec, packetHeaderSize, client.mssFixOuterTransportOverhead())
		},
		outgoingDataBuffers: func(payloads []*buf.Buffer, codec dataCodec, packetHeaderSize int) [][]*buf.Buffer {
			return client.tunnel.data.outgoingDataBufferBatches(payloads, codec, packetHeaderSize, client.mssFixOuterTransportOverhead())
		},
		decodeIncomingFraming: client.tunnel.data.decodeIncomingDataFramingBuffer,
		deliverIncomingBuffers: func(payloads []*buf.Buffer, codec dataCodec, packetHeaderSize int) {
			client.tunnel.data.handleIncomingDataBuffers(payloads, codec, packetHeaderSize, client.mssFixOuterTransportOverhead())
		},
		incomingPacketHeadroom:   options.IncomingPacketHeadroom,
		sessionTerminated:        client.finish,
		logDroppedIncomingPacket: client.tunnel.data.incomingPacketDropLog.Log,
	}
	return client, nil
}

func (c *tlsClient) mssFixOuterTransportOverhead() int {
	var remoteAddress net.Addr
	if c.packetConnection != nil {
		remoteAddress = c.packetConnection.RemoteAddr()
	}
	return openVPNOuterTransportOverhead(c.remote.remote.Protocol, remoteAddress)
}

func newTLSClientProtection(options ClientOptions) (tlsControlProtection, []byte, error) {
	switch {
	case options.TLS.CryptV2.IsSet():
		keyMaterial, wrappedClientKey, err := loadTLSCryptV2ClientKey(options.TLS.CryptV2)
		if err != nil {
			return tlsControlProtection{}, nil, err
		}
		cryptCodec, err := newControlCryptCodecFromMaterial(keyMaterial, tlsCryptKeyDirectionInverse)
		if err != nil {
			return tlsControlProtection{}, nil, err
		}
		cryptCodec.sendState.seedNextID(tlsCryptV2EarlyNegotiationStart)
		return tlsControlProtection{crypt: cryptCodec}, wrappedClientKey, nil
	case options.TLS.Crypt.IsSet():
		cryptCodec, err := newControlCryptCodec(options.TLS.Crypt, tlsCryptKeyDirectionInverse)
		if err != nil {
			return tlsControlProtection{}, nil, err
		}
		return tlsControlProtection{crypt: cryptCodec}, nil, nil
	case options.TLS.Auth.IsSet():
		authName := options.DataChannel.Auth
		if authName == "" || authName == "NONE" {
			authName = "SHA1"
		}
		authCodec, err := newControlAuthCodecWithAuth(
			options.TLS.Auth,
			options.KeyDirection,
			authName,
		)
		if err != nil {
			return tlsControlProtection{}, nil, err
		}
		return tlsControlProtection{auth: authCodec}, nil, nil
	default:
		return tlsControlProtection{}, nil, nil
	}
}

func (c *tlsClient) Initialize(ctx context.Context) error {
	if c.packetConnection != nil {
		return nil
	}
	sessionContext, cancelSession := context.WithCancel(ctx)
	c.access.Lock()
	c.sessionContext = sessionContext
	c.cancelSession = cancelSession
	c.access.Unlock()
	tlsConfiguration, err := buildTLSClientConfiguration(c.options)
	if err != nil {
		cancelSession()
		if !E.IsMulti(err, errClientSessionConfiguration) {
			err = E.Errors(errClientSessionConfiguration, err)
		}
		return err
	}
	c.tlsConfiguration = tlsConfiguration
	packetConnection, err := c.remote.dial(sessionContext, c.options.Transport)
	if err != nil {
		cancelSession()
		return err
	}
	if !c.installPacketConnection(packetConnection) {
		_ = packetConnection.Close()
		cancelSession()
		return net.ErrClosed
	}
	sessionErr := sessionContext.Err()
	if sessionErr != nil {
		_ = packetConnection.Close()
		cancelSession()
		return sessionErr
	}
	return nil
}

func (c *tlsClient) Start() error {
	if c.packetConnection == nil || c.sessionContext == nil {
		return ErrDataChannelNotReady
	}
	// Upstream tls_process (ssl.c) bounds the whole S_INITIAL..S_ACTIVE
	// exchange with the key_state's must_negotiate stamp, so the HARD_RESET
	// round trip, the TLS negotiation and the key-method exchange share one
	// hand-window deadline.
	handshakeDeadline := time.Now().Add(c.options.Timing.HandWindow)
	serverResetPacket, err := c.handshakeReset(handshakeDeadline)
	if err != nil {
		_ = c.Close()
		return err
	}

	// Upstream process_incoming_link_part1 (forward.c) resets ping_rec_interval
	// whenever tls_pre_decrypt accepts a control channel packet, and
	// process_outgoing_link resets ping_send_interval for every packet written
	// to the link, so the whole session shares one liveness clock which control
	// traffic keeps alive while the data channel is idle.
	keepalive := &tlsClientKeepalive{
		session: c,
	}
	keepalive.markActivity(true, true)
	c.keepalive = keepalive

	controlChannel := newTLSControlChannel(
		c.packetConnection,
		c.sessionManager,
		c.protection,
		&c.rekey,
		&tlsControlActivity{},
	)
	if c.resendWrappedClientKey {
		controlChannel.wrappedClientKey = append([]byte{}, c.wrappedClientKey...)
	}
	readActivity := func() { keepalive.markActivity(true, false) }
	writeActivity := func() { keepalive.markActivity(false, true) }
	controlChannel.activity.setObservers(readActivity, writeActivity)
	controlChannel.seedIncomingPacket(serverResetPacket)
	tlsConnection := tls.Client(controlChannel, c.tlsConfiguration)
	if !c.installInitialControlChannel(controlChannel, tlsConnection) {
		_ = c.Close()
		return net.ErrClosed
	}
	if !time.Now().Before(handshakeDeadline) {
		_ = c.Close()
		return E.Extend(ErrHandshakeTimeout, "tls control handshake budget exhausted")
	}
	deadlineErr := tlsConnection.SetDeadline(handshakeDeadline)
	if deadlineErr != nil {
		_ = c.Close()
		return deadlineErr
	}
	handshakeErr := tlsConnection.Handshake()
	if handshakeErr != nil {
		_ = c.Close()
		if E.IsTimeout(handshakeErr) {
			return E.Extend(ErrHandshakeTimeout, handshakeErr.Error())
		}
		return handshakeErr
	}
	_ = tlsConnection.SetDeadline(time.Time{})

	selectedAuth := c.options.DataChannel.Auth
	if selectedAuth == "" {
		selectedAuth = "SHA1"
	}
	c.localOptionsString = buildTLSOptionsStringWithMTU(
		c.remote.remote.Protocol, true, c.options.TLS.Auth.IsSet(),
		c.tunnel.data.dataPlane.compression, tlsPreferredCipher(c.options), selectedAuth, c.options.DataChannel.MTU,
	)
	exchange, err := c.exchangeKeyMethod(tlsConnection, handshakeDeadline, false)
	if err != nil {
		_ = c.Close()
		return err
	}

	var selectedCipher string
	if c.options.Pull.Enabled {
		selectedCipher, selectedAuth, err = c.pullConfigurationAndCipher(extractRemoteCipherName(exchange.server.OptionsString))
	} else {
		selectedCipher, selectedAuth, err = c.configureP2PDataChannel(tlsConnection, exchange.server.PeerInfo)
	}
	if err != nil {
		_ = c.Close()
		return err
	}
	c.authentication.clearChallengeOwnedBy(c)
	selectedCipher, err = tlsValidateServerPushedCipher(c.options, selectedCipher)
	if err != nil {
		_ = c.Close()
		return err
	}
	c.remoteSelectedCipher = selectedCipher
	c.remoteSelectedAuth = selectedAuth
	initialCodec, err := c.deriveDataCodec(tlsConnection, exchange)
	if err != nil {
		_ = c.Close()
		return err
	}
	c.observeData(readActivity, writeActivity, keepalive.registerInactivityBytes)
	keepalive.noteSessionStart()
	// Upstream do_up (init.c) re-runs do_init_timers once the pulled options are
	// applied, so the tunnel start restamps the liveness clock.
	keepalive.markActivity(true, true)
	keepalive.resetInactivityTimer()
	c.installInitialDataCodec(initialCodec, selectedCipher, c.options.Timing.RenegotiationBytes, c.options.Timing.RenegotiationPackets)
	c.setReady(true)
	c.tunnel.publish(TunnelConfigurationEventInitial)
	c.tunnel.startLoop(c.controlMessageLoop)
	c.tunnel.startLoop(keepalive.runLoop)
	return nil
}

func (c *tlsClient) Done() <-chan error {
	return c.done
}

func (c *tlsClient) Ready() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.ready
}

func (c *tlsClient) Fail(err error) {
	c.finish(err)
	_ = c.Close()
}

func (c *tlsClient) Close() error {
	c.finish(nil)
	return c.tlsPeerSession.close(c.sendExplicitExitNotifyIfRequested)
}

func (c *tlsClient) setReady(ready bool) {
	c.access.Lock()
	c.ready = ready
	c.access.Unlock()
	c.tunnel.signalStateChanged()
}

func (c *tlsClient) finish(err error) {
	c.setReady(false)
	c.authentication.clearChallengeOwnedBy(c)
	c.doneOnce.Do(func() {
		c.done <- err
		close(c.done)
	})
	c.cancelSessionContext()
}

func (c *tlsClient) canceledChallengeError() error {
	c.access.Lock()
	defer c.access.Unlock()
	return c.challengeCancelErr
}

func (c *tlsClient) cancelSessionContext() {
	c.access.Lock()
	cancelSession := c.cancelSession
	c.access.Unlock()
	if cancelSession != nil {
		cancelSession()
	}
}

func (c *tlsClient) handshakeReset(handshakeDeadline time.Time) (*proto.Packet, error) {
	resetOpcode := proto.OpcodeControlHardResetClientV2
	if len(c.wrappedClientKey) > 0 {
		resetOpcode = proto.OpcodeControlHardResetClientV3
	}
	resetPacket := &proto.Packet{
		Opcode:         resetOpcode,
		KeyID:          c.sessionManager.CurrentKeyID(),
		LocalSessionID: c.sessionManager.LocalSessionID(),
	}
	writeErr := c.writeHandshakePacket(resetPacket, c.wrappedClientKey)
	if writeErr != nil {
		return nil, writeErr
	}
	currentRetryTimeout := c.options.Timing.TLSTimeout
	nextRetryTime := time.Now().Add(currentRetryTimeout)
	for time.Now().Before(handshakeDeadline) {
		readDeadline := nextRetryTime
		if readDeadline.After(handshakeDeadline) {
			readDeadline = handshakeDeadline
		}
		_ = c.packetConnection.SetReadDeadline(readDeadline)
		rawPacket, readErr := c.packetConnection.ReadPacket()
		if readErr != nil {
			if !E.IsTimeout(readErr) {
				return nil, readErr
			}
			if !time.Now().Before(handshakeDeadline) {
				break
			}
			retransmitErr := c.writeHandshakePacket(resetPacket, c.wrappedClientKey)
			if retransmitErr != nil {
				return nil, retransmitErr
			}
			// Upstream reliable_schedule_packet uses doubling-with-cap.
			currentRetryTimeout = min(currentRetryTimeout*2, tlsHandshakeRetryMaximum)
			nextRetryTime = time.Now().Add(currentRetryTimeout)
			continue
		}
		packet, parseErr := c.parseIncomingHandshakePacket(rawPacket)
		if parseErr != nil {
			continue
		}
		if packet.Opcode != proto.OpcodeControlHardResetServerV2 && packet.Opcode != proto.OpcodeControlHardResetServerV1 {
			continue
		}
		if !c.sessionManager.ValidateIncomingRemoteSessionID(packet) {
			continue
		}
		c.sessionManager.SetRemoteSessionID(packet.LocalSessionID)
		earlyNegotiationErr := c.handleServerResetEarlyNegotiation(packet)
		if earlyNegotiationErr != nil {
			return nil, earlyNegotiationErr
		}
		return packet, nil
	}
	return nil, E.Extend(ErrHandshakeTimeout, "tls control handshake timeout")
}

func (c *tlsClient) handleServerResetEarlyNegotiation(packet *proto.Packet) error {
	if len(c.wrappedClientKey) == 0 || len(packet.Payload) == 0 {
		return nil
	}
	resendWrappedClientKey, err := tlsCryptV2ServerRequestsWrappedClientKeyResend(packet.Payload)
	if err != nil {
		return err
	}
	c.resendWrappedClientKey = resendWrappedClientKey
	return nil
}

func (c *tlsClient) parseIncomingHandshakePacket(rawPacket []byte) (*proto.Packet, error) {
	if len(rawPacket) == 0 {
		return nil, E.New("invalid empty tls control packet")
	}
	opcode := proto.Opcode(rawPacket[0] >> 3)
	packetBytes := rawPacket
	if isControlOrAcknowledgmentOpcode(opcode) {
		decodedPacket, err := c.protection.decodeIncomingControlPacket(rawPacket)
		if err != nil {
			return nil, err
		}
		packetBytes = decodedPacket
	}
	return proto.ParsePacket(packetBytes)
}

type tlsClientKeyExchange struct {
	clientKeySource tlsKeyMethodKeySource
	server          tlsKeyMethodMessage
}

// Upstream tls_process (ssl.c) keeps the client key-method order during soft reset.
func (c *tlsClient) exchangeKeyMethod(connection *tls.Conn, mustNegotiate time.Time, renegotiating bool) (*tlsClientKeyExchange, error) {
	clientKeySource, err := generateTLSKeyMethodKeySource(true)
	if err != nil {
		return nil, err
	}
	username, password := c.sessionCredentials(renegotiating || c.useActiveAuthToken)
	payload, err := buildTLSKeyMethod2Payload(false, tlsKeyMethodMessage{
		OptionsString: c.localOptionsString,
		Username:      username,
		Password:      password,
		PeerInfo:      buildTLSPeerInfo(c.options, c.options.Pull.Enabled),
		KeySource:     clientKeySource,
	})
	if err != nil {
		return nil, err
	}
	_, err = connection.Write(payload)
	if err != nil {
		return nil, err
	}
	record, err := readTLSControlRecord(connection, mustNegotiate)
	if err != nil {
		if E.IsTimeout(err) {
			if renegotiating {
				return nil, E.Extend(ErrHandshakeTimeout, "renegotiated key method exchange")
			}
			return nil, E.Extend(ErrHandshakeTimeout, "key method exchange")
		}
		return nil, err
	}
	if isAuthFailedPayload(record) {
		return nil, c.authFailedError(record)
	}
	serverMessage, err := parseTLSKeyMethod2Payload(record, true)
	if err != nil {
		return nil, err
	}
	return &tlsClientKeyExchange{clientKeySource: clientKeySource, server: serverMessage}, nil
}

func (c *tlsClient) configureP2PDataChannel(connection *tls.Conn, peerInfo string) (string, string, error) {
	selectedCipher, err := selectP2PCipher(c.options, peerInfo)
	if err != nil {
		return "", "", err
	}
	selectedAuth := c.options.DataChannel.Auth
	if selectedAuth == "" {
		selectedAuth = "SHA1"
	}
	if !peerSupportsIVProtoFlag(peerInfo, tlsIVProtoNCPP2P) || !peerSupportsIVProtoFlag(peerInfo, tlsIVProtoDataV2) {
		return selectedCipher, selectedAuth, nil
	}
	peerID := uint32(0x76706e)
	if peerSupportsIVProtoFlag(peerInfo, tlsIVProtoTLSKeyExport) {
		connectionState := connection.ConnectionState()
		peerIDMaterial, exportErr := connectionState.ExportKeyingMaterial("EXPORTER-OpenVPN-p2p-peerid", nil, 3)
		if exportErr != nil {
			return "", "", E.Cause(exportErr, "derive p2p peer id")
		}
		peerID = uint32(peerIDMaterial[0])<<16 | uint32(peerIDMaterial[1])<<8 | uint32(peerIDMaterial[2])
	}
	c.setPeerID(&peerID)
	return selectedCipher, selectedAuth, nil
}

func (c *tlsClient) deriveDataCodec(connection *tls.Conn, exchange *tlsClientKeyExchange) (dataCodec, error) {
	useKeyMaterialExport := tunnelUsesKeyMaterialExport(c.tunnel.snapshot()) ||
		(!c.options.Pull.Enabled &&
			peerSupportsIVProtoFlag(exchange.server.PeerInfo, tlsIVProtoNCPP2P) &&
			peerSupportsIVProtoFlag(exchange.server.PeerInfo, tlsIVProtoTLSKeyExport))
	keyMaterial, err := deriveTLSKeyMaterial(connection, useKeyMaterialExport, exchange.clientKeySource, exchange.server.KeySource, c.sessionManager, false)
	if err != nil {
		return nil, err
	}
	return newTLSDataCodec(keyMaterial, false, c.remoteSelectedCipher, c.remoteSelectedAuth, c.options.DataChannel.ReplayWindow, c.options.DataChannel.ReplayWindowTime)
}

func (c *tlsClient) runRenegotiation(channel *tlsControlChannel, mustNegotiate time.Time) (dataCodec, error) {
	tlsConnection := tls.Client(channel, c.tlsConfiguration)
	deadlineErr := tlsConnection.SetDeadline(mustNegotiate)
	if deadlineErr != nil {
		return nil, deadlineErr
	}
	handshakeErr := tlsConnection.Handshake()
	if handshakeErr != nil {
		return nil, handshakeErr
	}
	channel.setTLSConnection(tlsConnection)
	exchange, err := c.exchangeKeyMethod(tlsConnection, mustNegotiate, true)
	if err != nil {
		return nil, err
	}
	newCodec, err := c.deriveDataCodec(tlsConnection, exchange)
	if err != nil {
		return nil, err
	}
	_ = tlsConnection.SetDeadline(time.Time{})
	return newCodec, nil
}
