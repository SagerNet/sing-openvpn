package openvpn

import (
	"slices"
	"strconv"
	"strings"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

type clientTunnel struct {
	dispatcher               *clientTunnelConfigurationDispatcher
	signalStateChanged       func()
	loops                    sync.WaitGroup
	data                     clientSessionData
	access                   sync.RWMutex
	configuration            TunnelConfiguration
	pulledOptionsReceived    bool
	modernDNSConfigured      bool
	modernSearchDomains      []string
	pullFilterRejection      string
	compressionPushRejection string
}

func (c *Client) newTunnel(remote clientRemote) *clientTunnel {
	configuration := buildInitialTunnelConfiguration(c.options)
	configuration.ExplicitExitNotify = c.options.Transport.ExplicitExitNotify
	if c.options.Pull.Enabled && strings.HasPrefix(remote.remote.Protocol, "udp") && c.options.Timing.PingRestart == 0 && !c.options.Timing.PingRestartDisabled {
		configuration.PingRestart = prePullInitialPingRestart
	}
	previous := c.tunnel.Load().snapshot()
	configuration.AuthToken = previous.AuthToken
	configuration.AuthTokenUser = previous.AuthTokenUser
	tunnel := &clientTunnel{
		dispatcher:         &c.dispatcher,
		signalStateChanged: c.signalStateChanged,
		configuration:      configuration,
		data: clientSessionData{
			dataPlane:             &c.dataPlane,
			incomingPacketDropLog: droppedPacketLog{logger: c.options.Logger, ctx: c.options.Context},
			outgoingPacketDropLog: droppedPacketLog{logger: c.options.Logger, ctx: c.options.Context},
		},
	}
	tunnel.data.framing.Store(newDataChannelFraming(c.dataPlane.compression, c.options.DataChannel.Fragment, c.dataPlane.allowCompressionPolicy))
	c.tunnel.Store(tunnel)
	return tunnel
}

func (t *clientTunnel) startLoop(loop func()) {
	t.loops.Add(1)
	go func() {
		defer t.loops.Done()
		loop()
	}()
}

func (t *clientTunnel) snapshot() TunnelConfiguration {
	t.access.RLock()
	defer t.access.RUnlock()
	return t.configuration
}

func (c *Client) TunnelConfiguration() TunnelConfiguration {
	return cloneTunnelConfiguration(c.tunnel.Load().snapshot())
}

type clientTunnelEvent struct {
	tunnel *clientTunnel
	event  TunnelConfigurationEvent
}

type clientTunnelConfigurationDispatcher struct {
	ready   *sync.Cond
	events  []clientTunnelEvent
	stopped bool
}

func (t *clientTunnel) publish(reason TunnelConfigurationEventReason) {
	d := t.dispatcher
	if d.ready == nil {
		return
	}
	event := TunnelConfigurationEvent{
		Reason:        reason,
		Configuration: cloneTunnelConfiguration(t.snapshot()),
	}
	d.ready.L.Lock()
	if !d.stopped {
		d.events = append(d.events, clientTunnelEvent{tunnel: t, event: event})
		d.ready.Signal()
	}
	d.ready.L.Unlock()
}

func (d *clientTunnelConfigurationDispatcher) run(callback func(TunnelConfigurationEvent) error, fail func(*clientTunnel, error)) {
	for {
		d.ready.L.Lock()
		for len(d.events) == 0 && !d.stopped {
			d.ready.Wait()
		}
		if d.stopped {
			d.ready.L.Unlock()
			return
		}
		next := d.events[0]
		d.events[0] = clientTunnelEvent{}
		d.events = d.events[1:]
		d.ready.L.Unlock()
		err := callback(next.event)
		if err != nil {
			fail(next.tunnel, err)
		}
	}
}

func (d *clientTunnelConfigurationDispatcher) stop() {
	if d.ready == nil {
		return
	}
	d.ready.L.Lock()
	d.stopped = true
	d.events = nil
	d.ready.Signal()
	d.ready.L.Unlock()
}

func (c *Client) failSessionForTunnelConfiguration(tunnel *clientTunnel, err error) {
	failure := E.Cause(err, "apply tunnel configuration")
	if c.options.Logger != nil {
		c.options.Logger.WarnContext(c.options.Context, failure)
	}
	c.lifecycle.access.Lock()
	session := c.lifecycle.currentSession
	c.lifecycle.access.Unlock()
	if session != nil && c.tunnel.Load() == tunnel {
		session.Fail(failure)
	}
}

func (c *tlsClient) applyDecodedPushedOptions(options pushedOptions, initial bool) error {
	tunnel := c.tunnel
	tunnel.access.Lock()
	firstPush := !tunnel.pulledOptionsReceived
	tunnel.pulledOptionsReceived = true
	parseErrors := tunnel.mergePushedOptions(options, c.options.Pull.RouteNoPull)
	tunnel.pullFilterRejection = options.pullFilterRejection
	tunnel.compressionPushRejection = ""
	if firstPush {
		tunnel.compressionPushRejection = tunnel.data.applyCompression(options)
	}
	var rejection error
	if tunnel.pullFilterRejection != "" {
		rejection = ErrPullFilterRejected
	} else if tunnel.compressionPushRejection != "" {
		rejection = ErrCompressionPushRejected
	}
	tunnel.access.Unlock()
	c.warnPushedOptionParseErrors(parseErrors)
	if !initial {
		reason := TunnelConfigurationEventRenegotiation
		if options.kind == pushOptionsKindUpdate {
			reason = TunnelConfigurationEventPushUpdate
		} else if firstPush {
			reason = TunnelConfigurationEventInitial
		}
		tunnel.publish(reason)
	}
	if rejection == nil && options.PeerID != nil {
		c.setPeerID(options.PeerID)
	}
	return rejection
}

func (t *clientTunnel) mergePushedOptions(options pushedOptions, routeNoPull bool) []pushedOptionParseError {
	updatedConfiguration := cloneTunnelConfiguration(t.configuration)
	t.modernSearchDomains = appendUniqueStringValues(t.modernSearchDomains, options.modernSearchDomains)
	if options.PingRestartEnabled != options.PingExitSet {
		if options.PingRestartEnabled {
			updatedConfiguration.PingExit = 0
		} else {
			updatedConfiguration.PingRestart = 0
		}
	}
	if options.Topology != "" {
		updatedConfiguration.Topology = options.Topology
	}
	parseErrors := slices.Clone(options.parseErrors)
	pushedLocalIPv4 := options.localAddressByFamily(true)
	if len(pushedLocalIPv4) > 0 {
		localIPv4, vpnGateway := pushedLocalAddressPrefixes(pushedLocalIPv4)
		updatedConfiguration.LocalIPv4 = localIPv4
		updatedConfiguration.VPNGateway = vpnGateway
	}
	pushedLocalIPv6 := options.localAddressByFamily(false)
	if len(pushedLocalIPv6) > 0 {
		localIPv6, vpnGatewayIPv6 := pushedLocalAddressPrefixes(pushedLocalIPv6)
		updatedConfiguration.LocalIPv6 = localIPv6
		updatedConfiguration.VPNGatewayIPv6 = vpnGatewayIPv6
	}
	if options.TunMTU > 0 {
		minimumTunMTU := uint32(576)
		if len(updatedConfiguration.LocalIPv6) > 0 {
			minimumTunMTU = 1280
		}
		if options.TunMTU < minimumTunMTU {
			parseErrors = append(parseErrors, pushedOptionParseError{
				Name:  "tun-mtu",
				Value: strconv.FormatUint(uint64(options.TunMTU), 10),
				Err:   E.New("tun-mtu must be at least ", minimumTunMTU),
			})
		} else {
			updatedConfiguration.TunMTU = options.TunMTU
		}
	}
	if !routeNoPull {
		if options.modernDNS && !t.modernDNSConfigured {
			updatedConfiguration.DNS = nil
			updatedConfiguration.SearchDomains = slices.Clone(t.modernSearchDomains)
			updatedConfiguration.DNSRoutes = nil
			updatedConfiguration.DHCPOptions = filterOpenVPNNonDNSDHCPOptions(updatedConfiguration.DHCPOptions)
			t.modernDNSConfigured = true
		}
		if t.modernDNSConfigured {
			updatedConfiguration.DNS = appendUniqueAddresses(updatedConfiguration.DNS, pushedAddresses(options.modernDNSAddresses))
			updatedConfiguration.DNSServers = mergeTunnelDNSServers(updatedConfiguration.DNSServers, options.DNSServers)
			updatedConfiguration.SearchDomains = appendUniqueStringValues(updatedConfiguration.SearchDomains, options.modernSearchDomains)
			updatedConfiguration.DHCPOptions = appendUniqueStringValues(updatedConfiguration.DHCPOptions, filterOpenVPNNonDNSDHCPOptions(options.DHCPOptions))
		} else {
			updatedConfiguration.DNS = appendUniqueAddresses(updatedConfiguration.DNS, pushedAddresses(options.DNS))
			updatedConfiguration.DHCPOptions = appendUniqueStringValues(updatedConfiguration.DHCPOptions, options.DHCPOptions)
			updatedConfiguration.SearchDomains = appendUniqueStringValues(updatedConfiguration.SearchDomains, options.SearchDomains)
			updatedConfiguration.DNSRoutes = appendUniqueStringValues(updatedConfiguration.DNSRoutes, options.DNSRoutes)
		}
		if options.BlockIPv6 {
			updatedConfiguration.BlockIPv6 = true
		}
		if options.BlockOutsideDNS {
			updatedConfiguration.BlockOutsideDNS = true
		}
		if options.RouteMetricSet {
			updatedConfiguration.RouteMetric = options.RouteMetric
		}
	}
	if options.PingIntervalEnabled {
		updatedConfiguration.PingInterval = options.PingInterval
	}
	if options.PingRestartEnabled {
		updatedConfiguration.PingRestart = options.PingRestart
	}
	if options.AuthToken != "" {
		updatedConfiguration.AuthToken = options.AuthToken
	}
	if options.AuthTokenUser != "" {
		updatedConfiguration.AuthTokenUser = options.AuthTokenUser
	}
	if options.ExplicitExitNotifySet {
		updatedConfiguration.ExplicitExitNotify = options.ExplicitExitNotify
	}
	if options.PeerID != nil {
		peerIDValue := *options.PeerID
		updatedConfiguration.PeerID = &peerIDValue
	}
	if options.SelectedCipher != "" {
		updatedConfiguration.SelectedCipher = options.SelectedCipher
	}
	if options.SelectedAuth != "" {
		updatedConfiguration.SelectedAuth = options.SelectedAuth
	}
	if len(options.ProtocolFlags) > 0 {
		updatedConfiguration.ProtocolFlags = slices.Clone(options.ProtocolFlags)
	}
	if options.KeyDerivation != "" {
		updatedConfiguration.KeyDerivation = options.KeyDerivation
	}
	if options.InactiveTimeoutSet {
		updatedConfiguration.InactiveTimeout = options.InactiveTimeout
		updatedConfiguration.InactiveMinimumBytes = options.InactiveMinimumBytes
	}
	if options.SessionTimeoutSet {
		updatedConfiguration.SessionTimeout = options.SessionTimeout
	}
	if options.PingExitSet {
		updatedConfiguration.PingExit = options.PingExit
	}
	if options.PingTimerRemote {
		updatedConfiguration.PingTimerRemote = true
	}
	if options.RouteGateway.IsValid() || options.RouteGatewayVPN {
		effectiveRouteGateway := options.routeGateway(updatedConfiguration.VPNGateway, updatedConfiguration.Topology)
		if effectiveRouteGateway.IsValid() {
			updatedConfiguration.RouteGateway = effectiveRouteGateway
		} else {
			parseErrors = append(parseErrors, pushedOptionParseError{
				Name:  "route-gateway",
				Value: options.routeGatewayFilterValue(),
				Err:   errInvalidPushedRouteGateway,
			})
		}
	}
	if !routeNoPull {
		updatedConfiguration.IPv4Routes = appendUniqueTunnelRoutes(updatedConfiguration.IPv4Routes, pushedTunnelRoutes(options.routesByFamily(true), updatedConfiguration.RouteMetric))
		updatedConfiguration.IPv6Routes = appendUniqueTunnelRoutes(updatedConfiguration.IPv6Routes, pushedTunnelRoutes(options.routesByFamily(false), updatedConfiguration.RouteMetric))
		for _, excludedRoute := range options.excludedRoutes {
			if excludedRoute.Route.Prefix.Addr().Is4() {
				updatedConfiguration.ExcludedIPv4Routes = appendUniqueTunnelRoutes(updatedConfiguration.ExcludedIPv4Routes, []TunnelRoute{excludedRoute.Route})
			} else {
				updatedConfiguration.ExcludedIPv6Routes = appendUniqueTunnelRoutes(updatedConfiguration.ExcludedIPv6Routes, []TunnelRoute{excludedRoute.Route})
			}
		}
		if options.RedirectGateway {
			updatedConfiguration.RedirectGateway = options.RedirectGateway
			updatedConfiguration.RedirectGatewayFlags = slices.Clone(options.RedirectGatewayFlags)
		}
		if options.RedirectPrivate {
			updatedConfiguration.RedirectPrivate = true
		}
	}
	// OpenVPN 2.6 init_route and init_route_ipv6 resolve omitted gateways only
	// after route-gateway and pulled ifconfig endpoints are available.
	ipv4RouteGateway := updatedConfiguration.RouteGateway
	if !ipv4RouteGateway.Is4() {
		ipv4RouteGateway = updatedConfiguration.VPNGateway
	}
	fillTunnelRouteGateways(updatedConfiguration.IPv4Routes, ipv4RouteGateway)
	fillTunnelRouteGateways(updatedConfiguration.IPv6Routes, updatedConfiguration.VPNGatewayIPv6)
	t.configuration = updatedConfiguration
	return parseErrors
}

func mergeTunnelDNSServers(destination []TunnelDNSServer, servers []TunnelDNSServer) []TunnelDNSServer {
	merged := cloneTunnelDNSServers(destination)
	for _, server := range servers {
		server.Addresses = slices.Clone(server.Addresses)
		server.ResolveDomains = slices.Clone(server.ResolveDomains)
		serverIndex := slices.IndexFunc(merged, func(existing TunnelDNSServer) bool {
			return existing.Priority == server.Priority
		})
		if serverIndex < 0 {
			merged = append(merged, server)
			continue
		}
		merged[serverIndex] = server
	}
	slices.SortFunc(merged, func(left TunnelDNSServer, right TunnelDNSServer) int {
		return left.Priority - right.Priority
	})
	return merged
}

func (c *tlsClient) clearAuthToken() bool {
	stagedUsername := c.authentication.loadStagedCredentials().username
	c.tunnel.access.Lock()
	_, _, tokenDefined := resolveAuthTokenCredentials(c.options.Authentication, c.tunnel.configuration, stagedUsername)
	c.tunnel.configuration.AuthToken = ""
	c.tunnel.configuration.AuthTokenUser = ""
	c.tunnel.access.Unlock()
	return tokenDefined
}

func (c *tlsClient) warnPushedOptionParseErrors(parseErrors []pushedOptionParseError) {
	var ignoredOptions []string
	for _, parseErr := range parseErrors {
		if parseErr.Err == nil {
			continue
		}
		if c.options.Pull.RouteNoPull && routeNoPullBlocksOption(parseErr.Name) {
			continue
		}
		ignoredOptions = append(ignoredOptions, parseErr.Name+" "+strconv.Quote(parseErr.Value)+": "+parseErr.Err.Error())
	}
	if len(ignoredOptions) > 0 && c.options.Logger != nil {
		c.options.Logger.WarnContext(c.options.Context, "ignored pushed options: ", strings.Join(ignoredOptions, "; "))
	}
}

func routeNoPullBlocksOption(optionName string) bool {
	switch optionName {
	case "route", "route-ipv6", "route-metric", "redirect-gateway", "redirect-private", "dns", "dhcp-option", "block-ipv6", "block-outside-dns":
		return true
	default:
		return false
	}
}

func appendUniqueStringValues(destination []string, values []string) []string {
	if len(values) == 0 {
		return destination
	}
	mergedValues := slices.Clone(destination)
	seenValues := make(map[string]struct{}, len(mergedValues))
	for _, value := range mergedValues {
		seenValues[value] = struct{}{}
	}
	for _, value := range values {
		_, exists := seenValues[value]
		if exists {
			continue
		}
		seenValues[value] = struct{}{}
		mergedValues = append(mergedValues, value)
	}
	return mergedValues
}

func (c *Client) PullFilterRejection() string {
	tunnel := c.tunnel.Load()
	tunnel.access.RLock()
	defer tunnel.access.RUnlock()
	return tunnel.pullFilterRejection
}

func (c *Client) CompressionPushRejection() string {
	tunnel := c.tunnel.Load()
	tunnel.access.RLock()
	defer tunnel.access.RUnlock()
	return tunnel.compressionPushRejection
}
