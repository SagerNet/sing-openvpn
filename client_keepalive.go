package openvpn

import (
	"sync"
	"time"
)

type tlsClientKeepalive struct {
	session *tlsClient

	access sync.Mutex

	lastInboundTime            time.Time
	lastOutboundTime           time.Time
	inactivityBytesAccumulator uint64
	lastInactivityResetTime    time.Time

	sessionStartTime time.Time
}

func (k *tlsClientKeepalive) noteSessionStart() {
	k.access.Lock()
	defer k.access.Unlock()
	k.sessionStartTime = time.Now()
}

func (k *tlsClientKeepalive) markActivity(inbound bool, outbound bool) {
	k.access.Lock()
	defer k.access.Unlock()
	now := time.Now()
	if inbound {
		k.lastInboundTime = now
	}
	if outbound {
		k.lastOutboundTime = now
	}
}

func (k *tlsClientKeepalive) snapshotActivity() (time.Time, time.Time) {
	k.access.Lock()
	defer k.access.Unlock()
	return k.lastInboundTime, k.lastOutboundTime
}

// Upstream event_timeout_init/init_instance (forward.c/init.c) seeds
// the inactivity timer before the first data packet.
func (k *tlsClientKeepalive) resetInactivityTimer() {
	k.access.Lock()
	defer k.access.Unlock()
	k.inactivityBytesAccumulator = 0
	k.lastInactivityResetTime = time.Now()
}

// Upstream register_activity (forward.h) excludes ping packets from the
// inactive byte accumulator.
func (k *tlsClientKeepalive) registerInactivityBytes(byteCount int) {
	if byteCount <= 0 {
		return
	}
	tunnelConfiguration := k.session.tunnel.snapshot()
	threshold := tunnelConfiguration.InactiveMinimumBytes
	k.access.Lock()
	defer k.access.Unlock()
	newAccumulator, shouldReset := shouldResetInactivityTimer(k.inactivityBytesAccumulator, uint64(byteCount), threshold)
	k.inactivityBytesAccumulator = newAccumulator
	if shouldReset {
		k.lastInactivityResetTime = time.Now()
	}
}

// Upstream register_activity (forward.h) treats a zero byte threshold as
// reset-on-any-activity.
func shouldResetInactivityTimer(accumulator uint64, byteCount uint64, threshold uint64) (uint64, bool) {
	newAccumulator := accumulator + byteCount
	if newAccumulator >= threshold {
		return 0, true
	}
	return newAccumulator, false
}

func (k *tlsClientKeepalive) snapshotInactivityReset() time.Time {
	k.access.Lock()
	defer k.access.Unlock()
	return k.lastInactivityResetTime
}

func (k *tlsClientKeepalive) runLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-k.session.sessionContext.Done():
			return
		case <-ticker.C:
		}
		tunnelConfiguration := k.session.tunnel.snapshot()
		pingInterval := tunnelConfiguration.PingInterval
		sessionTimeout := tunnelConfiguration.SessionTimeout
		inactiveTimeout := tunnelConfiguration.InactiveTimeout
		lastInbound, lastOutbound := k.snapshotActivity()
		lastInactivityReset := k.snapshotInactivityReset()
		now := time.Now()
		// Upstream check_session_timeout (forward.c).
		if sessionTimeout > 0 && !k.sessionStartTime.IsZero() && now.Sub(k.sessionStartTime) >= sessionTimeout {
			k.session.finish(ErrSessionTimeout)
			return
		}
		k.session.rekey.schedule.checkDeadline(now)
		if shouldExitForInactivityTimeout(lastInactivityReset, now, inactiveTimeout) {
			k.session.finish(ErrInactiveTimeout)
			return
		}
		pingReceiveTimeout, pingTimeoutAction := effectiveClientPingTimeout(tunnelConfiguration)
		if shouldExitForPingTimeout(lastInbound, now, pingReceiveTimeout) {
			if pingTimeoutAction == clientPingTimeoutExit {
				k.session.finish(ErrPingExitTimeout)
			} else {
				k.session.finish(ErrPingRestartTimeout)
			}
			return
		}
		if pingInterval > 0 && (lastOutbound.IsZero() || now.Sub(lastOutbound) >= pingInterval) {
			messages := k.session.dataChannelMessages()
			if messages != nil {
				messages.sendPing()
			}
		}
	}
}
