package openvpn

import (
	"cmp"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-openvpn/proto"
)

// Upstream --tran-window defaults to 3600 seconds.
const tlsTransitionWindow = 3600 * time.Second

// Upstream KEY_SCAN_SIZE caps retained key_states.
const tlsKeyScanSize = 3

type tlsDataKeys struct {
	access   sync.Mutex
	primary  tlsSendKey
	previous tlsSendKey
	receive  []tlsReceiveCodec
}

type tlsReceiveCodec struct {
	keyID    uint8
	codec    dataCodec
	expiry   time.Time
	sequence uint64
}

type tlsSendKey struct {
	codec              dataCodec
	keyID              uint8
	sessionManager     *proto.SessionManager
	authDeferredExpire time.Time
}

func (k *tlsDataKeys) beginHandover() {
	k.access.Lock()
	k.previous = tlsSendKey{}
	k.access.Unlock()
}

func (k *tlsDataKeys) activate(key tlsSendKey, sequence uint64) {
	k.access.Lock()
	defer k.access.Unlock()
	now := time.Now()
	for i := range k.receive {
		if k.receive[i].keyID == k.primary.keyID {
			k.receive[i].expiry = now.Add(tlsTransitionWindow)
		}
	}
	k.installReceiveLocked(tlsReceiveCodec{keyID: key.keyID, codec: key.codec, sequence: sequence}, now)
	k.previous = k.primary
	k.primary = key
}

func (k *tlsDataKeys) stage(keyID uint8, sequence uint64, codec dataCodec) {
	k.access.Lock()
	defer k.access.Unlock()
	now := time.Now()
	k.installReceiveLocked(tlsReceiveCodec{keyID: keyID, sequence: sequence, codec: codec, expiry: now.Add(tlsTransitionWindow)}, now)
}

// Upstream tls_pre_decrypt keeps recent key_states addressable by key_id.
func (k *tlsDataKeys) installReceiveLocked(key tlsReceiveCodec, now time.Time) {
	k.receive = slices.DeleteFunc(k.receive, func(old tlsReceiveCodec) bool {
		return old.keyID == key.keyID || !old.expiry.IsZero() && !now.Before(old.expiry)
	})
	k.receive = append(k.receive, key)
	slices.SortFunc(k.receive, func(a, b tlsReceiveCodec) int {
		return cmp.Compare(a.sequence, b.sequence)
	})
	if len(k.receive) > tlsKeyScanSize {
		k.receive = slices.Delete(k.receive, 0, len(k.receive)-tlsKeyScanSize)
	}
}

func (k *tlsDataKeys) discard(keyID uint8, sequence uint64) {
	k.access.Lock()
	defer k.access.Unlock()
	k.receive = slices.DeleteFunc(k.receive, func(entry tlsReceiveCodec) bool {
		return entry.keyID == keyID && entry.sequence == sequence
	})
}

func (k *tlsDataKeys) current() tlsSendKey {
	k.access.Lock()
	defer k.access.Unlock()
	return k.primary
}

// Upstream tls_select_encryption_key (ssl.c) prefers the newest key_state
// past its auth_deferred_expire, as a server with deferred authentication
// drops data on a key_state until it succeeds.
func (k *tlsDataKeys) sending() tlsSendKey {
	k.access.Lock()
	defer k.access.Unlock()
	if k.previous.codec != nil {
		now := time.Now()
		if !now.Before(k.primary.authDeferredExpire) {
			k.previous = tlsSendKey{}
		} else if !now.Before(k.previous.authDeferredExpire) {
			return k.previous
		}
	}
	return k.primary
}

// Upstream lame_duck_must_die expires old key_states before tls_pre_decrypt.
func (k *tlsDataKeys) receiving(keyID uint8) dataCodec {
	k.access.Lock()
	defer k.access.Unlock()
	now := time.Now()
	k.receive = slices.DeleteFunc(k.receive, func(key tlsReceiveCodec) bool {
		return !key.expiry.IsZero() && !now.Before(key.expiry)
	})
	for _, key := range k.receive {
		if key.keyID == keyID {
			return key.codec
		}
	}
	return nil
}
