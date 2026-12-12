package openvpn

import (
	"crypto/rand"
	"encoding/binary"
	"strings"
	"sync"
	"time"
)

type tlsRekeySchedule struct {
	access     sync.Mutex
	budget     dataRenegotiationBudget
	interval   time.Duration
	deadline   time.Time
	server     bool
	inProgress bool
	trigger    func()
}

func (s *tlsRekeySchedule) activate(keyID uint8) {
	s.access.Lock()
	defer s.access.Unlock()
	s.budget.reset(keyID)
	interval := s.interval
	if s.server {
		interval = applyServerRenegotiationJitter(interval)
	}
	if interval > 0 {
		s.deadline = time.Now().Add(interval)
	}
}

func (s *tlsRekeySchedule) checkDeadline(now time.Time) {
	s.access.Lock()
	due := !s.deadline.IsZero() && !now.Before(s.deadline)
	s.access.Unlock()
	if due {
		s.requestSoftReset()
	}
}

// Upstream tls_post_encrypt/tls_pre_decrypt (ssl.c) count inbound and
// outbound bytes against the same renegotiation budget.
func (s *tlsRekeySchedule) consumeOutboundRenegotiationBudget(
	keyID uint8,
	packetID uint32,
	aeadBlockBytes int,
	accountedBytes int,
) {
	s.access.Lock()
	transferErr := s.budget.consumeTransfer(keyID, accountedBytes)
	usageErr := s.budget.consumeUsage(
		keyID,
		dataRenegotiationDirectionSend,
		packetID,
		aeadBlockBytes,
	)
	s.access.Unlock()
	if transferErr != nil || usageErr != nil {
		s.requestSoftReset()
	}
}

func (s *tlsRekeySchedule) consumeInboundRenegotiationCounter(keyID uint8, accountedBytes int) {
	s.access.Lock()
	budgetErr := s.budget.consumeTransfer(keyID, accountedBytes)
	s.access.Unlock()
	if budgetErr != nil {
		s.requestSoftReset()
	}
}

func (s *tlsRekeySchedule) consumeInboundRenegotiationUsage(
	keyID uint8,
	packetID uint32,
	aeadBlockBytes int,
) {
	s.access.Lock()
	budgetErr := s.budget.consumeUsage(
		keyID,
		dataRenegotiationDirectionReceive,
		packetID,
		aeadBlockBytes,
	)
	s.access.Unlock()
	if budgetErr != nil {
		s.requestSoftReset()
	}
}

// Upstream key_state_soft_reset (ssl.c) negotiates a new key_id while
// the current key remains active.
func (s *tlsRekeySchedule) requestSoftReset() {
	s.access.Lock()
	if s.inProgress {
		s.access.Unlock()
		return
	}
	s.inProgress = true
	s.access.Unlock()
	go func() {
		s.trigger()
		s.access.Lock()
		s.inProgress = false
		s.access.Unlock()
	}()
}

// Upstream do_init_crypto_tls (init.c) applies server-only reneg-sec jitter.
func applyServerRenegotiationJitter(renegotiationDuration time.Duration) time.Duration {
	if renegotiationDuration == 0 {
		return 0
	}
	jitterRange := renegotiationDuration / 10
	if jitterRange < time.Second {
		return renegotiationDuration
	}
	var randomByteBuffer [4]byte
	_, readErr := rand.Read(randomByteBuffer[:])
	if readErr != nil {
		return renegotiationDuration
	}
	jitter := time.Duration(binary.BigEndian.Uint32(randomByteBuffer[:])%uint32(jitterRange/time.Second)) * time.Second
	return renegotiationDuration - jitter
}

// Upstream PACKET_ID_WRAP_TRIGGER (packet_id.h).
const packetIDWrapTrigger uint32 = 0xFF000000

// Upstream tls_limit_reneg_bytes (ssl.c) caps SWEET32 ciphers at 64 MiB.
const sweet32CipherRenegotiationBytesClamp uint64 = 64 * 1024 * 1024

// Upstream cipher_kt_insecure (crypto_openssl.c) flags these ciphers.
var sweet32VulnerableCipherNames = map[string]struct{}{
	"BF-CBC":       {},
	"BF-CFB":       {},
	"BF-OFB":       {},
	"CAST5-CBC":    {},
	"CAST5-CFB":    {},
	"CAST5-OFB":    {},
	"DES-CBC":      {},
	"DES-CFB":      {},
	"DES-OFB":      {},
	"DES-EDE-CBC":  {},
	"DES-EDE-CFB":  {},
	"DES-EDE-OFB":  {},
	"DES-EDE3-CBC": {},
	"DES-EDE3-CFB": {},
	"DES-EDE3-OFB": {},
	"RC2-CBC":      {},
	"RC2-40-CBC":   {},
	"RC2-64-CBC":   {},
}

// Upstream init_options (options.c) defaults reneg-sec to 3600.
const defaultRenegotiationInterval time.Duration = time.Hour

type dataRenegotiationBudget struct {
	bytesLimit         uint64
	packetsLimit       uint64
	aeadUsageLimit     uint64
	activeKeyID        uint8
	bytesTransferred   uint64
	packetsTransferred uint64
	sendUsage          dataRenegotiationDirectionUsage
	receiveUsage       dataRenegotiationDirectionUsage
}

type dataRenegotiationDirectionUsage struct {
	highestPacketID uint32
	plaintextBlocks uint64
}

type dataRenegotiationDirection uint8

const (
	dataRenegotiationDirectionSend dataRenegotiationDirection = iota
	dataRenegotiationDirectionReceive
)

const aesGCMUsageLimit = (((uint64(1) << 36) - 1) / 8) * 7

func newDataRenegotiationBudget(
	cipherName string,
	configuredBytes uint64,
	configuredPackets uint64,
	activeKeyID uint8,
) dataRenegotiationBudget {
	normalizedCipherName := strings.ToUpper(strings.TrimSpace(cipherName))
	bytesLimit := configuredBytes
	// Upstream tls_limit_reneg_bytes (ssl.c) only applies the SWEET32 clamp
	// when reneg-bytes is unset.
	_, sweet32Vulnerable := sweet32VulnerableCipherNames[normalizedCipherName]
	if bytesLimit == 0 && sweet32Vulnerable {
		bytesLimit = sweet32CipherRenegotiationBytesClamp
	}
	budget := dataRenegotiationBudget{
		bytesLimit:   bytesLimit,
		packetsLimit: configuredPackets,
		activeKeyID:  activeKeyID,
	}
	switch normalizedCipherName {
	case "AES-128-GCM", "AES-192-GCM", "AES-256-GCM":
		budget.aeadUsageLimit = aesGCMUsageLimit
	}
	return budget
}

func (b *dataRenegotiationBudget) consumeTransfer(keyID uint8, accountedBytes int) error {
	if keyID != b.activeKeyID {
		return nil
	}
	if accountedBytes > 0 {
		b.bytesTransferred += uint64(accountedBytes)
	}
	b.packetsTransferred++
	if b.bytesLimit > 0 && b.bytesTransferred >= b.bytesLimit {
		return ErrRenegotiationRequired
	}
	if b.packetsLimit > 0 && b.packetsTransferred >= b.packetsLimit {
		return ErrRenegotiationRequired
	}
	return nil
}

func (b *dataRenegotiationBudget) consumeUsage(
	keyID uint8,
	direction dataRenegotiationDirection,
	packetID uint32,
	aeadBlockBytes int,
) error {
	if keyID != b.activeKeyID {
		return nil
	}
	usage := &b.sendUsage
	if direction == dataRenegotiationDirectionReceive {
		usage = &b.receiveUsage
	}
	if packetID > usage.highestPacketID {
		usage.highestPacketID = packetID
	}
	if aeadBlockBytes > 0 {
		usage.plaintextBlocks += (uint64(aeadBlockBytes) + 15) / 16
	}
	if direction == dataRenegotiationDirectionSend && packetID >= packetIDWrapTrigger {
		return ErrRenegotiationRequired
	}
	if b.aeadUsageLimit > 0 && usage.plaintextBlocks+uint64(usage.highestPacketID) > b.aeadUsageLimit {
		return ErrRenegotiationRequired
	}
	return nil
}

func (b *dataRenegotiationBudget) reset(activeKeyID uint8) {
	b.activeKeyID = activeKeyID
	b.bytesTransferred = 0
	b.packetsTransferred = 0
	b.sendUsage = dataRenegotiationDirectionUsage{}
	b.receiveUsage = dataRenegotiationDirectionUsage{}
}
