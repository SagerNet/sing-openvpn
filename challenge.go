package openvpn

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"
)

type ChallengeKind string

const (
	ChallengeCredentials ChallengeKind = "credentials"
	ChallengeSecret      ChallengeKind = "secret"
	ChallengeMessage     ChallengeKind = "message"
	ChallengeOpenURL     ChallengeKind = "open-url"
)

type Challenge struct {
	ID            string
	Kind          ChallengeKind
	Username      string
	Message       string
	URL           string
	SecretMessage string
	Echo          bool
	PreviousError string
	Deadline      time.Time
}

type ChallengeResponse struct {
	Username string
	Password string
	Secret   string
}

type pendingChallengeState struct {
	challenge Challenge
	owner     any
	complete  func(response ChallengeResponse) error
	cancel    func()
}

func newChallengeID() string {
	identifier := make([]byte, 8)
	_, _ = rand.Read(identifier)
	return hex.EncodeToString(identifier)
}

func (c *Client) PendingChallenge() *Challenge {
	c.authentication.access.Lock()
	defer c.authentication.access.Unlock()
	if c.authentication.pendingChallenge == nil {
		return nil
	}
	challenge := c.authentication.pendingChallenge.challenge
	return &challenge
}

func (c *Client) ChallengeUpdated() <-chan struct{} {
	c.authentication.access.Lock()
	defer c.authentication.access.Unlock()
	return c.authentication.updated
}

func (c *Client) CompleteChallenge(challengeID string, response ChallengeResponse) error {
	pending, err := c.authentication.takeChallenge(challengeID, true)
	if err != nil {
		return err
	}
	return pending.complete(response)
}

func (c *Client) CancelChallenge(challengeID string) error {
	pending, err := c.authentication.takeChallenge(challengeID, false)
	if err != nil {
		return err
	}
	pending.cancel()
	return nil
}

func (a *clientAuthenticationSession) takeChallenge(challengeID string, requireAnswer bool) (*pendingChallengeState, error) {
	a.access.Lock()
	defer a.access.Unlock()
	pending := a.pendingChallenge
	if pending == nil || pending.challenge.ID != challengeID {
		return nil, ErrNoPendingChallenge
	}
	if requireAnswer && pending.complete == nil {
		return nil, ErrChallengeNotAnswerable
	}
	a.pendingChallenge = nil
	a.signalChallengeUpdatedLocked()
	return pending, nil
}

func (a *clientAuthenticationSession) publishChallenge(state *pendingChallengeState) {
	a.access.Lock()
	defer a.access.Unlock()
	if a.closed {
		return
	}
	if state.challenge.PreviousError == "" {
		state.challenge.PreviousError = a.previousAuthenticationError
	}
	a.previousAuthenticationError = ""
	a.pendingChallenge = state
	a.signalChallengeUpdatedLocked()
}

func (a *clientAuthenticationSession) clearChallengeOwnedBy(owner any) {
	a.access.Lock()
	defer a.access.Unlock()
	if a.pendingChallenge != nil && a.pendingChallenge.owner == owner {
		a.pendingChallenge = nil
		a.signalChallengeUpdatedLocked()
	}
}

func (a *clientAuthenticationSession) updateChallengeDeadline(owner any, deadline time.Time) {
	a.access.Lock()
	defer a.access.Unlock()
	pending := a.pendingChallenge
	if pending != nil && pending.owner == owner && !pending.challenge.Deadline.Equal(deadline) {
		pending.challenge.Deadline = deadline
		a.signalChallengeUpdatedLocked()
	}
}

func (a *clientAuthenticationSession) noteChallengeResponseSubmitted() {
	a.access.Lock()
	a.sentInteractiveCredentials = true
	a.access.Unlock()
}

func (a *clientAuthenticationSession) signalChallengeUpdatedLocked() {
	close(a.updated)
	a.updated = make(chan struct{})
}

func (a *clientAuthenticationSession) close() {
	a.access.Lock()
	a.pendingChallenge = nil
	a.closed = true
	close(a.updated)
	a.access.Unlock()
}

func (a *clientAuthenticationSession) awaitChallengeResponse(ctx context.Context, challenge Challenge) (ChallengeResponse, error) {
	responses := make(chan ChallengeResponse)
	challenge.ID = newChallengeID()
	a.publishChallenge(&pendingChallengeState{
		challenge: challenge,
		owner:     a,
		complete: func(response ChallengeResponse) error {
			select {
			case responses <- response:
				return nil
			case <-ctx.Done():
				return ErrChallengeCanceled
			}
		},
		cancel: func() {
			close(responses)
		},
	})
	select {
	case <-ctx.Done():
		a.clearChallengeOwnedBy(a)
		return ChallengeResponse{}, ctx.Err()
	case response, completed := <-responses:
		if !completed {
			return ChallengeResponse{}, ErrChallengeCanceled
		}
		return response, nil
	}
}

// Upstream doc/management-notes.txt defines the INFO_PRE payloads sent during
// AUTH_PENDING: "OPEN_URL:<url>", "WEB_AUTH:<flags>:<url>" whose
// comma-separated flags (proxy, hidden, external) only tune webview embedding
// and are ignored here because the URL is always opened externally, and
// "CR_TEXT:<flags>:<text>" with flags E (echo the response) and R (a response
// is required).
func parseServerPushedChallenge(payload string) (Challenge, bool) {
	switch {
	case strings.HasPrefix(payload, "OPEN_URL:"):
		return Challenge{
			Kind: ChallengeOpenURL,
			URL:  strings.TrimPrefix(payload, "OPEN_URL:"),
		}, true
	case strings.HasPrefix(payload, "WEB_AUTH:"):
		_, url, hasURL := strings.Cut(strings.TrimPrefix(payload, "WEB_AUTH:"), ":")
		if !hasURL {
			return Challenge{}, false
		}
		return Challenge{
			Kind: ChallengeOpenURL,
			URL:  url,
		}, true
	case strings.HasPrefix(payload, "CR_TEXT:"):
		flagBag, text, hasText := strings.Cut(strings.TrimPrefix(payload, "CR_TEXT:"), ":")
		if !hasText {
			return Challenge{}, false
		}
		kind := ChallengeMessage
		if challengeFlagsContain(flagBag, "R") {
			kind = ChallengeSecret
		}
		return Challenge{
			Kind:    kind,
			Message: text,
			Echo:    challengeFlagsContain(flagBag, "E"),
		}, true
	default:
		return Challenge{}, false
	}
}

func challengeFlagsContain(flagBag string, flag string) bool {
	for flagEntry := range strings.SplitSeq(flagBag, ",") {
		if strings.TrimSpace(flagEntry) == flag {
			return true
		}
	}
	return false
}
