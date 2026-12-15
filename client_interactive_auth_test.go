package openvpn

import (
	"context"
	"errors"
	"testing"
	"time"
)

func interactiveTestClient(authentication ClientAuthenticationOptions) *Client {
	return &Client{
		mode:           ModeTLS,
		options:        ClientOptions{Authentication: authentication},
		authentication: clientAuthenticationSession{updated: make(chan struct{})},
	}
}

func testAwaitChallenge(t *testing.T, ctx context.Context, c *Client) *Challenge {
	t.Helper()
	for {
		updated := c.ChallengeUpdated()
		if challenge := c.PendingChallenge(); challenge != nil {
			return challenge
		}
		select {
		case <-updated:
		case <-ctx.Done():
			t.Fatal("frontend did not receive credential challenge")
		}
	}
}

func TestInteractiveMissingPassword(t *testing.T) {
	t.Parallel()
	c := interactiveTestClient(ClientAuthenticationOptions{Username: "employee", AuthRetry: "interact"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.acquireSessionCredentials(ctx, false) }()
	challenge := testAwaitChallenge(t, ctx, c)
	if challenge.Kind != ChallengeCredentials || challenge.Username != "employee" {
		t.Fatal("expected ordinary password challenge with configured username")
	}
	if c.loadStagedCredentials().defined {
		t.Fatal("must not stage empty authentication before interactive response")
	}
	if err := c.CompleteChallenge(challenge.ID, ChallengeResponse{Password: "synthetic-password"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	username, password := c.sessionCredentials(false)
	if username != "employee" || password != "synthetic-password" {
		t.Fatal("interactive credentials were not staged correctly")
	}
	if c.lastSentChallengeResponse() {
		t.Fatal("ordinary credentials must not be marked as a challenge response")
	}
	if c.options.Authentication.Password != "" {
		t.Fatal("must not modify the configuration password")
	}
	if err := c.acquireSessionCredentials(ctx, false); err != nil || c.PendingChallenge() != nil {
		t.Fatal("staged credentials should be reused during reconnect")
	}
}

func TestInteractiveAuthenticationFailureReprompts(t *testing.T) {
	t.Parallel()
	c := interactiveTestClient(ClientAuthenticationOptions{Username: "employee", AuthRetry: "interact", Password: "wrong-test-password"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.acquireSessionCredentials(ctx, false); err != nil {
		t.Fatal(err)
	}
	c.sessionCredentials(false)
	done := make(chan error, 1)
	go func() {
		retry, err := c.interceptAuthChallenge(ctx, ErrAuthenticationFailed)
		if err == nil && !retry {
			err = errors.New("expected retry after frontend response")
		}
		done <- err
	}()
	challenge := testAwaitChallenge(t, ctx, c)
	if challenge.Kind != ChallengeCredentials || challenge.PreviousError == "" {
		t.Fatal("rejected credentials must show a new ordinary challenge")
	}
	if err := c.CompleteChallenge(challenge.ID, ChallengeResponse{Username: "employee", Password: "new-test-password"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, password := c.sessionCredentials(false); password != "new-test-password" {
		t.Fatal("rejected password must not be resent")
	}
}

func TestInteractiveCancelDoesNotStageCredentials(t *testing.T) {
	t.Parallel()
	c := interactiveTestClient(ClientAuthenticationOptions{Username: "employee", AuthRetry: "interact"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.acquireSessionCredentials(ctx, false) }()
	challenge := testAwaitChallenge(t, ctx, c)
	if err := c.CancelChallenge(challenge.ID); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrChallengeCanceled) {
		t.Fatal("cancellation must end authentication")
	}
	if c.loadStagedCredentials().defined {
		t.Fatal("cancellation must not stage credentials")
	}
}

func TestNonInteractiveAndCertificateOnlyUnchanged(t *testing.T) {
	t.Parallel()
	for _, authentication := range []ClientAuthenticationOptions{
		{Username: "employee", Password: "configured-test-password", AuthRetry: "interact"},
		{Username: "employee", AuthRetry: "nointeract"},
		{AuthRetry: "interact"},
		{},
	} {
		c := interactiveTestClient(authentication)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := c.acquireSessionCredentials(ctx, false)
		cancel()
		if err != nil || c.PendingChallenge() != nil {
			t.Fatal("unexpected interactive prompt")
		}
		username, password := c.sessionCredentials(false)
		if username != authentication.Username || password != authentication.Password {
			t.Fatal("existing credentials changed")
		}
	}
}

func TestInteractiveEmptyResponseReprompts(t *testing.T) {
	t.Parallel()
	c := interactiveTestClient(ClientAuthenticationOptions{Username: "employee", AuthRetry: "interact"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.acquireSessionCredentials(ctx, false) }()
	first := testAwaitChallenge(t, ctx, c)
	if err := c.CompleteChallenge(first.ID, ChallengeResponse{}); err != nil {
		t.Fatal(err)
	}
	next := testAwaitChallenge(t, ctx, c)
	if next.ID == first.ID || next.PreviousError == "" || c.loadStagedCredentials().defined {
		t.Fatal("empty password was accepted instead of requesting credentials again")
	}
	if err := c.CompleteChallenge(next.ID, ChallengeResponse{Password: "test-password"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestStaticChallengeEncodingUnchanged(t *testing.T) {
	t.Parallel()
	c := interactiveTestClient(ClientAuthenticationOptions{
		Username: "employee", Password: "pw", AuthRetry: "interact", StaticChallenge: "OTP",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.acquireSessionCredentials(ctx, false) }()
	challenge := testAwaitChallenge(t, ctx, c)
	if challenge.Kind != ChallengeSecret || challenge.Message != "OTP" {
		t.Fatal("static challenge should still request a separate response")
	}
	if err := c.CompleteChallenge(challenge.ID, ChallengeResponse{Secret: "123456"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, password := c.sessionCredentials(false); password != "SCRV1:cHc=:MTIzNDU2" {
		t.Fatal("static challenge encoding changed")
	}
}
