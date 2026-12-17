package federated_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/google"
	"golang.org/x/oauth2"
)

type intentStore struct {
	saved iam.Intent
	now   time.Time
	err   error
}

func (s *intentStore) SaveIntent(_ context.Context, intent iam.Intent, now time.Time) error {
	s.saved, s.now = intent, now
	return s.err
}

func (s *intentStore) ConsumeIntent(_ context.Context, provider iam.ProviderID, key iam.IntentKey, now time.Time) (iam.Intent, error) {
	if s.err != nil {
		return iam.Intent{}, s.err
	}
	intent := s.saved
	if intent.Key != key || intent.Strategy.Provider != provider || !intent.ExpiresAt.After(now) {
		return iam.Intent{}, iam.ErrIntentUnavailable
	}
	s.saved = iam.Intent{}
	return intent, nil
}

type stubGoogle struct {
	calls            int
	nonce, challenge string
}

func (c *stubGoogle) AuthCodeURL(state, nonce, challenge string) string {
	c.nonce, c.challenge = nonce, challenge
	return "https://example.test/auth?state=" + state
}

func (c *stubGoogle) ExchangeCode(_ context.Context, code, nonce, verifier string) (iam.ProviderAccount, error) {
	c.calls++
	if nonce != c.nonce || nonce == "" || verifier == "" || oauth2.S256ChallengeFromVerifier(verifier) != c.challenge {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	switch code {
	case "invalid":
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	case "missing-subject":
		return iam.ProviderAccount{}, nil
	}
	return iam.ProviderAccount{Subject: "verified-sub", VerifiedEmail: "Person@Example.com"}, nil
}

func stateFrom(t *testing.T, redirect federated.Challenge) string {
	t.Helper()
	u, err := url.Parse(redirect.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("state")
}

func TestInitiatorSavesIntentBeforeRedirect(t *testing.T) {
	store := &intentStore{}
	client := &stubGoogle{}
	var start federated.Initiator = federated.IntentInitiator{
		Intents: store,
		Issuer:  google.Provider{Client: client},
	}
	first, err := start.Initiate(t.Context(), federated.StartInput{Strategy: iam.Strategy{Operation: iam.Continue, Provider: iam.Google}})
	if err != nil {
		t.Fatal(err)
	}
	state := stateFrom(t, first)
	if state == "" || first.BrowserToken == "" || strings.Contains(first.URL, first.BrowserToken) {
		t.Fatal("expected a state in the URL and a separate browser cookie")
	}
	if client.nonce == "" || store.saved.Proof.PKCEVerifier == "" || client.challenge != oauth2.S256ChallengeFromVerifier(store.saved.Proof.PKCEVerifier) {
		t.Fatal("issuer challenge does not match the stored verifier")
	}
	want := iam.Intent{
		Key:       iam.NewIntentKey(state, first.BrowserToken),
		Strategy:  iam.Strategy{Operation: iam.Continue, Provider: iam.Google},
		Proof:     iam.Proof{Nonce: client.nonce, PKCEVerifier: store.saved.Proof.PKCEVerifier},
		ExpiresAt: store.now.Add(iam.IntentLifetime),
	}
	if store.saved != want {
		t.Fatal("the saved intent did not match the redirect")
	}
	second, err := start.Initiate(t.Context(), federated.StartInput{Strategy: iam.Strategy{Operation: iam.Continue, Provider: iam.Google}})
	if err != nil || second.BrowserToken == first.BrowserToken || stateFrom(t, second) == state {
		t.Fatal("each attempt needs a fresh state and cookie")
	}
	if store.saved.Proof.Nonce == want.Proof.Nonce || store.saved.Proof.PKCEVerifier == want.Proof.PKCEVerifier {
		t.Fatal("Google reused a nonce or PKCE verifier")
	}
}

func TestInitiatorUsesIssuerProof(t *testing.T) {
	store := &intentStore{}
	initiator := federated.IntentInitiator{
		Intents: store,
		Issuer:  oauth.Stub{},
	}
	key := iam.Strategy{Operation: iam.Continue, Provider: iam.Apple}
	redirect, err := initiator.Initiate(t.Context(), federated.StartInput{Strategy: key})
	if err != nil {
		t.Fatal(err)
	}
	if store.saved.Proof.Nonce != "test-nonce" || store.saved.Strategy != key ||
		store.saved.Key != iam.NewIntentKey(stateFrom(t, redirect), redirect.BrowserToken) {
		t.Fatal("saved intent does not match the issuer's state and proof")
	}
}

func TestInitiatorFailsWithoutRedirect(t *testing.T) {
	store := &intentStore{err: errors.New("save failed")}
	start := federated.IntentInitiator{
		Intents: store,
		Issuer:  oauth.Stub{},
	}
	if got, err := start.Initiate(t.Context(), federated.StartInput{Strategy: iam.Strategy{Operation: iam.Continue, Provider: iam.Google}}); got != (federated.Challenge{}) || !errors.Is(err, store.err) {
		t.Fatalf("save failure returned a challenge or the wrong error: %v", err)
	}

	store.saved = iam.Intent{}
	if _, err := start.Initiate(t.Context(), federated.StartInput{Strategy: iam.Strategy{Provider: iam.Google, Operation: "unknown"}}); !errors.Is(err, iam.ErrInvalidInput) || store.saved != (iam.Intent{}) {
		t.Fatalf("expected rejection before saving an intent for an unknown operation, got %v", err)
	}
}

func TestLinkIntentBoundToSession(t *testing.T) {
	store := &intentStore{}
	start := federated.IntentInitiator{Intents: store, Issuer: oauth.Stub{}}
	link := iam.Strategy{Provider: iam.Apple, Operation: iam.Link}
	expiry := time.Now().Add(time.Minute)
	for _, in := range []federated.StartInput{
		{Strategy: link, SessionExpiresAt: expiry},
		{Strategy: link, UserID: "owner"},
		{Strategy: link, UserID: "owner", SessionExpiresAt: time.Now().Add(-time.Minute)},
		{Strategy: iam.Strategy{Provider: iam.Apple, Operation: iam.Continue}, UserID: "owner"},
	} {
		if _, err := start.Initiate(t.Context(), in); err == nil || store.saved != (iam.Intent{}) {
			t.Fatalf("accepted invalid start %+v", in)
		}
	}
	_, err := start.Initiate(t.Context(), federated.StartInput{Strategy: link, UserID: "owner", SessionExpiresAt: expiry})
	if err != nil || store.saved.UserID != "owner" || store.saved.Strategy != link || !store.saved.ExpiresAt.Equal(expiry) {
		t.Fatalf("wrong link intent: %+v, %v", store.saved, err)
	}
}
