package federated_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/google"
)

type stubProviderStore struct {
	identities map[iam.ProviderIdentity]string
}

func (s *stubProviderStore) FindOrCreate(_ context.Context, user iam.User, id iam.ProviderIdentity) (string, error) {
	if existing, ok := s.identities[id]; ok {
		return existing, nil
	}
	s.identities[id] = user.ID
	return user.ID, nil
}

func (s *stubProviderStore) FindOrLink(_ context.Context, userID string, id iam.ProviderIdentity) error {
	if owner, ok := s.identities[id]; ok && owner != userID {
		return iam.ErrLinkConflict
	}
	s.identities[id] = userID
	return nil
}

func start(t *testing.T, service federated.Flow, operation iam.Operation, code string) federated.Callback {
	t.Helper()
	in := federated.StartInput{Strategy: iam.Strategy{Provider: iam.Google, Operation: operation}}
	if operation == iam.Link {
		in.UserID = "existing-user"
		in.SessionExpiresAt = time.Now().Add(time.Minute)
	}
	redirect, err := service.Start(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return federated.Callback{State: stateFrom(t, redirect), BrowserToken: redirect.BrowserToken, Code: code}
}

func TestGoogle(t *testing.T) {
	accounts := &stubProviderStore{identities: make(map[iam.ProviderIdentity]string)}
	client := &stubGoogle{}
	flow := federated.NewFlow(federated.Registry{iam.Google: google.Provider{Client: client}}, &intentStore{}, accounts)

	registration := start(t, flow, iam.Continue, "first-code")
	first, key, err := flow.Finish(t.Context(), iam.Google, registration)
	if err != nil || first.UserID == "" || key.Operation != iam.Continue {
		t.Fatalf("registration failed: %v", err)
	}
	if accounts.identities[iam.ProviderIdentity{Provider: iam.Google, Subject: "verified-sub"}] != first.UserID {
		t.Fatal("expected mapping by Google subject")
	}

	cb := start(t, flow, iam.Continue, "new-code")
	id, key, err := flow.Finish(t.Context(), iam.Google, cb)
	if err != nil || id != first || key.Operation != iam.Continue || client.calls != 2 {
		t.Fatalf("repeat sign-in returned %+v, %+v, %v", id, key, err)
	}
}

func TestFederatedIdentifierRequiresMatchingProofForBothOperations(t *testing.T) {
	client := &stubGoogle{}
	intents := &intentStore{}
	accounts := &stubProviderStore{identities: make(map[iam.ProviderIdentity]string)}
	flow := federated.NewFlow(federated.Registry{iam.Google: google.Provider{Client: client}}, intents, accounts)
	for _, operation := range []iam.Operation{iam.Continue, iam.Link} {
		t.Run(string(operation), func(t *testing.T) {
			before := len(accounts.identities)
			calls := client.calls
			cb := start(t, flow, operation, "valid-code")
			intents.saved.Proof.Nonce = "nonce-from-another-attempt"
			id, key, err := flow.Finish(t.Context(), iam.Google, cb)
			if !errors.Is(err, iam.ErrInvalidCredentials) || id.UserID != "" || key.Operation != operation {
				t.Fatalf("unexpected result for mismatched proof: %+v, %+v, %v", id, key, err)
			}
			if client.calls != calls+1 || len(accounts.identities) != before {
				t.Fatal("expected one verification and no changes to account mappings")
			}
		})
	}
}

func TestRejectedCallbacksConsumeTheIntent(t *testing.T) {
	accounts := &stubProviderStore{identities: make(map[iam.ProviderIdentity]string)}
	client := &stubGoogle{}
	flow := federated.NewFlow(federated.Registry{iam.Google: google.Provider{Client: client}}, &intentStore{}, accounts)
	for _, code := range []string{"", strings.Repeat("a", 4097), "invalid", "missing-subject"} {
		cb := start(t, flow, iam.Continue, code)
		if _, key, err := flow.Finish(t.Context(), iam.Google, cb); !errors.Is(err, iam.ErrInvalidCredentials) || key.Operation != iam.Continue {
			t.Fatalf("expected rejection after consumption, got %+v, %v", key, err)
		}
		cb.Code = "valid"
		if _, key, err := flow.Finish(t.Context(), iam.Google, cb); !errors.Is(err, iam.ErrInvalidCredentials) || key != (iam.Strategy{}) {
			t.Fatalf("replay returned %+v, %v", key, err)
		}
	}
	if client.calls != 2 || len(accounts.identities) != 0 {
		t.Fatalf("got %d exchanges and %d registrations", client.calls, len(accounts.identities))
	}
}

func TestWrongBrowserDoesNotConsumeIntent(t *testing.T) {
	client := &stubGoogle{}
	accounts := &stubProviderStore{identities: make(map[iam.ProviderIdentity]string)}
	flow := federated.NewFlow(federated.Registry{iam.Google: google.Provider{Client: client}}, &intentStore{}, accounts)
	other := start(t, flow, iam.Continue, "earlier-code")
	cb := start(t, flow, iam.Continue, "current-code")
	wrong := cb
	wrong.BrowserToken = other.BrowserToken
	if _, key, err := flow.Finish(t.Context(), iam.Google, wrong); !errors.Is(err, iam.ErrInvalidCredentials) || key != (iam.Strategy{}) || client.calls != 0 {
		t.Fatalf("unexpected exchange for wrong cookie: %+v, %v", key, err)
	}
	if _, _, err := flow.Finish(t.Context(), iam.Google, cb); err != nil {
		t.Fatalf("original callback failed: %v", err)
	}
}

func TestFlowUsesStartupRegistry(t *testing.T) {
	client := &stubGoogle{}
	provider := google.Provider{Client: client}
	registry := federated.Registry{iam.Google: provider, iam.Local: provider, iam.Facebook: nil}
	intents := &intentStore{}
	accounts := &stubProviderStore{identities: make(map[iam.ProviderIdentity]string)}
	flow := federated.NewFlow(registry, intents, accounts)
	if ids := flow.Providers(); len(ids) != 1 || ids[0] != iam.Google {
		t.Fatalf("expected only Google, got %v", ids)
	}
	for _, id := range []iam.ProviderID{iam.Facebook, iam.Local, "unknown"} {
		key := iam.Strategy{Provider: id, Operation: iam.Continue}
		if _, err := flow.Start(t.Context(), federated.StartInput{Strategy: key}); !errors.Is(err, iam.ErrInvalidInput) || intents.saved != (iam.Intent{}) {
			t.Fatalf("unexpected start for %q: %v", id, err)
		}
	}
	callback := start(t, flow, iam.Continue, "code")
	delete(registry, iam.Google)
	if _, _, err := flow.Finish(t.Context(), iam.Google, callback); err != nil || client.calls != 1 {
		t.Fatalf("callback lost its provider: %v", err)
	}
	if _, err := flow.Start(t.Context(), federated.StartInput{Strategy: iam.Strategy{Operation: iam.Continue, Provider: iam.Google}}); err != nil {
		t.Fatalf("generator lost its provider: %v", err)
	}
}

func TestStartRejectsUnknownOperationBeforeRedirect(t *testing.T) {
	client := &stubGoogle{}
	intents := &intentStore{}
	flow := federated.NewFlow(federated.Registry{iam.Google: google.Provider{Client: client}}, intents, &stubProviderStore{})
	key := iam.Strategy{Operation: "unknown", Provider: iam.Google}
	redirect, err := flow.Start(t.Context(), federated.StartInput{Strategy: key})
	if !errors.Is(err, iam.ErrInvalidInput) || redirect != (federated.Challenge{}) || intents.saved != (iam.Intent{}) || client.nonce != "" || client.challenge != "" {
		t.Fatalf("unexpected redirect or saved intent for an invalid operation: %v", err)
	}
}

type providerWithoutEmail struct {
	oauth.Stub
	email string
}

func (p providerWithoutEmail) Exchange(context.Context, string, iam.Proof) (iam.ProviderAccount, error) {
	return iam.ProviderAccount{Subject: "external", VerifiedEmail: p.email}, nil
}

func TestContinueToleratesMissingOrUnusableEmail(t *testing.T) {
	for _, email := range []string{"", "unusable address"} {
		store := &stubProviderStore{identities: make(map[iam.ProviderIdentity]string)}
		flow := federated.NewFlow(federated.Registry{iam.Facebook: providerWithoutEmail{email: email}}, &intentStore{}, store)
		key := iam.Strategy{Provider: iam.Facebook, Operation: iam.Continue}
		ch, err := flow.Start(t.Context(), federated.StartInput{Strategy: key})
		if err != nil {
			t.Fatal(err)
		}
		id, got, err := flow.Finish(t.Context(), iam.Facebook, federated.Callback{State: stateFrom(t, ch), BrowserToken: ch.BrowserToken, Code: "valid"})
		if err != nil || got != key || id.UserID == "" || len(store.identities) != 1 {
			t.Fatalf("optional email caused failure: %v", err)
		}
	}
}
