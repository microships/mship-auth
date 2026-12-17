package sqlite

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func TestConsumeIntentChecksBindingExpiryAndSingleUse(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "auth.db")
	first, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	now := time.Now().Truncate(time.Second)
	intent := iam.Intent{
		Key:       iam.IntentKey{StateDigest: [32]byte{1}, BrowserDigest: [32]byte{2}},
		Strategy:  iam.Strategy{Operation: iam.Continue, Provider: iam.Google},
		Proof:     iam.Proof{Nonce: "nonce", PKCEVerifier: "verifier"},
		ExpiresAt: now.Add(iam.IntentLifetime),
	}
	if err := first.SaveIntent(ctx, intent, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		provider iam.ProviderID
		key      iam.IntentKey
	}{
		{iam.Facebook, intent.Key},
		{iam.Google, iam.IntentKey{StateDigest: intent.Key.StateDigest}},
		{iam.Google, iam.IntentKey{BrowserDigest: intent.Key.BrowserDigest}},
	} {
		if _, err := first.ConsumeIntent(ctx, tc.provider, tc.key, now); !errors.Is(err, iam.ErrIntentUnavailable) {
			t.Fatalf("mismatched callback returned %v", err)
		}
	}

	// Independent connections race for the same pending intent.
	results := make(chan error, 2)
	for _, store := range []*Store{first, second} {
		go func() {
			got, err := store.ConsumeIntent(ctx, iam.Google, intent.Key, now)
			if err == nil && got != intent {
				err = errors.New("saved intent changed")
			}
			results <- err
		}()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, iam.ErrIntentUnavailable) {
		t.Fatalf("expected exactly one successful callback, got %v and %v", a, b)
	}
	if err := first.SaveIntent(ctx, intent, now); err != nil {
		t.Fatal(err)
	}
	if _, err := first.ConsumeIntent(ctx, iam.Google, intent.Key, intent.ExpiresAt); !errors.Is(err, iam.ErrIntentUnavailable) {
		t.Fatalf("expired callback returned %v", err)
	}
}

func TestProviderIntentsSurviveReopen(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "auth.db")
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	// Foreign keys require each provider to be registered before saving its intent.
	var intents []iam.Intent
	for i, provider := range []iam.ProviderID{iam.Google, iam.Facebook, iam.Apple} {
		intent := iam.Intent{
			Key:       iam.IntentKey{StateDigest: [32]byte{byte(i + 1)}, BrowserDigest: [32]byte{42}},
			Strategy:  iam.Strategy{Provider: provider, Operation: iam.Continue},
			ExpiresAt: now.Add(iam.IntentLifetime),
		}
		if err := store.SaveIntent(ctx, intent, now); err != nil {
			store.Close()
			t.Fatalf("save %s intent: %v", provider, err)
		}
		intents = append(intents, intent)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var count int
	if err := reopened.db.QueryRowContext(ctx, "SELECT count(*) FROM service_providers WHERE name IN ('google','facebook','apple')").Scan(&count); err != nil || count != 3 {
		t.Fatalf("expected all three providers, got %d, %v", count, err)
	}
	for _, intent := range intents {
		got, err := reopened.ConsumeIntent(ctx, intent.Strategy.Provider, intent.Key, now)
		if err != nil || got != intent {
			t.Errorf("failed to recover %s intent: %v", intent.Strategy.Provider, err)
		}
	}
}
