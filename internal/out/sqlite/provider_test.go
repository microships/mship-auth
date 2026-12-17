package sqlite

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func TestFindOrLinkConcurrentOwners(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "auth.db")
	type attempt struct {
		user string
		err  error
	}
	ready := make(chan struct{})
	results := make(chan attempt, 2)
	apple := iam.ProviderIdentity{Provider: iam.Apple, Subject: "apple-sub"}
	stores := make(map[string]*Store)
	for _, user := range []string{"alice", "bob"} {
		store, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		stores[user] = store
		_, err = store.FindOrCreate(ctx, iam.User{ID: user}, iam.ProviderIdentity{Provider: iam.Google, Subject: user})
		if err != nil {
			t.Fatal(err)
		}
	}
	for user, store := range stores {
		go func() {
			<-ready
			results <- attempt{user, store.FindOrLink(ctx, user, apple)}
		}()
	}
	close(ready)
	store := stores["alice"]
	winner, other := <-results, <-results
	if winner.err != nil {
		winner, other = other, winner
	}
	if winner.err != nil || !errors.Is(other.err, iam.ErrLinkConflict) {
		t.Fatalf("expected one winner and one conflict, got %+v and %+v", winner, other)
	}
	if err := store.FindOrLink(ctx, winner.user, apple); err != nil {
		t.Fatalf("same owner should be idempotent: %v", err)
	}
	second := iam.ProviderIdentity{Provider: iam.Apple, Subject: "other-apple-sub"}
	if err := store.FindOrLink(ctx, winner.user, second); !errors.Is(err, iam.ErrLinkConflict) {
		t.Fatalf("replacing a provider should fail: %v", err)
	}
	owner, err := store.FindOrCreate(ctx, iam.User{ID: "unexpected"}, apple)
	if err != nil || owner != winner.user {
		t.Fatalf("wrong owner %q, %v", owner, err)
	}
	var users, links int
	if err := store.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM provider_identities)`).Scan(&users, &links); err != nil || users != 2 || links != 3 {
		t.Fatalf("users=%d links=%d error=%v", users, links, err)
	}
}

func TestLinkRequiresExistingUserThroughoutAttempt(t *testing.T) {
	ctx := t.Context()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().Truncate(time.Second)
	intent := iam.Intent{Strategy: iam.Strategy{Provider: iam.Apple, Operation: iam.Link}, UserID: "owner", Key: iam.NewIntentKey("state", "browser"), ExpiresAt: now.Add(time.Minute)}
	if err = store.SaveIntent(ctx, intent, now); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("missing account: %v", err)
	}
	if _, err = store.db.ExecContext(ctx, "INSERT INTO users(id) VALUES ('owner')"); err != nil {
		t.Fatal(err)
	}
	for _, op := range []iam.Operation{iam.Continue, iam.Link} {
		invalid := intent
		invalid.Strategy.Operation = op
		if op == iam.Link {
			invalid.UserID = ""
		}
		if err = store.SaveIntent(ctx, invalid, now); err == nil {
			t.Fatalf("accepted inconsistent %s intent", op)
		}
	}
	if err = store.SaveIntent(ctx, intent, now); err != nil {
		t.Fatal(err)
	}
	if _, err = store.db.ExecContext(ctx, "DELETE FROM users WHERE id='owner'"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.ConsumeIntent(ctx, iam.Apple, intent.Key, now); !errors.Is(err, iam.ErrIntentUnavailable) {
		t.Fatalf("deleted user's intent: %v", err)
	}
	if err = store.FindOrLink(ctx, intent.UserID, iam.ProviderIdentity{Provider: iam.Apple, Subject: "new"}); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("deleted during exchange: %v", err)
	}
}
