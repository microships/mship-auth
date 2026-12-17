package sqlite

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func TestSetupExpiryAndConflict(t *testing.T) {
	ctx := t.Context()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().Truncate(time.Second)
	expires := now.Add(time.Minute)
	for _, id := range []string{"a", "b"} {
		if _, err := store.FindOrCreate(ctx, iam.User{ID: id}, iam.ProviderIdentity{Provider: iam.Google, Subject: id}); err != nil {
			t.Fatal(err)
		}
		if err := store.SavePassword(ctx, id, "setup", "account"+id, []byte("hash"), now, expires); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.AttachEmail(ctx, "a", "setup", "test@example.test", now); err != nil {
		t.Fatal(err)
	}
	if err := store.AttachEmail(ctx, "b", "setup", "test@example.test", now); !errors.Is(err, iam.ErrCredentialConflict) {
		t.Fatalf("email conflict: %v", err)
	}
	if err := store.AttachEmail(ctx, "b", "setup", "second@example.test", expires); !errors.Is(err, iam.ErrInvalidInput) {
		t.Fatalf("expired setup: %v", err)
	}
	if user, _, err := store.FindLocal(ctx, "second@example.test"); err != nil || user.ID != "" {
		t.Fatal("expired password granted access")
	}
	if user, _, err := store.FindLocal(ctx, "test@example.test"); err != nil || user.ID != "a" {
		t.Fatal("conflict changed original email owner")
	}
}
