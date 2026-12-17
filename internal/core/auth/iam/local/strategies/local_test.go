package strategies_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/local/strategies"
)

type memoryLocalStore struct {
	users       map[string]iam.User
	credentials map[string]iam.Credential
}

func newMemoryLocalStore() *memoryLocalStore {
	return &memoryLocalStore{
		users:       make(map[string]iam.User),
		credentials: make(map[string]iam.Credential),
	}
}

func (m *memoryLocalStore) CreateLocal(_ context.Context, user iam.User, cred iam.Credential) error {
	if _, exists := m.credentials[cred.Email]; exists {
		return iam.ErrCredentialConflict
	}
	m.users[cred.Email] = user
	m.credentials[cred.Email] = cred
	return nil
}

func (m *memoryLocalStore) FindLocal(_ context.Context, email string) (iam.User, iam.Credential, error) {
	return m.users[email], m.credentials[email], nil
}

func TestLocalRegistrationAndAuthentication(t *testing.T) {
	store := newMemoryLocalStore()

	register := strategies.Register{Store: store}
	authenticate := strategies.Authenticate{Store: store}

	if _, err := register.Execute(t.Context(), &local.Registration{Username: "abc", RepeatPassword: "short", Email: "a@example.com", Password: "short"}); !errors.Is(err, iam.ErrInvalidInput) {
		t.Fatalf("short password returned %v", err)
	}
	input := local.Registration{Username: "Person", Email: "Person@Example.COM", Password: "a long example passphrase", RepeatPassword: "a long example passphrase"}
	login := local.Login{Userfield: input.Email, Password: input.Password}
	id, err := register.Execute(t.Context(), &input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ParseUserID(id.UserID); err != nil {
		t.Fatalf("invalid generated user ID: %v", err)
	}
	if _, err := register.Execute(t.Context(), &input); !errors.Is(err, iam.ErrAlreadyRegistered) {
		t.Fatalf("duplicate registration returned %v", err)
	}
	if _, err := authenticate.Execute(t.Context(), &login); !errors.Is(err, iam.ErrEmailUnconfirmed) {
		t.Fatalf("unconfirmed sign-in returned %v", err)
	}
	if _, err := authenticate.Execute(t.Context(), &local.Login{Userfield: "unknown@example.com", Password: input.Password}); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("unknown user returned %v", err)
	}

	confirmedAt := time.Now().UTC()
	user := store.users["person@example.com"]
	user.EmailConfirmedAt = &confirmedAt
	store.users["person@example.com"] = user

	signed, err := authenticate.Execute(t.Context(), &login)
	if err != nil || signed != id {
		t.Fatalf("confirmed sign-in returned %+v, %v", signed, err)
	}
	if _, err := authenticate.Execute(t.Context(), &local.Login{Userfield: input.Email, Password: "wrong passphrase value"}); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("wrong password returned %v", err)
	}
}
