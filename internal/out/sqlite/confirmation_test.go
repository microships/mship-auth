package sqlite_test

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/local/strategies"
	"github.com/microships/mship-auth/internal/out/sqlite"
)

type mailbox struct {
	link string
}

func (m *mailbox) SendConfirmation(_ context.Context, _, link string) error {
	m.link = link
	return nil
}

func TestOnlyLocalCredentialsCanConfirmEmail(t *testing.T) {
	ctx := t.Context()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	inbox := &mailbox{}
	email := strategies.EmailConfirmation{
		Store: store, Sender: inbox,
		Link: url.URL{Scheme: "https", Host: "auth.example.test", Path: "/confirm"},
	}
	input := local.Registration{Username: "person", RepeatPassword: "a long example passphrase", Email: "person@example.com", Password: "a long example passphrase"}
	_, err = store.FindOrCreate(ctx, iam.User{ID: auth.NewUserID(), Email: input.Email}, iam.ProviderIdentity{Provider: iam.Google, Subject: "google-user"})
	if err != nil {
		t.Fatal(err)
	}
	if err := email.Request(ctx, input.Email); err != nil || inbox.link != "" {
		t.Fatalf("expected no confirmation for a federated-only account, got error %v", err)
	}

	field := local.Login{Userfield: input.Email, Password: input.Password}
	register := strategies.Register{Store: store}
	login := strategies.Authenticate{Store: store}
	registered, err := register.Execute(ctx, &input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := login.Execute(ctx, &field); !errors.Is(err, iam.ErrEmailUnconfirmed) {
		t.Fatalf("login before confirmation returned %v", err)
	}
	if err := email.Request(ctx, input.Email); err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(inbox.link)
	if err != nil {
		t.Fatal(err)
	}
	userID, code := link.Query().Get("user_id"), link.Query().Get("code")
	if userID != registered.UserID || code == "" {
		t.Fatal("expected a link for the local user")
	}
	if err := email.Confirm(ctx, userID, code); err != nil {
		t.Fatal(err)
	}
	if err := email.Confirm(ctx, userID, code); !errors.Is(err, iam.ErrInvalidConfirmation) {
		t.Fatalf("link reuse returned %v", err)
	}
	id, err := login.Execute(ctx, &field)
	if err != nil || id != registered {
		t.Fatalf("login after confirmation returned %+v, %v", id, err)
	}
}
