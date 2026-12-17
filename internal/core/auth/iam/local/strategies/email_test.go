package strategies_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/local/strategies"
)

type stubConfirmationStore struct {
	userID    string
	digest    [32]byte
	discarded bool
}

func (s *stubConfirmationStore) PrepareConfirmation(_ context.Context, _ string, digest [32]byte, _, _ time.Time) (string, error) {
	s.digest = digest
	return s.userID, nil
}

func (s *stubConfirmationStore) DiscardConfirmation(_ context.Context, _ local.ConfirmationCode) error {
	s.discarded = true
	return nil
}

func (s *stubConfirmationStore) ConfirmEmail(_ context.Context, code local.ConfirmationCode, _ time.Time) error {
	if code.UserID != s.userID || code.Digest != s.digest {
		return local.ErrConfirmationUnavailable
	}
	return nil
}

type stubSender struct {
	err error
}

func (s stubSender) SendConfirmation(_ context.Context, _, _ string) error { return s.err }

func TestEmailConfirmationDiscardsCodeOnDeliveryFailure(t *testing.T) {
	store := &stubConfirmationStore{userID: auth.NewUserID()}
	link, _ := url.Parse("https://auth.example.test/v1/iam/email/confirm")
	confirmation := strategies.EmailConfirmation{
		Store:  store,
		Sender: stubSender{err: errors.New("smtp unavailable")},
		Link:   *link,
	}
	if err := confirmation.Request(t.Context(), "person@example.com"); err == nil {
		t.Fatal("expected delivery error")
	}
	if !store.discarded {
		t.Fatal("expected confirmation code to be discarded when delivery fails")
	}
	if err := confirmation.Confirm(t.Context(), "bad-id", "short"); !errors.Is(err, iam.ErrInvalidConfirmation) {
		t.Fatalf("invalid confirmation input returned %v", err)
	}
}
