package strategies

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"time"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/shared"
)

const confirmationLifetime = 30 * time.Minute

var _ local.Confirmator = EmailConfirmation{}

type EmailConfirmation struct {
	Store  local.ConfirmationStore
	Sender local.ConfirmationSender
	Link   url.URL
}

func (e EmailConfirmation) Request(ctx context.Context, input string) error {
	email, ok := shared.ParseEmail(input)
	if !ok {
		return iam.ErrInvalidInput
	}
	code := auth.RandomCode(32)
	digest := sha256.Sum256([]byte(code))
	now := time.Now()
	expires := now.Add(confirmationLifetime)
	id, err := e.Store.PrepareConfirmation(ctx, email, digest, now, expires)
	if err != nil || id == "" {
		return err
	}

	link := e.Link
	query := link.Query()
	query.Set("user_id", id)
	query.Set("code", code)
	link.RawQuery = query.Encode()
	if err := e.Sender.SendConfirmation(ctx, email, link.String()); err != nil {
		// A timeout or disconnect may occur after delivery. Keep the digest
		// until use, expiry or a later resend replaces it.
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return local.ErrDeliveryTimeout
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		return errors.Join(err, e.Store.DiscardConfirmation(cleanup, local.ConfirmationCode{UserID: id, Digest: digest}))
	}
	return nil
}

func (e EmailConfirmation) Confirm(ctx context.Context, userID, code string) error {
	if _, err := auth.ParseUserID(userID); err != nil || !shared.ValidCode(code) {
		return iam.ErrInvalidConfirmation
	}
	err := e.Store.ConfirmEmail(ctx, local.ConfirmationCode{UserID: userID, Digest: sha256.Sum256([]byte(code))}, time.Now())
	if errors.Is(err, local.ErrConfirmationUnavailable) {
		return iam.ErrInvalidConfirmation
	}
	return err
}
