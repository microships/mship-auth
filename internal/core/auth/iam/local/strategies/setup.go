package strategies

import (
	"context"
	"errors"
	"time"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/shared"
)

type Setup struct{ Store local.SetupStore }

func validatePassword(username, password, repeat string) (string, error) {
	if password != repeat || !shared.ValidNewPassword(password) {
		return "", iam.ErrInvalidInput
	}
	if username == "" {
		return "", nil
	}
	name, ok := shared.ParseUsername(username)
	if !ok {
		return "", iam.ErrInvalidInput
	}
	return name, nil
}

func (s Setup) AddUsername(ctx context.Context, userID, username string) error {
	name, ok := shared.ParseUsername(username)
	if !ok || userID == "" {
		return iam.ErrInvalidInput
	}
	return setupError(s.Store.ClaimUsername(ctx, userID, name))
}

func (s Setup) Start(ctx context.Context, userID string, in local.PasswordSetup, expiresAt time.Time) (string, error) {
	name, err := validatePassword(in.Username, in.Password, in.RepeatPassword)
	if err != nil {
		return "", err
	}
	now := time.Now()
	if userID == "" || !expiresAt.After(now) {
		return "", iam.ErrInvalidCredentials
	}
	if limit := now.Add(iam.IntentLifetime); expiresAt.After(limit) {
		expiresAt = limit
	}
	// Another session restarting setup must invalidate the earlier password step.
	setupID := auth.RandomCode(32)
	if err := s.Store.SavePassword(ctx, userID, setupID, name, shared.HashPassword(in.Password), now, expiresAt); err != nil {
		return "", setupError(err)
	}
	return setupID, nil
}

func (s Setup) AddEmail(ctx context.Context, userID, setupID, raw string) error {
	email, ok := shared.ParseEmail(raw)
	if !ok || userID == "" || !shared.ValidCode(setupID) {
		return iam.ErrInvalidInput
	}
	return setupError(s.Store.AttachEmail(ctx, userID, setupID, email, time.Now()))
}

func setupError(err error) error {
	if errors.Is(err, iam.ErrCredentialConflict) {
		return iam.ErrAlreadyRegistered
	}
	return err
}
