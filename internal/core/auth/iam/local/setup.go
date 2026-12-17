package local

import (
	"context"
	"time"
)

type PasswordSetup struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	RepeatPassword string `json:"repeat_password"`
}

type Setup interface {
	AddUsername(ctx context.Context, userID, username string) error
	Start(ctx context.Context, userID string, input PasswordSetup, expiresAt time.Time) (string, error)
	AddEmail(ctx context.Context, userID, setupID, email string) error
}

type SetupStore interface {
	ClaimUsername(ctx context.Context, userID, username string) error
	SavePassword(ctx context.Context, userID, setupID, username string, hash []byte, now, expiresAt time.Time) error
	AttachEmail(ctx context.Context, userID, setupID, email string, now time.Time) error
}
