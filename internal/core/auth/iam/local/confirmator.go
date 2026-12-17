package local

import (
	"context"
	"time"
)

type Confirmator interface {
	Request(ctx context.Context, email string) error
	Confirm(ctx context.Context, userID, code string) error
}

type ConfirmationStore interface {
	PrepareConfirmation(context.Context, string, [32]byte, time.Time, time.Time) (string, error)
	DiscardConfirmation(context.Context, ConfirmationCode) error
	ConfirmEmail(context.Context, ConfirmationCode, time.Time) error
}

type ConfirmationSender interface {
	SendConfirmation(context.Context, string, string) error
}
