package iam

import (
	"context"
	"errors"
	"time"
)

var (
	ErrCredentialConflict = errors.New("credential already exists")
	ErrIntentUnavailable  = errors.New("browser intent missing, expired, or consumed")
)

type User struct {
	ID               string
	Email            string
	EmailConfirmedAt *time.Time
}

type Credential struct {
	Username     string
	Email        string
	PasswordHash []byte
}

// ProviderAccount contains only claims verified by the provider adapter.
type ProviderAccount struct {
	Subject       string
	VerifiedEmail string
}

type ProviderIdentity struct {
	Provider ProviderID
	Subject  string
}

type LocalStore interface {
	CreateLocal(context.Context, User, Credential) error
	FindLocal(context.Context, string) (User, Credential, error)
}

type ProviderStore interface {
	// FindOrCreate uses candidate only when the external identity has no owner.
	FindOrCreate(ctx context.Context, candidate User, key ProviderIdentity) (string, error)
	// FindOrLink accepts an existing link to the same user and rejects reassignment.
	FindOrLink(ctx context.Context, userID string, key ProviderIdentity) error
}

type IntentStore interface {
	SaveIntent(context.Context, Intent, time.Time) error
	// ConsumeIntent atomically removes and returns a matching, unexpired attempt.
	ConsumeIntent(context.Context, ProviderID, IntentKey, time.Time) (Intent, error)
}
