package federated

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth"
)

type identifier struct {
	exchanger oauth.Exchanger
	store     iam.ProviderStore
}

// Both operations exchange the code exactly once. Only the persisted intent
// determines whether to resolve a sign-in or attach a new method of access.
func (i identifier) Execute(ctx context.Context, intent iam.Intent, code string) (iam.Identity, error) {
	if code == "" || len(code) > 4096 {
		return iam.Identity{}, iam.ErrInvalidCredentials
	}
	account, err := i.exchanger.Exchange(ctx, code, intent.Proof)
	if err != nil {
		return iam.Identity{}, err
	}
	if account.Subject == "" || len(account.Subject) > 255 {
		return iam.Identity{}, iam.ErrInvalidCredentials
	}

	key := iam.ProviderIdentity{Provider: intent.Strategy.Provider, Subject: account.Subject}
	switch intent.Strategy.Operation {
	case iam.Continue:
		id, err := i.store.FindOrCreate(ctx, iam.User{ID: auth.NewUserID()}, key)
		if err != nil {
			return iam.Identity{}, err
		}
		return iam.Identity{UserID: id}, nil
	case iam.Link:
		// Linking never creates a user, changes profile data or signs in.
		return iam.Identity{}, i.store.FindOrLink(ctx, intent.UserID, key)
	default:
		return iam.Identity{}, iam.ErrInvalidInput
	}
}
