package strategies

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/shared"
)

type Authenticate struct{ Store iam.LocalStore }

func (s Authenticate) Execute(ctx context.Context, input *local.Login) (iam.Identity, error) {
	if input == nil || !shared.ValidPasswordInput(input.Password) {
		return iam.Identity{}, iam.ErrInvalidCredentials
	}
	field, ok := shared.ParseUserfield(input.Userfield)
	if !ok {
		return iam.Identity{}, iam.ErrInvalidCredentials
	}
	user, credential, err := s.Store.FindLocal(ctx, field)
	if err != nil {
		return iam.Identity{}, err
	}
	if user.ID != "" && user.EmailConfirmedAt == nil {
		// Skip the real password hash, keeping the same Argon2 cost as an unknown account.
		shared.PasswordMatches(input.Password, nil)
		return iam.Identity{}, iam.ErrEmailUnconfirmed
	}
	if !shared.PasswordMatches(input.Password, credential.PasswordHash) || user.ID == "" {
		return iam.Identity{}, iam.ErrInvalidCredentials
	}
	return iam.Identity{UserID: user.ID}, nil
}
