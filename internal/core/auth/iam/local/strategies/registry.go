package strategies

import (
	"context"
	"errors"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/shared"
)

type Register struct{ Store iam.LocalStore }

func (s Register) Execute(ctx context.Context, input *local.Registration) (iam.Identity, error) {
	if input == nil {
		return iam.Identity{}, iam.ErrInvalidInput
	}
	username, err := validatePassword(input.Username, input.Password, input.RepeatPassword)
	if err != nil {
		return iam.Identity{}, err
	}
	email, ok := shared.ParseEmail(input.Email)
	if !ok {
		return iam.Identity{}, iam.ErrInvalidInput
	}
	user := iam.User{ID: auth.NewUserID(), Email: email}
	credential := iam.Credential{Username: username, Email: email, PasswordHash: shared.HashPassword(input.Password)}
	if err := s.Store.CreateLocal(ctx, user, credential); err != nil {
		if errors.Is(err, iam.ErrCredentialConflict) {
			return iam.Identity{}, iam.ErrAlreadyRegistered
		}
		return iam.Identity{}, err
	}
	return iam.Identity{UserID: user.ID}, nil
}
