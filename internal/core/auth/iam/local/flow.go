package local

import (
	"context"
	"errors"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// Flow coordinates password registration and confirmation. Only Login grants access.
type Flow struct {
	Registration LocalIdentifier[Registration]
	Login        LocalIdentifier[Login]
	Confirmation Confirmator
	Setup        Setup
}

func (f Flow) Register(ctx context.Context, in Registration) error {
	_, err := f.Registration.Execute(ctx, &in)
	if errors.Is(err, iam.ErrAlreadyRegistered) {
		// Never overwrite a password or send a confirmation to a different account
		// on a username conflict. The separate resend endpoint accepts only email.
		return nil
	}
	if err != nil {
		return err
	}
	return f.Confirmation.Request(ctx, in.Email)
}
