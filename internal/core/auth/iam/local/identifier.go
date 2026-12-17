// Package local defines password accounts and their confirmation flow.
package local

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// LocalIdentifier keeps registration and login inputs distinct at compile time.
type LocalIdentifier[T any] interface {
	Execute(context.Context, *T) (iam.Identity, error)
}
