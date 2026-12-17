package oauth

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// Exchanger redeems a code and returns a verified account.
// The client credentials stay in the configured server adapter.
type Exchanger interface {
	Exchange(ctx context.Context, code string, proof iam.Proof) (iam.ProviderAccount, error)
}
