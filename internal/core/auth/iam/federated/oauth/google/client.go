package google

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// Client handles the provider's HTTP requests and credentials.
type Client interface {
	AuthCodeURL(state, nonce, challenge string) string
	ExchangeCode(ctx context.Context, code, nonce, verifier string) (iam.ProviderAccount, error)
}
