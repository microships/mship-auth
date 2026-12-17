package apple

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// Client handles the provider's HTTP requests and credentials.
type Client interface {
	AuthCodeURL(state, nonce string) string
	ExchangeCode(ctx context.Context, code, nonce string) (iam.ProviderAccount, error)
}
