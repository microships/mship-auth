package facebook

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// Client handles the provider's HTTP requests and credentials.
type Client interface {
	AuthCodeURL(state string) string
	ExchangeCode(ctx context.Context, code string) (iam.ProviderAccount, error)
}
