package facebook

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func (p Provider) Exchange(ctx context.Context, code string, proof iam.Proof) (iam.ProviderAccount, error) {
	if code == "" || proof != (iam.Proof{}) {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	return p.Client.ExchangeCode(ctx, code)
}
