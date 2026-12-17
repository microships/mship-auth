package google

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func (p Provider) Exchange(ctx context.Context, code string, proof iam.Proof) (iam.ProviderAccount, error) {
	if code == "" || proof.Nonce == "" || proof.PKCEVerifier == "" {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	return p.Client.ExchangeCode(ctx, code, proof.Nonce, proof.PKCEVerifier)
}
