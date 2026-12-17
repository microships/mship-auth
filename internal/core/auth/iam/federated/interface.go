// Package federated coordinates external sign-in across two browser requests.
package federated

import (
	"context"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth"
)

// Provider pairs the two capabilities of one configured OAuth client.
type Provider interface {
	oauth.Issuer
	oauth.Exchanger
}

type Flow interface {
	Providers() []iam.ProviderID
	Start(context.Context, StartInput) (Challenge, error)
	Finish(context.Context, iam.ProviderID, Callback) (iam.Identity, iam.Strategy, error)
}

type Initiator interface {
	Initiate(context.Context, StartInput) (Challenge, error)
}

type Verifier interface {
	Verify(context.Context, iam.ProviderID, Callback) (iam.Intent, error)
}

type FederatedIdentifier interface {
	Execute(ctx context.Context, intent iam.Intent, code string) (iam.Identity, error)
}
