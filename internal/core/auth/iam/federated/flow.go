package federated

import (
	"context"
	"maps"
	"slices"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

type providerFlow struct {
	initiator  Initiator
	identifier FederatedIdentifier
}

type flow struct {
	providers map[iam.ProviderID]providerFlow
	verifier  Verifier
}

// NewFlow gives the initiator only the issuer and the identifier only the exchanger.
func NewFlow(registry Registry, intents iam.IntentStore, store iam.ProviderStore) Flow {
	f := &flow{
		providers: make(map[iam.ProviderID]providerFlow),
		verifier:  IntentVerifier{Intents: intents},
	}
	for id, provider := range registry {
		if provider == nil || id == iam.Local || id == "" {
			continue
		}
		f.providers[id] = providerFlow{
			initiator:  IntentInitiator{Intents: intents, Issuer: provider},
			identifier: identifier{exchanger: provider, store: store},
		}
	}
	return f
}

func (f *flow) Providers() []iam.ProviderID {
	return slices.Sorted(maps.Keys(f.providers))
}

func (f *flow) Start(ctx context.Context, in StartInput) (Challenge, error) {
	provider, ok := f.providers[in.Strategy.Provider]
	if !ok {
		return Challenge{}, iam.ErrInvalidInput
	}
	return provider.initiator.Initiate(ctx, in)
}

// The verifier binds the callback route to the stored provider before exchange.
// HTTP needs the consumed strategy even when the exchange fails to clear the cookie.
func (f *flow) Finish(ctx context.Context, id iam.ProviderID, cb Callback) (iam.Identity, iam.Strategy, error) {
	provider, ok := f.providers[id]
	if !ok {
		return iam.Identity{}, iam.Strategy{}, iam.ErrInvalidInput
	}
	intent, err := f.verifier.Verify(ctx, id, cb)
	if err != nil {
		return iam.Identity{}, iam.Strategy{}, err
	}
	if intent.Strategy.Provider != id || !validTarget(intent.Strategy.Operation, intent.UserID) {
		return iam.Identity{}, intent.Strategy, iam.ErrInvalidInput
	}
	identity, err := provider.identifier.Execute(ctx, intent, cb.Code)
	return identity, intent.Strategy, err
}
