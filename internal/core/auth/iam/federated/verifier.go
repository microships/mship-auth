package federated

import (
	"context"
	"errors"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	validation "github.com/microships/mship-auth/internal/core/auth/iam/shared"
)

type IntentVerifier struct {
	Intents iam.IntentStore
}

func (v IntentVerifier) Verify(ctx context.Context, provider iam.ProviderID, cb Callback) (iam.Intent, error) {
	if !validation.ValidCode(cb.State) || !validation.ValidCode(cb.BrowserToken) {
		return iam.Intent{}, iam.ErrInvalidCredentials
	}
	key := iam.NewIntentKey(cb.State, cb.BrowserToken)
	intent, err := v.Intents.ConsumeIntent(ctx, provider, key, time.Now())
	if errors.Is(err, iam.ErrIntentUnavailable) {
		return iam.Intent{}, iam.ErrInvalidCredentials
	}
	return intent, err
}
