package federated

import (
	"context"
	"time"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth"
)

type IntentInitiator struct {
	Intents iam.IntentStore
	Issuer  oauth.Issuer
}

// Check the same invariant before saving and after consuming an intent.
func validTarget(op iam.Operation, userID string) bool {
	switch op {
	case iam.Continue:
		return userID == ""
	case iam.Link:
		return userID != ""
	default:
		return false
	}
}

func (i IntentInitiator) Initiate(ctx context.Context, in StartInput) (Challenge, error) {
	if i.Issuer == nil || in.Strategy.Provider == "" || in.Strategy.Provider == iam.Local || !validTarget(in.Strategy.Operation, in.UserID) {
		return Challenge{}, iam.ErrInvalidInput
	}
	now := time.Now()
	expires := now.Add(iam.IntentLifetime)
	if in.Strategy.Operation == iam.Link {
		if !in.SessionExpiresAt.After(now) {
			return Challenge{}, iam.ErrInvalidCredentials
		}
		if in.SessionExpiresAt.Before(expires) {
			expires = in.SessionExpiresAt
		}
	}

	state, browser := auth.RandomCode(32), auth.RandomCode(32)
	redirect, proof := i.Issuer.Issue(state)
	intent := iam.Intent{
		Key:       iam.NewIntentKey(state, browser),
		Strategy:  in.Strategy,
		UserID:    in.UserID,
		Proof:     proof,
		ExpiresAt: expires,
	}
	if err := i.Intents.SaveIntent(ctx, intent, now); err != nil {
		return Challenge{}, err
	}
	return Challenge{URL: redirect, BrowserToken: browser}, nil
}
