package oauth_test

import (
	"errors"
	"testing"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/apple"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/facebook"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/google"
)

func TestExchangerRejectsWrongProofBeforeCallingClient(t *testing.T) {
	// The clients are deliberately absent. Invalid proof must stop before HTTP.
	for _, tc := range []struct {
		name      string
		exchanger oauth.Exchanger
		proof     iam.Proof
	}{
		{"Google missing PKCE", google.Provider{}, iam.Proof{Nonce: "n"}},
		{"Google missing nonce", google.Provider{}, iam.Proof{PKCEVerifier: "v"}},
		{"Apple missing nonce", apple.Provider{}, iam.Proof{}},
		{"Apple with Google proof", apple.Provider{}, iam.Proof{Nonce: "n", PKCEVerifier: "v"}},
		{"Facebook with Apple proof", facebook.Provider{}, iam.Proof{Nonce: "n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account, err := tc.exchanger.Exchange(t.Context(), "code", tc.proof)
			if !errors.Is(err, iam.ErrInvalidCredentials) || account != (iam.ProviderAccount{}) {
				t.Fatalf("unexpected account or error: %+v, %v", account, err)
			}
		})
	}
}
