package oauth

import (
	"context"
	"net/url"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"golang.org/x/oauth2"
)

// LocalGoogle simulates a single fixed identity without network calls. Only
// assemble it on the loopback development listener with isolated storage.
type LocalGoogle struct{ Callback string }

func (g LocalGoogle) AuthCodeURL(state, nonce, challenge string) string {
	return g.Callback + "?" + url.Values{
		"state": {state}, "code": {nonce + "." + challenge},
	}.Encode()
}

func (g LocalGoogle) ExchangeCode(_ context.Context, code, nonce, verifier string) (iam.ProviderAccount, error) {
	if nonce == "" || verifier == "" || code != nonce+"."+oauth2.S256ChallengeFromVerifier(verifier) {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	return iam.ProviderAccount{Subject: "mock:google:local"}, nil
}
