package oauth

import (
	"context"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const providerTimeout = 8 * time.Second

type Google struct {
	client   *http.Client
	config   oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func NewGoogle(clientID, secret, redirect string) Google {
	client := HTTPClient()
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), "https://www.googleapis.com/oauth2/v3/certs")
	return Google{
		client: client,
		config: oauth2.Config{
			ClientID: clientID, ClientSecret: secret, RedirectURL: redirect,
			Endpoint: oauth2.Endpoint{AuthURL: google.Endpoint.AuthURL, TokenURL: google.Endpoint.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
			Scopes:   []string{"openid", "email"},
		},
		verifier: oidc.NewVerifier("https://accounts.google.com", keys, &oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{"RS256"}}),
	}
}

func (g Google) AuthCodeURL(state, nonce, challenge string) string {
	return g.config.AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}

func (g Google) ExchangeCode(ctx context.Context, code, nonce, verifier string) (iam.ProviderAccount, error) {
	if code == "" || nonce == "" || verifier == "" {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.client)
	response, err := g.config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return iam.ProviderAccount{}, exchangeError(err)
	}
	return verifyIDToken(ctx, g.verifier, tokenFrom(response), nonce, g.config.ClientID)
}
