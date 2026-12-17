package oauth

import (
	"context"
	"crypto/ecdsa"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"golang.org/x/oauth2"
)

const appleIssuer = "https://appleid.apple.com"

type Apple struct {
	client   *http.Client
	config   oauth2.Config
	verifier *oidc.IDTokenVerifier
	teamID   string
	keyID    string
	key      *ecdsa.PrivateKey
}

func NewApple(clientID, redirect, teamID, keyID string, key *ecdsa.PrivateKey) Apple {
	client := HTTPClient()
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), appleIssuer+"/auth/keys")
	return Apple{
		client: client,
		config: oauth2.Config{
			ClientID: clientID, RedirectURL: redirect, Scopes: []string{"email"},
			Endpoint: oauth2.Endpoint{AuthURL: appleIssuer + "/auth/authorize", TokenURL: appleIssuer + "/auth/token", AuthStyle: oauth2.AuthStyleInParams},
		},
		verifier: oidc.NewVerifier(appleIssuer, keys, &oidc.Config{ClientID: clientID, SupportedSigningAlgs: []string{"RS256"}}),
		teamID:   teamID, keyID: keyID, key: key,
	}
}

func (a Apple) AuthCodeURL(state, nonce string) string {
	return a.config.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce), oauth2.SetAuthURLParam("response_mode", "form_post"))
}

func (a Apple) ExchangeCode(ctx context.Context, code, nonce string) (iam.ProviderAccount, error) {
	if code == "" || nonce == "" {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	now := time.Now()
	clientSecret := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
		Issuer: a.teamID, Subject: a.config.ClientID, Audience: jwt.ClaimStrings{appleIssuer},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
	})
	clientSecret.Header["kid"] = a.keyID
	config := a.config
	var err error
	config.ClientSecret, err = clientSecret.SignedString(a.key)
	if err != nil {
		return iam.ProviderAccount{}, iam.ErrProviderUnavailable
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, a.client)
	response, err := config.Exchange(ctx, code)
	if err != nil {
		return iam.ProviderAccount{}, exchangeError(err)
	}
	return verifyIDToken(ctx, a.verifier, tokenFrom(response), nonce, config.ClientID)
}
