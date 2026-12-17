package oauth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/google"
	"github.com/microships/mship-auth/internal/out/sqlite"
	"golang.org/x/oauth2"
)

// Close the database between the redirect and callback so only persisted
// values can link Google's authorization URL to the code exchange.
func TestGoogleCallbackAfterRestart(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "primary.db")
	db, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "test-client"
	const callbackURL = "https://auth.example.test/v1/iam/google/callback"
	start := federated.NewFlow(federated.Registry{iam.Google: google.Provider{Client: NewGoogle(clientID, "secret", callbackURL)}}, db, db)
	redirect, err := start.Start(ctx, federated.StartInput{Strategy: iam.Strategy{Provider: iam.Google, Operation: iam.Continue}})
	closeErr := db.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("start: %v, close: %v", err, closeErr)
	}

	u, err := url.Parse(redirect.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	const issuer = "https://accounts.google.com"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer, "aud": clientID, "sub": "google-user", "nonce": q.Get("nonce"),
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate Google's signing keys and token endpoint. All other code is real.
	client := NewGoogle(clientID, "secret", callbackURL)
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	client.verifier = oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: clientID})
	exchanges := 0
	client.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		exchanges++
		if r.ParseForm() != nil || r.PostForm.Get("code") != "single-use-code" ||
			oauth2.S256ChallengeFromVerifier(r.PostForm.Get("code_verifier")) != q.Get("code_challenge") {
			t.Fatal("code or PKCE verifier did not match the original request")
		}
		return jsonResponse(`{"access_token":"test","id_token":"` + signed + `"}`)
	})

	reopened, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	flow := federated.NewFlow(federated.Registry{iam.Google: google.Provider{Client: client}}, reopened, reopened)
	cb := federated.Callback{State: q.Get("state"), BrowserToken: redirect.BrowserToken, Code: "single-use-code"}
	id, strategy, err := flow.Finish(ctx, iam.Google, cb)
	if err != nil || strategy.Operation != iam.Continue || id.UserID == "" {
		t.Fatalf("callback failed: %v", err)
	}
	mapped, err := reopened.FindOrCreate(ctx, iam.User{ID: "unexpected"}, iam.ProviderIdentity{Provider: iam.Google, Subject: "google-user"})
	if err != nil || mapped != id.UserID {
		t.Fatalf("missing Google account mapping: %v", err)
	}
	if _, _, err := flow.Finish(ctx, iam.Google, cb); !errors.Is(err, iam.ErrInvalidCredentials) || exchanges != 1 {
		t.Fatalf("replay returned %v after %d exchanges", err, exchanges)
	}
}
