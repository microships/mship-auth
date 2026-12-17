package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/apple"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/facebook"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/google"
	"github.com/microships/mship-auth/internal/out/sqlite"
	"golang.org/x/oauth2"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func jsonResponse(body string) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestOIDCProviderExchanges(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	appleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "client"
	const nonce = "browser-nonce"
	const callback = "https://auth.example.test/callback"
	const googleIssuer = "https://accounts.google.com"
	fakeClient := func(issuer string, verifyForm func(*http.Request)) *http.Client {
		t.Helper()
		signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": issuer, "aud": clientID, "sub": "provider-user", "nonce": nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			"email": "person@example.com", "email_verified": true,
		}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Transport: transport(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodPost || request.ParseForm() != nil ||
				request.PostForm.Get("code") != "authorization-code" || request.PostForm.Get("redirect_uri") != callback {
				t.Fatal("unexpected provider code exchange")
			}
			verifyForm(request)
			return jsonResponse(`{"access_token":"test","id_token":"` + signed + `"}`)
		})}
	}
	staticKeys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
	t.Run("Google", func(t *testing.T) {
		client := NewGoogle(clientID, "client-secret", callback)
		client.verifier = oidc.NewVerifier(googleIssuer, staticKeys, &oidc.Config{ClientID: clientID})
		client.client = fakeClient(googleIssuer, func(r *http.Request) {
			if r.PostForm.Get("code_verifier") != "pkce" || r.PostForm.Get("client_secret") != "client-secret" {
				t.Fatal("missing PKCE verifier or server credentials")
			}
		})
		provider := google.Provider{Client: client}
		account, err := provider.Exchange(t.Context(), "authorization-code", iam.Proof{Nonce: nonce, PKCEVerifier: "pkce"})
		if err != nil || account.Subject != "provider-user" || account.VerifiedEmail != "person@example.com" {
			t.Fatalf("Google identity verification failed: %+v, %v", account, err)
		}
		_, err = provider.Exchange(t.Context(), "authorization-code", iam.Proof{Nonce: "expired-flow", PKCEVerifier: "pkce"})
		if !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("wrong browser nonce returned %v", err)
		}
	})
	t.Run("Apple", func(t *testing.T) {
		client := NewApple(clientID, callback, "team", "id", appleKey)
		client.verifier = oidc.NewVerifier(appleIssuer, staticKeys, &oidc.Config{ClientID: clientID})
		client.client = fakeClient(appleIssuer, func(r *http.Request) {
			parsed, err := jwt.Parse(r.PostForm.Get("client_secret"), func(secret *jwt.Token) (any, error) {
				if secret.Header["kid"] != "id" {
					t.Fatal("missing Apple signing key ID")
				}
				return &appleKey.PublicKey, nil
			}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer("team"), jwt.WithSubject(clientID), jwt.WithAudience(appleIssuer))
			if err != nil || !parsed.Valid {
				t.Fatalf("invalid Apple client secret: %v", err)
			}
		})
		provider := apple.Provider{Client: client}
		account, err := provider.Exchange(t.Context(), "authorization-code", iam.Proof{Nonce: nonce})
		if err != nil || account.Subject != "provider-user" {
			t.Fatalf("Apple identity verification failed: %+v, %v", account, err)
		}
	})
}

func TestFacebookChecksAppScopedSubject(t *testing.T) {
	client := NewFacebook("123", "secret", "https://auth.example.test/callback", "v27.0")
	appID := "123"
	client.client = &http.Client{Transport: transport(func(request *http.Request) (*http.Response, error) {
		switch request.URL.Path {
		case "/v27.0/oauth/access_token":
			if request.URL.Query().Get("code") != "authorization-code" || request.URL.Query().Get("client_secret") != "secret" {
				t.Fatal("missing Facebook authorization code")
			}
			return jsonResponse(`{"access_token":"provider-token"}`)
		case "/v27.0/debug_token":
			if request.URL.Query().Get("input_token") != "provider-token" ||
				request.Header.Get("Authorization") != "Bearer 123|secret" {
				t.Fatal("missing Facebook token inspection credentials")
			}
			return jsonResponse(`{"data":{"app_id":` + appID + `,"user_id":"456","type":"USER","is_valid":true}}`)
		default:
			t.Fatalf("unexpected Facebook endpoint: %s", request.URL.Path)
			return nil, nil
		}
	})}
	provider := facebook.Provider{Client: client}
	account, err := provider.Exchange(t.Context(), "authorization-code", iam.Proof{})
	if err != nil || account.Subject != "456" {
		t.Fatalf("Facebook identity verification failed: %+v, %v", account, err)
	}
	appID = "789"
	_, err = provider.Exchange(t.Context(), "authorization-code", iam.Proof{})
	if !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("other app returned %v", err)
	}
}

func TestAuthorizationURLs(t *testing.T) {
	const redirect = "https://auth.example.test/callback"
	for _, tc := range []struct {
		name        string
		provider    federated.Provider
		scope       string
		mode        string
		nonce, pkce bool
	}{
		{"google", google.Provider{Client: NewGoogle("client", "secret", redirect)}, "openid email", "", true, true},
		{"apple", apple.Provider{Client: NewApple("client", redirect, "team", "key", nil)}, "email", "form_post", true, false},
		{"facebook", facebook.Provider{Client: NewFacebook("client", "secret", redirect, "v27.0")}, "", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "auth.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			provider := iam.ProviderID(tc.name)
			service := federated.NewFlow(federated.Registry{provider: tc.provider}, db, db)
			if enabled := service.Providers(); len(enabled) != 1 || enabled[0] != provider {
				t.Fatalf("expected only %s to be enabled, got %v", provider, enabled)
			}
			key := iam.Strategy{Provider: provider, Operation: iam.Continue}
			challenge, err := service.Start(ctx, federated.StartInput{Strategy: key})
			if err != nil {
				t.Fatal(err)
			}
			redirectURL := challenge.URL
			u, err := url.Parse(redirectURL)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			intent, err := db.ConsumeIntent(ctx, provider, iam.NewIntentKey(q.Get("state"), challenge.BrowserToken), time.Now())
			if err != nil || intent.Strategy != key {
				t.Fatalf("missing matching intent for %s: %v", provider, err)
			}
			proof := intent.Proof
			if q.Get("client_id") != "client" || q.Get("state") == "" || q.Get("redirect_uri") != redirect ||
				q.Get("response_type") != "code" || q.Get("response_mode") != tc.mode || q.Get("scope") != tc.scope ||
				q.Has("client_secret") || q.Has("code_verifier") {
				t.Fatal("incorrect authorization parameters")
			}
			if (proof.Nonce != "") != tc.nonce || q.Get("nonce") != proof.Nonce {
				t.Fatal("unexpected nonce")
			}
			if tc.pkce {
				if len(proof.PKCEVerifier) != 43 || q.Get("code_challenge_method") != "S256" ||
					q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(proof.PKCEVerifier) ||
					strings.Contains(redirectURL, proof.PKCEVerifier) {
					t.Fatal("invalid PKCE challenge")
				}
			} else if proof.PKCEVerifier != "" || q.Has("code_challenge") {
				t.Fatal("unexpected PKCE parameters")
			}
		})
	}
}

func TestMissingIssuedAtIsRejected(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://accounts.google.com"
	verifier := oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{ClientID: "client"})
	raw, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer, "aud": "client", "sub": "subject", "nonce": "expected", "exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = verifyIDToken(t.Context(), verifier, raw, "expected", "client"); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("missing iat returned %v", err)
	}
}
