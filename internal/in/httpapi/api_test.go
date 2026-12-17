package httpapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/local/strategies"
	"github.com/microships/mship-auth/internal/core/auth/users"
	"github.com/microships/mship-auth/internal/in/httpapi"
	accessjwt "github.com/microships/mship-auth/internal/out/jwt"
	"github.com/microships/mship-auth/internal/out/sqlite"
)

type fakeProvider iam.ProviderID

func (p fakeProvider) Issue(state string) (string, iam.Proof) {
	var proof iam.Proof
	if iam.ProviderID(p) == iam.Google || iam.ProviderID(p) == iam.Apple {
		proof.Nonce = "test-nonce"
	}
	if iam.ProviderID(p) == iam.Google {
		proof.PKCEVerifier = "test-verifier"
	}
	return "https://" + string(p) + ".example.test/auth?state=" + state, proof
}

func (p fakeProvider) Exchange(_ context.Context, code string, proof iam.Proof) (iam.ProviderAccount, error) {
	// Each simulated client accepts only its own provider's proof format.
	wantNonce := iam.ProviderID(p) == iam.Google || iam.ProviderID(p) == iam.Apple
	wantPKCE := iam.ProviderID(p) == iam.Google
	if (proof.Nonce != "") != wantNonce || (proof.PKCEVerifier != "") != wantPKCE {
		return iam.ProviderAccount{}, iam.ErrInvalidCredentials
	}
	return iam.ProviderAccount{Subject: code, VerifiedEmail: "person@example.com"}, nil
}

func setup(t *testing.T) (http.Handler, *sqlite.ProfileProjector) {
	t.Helper()
	return setupWithMail(t, nil)
}

func setupWithMail(t *testing.T, sender local.ConfirmationSender) (http.Handler, *sqlite.ProfileProjector) {
	t.Helper()
	store, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	readPath := filepath.Join(t.TempDir(), "read.db")
	projector, err := store.OpenProfileProjector(t.Context(), readPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { projector.Close() })
	reader, err := sqlite.OpenProfileReader(t.Context(), readPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := accessjwt.NewKeySet(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	api := httpapi.API{
		ProfileQuery:  users.ProfileQuery{Reader: reader},
		UpdateProfile: users.ChangeDisplayName{Writer: store},
		Federated: federated.NewFlow(federated.Registry{
			iam.Google:   fakeProvider(iam.Google),
			iam.Apple:    fakeProvider(iam.Apple),
			iam.Facebook: fakeProvider(iam.Facebook),
		}, store, store),
		Issuer:   accessjwt.Issuer{PrivateKey: key, Issuer: "https://auth.example.test", Audience: "test", TTL: time.Minute},
		Verifier: accessjwt.Verifier{KeySet: keys, Issuer: "https://auth.example.test", Audience: "test"},
		JWKS:     keys.JWKS, SecureCookies: true,
	}
	if sender != nil {
		api.Local = &local.Flow{
			Setup:        strategies.Setup{Store: store},
			Registration: strategies.Register{Store: store},
			Login:        strategies.Authenticate{Store: store},
			Confirmation: strategies.EmailConfirmation{Store: store, Sender: sender, Link: url.URL{Scheme: "https", Host: "auth.example.test", Path: httpapi.ConfirmationPath}}}
	}
	return api.Handler(), projector
}

func request(t *testing.T, handler http.Handler, method, endpoint string, body any, headers map[string]string, status int) *httptest.ResponseRecorder {
	t.Helper()
	var buffer bytes.Buffer
	form, isForm := body.(url.Values)
	if isForm {
		buffer.WriteString(form.Encode())
	} else if body != nil {
		if err := json.NewEncoder(&buffer).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, endpoint, &buffer)
	if isForm {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s returned %d, want %d: %s", method, r.URL.Path, w.Code, status, w.Body.String())
	}
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var result T
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestGoogleRegistrationAndAuthentication(t *testing.T) {
	handler, _ := setup(t)
	start := func(operation string) (string, map[string]string) {
		t.Helper()
		w := request(t, handler, "GET", "/v1/iam/google/"+operation+"/start", nil, nil, http.StatusSeeOther)
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
			t.Fatalf("unexpected flow cookie")
		}
		return "/v1/iam/google/callback?code=provider-subject&state=" + location.Query().Get("state"),
			map[string]string{"Cookie": cookies[0].Name + "=" + cookies[0].Value}
	}
	endpoint, cookie := start("authenticate")
	first := decode[map[string]string](t, request(t, handler, "GET", endpoint, nil, cookie, http.StatusOK))
	endpoint, cookie = start("register")
	request(t, handler, "GET", endpoint, nil, nil, http.StatusUnauthorized)
	registered := decode[iam.Identity](t, request(t, handler, "GET", endpoint, nil, cookie, http.StatusOK))
	if _, err := auth.ParseUserID(registered.UserID); err != nil {
		t.Fatal(err)
	}
	request(t, handler, "GET", endpoint, nil, cookie, http.StatusUnauthorized)
	endpoint, cookie = start("register")
	retry := decode[iam.Identity](t, request(t, handler, "GET", endpoint, nil, cookie, http.StatusOK))
	if registered != retry || first["user_id"] != registered.UserID || first["access_token"] == "" {
		t.Fatal("repeat registration changed the user ID")
	}
	endpoint, cookie = start("authenticate")
	signed := decode[map[string]string](t, request(t, handler, "GET", endpoint, nil, cookie, http.StatusOK))
	claims := decode[map[string]any](t, request(t, handler, "GET", "/v1/token/verify", nil,
		map[string]string{"Authorization": "Bearer " + signed["access_token"]}, http.StatusOK))
	jwks := request(t, handler, "GET", "/.well-known/jwks.json", nil, nil, http.StatusOK).Body.String()
	if !strings.Contains(jwks, `"alg":"RS256"`) || strings.Contains(jwks, `"d":`) {
		t.Fatalf("unexpected JWKS: %s", jwks)
	}
	if claims["sub"] != registered.UserID || len(claims) != 5 {
		t.Fatalf("provider sign-in returned the wrong subject: %+v", claims)
	}
}

func TestProtectedProfileReadAndConditionalWrite(t *testing.T) {
	handler, projector := setup(t)
	endpoint := "/v1/users/me"
	body := map[string]string{"display_name": "Lucas"}
	request(t, handler, "GET", endpoint, nil, nil, http.StatusUnauthorized)
	request(t, handler, "PATCH", endpoint, body, nil, http.StatusUnauthorized)

	w := request(t, handler, "GET", "/v1/iam/google/register/start", nil, nil, http.StatusSeeOther)
	state := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return location.Query().Get("state")
	}
	callback := "/v1/iam/google/callback?code=profile-owner&state="
	cookie := w.Result().Cookies()[0]
	identity := decode[iam.Identity](t, request(t, handler, "GET", callback+state(w), nil,
		map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}, http.StatusOK))
	w = request(t, handler, "GET", "/v1/iam/google/authenticate/start", nil, nil, http.StatusSeeOther)
	cookie = w.Result().Cookies()[0]
	signed := decode[map[string]string](t, request(t, handler, "GET", callback+state(w), nil,
		map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}, http.StatusOK))
	headers := map[string]string{"Authorization": "Bearer " + signed["access_token"]}

	request(t, handler, "GET", endpoint, nil, headers, http.StatusNotFound)
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	w = request(t, handler, "GET", endpoint, nil, headers, http.StatusOK)
	profile := decode[users.Profile](t, w)
	if profile.UserID != identity.UserID || profile.DisplayName != "" {
		t.Fatalf("unexpected initial profile: %+v", profile)
	}
	request(t, handler, "PATCH", endpoint, body, headers, http.StatusPreconditionRequired)
	headers["If-Match"] = w.Header().Get("ETag")
	modified := decode[users.Profile](t, request(t, handler, "PATCH", endpoint, body, headers, http.StatusOK))
	if modified.DisplayName != "Lucas" || modified.Version != profile.Version+1 {
		t.Fatalf("unexpected updated profile: %+v", modified)
	}
	request(t, handler, "PATCH", endpoint, map[string]string{"display_name": "Other"}, headers, http.StatusPreconditionFailed)
	stale := decode[users.Profile](t, request(t, handler, "GET", endpoint, nil, headers, http.StatusOK))
	if stale.Version != profile.Version {
		t.Fatalf("expected the read version before projection sync, got %d", stale.Version)
	}
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	latest := decode[users.Profile](t, request(t, handler, "GET", endpoint, nil, headers, http.StatusOK))
	if latest.Version != modified.Version || latest.DisplayName != "Lucas" {
		t.Fatalf("the read projection did not catch up: %+v", latest)
	}
}
