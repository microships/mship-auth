package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func TestFederatedRoutes(t *testing.T) {
	handler, _ := setup(t)
	for _, path := range []string{"/v1/iam/local/register", "/v1/iam/local/authenticate", "/v1/iam/email/confirmation", "/v1/iam/email/confirm", "/v1/iam/other/callback"} {
		request(t, handler, "POST", path, nil, nil, http.StatusNotFound)
	}
	for _, path := range []string{"/v1/iam/email/confirm", "/v1/iam/local/register/start", "/v1/iam/other/callback", "/v1/iam/other/authenticate/start"} {
		request(t, handler, "GET", path, nil, nil, http.StatusNotFound)
	}
	request(t, handler, "POST", "/v1/iam/google/callback", nil, nil, http.StatusMethodNotAllowed)
	request(t, handler, "GET", "/v1/iam/google/unknown/start", nil, nil, http.StatusBadRequest)
}

func TestCallbackRejectsAmbiguousOrDeniedResponses(t *testing.T) {
	handler, _ := setup(t)
	for _, params := range []string{"error=access_denied&code=ignored", "code=one&code=two", "code="} {
		w := request(t, handler, "GET", "/v1/iam/google/register/start", nil, nil, http.StatusSeeOther)
		location, err := w.Result().Location()
		if err != nil {
			t.Fatal(err)
		}
		cookie := w.Result().Cookies()[0]
		headers := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}
		path := "/v1/iam/google/callback?state=" + location.Query().Get("state") + "&"
		w = request(t, handler, "GET", path+params, nil, headers, http.StatusUnauthorized)
		if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge >= 0 {
			t.Fatal("consumed flow cookie was not cleared")
		}
		request(t, handler, "GET", path+"code=retry", nil, headers, http.StatusUnauthorized)
	}
}

func TestDuplicateStateDoesNotSelectAnAttempt(t *testing.T) {
	handler, _ := setup(t)
	w := request(t, handler, "GET", "/v1/iam/google/register/start", nil, nil, http.StatusSeeOther)
	location, err := w.Result().Location()
	if err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	headers := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}
	path := "/v1/iam/google/callback?code=ok&state=" + location.Query().Get("state")
	request(t, handler, "GET", path+"&state=another", nil, headers, http.StatusUnauthorized)
	id := decode[iam.Identity](t, request(t, handler, "GET", path+"&operation=authenticate", nil, headers, http.StatusOK))
	if id.UserID == "" {
		t.Fatal("expected original attempt to remain available")
	}
}

func beginAttempt(t *testing.T, h http.Handler, provider, operation string) (url.Values, map[string]string) {
	t.Helper()
	root := "/v1/iam/" + provider
	w := request(t, h, "GET", root+"/"+operation+"/start", nil, nil, http.StatusSeeOther)
	location, err := w.Result().Location()
	if err != nil {
		t.Fatal(err)
	}
	if location.Hostname() != provider+".example.test" {
		t.Fatalf("expected %s redirect, got %s", provider, location.Hostname())
	}
	state := location.Query().Get("state")
	cookies := w.Result().Cookies()
	if state == "" || len(cookies) != 1 {
		t.Fatal("missing state or cookie")
	}
	c := cookies[0]
	mode := http.SameSiteLaxMode
	if provider == "apple" {
		mode = http.SameSiteNoneMode
	}
	if c.Name != "oauth_"+provider || c.Path != root+"/callback" || !c.HttpOnly || !c.Secure || c.SameSite != mode {
		t.Fatal("incorrect browser binding")
	}
	// All three test clients return the same subject and email.
	return url.Values{"state": {state}, "code": {"same-subject"}}, map[string]string{"Cookie": c.Name + "=" + c.Value}
}

func TestFederatedIdentitiesAreScopedToProvider(t *testing.T) {
	handler, _ := setup(t)
	seen := map[string]bool{}
	for _, provider := range []string{"google", "facebook", "apple"} {
		finish := func(operation string) *httptest.ResponseRecorder {
			t.Helper()
			params, headers := beginAttempt(t, handler, provider, operation)
			params.Set("operation", "authenticate")
			return callback(t, handler, provider, params, headers, http.StatusOK)
		}
		id := decode[iam.Identity](t, finish("register")).UserID
		if id == "" || seen[id] {
			t.Fatalf("%s reused another provider's identity", provider)
		}
		seen[id] = true
		signed := decode[map[string]string](t, finish("authenticate"))
		claims := decode[map[string]any](t, request(t, handler, "GET", "/v1/token/verify", nil, map[string]string{"Authorization": "Bearer " + signed["access_token"]}, http.StatusOK))
		if claims["sub"] != id {
			t.Fatalf("wrong subject for %s", provider)
		}
	}
}

func TestCallbackCannotSwitchProviders(t *testing.T) {
	h, _ := setup(t)
	values, headers := beginAttempt(t, h, "google", "register")
	wrong := map[string]string{"Cookie": "oauth_facebook=" + strings.TrimPrefix(headers["Cookie"], "oauth_google=")}
	request(t, h, "GET", "/v1/iam/facebook/callback?"+values.Encode(), nil, wrong, http.StatusUnauthorized)
	request(t, h, "GET", "/v1/iam/google/callback?"+values.Encode(), nil, headers, http.StatusOK)
}

func TestAppleConsumesOnlyPostedFields(t *testing.T) {
	h, _ := setup(t)
	values, headers := beginAttempt(t, h, "apple", "register")
	const path = "/v1/iam/apple/callback"
	request(t, h, "GET", path+"?"+values.Encode(), nil, headers, http.StatusMethodNotAllowed)
	request(t, h, "POST", path+"?"+values.Encode(), url.Values{}, headers, http.StatusUnauthorized)
	w := request(t, h, "POST", path+"?state=ignore&error=ignore", values, headers, http.StatusOK)
	if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge >= 0 || cookies[0].SameSite != http.SameSiteNoneMode || !cookies[0].Secure {
		t.Fatal("missing Apple cookie deletion")
	}
	request(t, h, "POST", path, values, headers, http.StatusUnauthorized)
	values, headers = beginAttempt(t, h, "apple", "register")
	values.Set("error", "user_cancelled_authorize")
	request(t, h, "POST", path, values, headers, http.StatusUnauthorized)
	values.Del("error")
	request(t, h, "POST", path, values, headers, http.StatusUnauthorized)
}
