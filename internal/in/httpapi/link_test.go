package httpapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/token"
	"github.com/microships/mship-auth/internal/in/httpapi"
)

func callback(t *testing.T, h http.Handler, provider string, params url.Values, headers map[string]string, status int) *httptest.ResponseRecorder {
	t.Helper()
	path := "/v1/iam/" + provider + "/callback"
	if provider == "apple" {
		return request(t, h, "POST", path, params, headers, status)
	}
	return request(t, h, "GET", path+"?"+params.Encode(), nil, headers, status)
}

func signIn(t *testing.T, h http.Handler, provider string) string {
	t.Helper()
	params, headers := beginAttempt(t, h, provider, "continue")
	params.Set("operation", "link")
	params.Set("user_id", "untrusted")
	response := callback(t, h, provider, params, headers, 200)
	return decode[map[string]string](t, response)["access_token"]
}

func beginLink(t *testing.T, h http.Handler, provider, access string) (url.Values, map[string]string) {
	t.Helper()
	w := request(t, h, "POST", "/v1/iam/"+provider+"/link", nil, map[string]string{"Authorization": "Bearer " + access}, 200)
	raw := decode[map[string]string](t, w)["url"]
	location, err := url.Parse(raw)
	if err != nil || location.Hostname() != provider+".example.test" || strings.Contains(raw, access) || location.Query().Get("state") == "" {
		t.Fatal("expected provider URL with a state and no access token")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly {
		t.Fatal("missing browser binding")
	}
	// The callback cannot override the operation or the target from the verified JWT.
	params := url.Values{"state": {location.Query().Get("state")}, "code": {"same-subject"}, "operation": {"continue"}, "user_id": {"untrusted"}}
	return params, map[string]string{"Cookie": cookies[0].Name + "=" + cookies[0].Value}
}

func TestLinkAllProviders(t *testing.T) {
	for _, provider := range []string{"apple", "google", "facebook"} {
		t.Run(provider, func(t *testing.T) {
			h, _ := setup(t)
			source := "google"
			if provider == source {
				source = "apple"
			}
			access := signIn(t, h, source)
			owner := subject(t, h, access)
			for range 2 {
				params, headers := beginLink(t, h, provider, access)
				callback(t, h, provider, params, nil, 401)
				result := decode[map[string]any](t, callback(t, h, provider, params, headers, 200))
				if len(result) != 2 || result["linked"] != true || result["provider"] != provider {
					t.Fatalf("expected a link confirmation without a token, got %v", result)
				}
				callback(t, h, provider, params, headers, 401)
			}
			if got := subject(t, h, signIn(t, h, provider)); got != owner {
				t.Fatal("linked identity signed in as a different user")
			}
		})
	}
}

func TestLinkAppleAlreadyBelongsToAnotherUser(t *testing.T) {
	h, _ := setup(t)
	google := signIn(t, h, "google")
	a, b := subject(t, h, google), subject(t, h, signIn(t, h, "apple"))
	if a == b {
		t.Fatal("matching emails should not merge users")
	}
	params, headers := beginLink(t, h, "apple", google)
	params.Set("user_id", b)
	conflict := decode[map[string]string](t, callback(t, h, "apple", params, headers, 409))
	if conflict["error"] != "identity_already_linked" || len(conflict) != 1 {
		t.Fatal("expected conflict without owner details")
	}
	callback(t, h, "apple", params, headers, 401)
	if subject(t, h, signIn(t, h, "apple")) != b || subject(t, h, signIn(t, h, "google")) != a {
		t.Fatal("conflict changed the original owners")
	}
}

func TestLinkRequiresAuthenticatedStart(t *testing.T) {
	h, _ := setup(t)
	const path = "/v1/iam/apple/link"
	request(t, h, "GET", path+"/start", nil, nil, 400)
	request(t, h, "POST", path, nil, nil, 401)
	request(t, h, "POST", path, nil, map[string]string{"Authorization": "Bearer invalid"}, 401)
	headers := map[string]string{"Authorization": "Bearer " + signIn(t, h, "google")}
	request(t, h, "POST", path, map[string]string{"user_id": "another"}, headers, 400)
	request(t, h, "POST", path+"?user_id=another", nil, headers, 400)
}

type olderSession struct{}

func (olderSession) Execute(context.Context, string) (token.Claims, error) {
	return token.Claims{Subject: "owner", IssuedAt: time.Now().Add(-6 * time.Minute), ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func TestLinkRequiresRecentSignIn(t *testing.T) {
	api := httpapi.API{Verifier: olderSession{}, Federated: federated.NewFlow(federated.Registry{iam.Apple: fakeProvider(iam.Apple)}, nil, nil)}
	w := request(t, api.Handler(), "POST", "/v1/iam/apple/link", nil, map[string]string{"Authorization": "Bearer older"}, 403)
	if len(w.Result().Cookies()) != 0 || decode[map[string]string](t, w)["error"] != "reauthentication_required" {
		t.Fatal("expected reauthentication before issuing a challenge")
	}
}
