package httpapi_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/in/httpapi"
)

const (
	usernamePath = "/v1/iam/local/username"
	passwordPath = "/v1/iam/local/password"
	emailPath    = "/v1/iam/local/email"
	loginPath    = "/v1/iam/local/authenticate"
)

// One database and one signing key throughout. External providers and mail
// delivery are simulated. No external accounts, network or secrets are needed.
func TestIAMStory(t *testing.T) {
	mail := &inbox{}
	h, projector := setupWithMail(t, mail)
	google := signIn(t, h, "google")
	owner := subject(t, h, google)
	if err := projector.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	profile := decode[map[string]any](t, request(t, h, "GET", "/v1/users/me", nil, map[string]string{"Authorization": "Bearer " + google}, 200))
	if _, ok := profile["email"]; ok {
		t.Fatal("copied email from Google")
	}
	if subject(t, h, signIn(t, h, "google")) != owner {
		t.Fatal("second Google login changed the user")
	}
	t.Log("1. Google creates U1, then finds U1 again")
	auth := map[string]string{"Authorization": "Bearer " + google}
	const password = "only for this temporary account"
	const email = "lucas@example.test"
	login := func(field string, status int) string {
		t.Helper()
		w := request(t, h, "POST", loginPath, local.Login{Userfield: field, Password: password}, nil, status)
		if status == 200 {
			return decode[map[string]string](t, w)["access_token"]
		}
		return ""
	}
	login("person@example.com", 401)
	request(t, h, "POST", usernamePath, map[string]string{"username": "Lucas"}, auth, 204)
	login("lucas", 401)
	setup := local.PasswordSetup{Password: password, RepeatPassword: password}
	id := decode[map[string]string](t, request(t, h, "POST", passwordPath, setup, auth, 200))["setup_id"]
	login("lucas", 401)
	request(t, h, "POST", emailPath, map[string]string{"email": email, "setup_id": id}, auth, 202)
	login(email, 401)
	t.Log("2. No local access without password, email and confirmation")
	link, err := url.Parse(mail.link)
	if err != nil || mail.count != 1 || mail.email != email || link.Query().Get("user_id") != owner {
		t.Fatal("wrong confirmation recipient")
	}
	// Continue from a second peer after the first client's burst of setup requests.
	original := h
	h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "192.0.2.8:50123"
		original.ServeHTTP(w, r)
	})
	request(t, h, "POST", httpapi.ConfirmationPath, link.Query(), nil, 200)
	access := login("lucas", 200)
	if subject(t, h, access) != owner || subject(t, h, login(email, 200)) != owner {
		t.Fatal("local sign-in changed the owner")
	}
	t.Log("3. Email confirmed, username and email both sign in to U1")

	// Another client exercises the same account and its own rate limit.
	mobile := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "192.0.2.7:50123"
		original.ServeHTTP(w, r)
	})
	params, cookie := beginLink(t, mobile, "apple", access)
	callback(t, mobile, "apple", params, cookie, 200)
	if subject(t, mobile, signIn(t, mobile, "apple")) != owner {
		t.Fatal("Apple did not sign in to U1")
	}
	t.Log("4. Link Apple to U1, then sign in with Apple")
	other := subject(t, mobile, signIn(t, mobile, "facebook"))
	if other == owner {
		t.Fatal("Facebook unexpectedly merged with U1")
	}
	params, cookie = beginLink(t, mobile, "facebook", access)
	conflict := decode[map[string]string](t, callback(t, mobile, "facebook", params, cookie, 409))
	if conflict["error"] != "identity_already_linked" || subject(t, mobile, signIn(t, mobile, "facebook")) != other || subject(t, mobile, signIn(t, mobile, "google")) != owner {
		t.Fatal("link conflict changed account ownership")
	}
	t.Log("5. Facebook creates U2. Linking it to U1 returns 409. Both users keep their logins")
}

func TestPasswordSetupRequiresOwnerAndNeverReplacesCredentials(t *testing.T) {
	mail := &inbox{}
	h, _ := setupWithMail(t, mail)
	const pw = "temporary password for testing"
	input := local.PasswordSetup{Username: "testuser", Password: pw, RepeatPassword: pw}
	email := map[string]string{"email": "account@example.test"}
	request(t, h, "POST", passwordPath, input, nil, 401)
	request(t, h, "POST", emailPath, email, nil, 401)
	a := map[string]string{"Authorization": "Bearer " + signIn(t, h, "google")}
	b := map[string]string{"Authorization": "Bearer " + signIn(t, h, "facebook")}
	email["setup_id"] = decode[map[string]string](t, request(t, h, "POST", passwordPath, input, a, 200))["setup_id"]
	request(t, h, "POST", emailPath, email, b, 400)
	request(t, h, "POST", emailPath, email, a, 202)
	request(t, h, "POST", emailPath, email, a, 400)
	input.Username = "newname"
	request(t, h, "POST", passwordPath, input, a, 409)
	if mail.count != 1 {
		t.Fatal("expected just one confirmation")
	}
}

func TestRestartingSetupRejectsEarlierPassword(t *testing.T) {
	mail := &inbox{}
	h, _ := setupWithMail(t, mail)
	headers := map[string]string{"Authorization": "Bearer " + signIn(t, h, "apple")}
	start := func(password string) string {
		in := local.PasswordSetup{Username: "lucas", Password: password, RepeatPassword: password}
		return decode[map[string]string](t, request(t, h, "POST", passwordPath, in, headers, 200))["setup_id"]
	}
	first := start("first temporary password")
	second := start("second temporary password")
	email := map[string]string{"setup_id": first, "email": "lucas@example.test"}
	request(t, h, "POST", emailPath, email, headers, 400)
	email["setup_id"] = second
	request(t, h, "POST", emailPath, email, headers, 202)
	link, err := url.Parse(mail.link)
	if err != nil || mail.count != 1 {
		t.Fatal("wrong confirmation count")
	}
	request(t, h, "POST", httpapi.ConfirmationPath, link.Query(), nil, 200)
	request(t, h, "POST", loginPath, local.Login{Userfield: "lucas", Password: "first temporary password"}, nil, 401)
	request(t, h, "POST", loginPath, local.Login{Userfield: "lucas", Password: "second temporary password"}, nil, 200)
}

func TestOptionalUsername(t *testing.T) {
	for _, kind := range []string{"local", "google"} {
		t.Run(kind, func(t *testing.T) {
			mail := &inbox{}
			h, _ := setupWithMail(t, mail)
			const pw = "a fresh test password"
			const email = "no-alias@example.test"
			if kind == "local" {
				request(t, h, "POST", "/v1/iam/local/register", map[string]string{"email": email, "password": pw, "repeat_password": pw}, nil, 202)
			} else {
				headers := map[string]string{"Authorization": "Bearer " + signIn(t, h, "google")}
				r := request(t, h, "POST", passwordPath, map[string]string{"password": pw, "repeat_password": pw}, headers, 200)
				request(t, h, "POST", emailPath, map[string]string{"email": email, "setup_id": decode[map[string]string](t, r)["setup_id"]}, headers, 202)
			}
			req := local.Login{Userfield: email, Password: pw}
			request(t, h, "POST", loginPath, req, nil, 401)
			link, err := url.Parse(mail.link)
			if err != nil || mail.email != email {
				t.Fatal("missing confirmation")
			}
			request(t, h, "POST", httpapi.ConfirmationPath, link.Query(), nil, 200)
			result := decode[map[string]string](t, request(t, h, "POST", loginPath, req, nil, 200))
			headers := map[string]string{"Authorization": "Bearer " + result["access_token"]}
			request(t, h, "POST", usernamePath, map[string]string{"username": "Afterwards"}, headers, 204)
			req.Userfield = "afterwards"
			byName := decode[map[string]string](t, request(t, h, "POST", loginPath, req, nil, 200))
			if result["user_id"] != link.Query().Get("user_id") || byName["user_id"] != result["user_id"] {
				t.Fatal("username changed owner")
			}
		})
	}
}

func TestUsernameOwnership(t *testing.T) {
	h, _ := setupWithMail(t, &inbox{})
	a := map[string]string{"Authorization": "Bearer " + signIn(t, h, "google")}
	b := map[string]string{"Authorization": "Bearer " + signIn(t, h, "apple")}
	claim := func(headers map[string]string, name string, status int) {
		t.Helper()
		request(t, h, "POST", usernamePath, map[string]string{"username": name}, headers, status)
	}
	claim(nil, "lucas", 401)
	claim(a, "", 400)
	claim(a, "an@email.test", 400)
	claim(a, "Lucas", 204)
	claim(a, "lucas", 204)
	claim(b, "LUCAS", 409)
	claim(a, "replacement", 409)
}
