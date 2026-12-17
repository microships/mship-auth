package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/in/httpapi"
)

type inbox struct {
	email, link string
	count       int
	err         error
}

func (m *inbox) SendConfirmation(_ context.Context, email, link string) error {
	m.email, m.link = email, link
	m.count++
	return m.err
}

func TestDeliveredConfirmationSurvivesResendTimeout(t *testing.T) {
	mail := &inbox{err: errors.New("test delivery rejection")}
	h, _ := setupWithMail(t, mail)
	const email = "reader@example.test"
	const password = "temporary test password"
	reg := local.Registration{Email: email, Password: password, RepeatPassword: password}
	// A definitive rejection clears the initial code and permits an immediate resend.
	request(t, h, "POST", "/v1/iam/local/register", reg, nil, 500)
	mail.err = &url.Error{Op: "Post", URL: "https://mail.example.test", Err: context.DeadlineExceeded}
	timeout := request(t, h, "POST", "/v1/iam/email/confirmation", map[string]string{"email": email}, nil, 504)
	if decode[map[string]string](t, timeout)["error"] != "email_delivery_timeout" {
		t.Fatal("unexpected timeout response")
	}
	link, err := url.Parse(mail.link)
	if err != nil {
		t.Fatal(err)
	}
	request(t, h, "POST", "/v1/iam/email/confirmation", map[string]string{"email": email}, nil, 202)
	if mail.count != 2 {
		t.Fatal("an immediate resend replaced the link after an uncertain delivery")
	}
	login := local.Login{Userfield: email, Password: password}
	request(t, h, "POST", "/v1/iam/local/authenticate", login, nil, 401)
	request(t, h, "POST", link.Path, link.Query(), nil, 200)
	request(t, h, "POST", link.Path, link.Query(), nil, 400)
	request(t, h, "POST", "/v1/iam/local/authenticate", login, nil, 200)
}

func subject(t *testing.T, h http.Handler, token string) string {
	t.Helper()
	claims := decode[map[string]any](t, request(t, h, "GET", "/v1/token/verify", nil, map[string]string{"Authorization": "Bearer " + token}, 200))
	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		t.Fatal("missing signed subject")
	}
	return sub
}

func TestPasswordLifecycle(t *testing.T) {
	mail := &inbox{}
	h, _ := setupWithMail(t, mail)
	const register = "/v1/iam/local/register"
	const login = "/v1/iam/local/authenticate"
	const password = "test passphrase for local"
	reg := local.Registration{Username: "Lucy.42", Email: "Person@EXAMPLE.com", Password: password, RepeatPassword: "different"}
	request(t, h, "POST", register, reg, nil, 400)
	reg.RepeatPassword = password
	request(t, h, "POST", register, reg, nil, 202)
	if mail.email != "person@example.com" || mail.count != 1 {
		t.Fatal("missing confirmation delivery")
	}
	reg.Email = "somebody@example.com"
	reg.Username = "lucy.42"
	request(t, h, "POST", register, reg, nil, 202)
	request(t, h, "POST", "/v1/iam/email/confirmation", map[string]string{"email": reg.Email}, nil, 202)
	if mail.count != 1 {
		t.Fatal("duplicate username left a new user or confirmation")
	}
	link, err := url.Parse(mail.link)
	if err != nil || link.Path != httpapi.ConfirmationPath || link.Host != "auth.example.test" {
		t.Fatal("incorrect confirmation link")
	}
	preview := request(t, h, "GET", link.RequestURI(), nil, nil, 200)
	if !strings.Contains(preview.Body.String(), `method="post"`) {
		t.Fatal("link must require deliberate confirmation")
	}
	pending := request(t, h, "POST", login, local.Login{Userfield: "Lucy.42", Password: password}, nil, 401)
	unknown := request(t, h, "POST", login, local.Login{Userfield: "absent", Password: password}, nil, 401)
	if pending.Body.String() != unknown.Body.String() {
		t.Fatal("disclosed confirmation status")
	}
	data := map[string]string{"user_id": link.Query().Get("user_id"), "code": link.Query().Get("code")}
	request(t, h, "POST", link.Path, data, nil, 204)
	request(t, h, "POST", link.Path, data, nil, 400)
	request(t, h, "POST", login, local.Login{Userfield: "lucy.42", Password: "wrong"}, nil, 401)
	for _, field := range []string{" LUCY.42 ", "Person@example.COM"} {
		response := request(t, h, "POST", login, local.Login{Userfield: field, Password: password}, nil, 200)
		token := decode[map[string]string](t, response)["access_token"]
		if subject(t, h, token) != data["user_id"] {
			t.Fatal("login resolved a different user")
		}
	}
}

func TestContinueCreatesOnceAndKeepsLocalSeparate(t *testing.T) {
	for _, provider := range []string{"google", "apple", "facebook"} {
		t.Run(provider, func(t *testing.T) {
			mail := &inbox{}
			h, _ := setupWithMail(t, mail)
			root := "/v1/iam/" + provider
			signIn := func() string {
				w := request(t, h, "GET", root+"/start", nil, nil, 303)
				redirect, err := w.Result().Location()
				if err != nil {
					t.Fatal(err)
				}
				cookie := w.Result().Cookies()[0]
				headers := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}
				params := url.Values{"code": {"verified-user"}, "state": {redirect.Query().Get("state")}, "operation": {"register"}}
				if provider == "apple" {
					w = request(t, h, "POST", root+"/callback", params, headers, 200)
				} else {
					w = request(t, h, "GET", root+"/callback?"+params.Encode(), nil, headers, 200)
				}
				return subject(t, h, decode[map[string]string](t, w)["access_token"])
			}
			first := signIn()
			if signIn() != first {
				t.Fatal("provider account was duplicated")
			}
			const password = "this is a longer example"
			const email = "person@example.com"
			request(t, h, "POST", "/v1/iam/local/authenticate", local.Login{Userfield: email, Password: password}, nil, 401)
			request(t, h, "POST", "/v1/iam/local/register", local.Registration{Username: "person", Email: email, Password: password, RepeatPassword: password}, nil, 202)
			u, err := url.Parse(mail.link)
			if err != nil || u.Query().Get("user_id") == "" || u.Query().Get("user_id") == first {
				t.Fatal("local account merged with provider by email")
			}
			request(t, h, "POST", httpapi.ConfirmationPath, u.Query(), nil, 200)
			if signIn() != first {
				t.Fatal("local registration changed external account mapping")
			}
		})
	}
}
