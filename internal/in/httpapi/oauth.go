package httpapi

import (
	"net/http"
	"net/url"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
)

func (a API) start(provider iam.ProviderID) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rejectHead(w, r) {
			return
		}
		// The earlier register/authenticate URLs are aliases. A path can never select Link.
		switch iam.Operation(r.PathValue("operation")) {
		case "", iam.Register, iam.Authenticate, iam.Continue:
			a.begin(w, r, federated.StartInput{Strategy: iam.Strategy{Provider: provider, Operation: iam.Continue}})
		default:
			writeError(w, iam.ErrInvalidInput)
		}
	}
}

func (a API) link(provider iam.ProviderID) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := recentSession(w, r)
		if !ok {
			return
		}
		if r.ContentLength != 0 || r.URL.RawQuery != "" {
			writeError(w, iam.ErrInvalidInput)
			return
		}
		a.begin(w, r, federated.StartInput{
			Strategy:         iam.Strategy{Provider: provider, Operation: iam.Link},
			UserID:           claims.Subject,
			SessionExpiresAt: claims.ExpiresAt,
		})
	}
}

func (a API) begin(w http.ResponseWriter, r *http.Request, in federated.StartInput) {
	redirect, err := a.Federated.Start(r.Context(), in)
	if err != nil {
		writeError(w, err)
		return
	}
	http.SetCookie(w, a.flowCookie(in.Strategy.Provider, redirect.BrowserToken, int(iam.IntentLifetime/time.Second)))
	if in.Strategy.Operation == iam.Link {
		// The authenticated fetch stays on our origin. The browser opens this URL separately.
		writeJSON(w, http.StatusOK, map[string]string{"url": redirect.URL})
		return
	}
	http.Redirect(w, r, redirect.URL, http.StatusSeeOther)
}

func (a API) finish(provider iam.ProviderID) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rejectHead(w, r) {
			return
		}
		params, err := callbackParams(w, r)
		if err != nil || len(params["state"]) != 1 {
			writeError(w, iam.ErrInvalidCredentials)
			return
		}
		cookie, err := r.Cookie("oauth_" + string(provider))
		if err != nil {
			writeError(w, iam.ErrInvalidCredentials)
			return
		}

		cb := federated.Callback{State: params.Get("state"), BrowserToken: cookie.Value}
		// A denial or an ambiguous code still ends the matching attempt.
		if !params.Has("error") && len(params["code"]) == 1 {
			cb.Code = params.Get("code")
		}
		id, key, err := a.Federated.Finish(r.Context(), provider, cb)
		if key.Operation != "" {
			http.SetCookie(w, a.flowCookie(provider, "", -1))
		}
		if err != nil {
			writeError(w, err)
			return
		}
		switch key.Operation {
		case iam.Link:
			writeJSON(w, http.StatusOK, map[string]any{"linked": true, "provider": key.Provider})
		case iam.Continue:
			a.issueAccess(w, r, id)
		default:
			writeError(w, iam.ErrInvalidInput)
		}
	}
}

// Go's GET routes also match HEAD. Probes must never create or consume intents.
func rejectHead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodHead {
		return false
	}
	w.Header().Set("Allow", http.MethodGet)
	w.WriteHeader(http.StatusMethodNotAllowed)
	return true
}

func callbackParams(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		err := r.ParseForm()
		return r.PostForm, err
	}
	return url.ParseQuery(r.URL.RawQuery)
}

func (a API) flowCookie(provider iam.ProviderID, value string, age int) *http.Cookie {
	cookie := &http.Cookie{
		Name: "oauth_" + string(provider), Value: value, Path: "/v1/iam/" + string(provider) + "/callback",
		HttpOnly: true, Secure: a.SecureCookies, SameSite: http.SameSiteLaxMode, MaxAge: age,
	}
	if provider == iam.Apple {
		// Apple's form_post returns via a cross-site POST.
		cookie.Secure, cookie.SameSite = true, http.SameSiteNoneMode
	}
	return cookie
}
