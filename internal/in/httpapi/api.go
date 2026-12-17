// Package httpapi exposes Auth IAM, token, and profile operations over HTTP.
package httpapi

import (
	"net/http"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/token"
	"github.com/microships/mship-auth/internal/core/auth/users"
	"github.com/microships/mship-auth/pkg/authhttp"
)

type API struct {
	ProfileQuery  users.ProfileQuery
	UpdateProfile users.ChangeDisplayName
	Federated     federated.Flow
	Local         *local.Flow
	Development   bool
	Issuer        token.Issuer
	Verifier      token.Verifier
	JWKS          func() []token.JWK
	SecureCookies bool
}

func (a API) Handler() http.Handler {
	return responseHeaders(a.primaryMux())
}

func (a API) primaryMux() *http.ServeMux {
	mux := http.NewServeMux()
	require := authhttp.Require(a.Verifier)
	a.iamRoutes(mux, require)
	a.protectedReadRoutes(mux, require)
	mux.Handle("PATCH /v1/users/me", require(http.HandlerFunc(a.patchProfile)))
	return mux
}

func (a API) ReadHandler() http.Handler {
	mux := http.NewServeMux()
	a.protectedReadRoutes(mux, authhttp.Require(a.Verifier))
	return responseHeaders(mux)
}

func (a API) protectedReadRoutes(mux *http.ServeMux, require func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/token/verify", require(http.HandlerFunc(a.verifyToken)))
	mux.Handle("GET /v1/users/me", require(http.HandlerFunc(a.getProfile)))
}

func (a API) iamRoutes(mux *http.ServeMux, require func(http.Handler) http.Handler) {
	limit := newLimiter()
	if a.Development && a.Local != nil {
		mux.HandleFunc("GET /{$}", a.development)
	}
	if a.Local != nil {
		a.localRoutes(mux, limit, require)
	}
	if a.Federated != nil {
		for _, provider := range a.Federated.Providers() {
			root := "/v1/iam/" + string(provider)
			mux.HandleFunc("GET "+root+"/start", limit.wrap(a.start(provider)))
			mux.HandleFunc("POST "+root+"/link", limit.wrap(require(a.link(provider)).ServeHTTP))
			mux.HandleFunc("GET "+root+"/{operation}/start", limit.wrap(a.start(provider)))
			method := http.MethodGet
			if provider == iam.Apple {
				method = http.MethodPost
			}
			mux.HandleFunc(method+" "+root+"/callback", limit.wrap(a.finish(provider)))
		}
	}
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		writeJSON(w, http.StatusOK, map[string][]token.JWK{"keys": a.JWKS()})
	})
}

func responseHeaders(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}
