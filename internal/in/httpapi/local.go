package httpapi

import (
	"html/template"
	"mime"
	"net/http"

	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/core/auth/iam/shared"
)

const ConfirmationPath = "/v1/iam/email/confirm"

func (a API) localRoutes(mux *http.ServeMux, limit *requestLimiter, require func(http.Handler) http.Handler) {
	// Bound concurrent Argon2 allocations independently of the per-IP limiter.
	slots := make(chan struct{}, 4)
	if a.Local.Setup != nil {
		mux.HandleFunc("POST /v1/iam/local/username", limit.wrap(require(http.HandlerFunc(a.addUsername)).ServeHTTP))
		mux.HandleFunc("POST /v1/iam/local/password", limit.wrap(require(withCapacity(slots, a.startPassword)).ServeHTTP))
		mux.HandleFunc("POST /v1/iam/local/email", limit.wrap(require(http.HandlerFunc(a.addEmail)).ServeHTTP))
	}
	mux.HandleFunc("POST /v1/iam/local/register", limit.wrap(withCapacity(slots, a.registerLocal)))
	mux.HandleFunc("POST /v1/iam/local/authenticate", limit.wrap(withCapacity(slots, a.loginLocal)))
	mux.HandleFunc("POST /v1/iam/email/confirmation", limit.wrap(a.resend))
	mux.HandleFunc("GET "+ConfirmationPath, limit.wrap(confirmationPage))
	mux.HandleFunc("POST "+ConfirmationPath, limit.wrap(a.confirm))
}

func (a API) registerLocal(w http.ResponseWriter, r *http.Request) {
	var in local.Registration
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if err := a.Local.Register(r.Context(), in); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (a API) loginLocal(w http.ResponseWriter, r *http.Request) {
	var in local.Login
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	id, err := a.Local.Login.Execute(r.Context(), &in)
	if err != nil {
		writeError(w, err)
		return
	}
	a.issueAccess(w, r, id)
}

func (a API) resend(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if err := a.Local.Confirmation.Request(r.Context(), in.Email); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

type confirmation struct {
	UserID string `json:"user_id"`
	Code   string `json:"code"`
}

// Mail previews and link scanners must not consume a confirmation on GET.
var confirmForm = template.Must(template.New("confirm").Parse(`<!doctype html>
<html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Confirmar correo</title><main><h1>Confirmá tu correo</h1>
<p>Continuá solo si vos creaste esta cuenta.</p>
<form method="post" action="/v1/iam/email/confirm">
<input type="hidden" name="user_id" value="{{.UserID}}">
<input type="hidden" name="code" value="{{.Code}}">
<button>Confirmar correo</button></form></main></html>`))

func confirmationPage(w http.ResponseWriter, r *http.Request) {
	q, err := callbackParams(w, r)
	if err != nil || len(q["user_id"]) != 1 || len(q["code"]) != 1 || !shared.ValidCode(q.Get("code")) {
		writeError(w, iam.ErrInvalidConfirmation)
		return
	}
	id, err := auth.ParseUserID(q.Get("user_id"))
	if err != nil {
		writeError(w, iam.ErrInvalidConfirmation)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = confirmForm.Execute(w, confirmation{UserID: id, Code: q.Get("code")})
}

func (a API) confirm(w http.ResponseWriter, r *http.Request) {
	var in confirmation
	content, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	form := content == "application/x-www-form-urlencoded"
	if form {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if r.ParseForm() != nil || len(r.PostForm["user_id"]) != 1 || len(r.PostForm["code"]) != 1 {
			writeError(w, iam.ErrInvalidConfirmation)
			return
		}
		in = confirmation{UserID: r.PostForm.Get("user_id"), Code: r.PostForm.Get("code")}
	} else if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if err := a.Local.Confirmation.Confirm(r.Context(), in.UserID, in.Code); err != nil {
		writeError(w, err)
		return
	}
	if form {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Correo confirmado. Ya podés volver a la aplicación e iniciar sesión."))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
