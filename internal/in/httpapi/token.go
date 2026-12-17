package httpapi

import (
	"net/http"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/token"
	"github.com/microships/mship-auth/pkg/authhttp"
)

func (a API) issueAccess(w http.ResponseWriter, r *http.Request, id iam.Identity) {
	if id.UserID == "" {
		writeError(w, iam.ErrInvalidCredentials)
		return
	}
	value, err := a.Issuer.Execute(r.Context(), token.Claims{Subject: id.UserID})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"access_token": value, "token_type": "Bearer", "user_id": id.UserID})
}

func (a API) verifyToken(w http.ResponseWriter, r *http.Request) {
	claims, ok := authhttp.Claims(r.Context())
	if !ok {
		writeError(w, token.ErrInvalid)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sub": claims.Subject, "iss": claims.Issuer, "aud": claims.Audience,
		"iat": claims.IssuedAt.Unix(), "exp": claims.ExpiresAt.Unix(),
	})
}
