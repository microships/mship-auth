package httpapi

import (
	"net/http"

	"github.com/microships/mship-auth/internal/core/auth/iam/local"
)

func (a API) addUsername(w http.ResponseWriter, r *http.Request) {
	claims, ok := recentSession(w, r)
	if !ok {
		return
	}
	var in struct {
		Username string `json:"username"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if err := a.Local.Setup.AddUsername(r.Context(), claims.Subject, in.Username); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a API) startPassword(w http.ResponseWriter, r *http.Request) {
	claims, ok := recentSession(w, r)
	if !ok {
		return
	}
	var in local.PasswordSetup
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	id, err := a.Local.Setup.Start(r.Context(), claims.Subject, in, claims.ExpiresAt)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"setup_id": id})
}

func (a API) addEmail(w http.ResponseWriter, r *http.Request) {
	claims, ok := recentSession(w, r)
	if !ok {
		return
	}
	var in struct {
		Email   string `json:"email"`
		SetupID string `json:"setup_id"`
	}
	if err := readJSON(w, r, &in); err != nil {
		writeError(w, err)
		return
	}
	if err := a.Local.Setup.AddEmail(r.Context(), claims.Subject, in.SetupID, in.Email); err != nil {
		writeError(w, err)
		return
	}
	if err := a.Local.Confirmation.Request(r.Context(), in.Email); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
