package httpapi

import (
	"net/http"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/token"
	"github.com/microships/mship-auth/pkg/authhttp"
)

// Tokens are currently issued only at sign-in. If refresh is introduced,
// check the original authentication time here instead of token issue time.
func recentSession(w http.ResponseWriter, r *http.Request) (token.Claims, bool) {
	claims, ok := authhttp.Claims(r.Context())
	if !ok || claims.Subject == "" {
		writeError(w, token.ErrInvalid)
		return token.Claims{}, false
	}
	if time.Since(claims.IssuedAt) > 5*time.Minute {
		writeError(w, iam.ErrReauthenticationRequired)
		return token.Claims{}, false
	}
	return claims, true
}
