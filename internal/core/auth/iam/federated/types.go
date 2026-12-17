package federated

import (
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// StartInput is assembled by the server. Only a protected Link request may
// supply a user and a session deadline, both taken from verified claims.
type StartInput struct {
	Strategy         iam.Strategy
	UserID           string
	SessionExpiresAt time.Time
}

// Registry holds the providers configured at startup.
type Registry map[iam.ProviderID]Provider

type Challenge struct {
	URL          string // Includes the public state.
	BrowserToken string // Sent only in an HttpOnly cookie.
}

// Callback contains untrusted values received from the browser.
type Callback struct {
	State        string
	BrowserToken string
	Code         string
}
