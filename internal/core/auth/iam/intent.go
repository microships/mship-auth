package iam

import (
	"crypto/sha256"
	"time"
)

const IntentLifetime = 10 * time.Minute

// IntentKey binds the public state to a separate browser cookie.
type IntentKey struct {
	StateDigest   [32]byte
	BrowserDigest [32]byte
}

func NewIntentKey(state, browser string) IntentKey {
	return IntentKey{
		StateDigest:   sha256.Sum256([]byte(state)),
		BrowserDigest: sha256.Sum256([]byte(browser)),
	}
}

// Proof holds the nonce and PKCE verifier needed to validate the code exchange.
type Proof struct {
	Nonce        string
	PKCEVerifier string
}

// Intent is a pending operation. The store consumes it once, before the code exchange.
type Intent struct {
	Key       IntentKey
	Strategy  Strategy
	UserID    string // Verified internal subject for Link. Empty for Continue.
	Proof     Proof
	ExpiresAt time.Time
}
