// Package oauth defines the two provider operations used by the browser flow.
package oauth

import "github.com/microships/mship-auth/internal/core/auth/iam"

// Issuer returns the public redirect and the proof to keep on the server.
type Issuer interface {
	Issue(state string) (redirect string, proof iam.Proof)
}
