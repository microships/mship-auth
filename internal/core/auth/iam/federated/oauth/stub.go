package oauth

import "github.com/microships/mship-auth/internal/core/auth/iam"

// Stub generates a deterministic redirect and proof for tests.
type Stub struct{}

func (Stub) Issue(state string) (string, iam.Proof) {
	return "https://example.test/auth?state=" + state, iam.Proof{Nonce: "test-nonce"}
}
