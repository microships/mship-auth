package google

import (
	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"golang.org/x/oauth2"
)

type Provider struct{ Client Client }

func (p Provider) Issue(state string) (string, iam.Proof) {
	proof := iam.Proof{Nonce: auth.RandomCode(32), PKCEVerifier: oauth2.GenerateVerifier()}
	challenge := oauth2.S256ChallengeFromVerifier(proof.PKCEVerifier)
	return p.Client.AuthCodeURL(state, proof.Nonce, challenge), proof
}
