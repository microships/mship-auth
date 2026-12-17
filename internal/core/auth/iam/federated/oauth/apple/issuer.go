package apple

import (
	"github.com/microships/mship-auth/internal/core/auth"
	"github.com/microships/mship-auth/internal/core/auth/iam"
)

type Provider struct{ Client Client }

func (p Provider) Issue(state string) (string, iam.Proof) {
	proof := iam.Proof{Nonce: auth.RandomCode(32)}
	return p.Client.AuthCodeURL(state, proof.Nonce), proof
}
