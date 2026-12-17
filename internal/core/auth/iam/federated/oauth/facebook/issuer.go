package facebook

import (
	"github.com/microships/mship-auth/internal/core/auth/iam"
)

type Provider struct{ Client Client }

func (p Provider) Issue(state string) (string, iam.Proof) {
	return p.Client.AuthCodeURL(state), iam.Proof{}
}
