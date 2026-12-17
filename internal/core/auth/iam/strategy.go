package iam

type Operation string

const (
	// Continue signs in an external account, creating its mapping on first use.
	Continue     Operation = "continue"
	Link         Operation = "link"
	Register     Operation = "register"
	Authenticate Operation = "authenticate"
)

type ProviderID string

const (
	Local    ProviderID = "local"
	Google   ProviderID = "google"
	Facebook ProviderID = "facebook"
	Apple    ProviderID = "apple"
)

// Strategy identifies one operation on one provider.
type Strategy struct {
	Operation Operation
	Provider  ProviderID
}
