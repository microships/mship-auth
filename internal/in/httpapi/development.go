package httpapi

import (
	_ "embed"
	"html/template"
	"net/http"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

//go:embed development.html
var developmentPage string

var developmentView = template.Must(template.New("development").Parse(developmentPage))

func (a API) development(w http.ResponseWriter, r *http.Request) {
	var providers []iam.ProviderID
	if a.Federated != nil {
		providers = a.Federated.Providers()
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = developmentView.Execute(w, providers)
}
