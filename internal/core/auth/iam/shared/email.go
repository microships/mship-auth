// Package shared holds input validation and password helpers used across IAM.
package shared

import (
	"net/mail"
	"strings"
)

func ParseEmail(raw string) (string, bool) {
	email := strings.TrimSpace(raw)
	if len(email) == 0 || len(email) > 254 {
		return "", false
	}
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || address.Name != "" {
		return "", false
	}
	return strings.ToLower(email), true
}
