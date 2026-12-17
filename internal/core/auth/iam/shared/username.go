package shared

import (
	"regexp"
	"strings"
)

// Usernames are case insensitive and cannot contain @, so a login has one interpretation.
var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$`)

func ParseUsername(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	if !usernamePattern.MatchString(name) {
		return "", false
	}
	return strings.ToLower(name), true
}

func ParseUserfield(raw string) (string, bool) {
	if strings.Contains(raw, "@") {
		return ParseEmail(raw)
	}
	return ParseUsername(raw)
}
