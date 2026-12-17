package shared

import "encoding/base64"

// ValidCode accepts only our own 32-byte random values. Provider codes are opaque.
func ValidCode(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	var decoded [32]byte
	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], []byte(value))
	return err == nil && n == len(decoded)
}
