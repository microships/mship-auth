package shared

import (
	"crypto/rand"
	"crypto/subtle"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	saltSize         = 16
	hashSize         = 32
	minPasswordRunes = 15
	maxPasswordBytes = 1024
)

// Registration policy must not prevent sign-in with an existing password.
func ValidNewPassword(password string) bool {
	return ValidPasswordInput(password) && utf8.RuneCountInString(password) >= minPasswordRunes
}

func ValidPasswordInput(password string) bool {
	return len(password) > 0 && len(password) <= maxPasswordBytes
}

func HashPassword(password string) []byte {
	salt := make([]byte, saltSize)
	rand.Read(salt)
	return append(salt, derive(password, salt)...)
}

func PasswordMatches(password string, hash []byte) bool {
	hasHash := len(hash) == saltSize+hashSize
	if !hasHash {
		// Do the same Argon2 work for an unknown account.
		hash = make([]byte, saltSize+hashSize)
	}
	match := subtle.ConstantTimeCompare(derive(password, hash[:saltSize]), hash[saltSize:])
	return hasHash && match == 1
}

func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, hashSize)
}
