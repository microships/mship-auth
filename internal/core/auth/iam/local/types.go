package local

import "errors"

var ErrConfirmationUnavailable = errors.New("confirmation missing, expired, or consumed")
var ErrDeliveryTimeout = errors.New("confirmation delivery timed out")

type Registration struct {
	Username       string `json:"username"`
	Email          string `json:"email"`
	Password       string `json:"password"`
	RepeatPassword string `json:"repeat_password"`
}

type Login struct {
	Userfield string `json:"userfield"`
	Password  string `json:"password"`
}

type ConfirmationCode struct {
	UserID string
	Digest [32]byte
}
