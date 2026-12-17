package iam

import "github.com/cohesian-tools/typy/errlay"

const ErrorLayer = "iam"

const (
	CodeInvalidInput uint8 = iota + 1
	CodeAlreadyRegistered
	CodeInvalidCredentials
	CodeEmailUnconfirmed
	CodeInvalidConfirmation
	CodeProviderUnavailable
	CodeLinkConflict
	CodeReauthenticationRequired
)

var (
	ErrLinkConflict             = errlay.New(ErrorLayer, CodeLinkConflict, "identity already linked", nil)
	ErrReauthenticationRequired = errlay.New(ErrorLayer, CodeReauthenticationRequired, "recent sign-in required", nil)
	ErrInvalidInput             = errlay.New(ErrorLayer, CodeInvalidInput, "invalid input", nil)
	ErrAlreadyRegistered        = errlay.New(ErrorLayer, CodeAlreadyRegistered, "already registered", nil)
	ErrInvalidCredentials       = errlay.New(ErrorLayer, CodeInvalidCredentials, "invalid credentials", nil)
	ErrEmailUnconfirmed         = errlay.New(ErrorLayer, CodeEmailUnconfirmed, "email unconfirmed", nil)
	ErrInvalidConfirmation      = errlay.New(ErrorLayer, CodeInvalidConfirmation, "confirmation code is invalid or expired", nil)
	ErrProviderUnavailable      = errlay.New(ErrorLayer, CodeProviderUnavailable, "identity provider unavailable", nil)
)
