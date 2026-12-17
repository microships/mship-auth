package main

import (
	"errors"

	"github.com/microships/mship-auth/internal/assembly"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/out/mail"
)

// Loopback defaults to a private outbox even when the stage profile contains
// SMTP credentials. Real delivery requires an explicit stage mailer.
func confirmationSender(s assembly.Settings) (local.ConfirmationSender, error) {
	if s.StageMailer != "" && s.StageMailer != "outbox" {
		if s.Environment != "stage" || !s.StageLoopback || s.GoogleMock {
			return nil, errors.New("AUTH_STAGE_MAILER requires stage loopback with real Google")
		}
		switch s.StageMailer {
		case "cloudflare":
			return mail.NewCloudflare(s.Mail.CloudflareAccountID, s.Mail.CloudflareToken, s.Mail.CloudflareFrom)
		case "smtp":
			if s.Mail.Address == "" || s.Mail.From == "" {
				return nil, errors.New("stage SMTP requires SMTP_ADDR and SMTP_FROM")
			}
			return mail.NewSMTP(s.Mail.Address, s.Mail.From, s.Mail.User, s.Mail.Password)
		default:
			return nil, errors.New("unknown stage mailer")
		}
	}
	if s.GoogleMock {
		return mail.Outbox{Directory: ".mship/secrets/outbox"}, nil
	}
	if s.StageLoopback {
		return mail.Outbox{Directory: ".mship/secrets/stage-outbox"}, nil
	}
	return configureMail(s.Development, s.Mail)
}

func configureMail(dev bool, cfg assembly.Mail) (local.ConfirmationSender, error) {
	smtpConfigured := cfg.Address != "" || cfg.From != "" || cfg.User != "" || cfg.Password != ""
	switch cfg.Adapter {
	case "outbox":
		if !dev {
			return nil, errors.New("local outbox requires development mode")
		}
		return mail.Outbox{Directory: ".mship/secrets/outbox"}, nil
	case "auto":
		if !smtpConfigured {
			if !dev {
				return nil, nil
			}
			return mail.Outbox{Directory: ".mship/secrets/outbox"}, nil
		}
	case "smtp":
		// Existing provider-only deployments have no mail settings.
		if !smtpConfigured && !dev {
			return nil, nil
		}
	default:
		return nil, errors.New("AUTH_MAILER must be auto, outbox or smtp")
	}
	return mail.NewSMTP(cfg.Address, cfg.From, cfg.User, cfg.Password)
}
