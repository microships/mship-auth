package mail_test

import (
	"testing"

	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	"github.com/microships/mship-auth/internal/out/mail"
)

var _ local.ConfirmationSender = (*mail.SMTP)(nil)

func TestNewSMTPValidatesConfiguration(t *testing.T) {
	if _, err := mail.NewSMTP("not-a-host-port", "noreply@example.com", "", ""); err == nil {
		t.Fatal("expected invalid SMTP_ADDR to fail")
	}
	if _, err := mail.NewSMTP("smtp.example.com:587", "Display <noreply@example.com>", "", ""); err == nil {
		t.Fatal("expected formatted display address to fail")
	}
	if _, err := mail.NewSMTP("smtp.example.com:587", "noreply@example.com", "user", ""); err == nil {
		t.Fatal("expected partial credentials to fail")
	}
	if _, err := mail.NewSMTP("smtp.example.com:587", "noreply@example.com", "user", "secret"); err != nil {
		t.Fatalf("valid SMTP config failed: %v", err)
	}
}
