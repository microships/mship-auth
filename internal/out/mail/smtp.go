package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"time"
)

type SMTP struct {
	address     string
	tlsConfig   *tls.Config
	implicitTLS bool
	from        string
	auth        smtp.Auth
}

func NewSMTP(address, sender, username, password string) (*SMTP, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, errors.New("SMTP_ADDR must be host:port")
	}
	from, err := mail.ParseAddress(sender)
	if err != nil || from.Address != sender {
		return nil, errors.New("SMTP_FROM must be an email address")
	}
	if (username == "") != (password == "") {
		return nil, errors.New("SMTP_USER and SMTP_PASSWORD must be configured together")
	}
	config := &SMTP{
		address: address, from: sender,
		implicitTLS: port == "465",
		tlsConfig:   &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
	}
	if username != "" {
		config.auth = smtp.PlainAuth("", username, password, host)
	}
	return config, nil
}

func (s SMTP) SendConfirmation(ctx context.Context, email, link string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.address)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	// Port 465 starts TLS before the server greeting. Other ports must
	// upgrade via STARTTLS before any credentials or message data are sent.
	transport := conn
	if s.implicitTLS {
		transport = tls.Client(conn, s.tlsConfig)
	}
	client, err := smtp.NewClient(transport, s.tlsConfig.ServerName)
	if err != nil {
		return err
	}
	defer client.Close()
	if !s.implicitTLS {
		if err := client.StartTLS(s.tlsConfig); err != nil {
			return err
		}
	}
	if s.auth != nil {
		if err := client.Auth(s.auth); err != nil {
			return err
		}
	}
	if err := client.Mail(s.from); err != nil {
		return err
	}
	if err := client.Rcpt(email); err != nil {
		return err
	}
	body, err := client.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(body, "Date: %s\r\nFrom: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n", time.Now().UTC().Format(time.RFC1123Z), s.from, email, confirmationSubject, confirmationText(link))
	if err != nil {
		return err
	}
	if err := body.Close(); err != nil {
		return err
	}
	// DATA was accepted. A failed goodbye must not invalidate the mailed code.
	_ = client.Quit()
	return nil
}
