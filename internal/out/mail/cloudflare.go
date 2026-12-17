package mail

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"
)

type Cloudflare struct {
	client                *http.Client
	endpoint, token, from string
}

func NewCloudflare(accountID, token, from string) (*Cloudflare, error) {
	if _, err := hex.DecodeString(accountID); len(accountID) != 32 || err != nil {
		return nil, errors.New("AUTH_CF_ACCOUNT_ID must be a 32-character hexadecimal account ID")
	}
	if token == "" || strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("invalid or missing AUTH_CF_EMAIL_TOKEN")
	}
	if addr, err := mail.ParseAddress(from); err != nil || addr.Address != from {
		return nil, errors.New("AUTH_CF_FROM must be an email address")
	}
	return &Cloudflare{
		// Allow for delivery latency within the HTTP server's 30s write budget.
		client:   &http.Client{Timeout: 22 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		endpoint: "https://api.cloudflare.com/client/v4/accounts/" + accountID + "/email/sending/send",
		token:    token, from: from,
	}, nil
}

func (c *Cloudflare) SendConfirmation(ctx context.Context, email, link string) error {
	body, err := json.Marshal(map[string]string{
		"from": c.from, "to": email, "subject": confirmationSubject, "text": confirmationText(link),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var reply struct {
		Success bool
		Errors  []struct{ Code int }
		Result  struct{ Delivered, Queued []string }
	}
	// Log only status and numeric codes. The response may contain private data.
	err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&reply)
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	if resp.StatusCode == http.StatusGatewayTimeout || resp.StatusCode == 524 {
		return context.DeadlineExceeded
	}
	if err != nil || resp.StatusCode != http.StatusOK || !reply.Success {
		code := 0
		if len(reply.Errors) != 0 {
			code = reply.Errors[0].Code
		}
		return fmt.Errorf("Cloudflare email failed (HTTP %d, code %d)", resp.StatusCode, code)
	}
	if !slices.Contains(reply.Result.Delivered, email) && !slices.Contains(reply.Result.Queued, email) {
		return errors.New("Cloudflare did not accept the confirmation recipient")
	}
	return nil
}
