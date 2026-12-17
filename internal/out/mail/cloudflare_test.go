package mail

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCloudflareConfirmation(t *testing.T) {
	const account = "0123456789abcdef0123456789abcdef"
	const link = "http://127.0.0.1:8080/v1/iam/email/confirm?code=demo&user_id=test"
	const to = "reader@example.test"
	for _, tc := range []struct {
		name     string
		status   int
		response string
		ok       bool
	}{
		{"delivered", 200, `{"success":true,"result":{"delivered":["reader@example.test"]}}`, true},
		{"queued", 200, `{"success":true,"result":{"queued":["reader@example.test"]}}`, true},
		{"bounced", 200, `{"success":true,"result":{"permanent_bounces":["reader@example.test"]}}`, false},
		{"invalid token", 403, `{"success":false,"errors":[{"code":10102,"message":"private"}]}`, false},
		{"unavailable", 503, "private", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, err := NewCloudflare(account, "test-secret", "support@example.test")
			if err != nil {
				t.Fatal(err)
			}
			if sender.endpoint != "https://api.cloudflare.com/client/v4/accounts/"+account+"/email/sending/send" {
				t.Fatal("incorrect API endpoint")
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test-secret" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("invalid request headers or method")
				}
				var data map[string]string
				if json.NewDecoder(r.Body).Decode(&data) != nil || data["to"] != to || data["from"] != "support@example.test" || data["subject"] != confirmationSubject || !strings.Contains(data["text"], link) {
					t.Error("invalid confirmation payload")
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.response))
			}))
			defer server.Close()
			sender.endpoint, sender.client.Transport = server.URL, server.Client().Transport
			err = sender.SendConfirmation(t.Context(), to, link)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "private") {
				t.Fatal("leaked response body")
			}
		})
	}
}

func TestCloudflareTimeoutAfterAcceptance(t *testing.T) {
	for _, phase := range []string{"before headers", "reading body"} {
		t.Run(phase, func(t *testing.T) {
			sender, err := NewCloudflare("0123456789abcdef0123456789abcdef", "fixture", "mail@example.test")
			if err != nil {
				t.Fatal(err)
			}
			release := make(chan struct{})
			accepted := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
					return
				}
				if phase == "reading body" {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
				}
				close(accepted)
				<-release
			}))
			defer server.Close()
			defer close(release)
			sender.endpoint = server.URL
			sender.client.Timeout = 300 * time.Millisecond
			err = sender.SendConfirmation(t.Context(), "reader@example.test", "https://auth.example.test/confirm")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("timeout lost: %v", err)
			}
			select {
			case <-accepted:
			default:
				t.Fatal("request did not reach provider")
			}
		})
	}
}
