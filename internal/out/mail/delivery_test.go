package mail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

// Exercise the real adapter against a single local SMTP conversation. Only
// this client trusts the ephemeral server's certificate.
func TestConfirmationSMTP(t *testing.T) {
	t.Run("STARTTLS", func(t *testing.T) { testDelivery(t, "587") })
	t.Run("implicit TLS", func(t *testing.T) { testDelivery(t, "465") })
}

func testDelivery(t *testing.T, port string) {
	certServer := httptest.NewTLSServer(nil)
	defer certServer.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sender, err := NewSMTP("127.0.0.1:"+port, "auth@example.test", "sender", "test-secret")
	if err != nil {
		t.Fatal(err)
	}
	sender.address = ln.Addr().String()
	sender.tlsConfig.RootCAs = x509.NewCertPool()
	sender.tlsConfig.RootCAs.AddCert(certServer.Certificate())
	const link = "http://127.0.0.1:8080/v1/iam/email/confirm?code=demo&user_id=sample"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- sender.SendConfirmation(ctx, "reader@example.test", link) }()
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	server := textproto.NewConn(conn)
	expect := func(prefix, response string) {
		t.Helper()
		if prefix != "" {
			line, err := server.ReadLine()
			if err != nil || !strings.HasPrefix(line, prefix) {
				t.Fatalf("expected %s (%v)", strings.Fields(prefix)[0], err)
			}
		}
		if response != "" {
			if err := server.PrintfLine("%s", response); err != nil {
				t.Fatal(err)
			}
		}
	}
	if port == "587" {
		expect("", "220 local test")
		expect("EHLO ", "250-local\r\n250 STARTTLS")
		expect("STARTTLS", "220 ready")
	}
	secure := tls.Server(conn, &tls.Config{Certificates: certServer.TLS.Certificates})
	if err := secure.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	server = textproto.NewConn(secure)
	if port == "465" {
		expect("", "220 local test")
	}
	expect("EHLO ", "250-local\r\n250 AUTH PLAIN")
	auth := base64.StdEncoding.EncodeToString([]byte("\x00sender\x00test-secret"))
	expect("AUTH PLAIN "+auth, "235 accepted")
	expect("MAIL FROM:<auth@example.test>", "250 OK")
	expect("RCPT TO:<reader@example.test>", "250 OK")
	expect("DATA", "354 send")
	body, err := server.ReadDotBytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"To: reader@example.test", "Subject: Confirm your email", link} {
		if !strings.Contains(string(body), field) {
			t.Fatalf("missing %s", field)
		}
	}
	expect("", "250 accepted")
	// A server may disconnect after accepting DATA. The code stays valid.
	expect("QUIT", "")
	secure.Close()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}
