package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/microships/mship-auth/internal/assembly"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/out/mail"
)

func TestParseOriginEnforcesHTTPSAndDevLoopback(t *testing.T) {
	valid, err := parseOrigin("https://auth.example.com/", false, "0.0.0.0:8080")
	if err != nil || valid.String() != "https://auth.example.com" {
		t.Fatalf("expected normalized HTTPS origin, got %q, %v", valid.String(), err)
	}
	if _, err := parseOrigin("http://auth.example.com", false, "0.0.0.0:8080"); err == nil {
		t.Fatal("expected HTTP outside dev mode to fail")
	}
	if _, err := parseOrigin("https://auth.example.com/prefix", false, "0.0.0.0:8080"); err == nil {
		t.Fatal("expected origin with path to fail")
	}
	if _, err := parseOrigin("http://127.0.0.1:8080", true, "0.0.0.0:8080"); err == nil {
		t.Fatal("expected non-loopback bind address in dev mode to fail")
	}
	if _, err := parseOrigin("http://auth.example.com", true, "127.0.0.1:8080"); err == nil {
		t.Fatal("expected non-loopback origin in dev mode to fail")
	}
	devOrigin, err := parseOrigin("http://127.0.0.1:8080", true, "127.0.0.1:8080")
	if err != nil || devOrigin.String() != "http://127.0.0.1:8080" {
		t.Fatalf("expected loopback dev origin to succeed, got %q, %v", devOrigin.String(), err)
	}
}

func TestReaderConfigSkipsPrimaryResources(t *testing.T) {
	settings := assembly.Settings{
		Address: "127.0.0.1:8081", Mode: "reader", Origin: "https://auth.example.test",
		ProfileDatabase: "projection.db", Audience: "api", SigningFile: "absent.pem",
	}
	c, err := buildConfig(settings)
	if err != nil || c.privateKey != nil || c.providers != nil {
		t.Fatal("reader acquired primary resources")
	}
	settings.Address = "127.0.0.1:65536"
	if _, err := buildConfig(settings); err == nil {
		t.Fatal("invalid port accepted")
	}
}

func TestGoogleUsesOnlyResolvedCredentials(t *testing.T) {
	t.Setenv("GOOGLE_CLIENT_SECRET", "not-injected")
	origin, err := parseOrigin("https://auth.example.test", false, "localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configureProviders(origin, assembly.Providers{GoogleID: "id"}); err == nil {
		t.Fatal("provider read process state instead of injected settings")
	}
	clients, err := configureProviders(origin, assembly.Providers{GoogleID: "id", GoogleSecret: "test-value"})
	if err != nil || len(clients) != 1 || clients["google"] == nil {
		t.Fatal("could not configure Google adapter")
	}
}

func TestProvidersConfiguredIndependently(t *testing.T) {
	origin := url.URL{Scheme: "https", Host: "auth.example.test"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "apple.p8")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	apple := assembly.Providers{AppleEnabled: true, AppleID: "client", AppleTeam: "team", AppleKeyID: "kid", AppleKeyFile: path}
	facebook := assembly.Providers{FacebookEnabled: true, FacebookID: "123", FacebookSecret: "test", FacebookVersion: "v27.0"}
	for name, settings := range map[iam.ProviderID]assembly.Providers{iam.Apple: apple, iam.Facebook: facebook, iam.Google: {GoogleID: "client", GoogleSecret: "test"}} {
		providers, err := configureProviders(origin, settings)
		if err != nil || len(providers) != 1 || providers[name] == nil {
			t.Fatalf("configure %s: %v", name, err)
		}
		location, _ := providers[name].Issue("state")
		redirect, err := url.Parse(location)
		if err != nil || redirect.Query().Get("redirect_uri") != origin.String()+"/v1/iam/"+string(name)+"/callback" {
			t.Fatalf("invalid callback for %s", name)
		}
	}
	for _, bad := range []assembly.Providers{{AppleEnabled: true, AppleID: "id"}, {FacebookEnabled: true, FacebookID: "id"}, {FacebookEnabled: true, GoogleID: "id", GoogleSecret: "test", FacebookID: "123", FacebookSecret: "test", FacebookVersion: "wrong"}} {
		if _, err := configureProviders(origin, bad); err == nil {
			t.Fatal("accepted missing or incomplete credentials")
		}
	}
	if _, err := configureProviders(url.URL{Scheme: "http", Host: "localhost"}, apple); err == nil {
		t.Fatal("accepted HTTP Apple callback")
	}
}

func TestConfirmationMailSelection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		dev            bool
		config         assembly.Mail
		enabled, valid bool
	}{
		{"dev outbox", true, assembly.Mail{Adapter: "auto"}, true, true},
		{"no outbox outside dev", false, assembly.Mail{Adapter: "auto"}, false, true},
		{"provider only", false, assembly.Mail{Adapter: "smtp"}, false, true},
		{"incomplete", true, assembly.Mail{Adapter: "auto", User: "unused"}, false, false},
		{"force smtp", true, assembly.Mail{Adapter: "smtp"}, false, false},
		{"smtp", false, assembly.Mail{Adapter: "smtp", Address: "mail.example.test:587", From: "login@example.test"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, err := configureMail(tc.dev, tc.config)
			if (err == nil) != tc.valid || err == nil && (sender != nil) != tc.enabled {
				t.Fatalf("unexpected sender %T or error %v", sender, err)
			}
		})
	}
}

func TestProviderFlagsDefaultOff(t *testing.T) {
	// Even complete credentials or an invalid key path must not enable a route.
	cfg := assembly.Providers{GoogleID: "id", GoogleSecret: "secret", AppleID: "app", AppleTeam: "team", AppleKeyFile: "absent.p8", AppleKeyID: "key", FacebookID: "id", FacebookSecret: "secret", FacebookVersion: "v27.0"}
	registry, err := configureProviders(url.URL{Scheme: "https", Host: "auth.example.com"}, cfg)
	if err != nil || len(registry) != 1 || registry[iam.Google] == nil {
		t.Fatalf("disabled providers exposed: %v", err)
	}
}

func TestMockAndLoopbackIsolation(t *testing.T) {
	for _, env := range []string{"stage", "prod"} {
		settings := assembly.Settings{Environment: env, Mode: "reader", Address: "127.0.0.1:8080", Origin: "https://auth.example.test", Audience: "api", GoogleMock: true}
		if _, err := buildConfig(settings); err == nil {
			t.Fatal("mock allowed outside local")
		}
	}
	for _, tc := range []struct {
		env, addr string
		ok        bool
	}{
		{"prod", "127.0.0.1:8080", false}, {"stage", "0.0.0.0:8080", false}, {"stage", "127.0.0.1:8080", true},
	} {
		_, err := buildConfig(assembly.Settings{Environment: tc.env, Mode: "reader", StageLoopback: true, Address: tc.addr, Origin: "http://127.0.0.1:8080", Audience: "api"})
		if (err == nil) != tc.ok {
			t.Fatalf("%s %s: %v", tc.env, tc.addr, err)
		}
	}
}

func TestStageLoopbackMailIsOptIn(t *testing.T) {
	s := assembly.Settings{Environment: "stage", StageLoopback: true,
		Mail: assembly.Mail{Adapter: "smtp", Address: "smtp.example.test:587", From: "test@example.test", User: "test", Password: "dummy"}}
	out, err := confirmationSender(s)
	if err != nil || out != (mail.Outbox{Directory: ".mship/secrets/stage-outbox"}) {
		t.Fatal("stage-local must not use real SMTP implicitly")
	}
	s.StageMailer = "smtp"
	out, err = confirmationSender(s)
	if _, ok := out.(*mail.SMTP); err != nil || !ok {
		t.Fatalf("expected SMTP, got %T (%v)", out, err)
	}
	for _, env := range []string{"local", "prod"} {
		invalid := s
		invalid.Environment = env
		if _, err := confirmationSender(invalid); err == nil {
			t.Fatalf("stage SMTP active on %s", env)
		}
	}
	for _, cfg := range []assembly.Mail{{}, {Address: "smtp.example.test:587"}, {Address: "smtp.example.test:587", From: "test@example.test", User: "test"}} {
		s.Mail = cfg
		if _, err := confirmationSender(s); err == nil {
			t.Fatal("missing settings silently enabled SMTP or outbox")
		}
	}
}

func TestCloudflareOnlyOnStageLoopback(t *testing.T) {
	s := assembly.Settings{Environment: "stage", StageLoopback: true, StageMailer: "cloudflare"}
	if _, err := confirmationSender(s); err == nil {
		t.Fatal("missing Cloudflare credentials")
	}
	s.Mail = assembly.Mail{CloudflareAccountID: "0123456789abcdef0123456789abcdef", CloudflareToken: "dummy", CloudflareFrom: "auth@example.test"}
	out, err := confirmationSender(s)
	if _, ok := out.(*mail.Cloudflare); err != nil || !ok {
		t.Fatalf("expected Cloudflare, got %T (%v)", out, err)
	}
	s.StageLoopback = false
	if _, err := confirmationSender(s); err == nil {
		t.Fatal("Cloudflare stage test active on a public origin")
	}
}
