package main

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/microships/mship-auth/internal/assembly"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/google"
	"github.com/microships/mship-auth/internal/core/auth/iam/local"
	accessjwt "github.com/microships/mship-auth/internal/out/jwt"
	"github.com/microships/mship-auth/internal/out/oauth"
)

type config struct {
	providers       federated.Registry
	sender          local.ConfirmationSender
	development     bool
	googleMock      bool
	mode            string
	profileDatabase string
	origin          url.URL
	address         string
	database        string
	privateKey      *rsa.PrivateKey
	keys            accessjwt.KeySet
	audience        string
	ttl             time.Duration
}

func loadConfig() (config, error) {
	settings, err := assembly.Load()
	if err != nil {
		return config{}, err
	}
	return buildConfig(settings)
}

func buildConfig(settings assembly.Settings) (config, error) {
	var err error
	dev := settings.Development
	c := config{development: dev, address: settings.Address, mode: settings.Mode,
		database: settings.Database, profileDatabase: settings.ProfileDatabase}
	if c.mode != "primary" && c.mode != "reader" {
		return c, errors.New("AUTH_MODE must be primary or reader")
	}
	_, port, splitErr := net.SplitHostPort(c.address)
	if _, err := strconv.ParseUint(port, 10, 16); splitErr != nil || err != nil {
		return c, errors.New("AUTH_ADDR must be host:port")
	}
	origin := settings.Origin
	if dev && origin == "" {
		origin = "http://127.0.0.1:8080"
	}
	if settings.StageLoopback && (settings.Environment != "stage" || dev || origin != "http://127.0.0.1:8080" || c.address != "127.0.0.1:8080") {
		return c, errors.New("AUTH_STAGE_LOOPBACK requires the stage profile on 127.0.0.1:8080")
	}
	if settings.GoogleMock && (settings.Environment != "local" || !dev) {
		return c, errors.New("AUTH_GOOGLE_MOCK requires local development")
	}
	c.origin, err = parseOrigin(origin, dev || settings.StageLoopback, c.address)
	if err != nil {
		return c, err
	}
	c.audience = strings.TrimSpace(settings.Audience)
	if dev && c.audience == "" {
		c.audience = "mship-auth-local"
	}
	if c.audience == "" {
		return c, errors.New("AUTH_TOKEN_AUDIENCE is required")
	}
	if c.mode == "reader" {
		return c, nil
	}
	mainPath, err := filepath.Abs(c.database)
	if err != nil {
		return c, err
	}
	profilePath, err := filepath.Abs(c.profileDatabase)
	if err != nil {
		return c, err
	}
	if mainPath == profilePath {
		return c, errors.New("profile and primary databases must be separate files")
	}
	c.ttl, err = time.ParseDuration(settings.TTL)
	if err != nil || c.ttl < time.Second || c.ttl > time.Hour {
		return c, errors.New("AUTH_TOKEN_TTL must be between 1s and 1h")
	}
	c.privateKey, c.keys, err = loadKeys(settings.SigningFile, settings.VerifyDir)
	if err != nil {
		return c, err
	}
	c.sender, err = confirmationSender(settings)
	if err != nil {
		return c, err
	}
	if settings.GoogleMock {
		c.googleMock = true
		c.providers = federated.Registry{iam.Google: google.Provider{Client: oauth.LocalGoogle{
			Callback: c.origin.String() + "/v1/iam/google/callback",
		}}}
	} else {
		c.providers, err = configureProviders(c.origin, settings.Providers)
		if err != nil {
			return c, err
		}
	}
	if (settings.Environment == "stage" || settings.Environment == "prod") && c.providers[iam.Google] == nil {
		return c, errors.New("configure the Google web client for this environment")
	}
	if c.sender == nil && len(c.providers) == 0 {
		return c, errors.New("configure SMTP_ADDR and SMTP_FROM for local accounts or enable at least one OAuth provider")
	}
	return c, nil
}

func parseOrigin(value string, dev bool, address string) (url.URL, error) {
	origin, err := url.Parse(value)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || (origin.EscapedPath() != "" && origin.EscapedPath() != "/") {
		return url.URL{}, errors.New("AUTH_PUBLIC_URL must be an origin without a path, user information, query, or fragment")
	}
	if dev {
		host, _, err := net.SplitHostPort(address)
		if err != nil || !isLoopback(host) || !isLoopback(origin.Hostname()) {
			return url.URL{}, errors.New("AUTH_DEV_MODE requires loopback addresses for AUTH_ADDR and AUTH_PUBLIC_URL")
		}
	}
	if origin.Scheme != "https" && !(dev && origin.Scheme == "http") {
		return url.URL{}, errors.New("AUTH_PUBLIC_URL must use HTTPS")
	}
	origin.Path = ""
	origin.RawPath = ""
	return *origin, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func loadKeys(signingFile, verifyDir string) (*rsa.PrivateKey, accessjwt.KeySet, error) {
	var set accessjwt.KeySet
	if signingFile == "" {
		return nil, set, errors.New("AUTH_SIGNING_KEY_FILE is required")
	}
	pem, err := os.ReadFile(signingFile)
	if err != nil {
		return nil, set, fmt.Errorf("read signing key: %w", err)
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(pem)
	if err != nil {
		return nil, set, fmt.Errorf("parse signing key: %w", err)
	}
	if err := key.Validate(); err != nil {
		return nil, set, fmt.Errorf("validate signing key: %w", err)
	}
	public := []*rsa.PublicKey{&key.PublicKey}
	if verifyDir != "" {
		paths, err := filepath.Glob(filepath.Join(verifyDir, "*.pem"))
		if err != nil {
			return nil, set, err
		}
		if _, err := os.ReadDir(verifyDir); err != nil {
			return nil, set, fmt.Errorf("read verification key directory: %w", err)
		}
		for _, path := range paths {
			pem, err := os.ReadFile(path)
			if err != nil {
				return nil, set, err
			}
			key, err := jwt.ParseRSAPublicKeyFromPEM(pem)
			if err != nil {
				return nil, set, fmt.Errorf("parse verification key %s: %w", path, err)
			}
			public = append(public, key)
		}
	}
	set, err = accessjwt.NewKeySet(public...)
	return key, set, err
}
