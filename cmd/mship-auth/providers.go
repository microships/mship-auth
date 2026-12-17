package main

import (
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/microships/mship-auth/internal/assembly"
	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/apple"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/facebook"
	"github.com/microships/mship-auth/internal/core/auth/iam/federated/oauth/google"
	oauthclient "github.com/microships/mship-auth/internal/out/oauth"
)

func configureProviders(origin url.URL, cfg assembly.Providers) (federated.Registry, error) {
	providers := make(federated.Registry)
	callback := func(provider iam.ProviderID) string {
		address := origin
		address.Path = "/v1/iam/" + string(provider) + "/callback"
		return address.String()
	}
	googleID, googleSecret := cfg.GoogleID, cfg.GoogleSecret
	if googleID != "" || googleSecret != "" {
		if googleID == "" || googleSecret == "" {
			return nil, errors.New("configure both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET")
		}
		providers[iam.Google] = google.Provider{Client: oauthclient.NewGoogle(googleID, googleSecret, callback(iam.Google))}
	}

	appleID, teamID := cfg.AppleID, cfg.AppleTeam
	appleKeyID, appleKeyFile := cfg.AppleKeyID, cfg.AppleKeyFile
	if cfg.AppleEnabled {
		if appleID == "" || teamID == "" || appleKeyID == "" || appleKeyFile == "" {
			return nil, errors.New("configure APPLE_CLIENT_ID, APPLE_TEAM_ID, APPLE_KEY_ID and APPLE_KEY_FILE together")
		}
		host := origin.Hostname()
		if origin.Scheme != "https" || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
			return nil, errors.New("Apple requires an HTTPS AUTH_PUBLIC_URL with a domain name")
		}
		pem, err := os.ReadFile(appleKeyFile)
		if err != nil {
			return nil, err
		}
		key, err := jwt.ParseECPrivateKeyFromPEM(pem)
		if err != nil || key.Curve.Params().BitSize != 256 {
			return nil, errors.New("APPLE_KEY_FILE must contain an ECDSA P-256 private key")
		}
		providers[iam.Apple] = apple.Provider{Client: oauthclient.NewApple(appleID, callback(iam.Apple), teamID, appleKeyID, key)}
	}

	facebookID, facebookSecret, version := cfg.FacebookID, cfg.FacebookSecret, cfg.FacebookVersion
	if cfg.FacebookEnabled {
		validVersion, _ := regexp.MatchString(`^v[1-9][0-9]*\.[0-9]+$`, version)
		if facebookID == "" || facebookSecret == "" || !validVersion {
			return nil, errors.New("configure FACEBOOK_APP_ID, FACEBOOK_APP_SECRET and FACEBOOK_GRAPH_VERSION (e.g. v27.0)")
		}
		providers[iam.Facebook] = facebook.Provider{Client: oauthclient.NewFacebook(facebookID, facebookSecret, callback(iam.Facebook), version)}
	}
	return providers, nil
}
