// Package assembly resolves HTTP entries and the adapters used by Auth.
// It never writes to the process environment or opens application resources.
package assembly

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

type Settings struct {
	Environment, Mode, Address, Origin     string
	Development, StageLoopback, GoogleMock bool
	StageMailer                            string
	Database, ProfileDatabase              string
	Audience, TTL, SigningFile, VerifyDir  string
	Mail                                   Mail
	Providers                              Providers
}

type Mail struct {
	Adapter, Address, From, User, Password               string
	CloudflareAccountID, CloudflareToken, CloudflareFrom string
}

type Providers struct {
	AppleEnabled, FacebookEnabled                bool
	GoogleID, GoogleSecret                       string
	AppleID, AppleTeam, AppleKeyID, AppleKeyFile string
	FacebookID, FacebookSecret, FacebookVersion  string
}

// Load retains environment-only deployments when neither selector nor a
// project is present. A broken project must never fall back to standalone.
func Load() (Settings, error) {
	dir := os.Getenv("MSA_ROOT")
	if dir == "" {
		dir = "."
		if _, err := os.Lstat(filepath.Join(dir, ".mship")); errors.Is(err, os.ErrNotExist) && os.Getenv("MSA_ENV") == "" {
			return standalone(os.Getenv), nil
		}
	}
	return load(dir, os.LookupEnv)
}

type lookup func(string) (string, bool)

var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func parsePrivate(data []byte) (map[string]string, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in private configuration")
	}
	vars := map[string]string{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, v, ok := strings.Cut(line, "=")
		_, duplicate := vars[key]
		if !ok || !variableName.MatchString(key) || duplicate {
			return nil, fmt.Errorf("invalid private configuration at line %d", i+1)
		}
		vars[key] = v
	}
	return vars, nil
}

func load(dir string, process lookup) (Settings, error) {
	root, err := openProject(dir)
	if err != nil {
		return Settings{}, err
	}
	defer root.Close()
	env, _ := process("MSA_ENV")
	p, err := loadProject(root, env)
	if err != nil {
		return Settings{}, err
	}
	// Readers have no dependency on the primary's private file or key mounts.
	mode, _ := process("AUTH_MODE")
	if mode == "" {
		mode = "primary"
	}
	if mode != "primary" && mode != "reader" {
		return Settings{}, errors.New("AUTH_MODE must be primary or reader")
	}
	if err := p.validateExits(mode == "reader"); err != nil {
		return Settings{}, err
	}
	var private map[string]string
	if mode == "primary" {
		private, err = readPrivate(root, p.Env)
		if err != nil {
			return Settings{}, err
		}
	}
	value := func(key, fallback string) string {
		if v, ok := process(key); ok {
			return v
		}
		if v, ok := private[key]; ok {
			return v
		}
		return fallback
	}
	get := func(k string) string { return value(k, "") }

	s := Settings{Environment: p.Env, Mode: mode}
	addr := map[string]string{"local": "127.0.0.1:8082", "stage": "127.0.0.1:8180", "prod": "127.0.0.1:8080"}[p.Env]
	s.Address = value("AUTH_ADDR", addr)
	s.Origin = p.Origin
	if origin, present := process("AUTH_PUBLIC_URL"); present {
		s.Origin = origin
	}
	if s.Origin == "" || strings.HasPrefix(s.Origin, "$") {
		return Settings{}, errors.New("AUTH_PUBLIC_URL is required")
	}
	s.Development = get("AUTH_DEV_MODE") == "true"
	if s.Development && p.Env != "local" {
		return Settings{}, errors.New("AUTH_DEV_MODE requires local")
	}
	s.StageLoopback = get("AUTH_STAGE_LOOPBACK") == "true"
	s.ProfileDatabase = value("AUTH_PROFILE_DB_PATH", p.param("profileStore", "path"))
	s.Audience = value("AUTH_TOKEN_AUDIENCE", p.param("accessToken", "audience"))
	if s.ProfileDatabase == "" || s.Audience == "" {
		return Settings{}, errors.New("profile path and audience are required")
	}
	if mode == "reader" {
		return s, nil
	}

	s.Database = value("AUTH_DB_PATH", p.param("identityStore", "path"))
	if s.Database == "" {
		return Settings{}, errors.New("identity store path is required")
	}
	s.TTL = value("AUTH_TOKEN_TTL", p.param("accessToken", "ttl"))
	if p.Env == "local" {
		s.SigningFile = ".mship/secrets/mock-signing.pem"
	}
	s.SigningFile = value("AUTH_SIGNING_KEY_FILE", s.SigningFile)
	s.VerifyDir = get("AUTH_VERIFY_KEYS_DIR")
	if err := s.configureProviders(p, value); err != nil {
		return Settings{}, err
	}
	s.configureMail(p.param("confirmationMail", "adapter"), get)
	return s, nil
}

func (s *Settings) configureProviders(p project, value func(string, string) string) error {
	get := func(key string) string { return value(key, "") }
	s.GoogleMock = p.Exits["google"]["adapter"] == "googleMock"
	if flag := get("AUTH_GOOGLE_MOCK"); flag != "" {
		if flag != "true" && flag != "false" {
			return errors.New("invalid AUTH_GOOGLE_MOCK")
		}
		s.GoogleMock = flag == "true"
	}
	if s.GoogleMock && p.Env != "local" {
		return errors.New("Google mock requires local")
	}
	if !s.GoogleMock {
		if p.Exits["google"]["adapter"] == "googleOIDC" {
			// validateExits authorized these two names against the host policy.
			s.Providers.GoogleID = get(strings.TrimPrefix(p.param("google", "clientID"), "$"))
			s.Providers.GoogleSecret = get(strings.TrimPrefix(p.param("google", "clientSecret"), "$"))
			if s.Providers.GoogleID == "" || s.Providers.GoogleSecret == "" {
				return errors.New("Google requires a client ID and secret")
			}
		} else {
			// Compatibility for local simulations that explicitly disable the mock.
			s.Providers.GoogleID = get("GOOGLE_CLIENT_ID")
			s.Providers.GoogleSecret = get("GOOGLE_CLIENT_SECRET")
		}
		s.Providers.AppleEnabled = value("AUTH_APPLE_ENABLED", p.flag("apple")) == "true"
		s.Providers.FacebookEnabled = value("AUTH_FACEBOOK_ENABLED", p.flag("facebook")) == "true"
		if s.Providers.AppleEnabled {
			s.Providers.AppleID = get("APPLE_CLIENT_ID")
			s.Providers.AppleTeam = get("APPLE_TEAM_ID")
			s.Providers.AppleKeyID = get("APPLE_KEY_ID")
			s.Providers.AppleKeyFile = get("APPLE_KEY_FILE")
		}
		if s.Providers.FacebookEnabled {
			s.Providers.FacebookID = get("FACEBOOK_APP_ID")
			s.Providers.FacebookSecret = get("FACEBOOK_APP_SECRET")
			s.Providers.FacebookVersion = get("FACEBOOK_GRAPH_VERSION")
		}
	}
	return nil
}

func (p project) flag(key string) string {
	if p.Exits[key]["enabled"] == true {
		return "true"
	}
	return "false"
}

func (s *Settings) configureMail(adapter string, get func(string) string) {
	s.StageMailer = get("AUTH_STAGE_MAILER")
	s.Mail.Adapter = adapter
	if adapter == "stageMail" {
		s.Mail.Adapter = "smtp"
	}
	if s.Environment == "local" {
		if v := get("AUTH_MAILER"); v != "" {
			s.Mail.Adapter = v
		}
	}
	if s.Environment == "stage" && s.StageLoopback && (s.StageMailer == "cloudflare" || s.StageMailer == "auto") {
		s.Mail.CloudflareAccountID = get("AUTH_CF_ACCOUNT_ID")
		s.Mail.CloudflareToken = get("AUTH_CF_EMAIL_TOKEN")
		s.Mail.CloudflareFrom = get("AUTH_CF_FROM")
		if s.StageMailer == "auto" {
			s.StageMailer = "outbox"
			if s.Mail.CloudflareAccountID != "" || s.Mail.CloudflareToken != "" || s.Mail.CloudflareFrom != "" {
				s.StageMailer = "cloudflare"
			}
		}
	}
	if !s.GoogleMock && s.Mail.Adapter != "outbox" && (!s.StageLoopback || s.StageMailer == "smtp") {
		s.Mail.Address = get("SMTP_ADDR")
		s.Mail.From = get("SMTP_FROM")
		s.Mail.User = get("SMTP_USER")
		s.Mail.Password = get("SMTP_PASSWORD")
	}
}
