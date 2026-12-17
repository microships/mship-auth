package assembly

import "cmp"

// Preserve the original environment-only contract for deployments without .mship.
func standalone(get func(string) string) Settings {
	s := Settings{
		Environment:     "standalone",
		Mode:            cmp.Or(get("AUTH_MODE"), "primary"),
		Address:         cmp.Or(get("AUTH_ADDR"), "127.0.0.1:8080"),
		Development:     get("AUTH_DEV_MODE") == "true",
		Origin:          get("AUTH_PUBLIC_URL"),
		Audience:        get("AUTH_TOKEN_AUDIENCE"),
		ProfileDatabase: cmp.Or(get("AUTH_PROFILE_DB_PATH"), "auth-profiles.db"),
	}
	if s.Mode == "reader" {
		return s
	}
	s.Database = cmp.Or(get("AUTH_DB_PATH"), "auth.db")
	s.TTL = cmp.Or(get("AUTH_TOKEN_TTL"), "15m")
	s.SigningFile = get("AUTH_SIGNING_KEY_FILE")
	s.VerifyDir = get("AUTH_VERIFY_KEYS_DIR")
	s.Mail = Mail{
		Adapter: "auto", Address: get("SMTP_ADDR"), From: get("SMTP_FROM"),
		User: get("SMTP_USER"), Password: get("SMTP_PASSWORD"),
	}
	s.Providers = Providers{
		AppleEnabled: get("AUTH_APPLE_ENABLED") == "true", FacebookEnabled: get("AUTH_FACEBOOK_ENABLED") == "true",
		GoogleID: get("GOOGLE_CLIENT_ID"), GoogleSecret: get("GOOGLE_CLIENT_SECRET"),
		AppleID: get("APPLE_CLIENT_ID"), AppleTeam: get("APPLE_TEAM_ID"),
		AppleKeyID: get("APPLE_KEY_ID"), AppleKeyFile: get("APPLE_KEY_FILE"),
		FacebookID: get("FACEBOOK_APP_ID"), FacebookSecret: get("FACEBOOK_APP_SECRET"),
		FacebookVersion: get("FACEBOOK_GRAPH_VERSION"),
	}
	return s
}
