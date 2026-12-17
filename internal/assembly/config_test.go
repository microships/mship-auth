package assembly

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Copy a fixed list of public files. Never read workstation keys or credentials.
func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, file := range []string{
		"mship.toml", "configs/adapters.toml", "configs/ports/entries.toml",
		"configs/ports/exits.toml", "configs/plugs/local.toml", "configs/plugs/stage.toml", "configs/plugs/prod.toml",
	} {
		data, err := os.ReadFile(filepath.Join("../..", ".mship", file))
		if err != nil {
			t.Fatal(err)
		}
		write(t, dir, file, string(data))
	}
	return dir
}

func write(t *testing.T, dir, name, value string) {
	t.Helper()
	path := filepath.Join(dir, ".mship", name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func edit(t *testing.T, dir, name, from, to string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".mship", name))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), from) {
		t.Fatal("fixture lacks target", from)
	}
	write(t, dir, name, strings.Replace(string(data), from, to, 1))
}

func loadFixture(dir string, values map[string]string) (Settings, error) {
	return load(dir, func(key string) (string, bool) { v, ok := values[key]; return v, ok })
}

func TestPlugsAndEnvironmentIsolation(t *testing.T) {
	root := fixture(t)
	local, err := loadFixture(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !local.GoogleMock || local.Origin != "http://127.0.0.1:8082" || local.Database != "auth-mock.db" || local.Development {
		t.Fatal("unexpected local defaults")
	}
	edit(t, root, "configs/plugs/local.toml", "auth-mock.db", "custom.db")
	local, err = loadFixture(root, nil)
	if err != nil || local.Database != "custom.db" {
		t.Fatal("store plug ignored", err)
	}
	paths := map[string]bool{local.Database: true, local.ProfileDatabase: true}
	for _, env := range []string{"stage", "prod"} {
		t.Run(env, func(t *testing.T) {
			vars := map[string]string{"MSA_ENV": env, "AUTH_PUBLIC_URL": "https://auth.example.invalid", "GOOGLE_CLIENT_ID": "id", "GOOGLE_CLIENT_SECRET": "test"}
			s, err := loadFixture(root, vars)
			if err != nil {
				t.Fatal(err)
			}
			if s.GoogleMock || s.Development || s.Mail.Adapter != "smtp" || s.Providers.AppleEnabled || s.Providers.FacebookEnabled {
				t.Fatal("unsafe defaults")
			}
			for _, path := range []string{s.Database, s.ProfileDatabase} {
				if paths[path] || path == "" {
					t.Fatal("missing or shared database")
				}
				paths[path] = true
			}
			for _, key := range []string{"AUTH_DEV_MODE", "AUTH_GOOGLE_MOCK"} {
				vars[key] = "true"
				if _, err := loadFixture(root, vars); err == nil {
					t.Fatal("accepted local option", key)
				}
				delete(vars, key)
			}
			delete(vars, "AUTH_PUBLIC_URL")
			if _, err := loadFixture(root, vars); err == nil {
				t.Fatal("accepted missing origin")
			}
		})
	}
}

func TestPrivateInputs(t *testing.T) {
	root := fixture(t)
	write(t, root, "secrets/stage.env", "GOOGLE_CLIENT_ID=id\nGOOGLE_CLIENT_SECRET=file=value\nFACEBOOK_APP_ID=hidden\n")
	vars := map[string]string{"MSA_ENV": "stage", "AUTH_PUBLIC_URL": "https://auth.example.invalid"}
	s, err := loadFixture(root, vars)
	if err != nil || s.Providers.GoogleSecret != "file=value" || s.Providers.FacebookID != "" {
		t.Fatal("invalid scoped inputs", err)
	}
	vars["GOOGLE_CLIENT_SECRET"] = "process"
	vars["AUTH_FACEBOOK_ENABLED"] = "true"
	s, err = loadFixture(root, vars)
	if err != nil || s.Providers.GoogleSecret != "process" || s.Providers.FacebookID != "hidden" || s.Providers.AppleEnabled {
		t.Fatal("lost process override", err)
	}
	vars["GOOGLE_CLIENT_SECRET"] = ""
	if _, err := loadFixture(root, vars); err == nil {
		t.Fatal("empty process input did not mask file")
	}
	delete(vars, "GOOGLE_CLIENT_SECRET")
	vars["MSA_ENV"] = "prod"
	if _, err := loadFixture(root, vars); err == nil {
		t.Fatal("stage credentials leaked to prod")
	}
	for _, text := range []string{"X=private-value\nX=other", "bad private-value", "1KEY=private-value"} {
		if _, err := parsePrivate([]byte(text)); err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatal("bad private diagnostic")
		}
	}
}

func TestReaderNeverLoadsPrimaryInputs(t *testing.T) {
	root := fixture(t)
	write(t, root, "secrets/stage.env", "invalid and intentionally unreadable as dotenv")
	settings, err := load(root, func(name string) (string, bool) {
		switch name {
		case "MSA_ENV":
			return "stage", true
		case "AUTH_MODE":
			return "reader", true
		case "AUTH_PUBLIC_URL":
			return "https://auth.example.invalid", true
		case "AUTH_SIGNING_KEY_FILE", "GOOGLE_CLIENT_SECRET", "SMTP_PASSWORD", "AUTH_DB_PATH":
			t.Fatalf("reader requested %s", name)
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings.Mode != "reader" || settings.SigningFile != "" || settings.Database != "" || settings.Mail != (Mail{}) || settings.Providers != (Providers{}) {
		t.Fatal("reader received primary data")
	}
}

func TestInvalidBindings(t *testing.T) {
	for _, pair := range [][2]string{
		{"httpServer", "unknown"}, {"profileStore", "typo"}, {"rs256", "other"}, {"sqlite", "other"},
		{"smtp", "outbox"}, {"googleOIDC", "googleMock"}, {"$GOOGLE_CLIENT_SECRET", "$SMTP_PASSWORD"},
		{"$GOOGLE_CLIENT_SECRET", "private-value"}, {"$AUTH_PUBLIC_URL", "https://different.invalid"},
	} {
		root := fixture(t)
		edit(t, root, "configs/plugs/prod.toml", pair[0], pair[1])
		_, err := loadFixture(root, map[string]string{"MSA_ENV": "prod", "AUTH_PUBLIC_URL": "https://auth.example.invalid", "GOOGLE_CLIENT_ID": "id", "GOOGLE_CLIENT_SECRET": "private-value"})
		if err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatalf("bad diagnostic for %s", pair[0])
		}
	}
	root := fixture(t)
	for _, env := range []string{"../prod", "missing", "local/.."} {
		if _, err := loadFixture(root, map[string]string{"MSA_ENV": env}); err == nil {
			t.Fatal("invalid environment accepted")
		}
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, ".mship/secrets")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFixture(root, nil); err == nil {
		t.Fatal("followed a secret directory link")
	}
}

func TestStandaloneDoesNotMaskMissingProfiles(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("MSA_ROOT", "")
	t.Setenv("MSA_ENV", "")
	t.Setenv("AUTH_MODE", "reader")
	t.Setenv("AUTH_ADDR", "127.0.0.1:8090")
	s, err := Load()
	if err != nil || s.Environment != "standalone" || s.Address != "127.0.0.1:8090" {
		t.Fatal("standalone mode failed")
	}
	t.Setenv("MSA_ENV", "prod")
	if _, err := Load(); err == nil {
		t.Fatal("missing prod profile fell back to standalone")
	}
	t.Setenv("MSA_ENV", "")
	t.Setenv("MSA_ROOT", t.TempDir())
	if _, err := Load(); err == nil {
		t.Fatal("missing explicit profile root fell back to standalone")
	}
}

func TestStageMailerRespectsMSAPrecedenceAndIsolation(t *testing.T) {
	root := fixture(t)
	vars := map[string]string{
		"MSA_ENV": "stage", "AUTH_PUBLIC_URL": "http://127.0.0.1:8080",
		"GOOGLE_CLIENT_ID": "test", "GOOGLE_CLIENT_SECRET": "secret", "AUTH_STAGE_LOOPBACK": "true", "AUTH_STAGE_MAILER": "auto", "AUTH_TOKEN_AUDIENCE": "test",
	}
	load := func() Settings {
		t.Helper()
		s, err := loadFixture(root, vars)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	defaults := load()
	if defaults.StageMailer != "outbox" {
		t.Fatal("expected private stage outbox without credentials")
	}
	vars["AUTH_CF_ACCOUNT_ID"] = "0123456789abcdef0123456789abcdef"
	vars["AUTH_CF_EMAIL_TOKEN"] = "process-token"
	vars["AUTH_CF_FROM"] = "sender@example.test"
	if s := load(); s.StageMailer != "cloudflare" || s.Mail.CloudflareToken != "process-token" ||
		s.Database != defaults.Database || s.ProfileDatabase != defaults.ProfileDatabase || s.Audience != defaults.Audience {
		t.Fatal("environment-only Cloudflare activation changed the stage identity configuration")
	}
	write(t, root, "secrets/stage.env", "AUTH_CF_EMAIL_TOKEN=file-token\nAUTH_CF_FROM=file@example.test\n")
	delete(vars, "AUTH_CF_FROM")
	if s := load(); s.Mail.CloudflareFrom != "file@example.test" || s.Mail.CloudflareToken != "process-token" {
		t.Fatal("expected process overrides to take priority over stage secrets")
	}
	vars["AUTH_STAGE_MAILER"] = "outbox"
	if s := load(); s.StageMailer != "outbox" || s.Mail.CloudflareToken != "" {
		t.Fatal("explicit outbox loaded Cloudflare credentials")
	}
	delete(vars, "AUTH_STAGE_MAILER")
	delete(vars, "AUTH_STAGE_LOOPBACK")
	vars["AUTH_PUBLIC_URL"] = "https://auth.example.test"
	for _, env := range []string{"stage", "prod"} {
		vars["MSA_ENV"] = env
		if s := load(); s.Mail.CloudflareToken != "" || s.Mail.Adapter != "smtp" {
			t.Fatal("stage loopback credentials reached HTTPS configuration")
		}
	}
}

func TestReaderCanUseOnlyProjectionAndVerification(t *testing.T) {
	root := fixture(t)
	write(t, root, "configs/ports/exits.toml", `
[profileStore]
contract = "ProfileStore"
operations = ["read"]
[accessToken]
contract = "AccessToken"
operations = ["verify"]
`)
	const plugs = "configs/plugs/local.toml"
	data, err := os.ReadFile(filepath.Join(root, ".mship", plugs))
	if err != nil {
		t.Fatal(err)
	}
	entries, _, ok := strings.Cut(string(data), "[exit.")
	if !ok {
		t.Fatal("missing fixture exits")
	}
	write(t, root, plugs, entries+`
[exit.profileStore]
adapter = "sqlite"
path = "reader.db"
[exit.accessToken]
adapter = "rs256"
audience = "reader-audience"
ttl = "15m"
`)
	s, err := loadFixture(root, map[string]string{"AUTH_MODE": "reader"})
	if err != nil || s.ProfileDatabase != "reader.db" || s.Audience != "reader-audience" {
		t.Fatal("failed to load reader project", err)
	}
	if _, err := loadFixture(root, nil); err == nil {
		t.Fatal("primary accepted a reader-only project")
	}
}
