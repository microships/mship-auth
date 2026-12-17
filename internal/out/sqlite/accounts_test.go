package sqlite

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func TestAccountsMigrationPreservesLegacyLoginAndIntent(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "primary.db")
	db, err := openWritable(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.ExecContext(ctx, schema+profileMigration+`
 INSERT INTO users(id,email,email_confirmed_at) VALUES ('old','old@example.com',10);
 INSERT INTO credentials(user_id,email,password_hash) VALUES ('old','old@example.com',X'010203');`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	intent := iam.Intent{Strategy: iam.Strategy{Provider: iam.Google, Operation: iam.Continue}, Key: iam.NewIntentKey("state", "browser"), Proof: iam.Proof{Nonce: "nonce", PKCEVerifier: "verifier"}, ExpiresAt: now.Add(time.Minute)}
	if _, err = db.ExecContext(ctx, `INSERT INTO oauth_flows(state_digest,browser_digest,provider,operation,nonce,pkce,expires_at)
 VALUES(?,?,'google','register',?,?,?)`, intent.Key.StateDigest[:], intent.Key.BrowserDigest[:], intent.Proof.Nonce, intent.Proof.PKCEVerifier, intent.ExpiresAt.Unix()); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	user, cred, err := store.FindLocal(ctx, "old@example.com")
	if err != nil || user.ID != "old" || user.EmailConfirmedAt == nil || cred.Username != "" || len(cred.PasswordHash) != 3 {
		t.Fatalf("legacy account not preserved: %v", err)
	}
	if got, err := store.ConsumeIntent(ctx, iam.Google, intent.Key, now); err != nil || got != intent {
		t.Fatalf("legacy intent not preserved: %v", err)
	}
}

func TestV4UpgradeRetainsAliasesAndPendingSetups(t *testing.T) {
	ctx := t.Context()
	filename := filepath.Join(t.TempDir(), "v4.db")
	db, err := openWritable(filename)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, schema+profileMigration+accountsMigration+linkingMigration+localSetupMigration+`
        INSERT INTO users(id,email,email_confirmed_at) VALUES ('a','a@example.test',12), ('b',NULL,NULL);
        INSERT INTO credentials(user_id,email,password_hash,username) VALUES ('a','a@example.test',X'01','before');
        INSERT INTO pending_passwords VALUES ('b','setup','pending',X'02',1000);
    `)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, filename)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.AttachEmail(ctx, "b", "setup", "b@example.test", time.Unix(200, 0)); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"BEFORE": "a", "a@example.test": "a", "pending": "b"} {
		user, _, err := store.FindLocal(ctx, name)
		if err != nil || user.ID != id {
			t.Fatalf("lookup %s failed: %v", name, err)
		}
	}
}
