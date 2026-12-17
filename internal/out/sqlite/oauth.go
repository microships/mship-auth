package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

func (s *Store) SaveIntent(ctx context.Context, intent iam.Intent, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_flows WHERE expires_at <= ?", now.Unix()); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO oauth_flows(state_digest, browser_digest, provider, operation, user_id, nonce, pkce, expires_at)
		VALUES (?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?)`, intent.Key.StateDigest[:], intent.Key.BrowserDigest[:], intent.Strategy.Provider,
		intent.Strategy.Operation, intent.UserID, intent.Proof.Nonce, intent.Proof.PKCEVerifier, intent.ExpiresAt.Unix())
	if foreignKeyViolation(err) {
		return iam.ErrInvalidCredentials
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ConsumeIntent(ctx context.Context, provider iam.ProviderID, key iam.IntentKey, now time.Time) (iam.Intent, error) {
	intent := iam.Intent{Key: key}
	var expires int64
	err := s.db.QueryRowContext(ctx, `
		DELETE FROM oauth_flows
		WHERE state_digest = ? AND browser_digest = ? AND provider = ? AND expires_at > ?
		RETURNING provider, operation, COALESCE(user_id, ''), nonce, pkce, expires_at`, key.StateDigest[:], key.BrowserDigest[:], provider, now.Unix()).
		Scan(&intent.Strategy.Provider, &intent.Strategy.Operation, &intent.UserID, &intent.Proof.Nonce, &intent.Proof.PKCEVerifier, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return iam.Intent{}, iam.ErrIntentUnavailable
	}
	intent.ExpiresAt = time.Unix(expires, 0)
	return intent, err
}
