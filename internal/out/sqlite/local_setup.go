package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

// Only a federated user without credentials can start or restart setup.
func (s *Store) SavePassword(ctx context.Context, userID, setupID, username string, hash []byte, now, expiresAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM pending_passwords WHERE expires_at <= ?", now.Unix()); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `
  INSERT INTO pending_passwords(user_id, setup_id, username, password_hash, expires_at)
  SELECT id, ?1, ?2, ?3, ?4 FROM users
  WHERE id = ?5 AND EXISTS (SELECT 1 FROM provider_identities WHERE user_id = users.id)
    AND NOT EXISTS (SELECT 1 FROM credentials WHERE user_id = users.id)
    AND NOT EXISTS (SELECT 1 FROM usernames WHERE username = ?2 AND user_id <> users.id)
    AND NOT EXISTS (SELECT 1 FROM usernames WHERE user_id = users.id AND ?2 <> '' AND username <> ?2)
  ON CONFLICT(user_id) DO UPDATE SET setup_id = excluded.setup_id, username = excluded.username,
      password_hash = excluded.password_hash, expires_at = excluded.expires_at`, setupID, username, hash, expiresAt.Unix(), userID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return iam.ErrCredentialConflict
	}
	return tx.Commit()
}

// Move a pending password to credentials once. Roll back on email or username
// conflicts so a caller can retry without overwriting another login.
func (s *Store) AttachEmail(ctx context.Context, userID, setupID, email string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	credential := iam.Credential{Email: email}
	err = tx.QueryRowContext(ctx, `
        DELETE FROM pending_passwords
        WHERE user_id = ? AND setup_id = ? AND expires_at > ?
        RETURNING username, password_hash`, userID, setupID, now.Unix()).Scan(&credential.Username, &credential.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return iam.ErrInvalidInput
	}
	if err != nil {
		return err
	}
	if err := insertCredential(ctx, tx, userID, credential); err != nil {
		return err
	}
	// A local login always requires confirmation of the newly attached address.
	if _, err = tx.ExecContext(ctx, `UPDATE users SET email = ?, email_confirmed_at = NULL, version = version + 1 WHERE id = ?`, email, userID); err != nil {
		return err
	}
	return tx.Commit()
}
