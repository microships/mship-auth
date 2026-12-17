package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam/local"
)

var _ local.ConfirmationStore = (*Store)(nil)

func (s *Store) PrepareConfirmation(ctx context.Context, email string, digest [32]byte, now, expires time.Time) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO email_confirmations(user_id, digest, created_at, expires_at)
		SELECT u.id, ?, ?, ? FROM users u JOIN credentials c ON c.user_id = u.id
		WHERE c.email = ? AND u.email_confirmed_at IS NULL
		ON CONFLICT(user_id) DO UPDATE SET digest = excluded.digest,
			created_at = excluded.created_at, expires_at = excluded.expires_at
		WHERE email_confirmations.created_at <= ?
		RETURNING user_id`, digest[:], now.Unix(), expires.Unix(), email, now.Add(-time.Minute).Unix()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (s *Store) DiscardConfirmation(ctx context.Context, code local.ConfirmationCode) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM email_confirmations WHERE user_id = ? AND digest = ?", code.UserID, code.Digest[:])
	return err
}

func (s *Store) ConfirmEmail(ctx context.Context, code local.ConfirmationCode, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "DELETE FROM email_confirmations WHERE user_id = ? AND digest = ? AND expires_at > ?", code.UserID, code.Digest[:], now.Unix())
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return local.ErrConfirmationUnavailable
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET email_confirmed_at = ?, version = version + 1 WHERE id = ?", now.Unix(), code.UserID); err != nil {
		return err
	}
	return tx.Commit()
}
