package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

func foreignKeyViolation(err error) bool {
	var failure *sqlite.Error
	return errors.As(err, &failure) && failure.Code() == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY
}

func (s *Store) FindOrCreate(ctx context.Context, candidate iam.User, key iam.ProviderIdentity) (string, error) {
	return s.resolveProvider(ctx, key, iam.Continue, candidate)
}

func (s *Store) FindOrLink(ctx context.Context, userID string, key iam.ProviderIdentity) error {
	if userID == "" {
		return iam.ErrInvalidCredentials
	}
	_, err := s.resolveProvider(ctx, key, iam.Link, iam.User{ID: userID})
	return err
}

// BEGIN IMMEDIATE serializes the lookup and insert across database connections.
// A matching link is idempotent. An existing owner is never replaced.
func (s *Store) resolveProvider(ctx context.Context, key iam.ProviderIdentity, op iam.Operation, user iam.User) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var owner string
	err = tx.QueryRowContext(ctx, `
        SELECT user_id FROM provider_identities
        WHERE provider = ? AND subject = ?`, key.Provider, key.Subject).Scan(&owner)
	if err == nil {
		if op == iam.Link && owner != user.ID {
			return "", iam.ErrLinkConflict
		}
		return owner, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	if op == iam.Continue {
		if err := insertUser(ctx, tx, user); err != nil {
			return "", err
		}
	}
	result, err := tx.ExecContext(ctx, `
        INSERT INTO provider_identities(provider, subject, user_id)
        VALUES (?, ?, ?)
        ON CONFLICT(user_id, provider) DO NOTHING`, key.Provider, key.Subject, user.ID)
	if foreignKeyViolation(err) {
		return "", iam.ErrInvalidCredentials
	}
	if err != nil {
		return "", err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if rows != 1 {
		return "", iam.ErrLinkConflict
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return user.ID, nil
}
