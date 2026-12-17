package sqlite

import (
	"context"
	"database/sql"

	"github.com/microships/mship-auth/internal/core/auth/iam"
)

type usernameWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *Store) ClaimUsername(ctx context.Context, userID, name string) error {
	return claimUsername(ctx, s.db, userID, name)
}

// Retrying the same alias is safe. Neither owner nor name can be replaced.
func claimUsername(ctx context.Context, db usernameWriter, userID, name string) error {
	result, err := db.ExecContext(ctx, `
        INSERT INTO usernames(user_id, username)
        SELECT id, ? FROM users WHERE id = ?
        ON CONFLICT(user_id) DO UPDATE SET username = excluded.username
            WHERE usernames.username = excluded.username
        ON CONFLICT(username) DO NOTHING`, name, userID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return iam.ErrCredentialConflict
	}
	return nil
}
