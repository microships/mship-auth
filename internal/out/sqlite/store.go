package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/microships/mship-auth/internal/core/auth/iam"
	"github.com/microships/mship-auth/internal/core/auth/users"
	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	_ iam.LocalStore      = (*Store)(nil)
	_ iam.ProviderStore   = (*Store)(nil)
	_ iam.IntentStore     = (*Store)(nil)
	_ users.ProfileWriter = (*Store)(nil)
)

//go:embed schema.sql
var schema string

type Store struct {
	db       *sql.DB
	filename string
}

func Open(ctx context.Context, filename string) (*Store, error) {
	path, err := databasePath(filename)
	if err != nil {
		return nil, err
	}
	db, err := openWritable(path)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize database: %w", err)
	}
	return &Store{db: db, filename: path}, nil
}

func openWritable(path string) (*sql.DB, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open database file: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) CreateLocal(ctx context.Context, user iam.User, credential iam.Credential) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertUser(ctx, tx, user); err != nil {
		return err
	}
	if err := insertCredential(ctx, tx, user.ID, credential); err != nil {
		return err
	}
	return tx.Commit()
}

func insertCredential(ctx context.Context, tx *sql.Tx, userID string, credential iam.Credential) error {
	if credential.Username != "" {
		if err := claimUsername(ctx, tx, userID, credential.Username); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO credentials(user_id, email, password_hash) VALUES (?, ?, ?)", userID, credential.Email, credential.PasswordHash)
	var constraint *sqlite.Error
	if errors.As(err, &constraint) && (constraint.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || constraint.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY) {
		return iam.ErrCredentialConflict
	}
	return err
}

func (s *Store) FindLocal(ctx context.Context, userfield string) (iam.User, iam.Credential, error) {
	var user iam.User
	var credential iam.Credential
	var confirmed sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.email_confirmed_at, c.email, COALESCE(n.username, ''), c.password_hash
		FROM credentials c JOIN users u ON u.id = c.user_id
		LEFT JOIN usernames n ON n.user_id = c.user_id
		WHERE c.email = ? OR c.user_id = (SELECT user_id FROM usernames WHERE username = ?)`, userfield, userfield).
		Scan(&user.ID, &user.Email, &confirmed, &credential.Email, &credential.Username, &credential.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return iam.User{}, iam.Credential{}, nil
	}
	if confirmed.Valid {
		at := time.Unix(confirmed.Int64, 0).UTC()
		user.EmailConfirmedAt = &at
	}
	return user, credential, err
}

func insertUser(ctx context.Context, tx *sql.Tx, user iam.User) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO users(id, email) VALUES (?, NULLIF(?, ''))", user.ID, user.Email)
	return err
}
