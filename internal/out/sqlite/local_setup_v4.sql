-- A password alone is never a login credential. Only one setup per user.
CREATE TABLE pending_passwords (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    setup_id TEXT NOT NULL,
    username TEXT NOT NULL,
    password_hash BLOB NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX pending_passwords_expiration ON pending_passwords(expires_at);
PRAGMA user_version = 4;
