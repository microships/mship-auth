-- Existing password accounts keep email login, with no invented username.
ALTER TABLE credentials ADD COLUMN username TEXT COLLATE NOCASE
    CHECK (username IS NULL OR (length(username) BETWEEN 3 AND 32
        AND username GLOB '[a-z0-9]*' AND username NOT GLOB '*[^a-z0-9._-]*'));
CREATE UNIQUE INDEX credentials_username ON credentials(username);

-- SQLite requires a table rebuild to extend the operation CHECK constraint.
-- The migration runs in the primary database transaction, preserving pending attempts.
CREATE TABLE oauth_flows_v2 (
    state_digest BLOB PRIMARY KEY NOT NULL,
    browser_digest BLOB NOT NULL,
    provider TEXT NOT NULL REFERENCES service_providers(name),
    operation TEXT NOT NULL CHECK (operation IN ('register','authenticate','continue')),
    nonce TEXT NOT NULL,
    pkce TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
INSERT INTO oauth_flows_v2 SELECT state_digest, browser_digest, provider, operation, nonce, pkce, expires_at FROM oauth_flows;
DROP TABLE oauth_flows;
ALTER TABLE oauth_flows_v2 RENAME TO oauth_flows;
CREATE INDEX oauth_flows_expiration ON oauth_flows(expires_at);
PRAGMA user_version = 2;
