-- A link is always scoped to a real user. Deleting that user cancels the attempt.
CREATE TABLE oauth_flows_v3 (
    state_digest BLOB PRIMARY KEY NOT NULL,
    browser_digest BLOB NOT NULL,
    provider TEXT NOT NULL REFERENCES service_providers(name),
    operation TEXT NOT NULL CHECK (operation IN ('continue', 'link')),
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    nonce TEXT NOT NULL,
    pkce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    CHECK ((operation = 'link') = (user_id IS NOT NULL))
) STRICT;

-- Existing public attempts all finish through Continue. They cannot acquire a link target.
INSERT INTO oauth_flows_v3 (state_digest, browser_digest, provider, operation, nonce, pkce, expires_at)
SELECT state_digest, browser_digest, provider, 'continue', nonce, pkce, expires_at FROM oauth_flows;

DROP TABLE oauth_flows;
ALTER TABLE oauth_flows_v3 RENAME TO oauth_flows;
CREATE INDEX oauth_flows_expiration ON oauth_flows(expires_at);
PRAGMA user_version = 3;
