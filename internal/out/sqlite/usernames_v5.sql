-- A login alias can be claimed before or after password enrollment.
CREATE TABLE usernames (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE
        CHECK (length(username) BETWEEN 3 AND 32 AND username GLOB '[a-z0-9]*'
            AND username NOT GLOB '*[^a-z0-9._-]*')
) STRICT;

INSERT INTO usernames(user_id, username)
    SELECT user_id, username FROM credentials WHERE username IS NOT NULL;
DROP INDEX credentials_username;
ALTER TABLE credentials DROP COLUMN username;
PRAGMA user_version = 5;
