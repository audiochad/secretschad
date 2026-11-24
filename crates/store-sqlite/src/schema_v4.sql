ALTER TABLE access_tokens ADD COLUMN session BLOB;

CREATE INDEX access_tokens_by_session ON access_tokens (session);

CREATE TABLE invites (
    hash BLOB PRIMARY KEY,
    expires INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE users (
    id BLOB PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    fpr BLOB NOT NULL,
    created INTEGER NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    recovery TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE passkeys (
    credential_id BLOB PRIMARY KEY,
    user BLOB NOT NULL REFERENCES users (id),
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL,
    prf_salt BLOB NOT NULL,
    envelope TEXT NOT NULL,
    created INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX passkeys_by_user ON passkeys (user);

CREATE TABLE sessions (
    id BLOB PRIMARY KEY,
    user BLOB NOT NULL REFERENCES users (id),
    jkt BLOB NOT NULL,
    created INTEGER NOT NULL,
    renewed INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
