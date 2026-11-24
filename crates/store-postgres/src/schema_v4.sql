ALTER TABLE access_tokens ADD COLUMN session BYTEA;

CREATE INDEX access_tokens_by_session ON access_tokens (session);

CREATE TABLE invites (
    hash BYTEA PRIMARY KEY,
    expires BIGINT NOT NULL
);

CREATE TABLE users (
    id BYTEA PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    fpr BYTEA NOT NULL,
    created BIGINT NOT NULL,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    recovery TEXT NOT NULL
);

CREATE TABLE passkeys (
    credential_id BYTEA PRIMARY KEY,
    owner BYTEA NOT NULL REFERENCES users (id),
    public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL,
    prf_salt BYTEA NOT NULL,
    envelope TEXT NOT NULL,
    created BIGINT NOT NULL
);

CREATE INDEX passkeys_by_user ON passkeys (owner);

CREATE TABLE sessions (
    id BYTEA PRIMARY KEY,
    owner BYTEA NOT NULL REFERENCES users (id),
    jkt BYTEA NOT NULL,
    created BIGINT NOT NULL,
    renewed BIGINT NOT NULL
);
