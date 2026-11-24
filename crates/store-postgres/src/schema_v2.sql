CREATE TABLE access_tokens (
    hash BYTEA PRIMARY KEY,
    kind SMALLINT NOT NULL,
    principal BYTEA NOT NULL,
    jkt BYTEA NOT NULL,
    expires BIGINT NOT NULL
);

CREATE INDEX access_tokens_by_expiry ON access_tokens (expires);
