CREATE TABLE access_tokens (
    hash BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    principal BLOB NOT NULL,
    jkt BLOB NOT NULL,
    expires INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX access_tokens_by_expiry ON access_tokens (expires);
