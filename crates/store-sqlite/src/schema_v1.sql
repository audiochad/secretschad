CREATE TABLE projects (
    id BLOB PRIMARY KEY,
    head INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE log_entries (
    project BLOB NOT NULL REFERENCES projects (id),
    seq INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (project, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE public_keys (
    fpr BLOB PRIMARY KEY,
    sig BLOB NOT NULL,
    enc BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE wraps (
    project BLOB NOT NULL REFERENCES projects (id),
    env BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    recipient BLOB NOT NULL,
    sealed BLOB NOT NULL,
    PRIMARY KEY (project, env, epoch, kind, recipient)
) STRICT, WITHOUT ROWID;

CREATE INDEX wraps_by_recipient ON wraps (project, kind, recipient, env, epoch);

CREATE TABLE records (
    project BLOB NOT NULL REFERENCES projects (id),
    env BLOB NOT NULL,
    secret BLOB NOT NULL,
    version INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (project, env, secret, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE secrets (
    project BLOB NOT NULL REFERENCES projects (id),
    env BLOB NOT NULL,
    secret BLOB NOT NULL,
    version INTEGER NOT NULL,
    name_hmac BLOB,
    PRIMARY KEY (project, env, secret),
    UNIQUE (project, env, name_hmac)
) STRICT, WITHOUT ROWID;
