CREATE TABLE projects (
    id BYTEA PRIMARY KEY,
    head BIGINT NOT NULL
);

CREATE TABLE log_entries (
    project BYTEA NOT NULL REFERENCES projects (id),
    seq BIGINT NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (project, seq)
);

CREATE TABLE public_keys (
    fpr BYTEA PRIMARY KEY,
    sig BYTEA NOT NULL,
    enc BYTEA NOT NULL
);

CREATE TABLE wraps (
    project BYTEA NOT NULL REFERENCES projects (id),
    env BYTEA NOT NULL,
    epoch BIGINT NOT NULL,
    kind SMALLINT NOT NULL,
    recipient BYTEA NOT NULL,
    sealed BYTEA NOT NULL,
    PRIMARY KEY (project, env, epoch, kind, recipient)
);

CREATE INDEX wraps_by_recipient ON wraps (project, kind, recipient, env, epoch);

CREATE TABLE records (
    project BYTEA NOT NULL REFERENCES projects (id),
    env BYTEA NOT NULL,
    secret BYTEA NOT NULL,
    version BIGINT NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (project, env, secret, version)
);

CREATE TABLE secrets (
    project BYTEA NOT NULL REFERENCES projects (id),
    env BYTEA NOT NULL,
    secret BYTEA NOT NULL,
    version BIGINT NOT NULL,
    name_hmac BYTEA,
    PRIMARY KEY (project, env, secret),
    UNIQUE (project, env, name_hmac)
);
