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

CREATE TABLE project_access (
    project BYTEA NOT NULL REFERENCES projects (id),
    kind SMALLINT NOT NULL,
    principal BYTEA NOT NULL,
    PRIMARY KEY (kind, principal, project)
);

CREATE TABLE rotation_required (
    project BYTEA NOT NULL REFERENCES projects (id),
    env BYTEA NOT NULL,
    PRIMARY KEY (project, env)
);

CREATE TABLE profiles (
    owner BYTEA PRIMARY KEY,
    display_name TEXT NOT NULL,
    fpr BYTEA NOT NULL,
    admin BOOLEAN NOT NULL,
    email TEXT
);

CREATE TABLE device_envelopes (
    device BYTEA PRIMARY KEY,
    owner BYTEA NOT NULL,
    sealed BYTEA NOT NULL
);

CREATE INDEX device_envelopes_by_owner ON device_envelopes (owner);

CREATE TABLE audit (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    time BIGINT NOT NULL,
    kind SMALLINT,
    actor BYTEA,
    device BYTEA,
    ip BYTEA,
    action TEXT NOT NULL,
    project BYTEA,
    env BYTEA,
    secret BYTEA,
    number BIGINT
);

CREATE INDEX audit_by_project ON audit (project, id);
CREATE INDEX audit_by_time ON audit (time);
CREATE INDEX audit_with_ip ON audit (time) WHERE ip IS NOT NULL;
