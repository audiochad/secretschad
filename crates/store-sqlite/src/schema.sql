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

CREATE TABLE project_access (
    project BLOB NOT NULL REFERENCES projects (id),
    kind INTEGER NOT NULL,
    principal BLOB NOT NULL,
    PRIMARY KEY (kind, principal, project)
) STRICT, WITHOUT ROWID;

CREATE TABLE rotation_required (
    project BLOB NOT NULL REFERENCES projects (id),
    env BLOB NOT NULL,
    PRIMARY KEY (project, env)
) STRICT, WITHOUT ROWID;

CREATE TABLE profiles (
    owner BLOB PRIMARY KEY,
    display_name TEXT NOT NULL,
    fpr BLOB NOT NULL,
    admin INTEGER NOT NULL,
    email TEXT
) STRICT, WITHOUT ROWID;

CREATE TABLE device_envelopes (
    device BLOB PRIMARY KEY,
    owner BLOB NOT NULL,
    sealed BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX device_envelopes_by_owner ON device_envelopes (owner);

CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time INTEGER NOT NULL,
    kind INTEGER,
    actor BLOB,
    device BLOB,
    ip BLOB,
    action TEXT NOT NULL,
    project BLOB,
    env BLOB,
    secret BLOB,
    number INTEGER
) STRICT;

CREATE INDEX audit_by_project ON audit (project, id);
CREATE INDEX audit_by_time ON audit (time);
CREATE INDEX audit_with_ip ON audit (time) WHERE ip IS NOT NULL;
