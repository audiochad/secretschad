ALTER TABLE access_tokens ADD COLUMN device BLOB;

CREATE INDEX access_tokens_by_device ON access_tokens (device);

CREATE TABLE device_requests (
    device_code BLOB PRIMARY KEY,
    user_code BLOB NOT NULL UNIQUE,
    body TEXT NOT NULL,
    status INTEGER NOT NULL,
    approver BLOB,
    last_poll INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE devices (
    id BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    owner BLOB NOT NULL,
    name TEXT NOT NULL,
    fpr BLOB NOT NULL,
    created INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;

CREATE TABLE identity_envelopes (
    device BLOB PRIMARY KEY REFERENCES devices (id),
    sealed BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE project_access (
    project BLOB NOT NULL REFERENCES projects (id),
    kind INTEGER NOT NULL,
    principal BLOB NOT NULL,
    PRIMARY KEY (kind, principal, project)
) STRICT, WITHOUT ROWID;
