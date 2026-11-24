ALTER TABLE access_tokens ADD COLUMN device BYTEA;

CREATE INDEX access_tokens_by_device ON access_tokens (device);

CREATE TABLE device_requests (
    device_code BYTEA PRIMARY KEY,
    user_code BYTEA NOT NULL UNIQUE,
    body TEXT NOT NULL,
    status SMALLINT NOT NULL,
    approver BYTEA,
    last_poll BIGINT
);

CREATE TABLE devices (
    id BYTEA PRIMARY KEY,
    kind SMALLINT NOT NULL,
    owner BYTEA NOT NULL,
    name TEXT NOT NULL,
    fpr BYTEA NOT NULL,
    created BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE identity_envelopes (
    device BYTEA PRIMARY KEY REFERENCES devices (id),
    sealed BYTEA NOT NULL
);

CREATE TABLE project_access (
    project BYTEA NOT NULL REFERENCES projects (id),
    kind SMALLINT NOT NULL,
    principal BYTEA NOT NULL,
    PRIMARY KEY (kind, principal, project)
);
