CREATE TABLE rotation_required (
    project BYTEA NOT NULL REFERENCES projects (id),
    env BYTEA NOT NULL,
    PRIMARY KEY (project, env)
);

CREATE INDEX devices_by_owner ON devices (kind, owner);
