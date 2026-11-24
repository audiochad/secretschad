CREATE TABLE rotation_required (
    project BLOB NOT NULL REFERENCES projects (id),
    env BLOB NOT NULL,
    PRIMARY KEY (project, env)
) STRICT, WITHOUT ROWID;

CREATE INDEX devices_by_owner ON devices (kind, owner);
