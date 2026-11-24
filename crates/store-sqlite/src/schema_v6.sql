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
