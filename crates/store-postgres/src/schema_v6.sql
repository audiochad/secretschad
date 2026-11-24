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
