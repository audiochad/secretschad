ALTER TABLE audit ADD COLUMN target BYTEA;

CREATE INDEX audit_by_account ON audit (actor, id) WHERE project IS NULL;
