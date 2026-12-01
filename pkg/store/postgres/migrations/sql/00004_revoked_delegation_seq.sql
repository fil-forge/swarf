-- +goose NO TRANSACTION
-- Building an index concurrently cannot run inside a transaction, and lets
-- revocations keep being written while it builds, as they are when a new
-- release migrates while the old one still serves.

-- +goose Up
-- A lookup reads one delegation's revocations in seq order, a page at a time,
-- so it walks this index rather than sorting every revocation of the
-- delegation for each page. A concurrent build that fails part way leaves an
-- invalid index under its name, so a retry drops it first.
DROP INDEX CONCURRENTLY IF EXISTS revocation_revoked_delegation_seq_idx;
CREATE INDEX CONCURRENTLY revocation_revoked_delegation_seq_idx ON revocation (revoked_delegation, seq);
DROP INDEX CONCURRENTLY IF EXISTS revocation_revoked_delegation_idx;

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS revocation_revoked_delegation_idx;
CREATE INDEX CONCURRENTLY revocation_revoked_delegation_idx ON revocation (revoked_delegation);
DROP INDEX CONCURRENTLY IF EXISTS revocation_revoked_delegation_seq_idx;
