-- +goose Up
-- +goose StatementBegin
-- A lookup reads one delegation's revocations in seq order, a page at a time,
-- so it walks this index rather than sorting every revocation of the
-- delegation for each page.
CREATE INDEX revocation_revoked_delegation_seq_idx ON revocation (revoked_delegation, seq);
DROP INDEX IF EXISTS revocation_revoked_delegation_idx;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE INDEX revocation_revoked_delegation_idx ON revocation (revoked_delegation);
DROP INDEX IF EXISTS revocation_revoked_delegation_seq_idx;
-- +goose StatementEnd
