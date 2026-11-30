// Package api defines the DAG-JSON records returned by Swarf.
package api

import (
	jsg "github.com/alanshaw/dag-json-gen"
	"github.com/fil-forge/ucantone/did"
	"github.com/ipfs/go-cid"
)

// Revocation is the serialized representation returned by revocation lookup
// requests.
type Revocation struct {
	Revoke     cid.Cid         `dagjsongen:"revoke"`
	Path       [][]byte        `dagjsongen:"path"`
	Cause      []byte          `dagjsongen:"cause"`
	RecordedAt jsg.DagJsonTime `dagjsongen:"recorded_at"`
}

// FirehoseRevocation is the compact representation emitted by the revocation
// firehose.
type FirehoseRevocation struct {
	// Revoke is the CID of the revoked delegation.
	Revoke cid.Cid `dagjsongen:"revoke"`
	// Path is the CIDs of the witness delegations, root first.
	Path []cid.Cid `dagjsongen:"path"`
	// Cause is the CID of the revocation invocation.
	Cause cid.Cid `dagjsongen:"cause"`
	// Authority is the principal whose authority revokes the delegation: the
	// revocation invocation's subject. Swarf accepts only a revocation whose
	// subject is also its issuer, so today it is the principal that signed
	// the revocation; once delegated revocation is supported it may instead
	// be a principal that delegated /ucan/revoke to the signer. A verifier
	// applies the revocation only to a proof chain in which this principal
	// issued the revoked delegation or one above it. A record without one, or
	// with null, decodes to [did.Undef].
	Authority did.DID `dagjsongen:"authority"`
	// RecordedAt is the time the record was recorded.
	RecordedAt jsg.DagJsonTime `dagjsongen:"recorded_at"`
}
