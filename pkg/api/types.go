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
	// Issuer is the DID that issued the revocation invocation. A verifier
	// applies the revocation only to a proof chain in which this DID issued a
	// delegation, so it needs the issuer without fetching the invocation. A
	// record without one, or with null, decodes to [did.Undef].
	Issuer did.DID `dagjsongen:"issuer"`
	// RecordedAt is the time the record was recorded.
	RecordedAt jsg.DagJsonTime `dagjsongen:"recorded_at"`
}
