// Package api defines the records Swarf returns over HTTP.
package api

import (
	"io"
	"strconv"
	"time"

	jsg "github.com/alanshaw/dag-json-gen"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/ipfs/go-cid"
	cbg "github.com/whyrusleeping/cbor-gen"
)

// Revocation is a revocation of a delegation, as a lookup returns it. It is
// encoded as DAG-JSON or DAG-CBOR, and the invocation and delegations it holds
// are embedded in the same encoding, each as its UCAN envelope.
type Revocation struct {
	// Revoke is the CID of the revoked delegation.
	Revoke cid.Cid `dagjsongen:"revoke" cborgen:"revoke"`
	// Cause is the /ucan/revoke invocation that revoked the delegation.
	Cause *invocation.Invocation `dagjsongen:"cause" cborgen:"cause"`
	// Path is the witness delegations, root first, ending with the revoked
	// delegation.
	Path []*delegation.Delegation `dagjsongen:"path" cborgen:"path"`
	// Proof is the delegations of /ucan/revoke from the revocation's
	// authority, the subject of Cause, to the issuer of Cause, in the order
	// Cause lists them. Swarf accepts only a revocation whose subject is its
	// issuer, so it is always empty.
	Proof []*delegation.Delegation `dagjsongen:"proof" cborgen:"proof"`
	// RecordedAt is the time the record was recorded.
	RecordedAt Time `dagjsongen:"recorded_at" cborgen:"recorded_at"`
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
	RecordedAt Time `dagjsongen:"recorded_at"`
}

// Time is a time encoded as an integer count of seconds since the Unix
// epoch, in DAG-JSON and DAG-CBOR alike, as UCAN encodes its times. Encoding
// drops any fraction of a second.
type Time time.Time

// Time returns t as a [time.Time].
func (t Time) Time() time.Time { return time.Time(t) }

func (t Time) MarshalDagJSON(w io.Writer) error {
	_, err := io.WriteString(w, strconv.FormatInt(t.Time().Unix(), 10))
	return err
}

func (t *Time) UnmarshalDagJSON(r io.Reader) error {
	seconds, err := jsg.NewDagJsonReader(r).ReadNumberAsInt64()
	if err != nil {
		return err
	}
	*t = Time(time.Unix(seconds, 0).UTC())
	return nil
}

func (t Time) MarshalCBOR(w io.Writer) error { return cbg.CborInt(t.Time().Unix()).MarshalCBOR(w) }

func (t *Time) UnmarshalCBOR(r io.Reader) error {
	var seconds cbg.CborInt
	if err := seconds.UnmarshalCBOR(r); err != nil {
		return err
	}
	*t = Time(time.Unix(int64(seconds), 0).UTC())
	return nil
}
