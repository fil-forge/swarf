package api_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	jsg "github.com/alanshaw/dag-json-gen"
	"github.com/fil-forge/ucantone/did"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"github.com/stretchr/testify/require"

	"github.com/fil-forge/swarf/pkg/api"
)

func TestFirehoseRevocationAuthority(t *testing.T) {
	mh, err := multihash.Sum([]byte("revoked"), multihash.SHA2_256, -1)
	require.NoError(t, err)
	link := cid.NewCidV1(cid.DagCBOR, mh)
	issuer := did.MustParse("did:key:z6MkrZ1r5XBFZjBU34qyD8fueMbMRkKw17BZaq2ivKFjnz2z")
	recordedAt := time.Date(2026, 7, 17, 9, 0, 0, 0, time.UTC)

	t.Run("round trips, with the fields after it intact", func(t *testing.T) {
		in := api.FirehoseRevocation{Revoke: link, Path: []cid.Cid{link}, Cause: link, Authority: issuer, RecordedAt: jsg.DagJsonTime(recordedAt)}
		var data bytes.Buffer
		require.NoError(t, in.MarshalDagJSON(&data))
		var out api.FirehoseRevocation
		require.NoError(t, out.UnmarshalDagJSON(&data))
		require.Equal(t, issuer, out.Authority)
		require.True(t, out.RecordedAt.Time().Equal(recordedAt))
	})

	// A record from before the field existed, or one naming no authority,
	// still decodes, so a reader can decide what an unknown authority means.
	var encoded bytes.Buffer
	none := api.FirehoseRevocation{Revoke: link, Path: []cid.Cid{link}, Cause: link, RecordedAt: jsg.DagJsonTime(recordedAt)}
	require.NoError(t, none.MarshalDagJSON(&encoded))
	withNull := encoded.String()
	require.Contains(t, withNull, `"authority":null,`)
	for name, record := range map[string]string{
		"absent": strings.Replace(withNull, `"authority":null,`, "", 1),
		"null":   withNull,
	} {
		t.Run(name+" decodes to no authority", func(t *testing.T) {
			var out api.FirehoseRevocation
			require.NoError(t, out.UnmarshalDagJSON(strings.NewReader(record)))
			require.Equal(t, did.Undef, out.Authority)
			require.Equal(t, link, out.Revoke)
			require.True(t, out.RecordedAt.Time().Equal(recordedAt))
		})
	}
}
