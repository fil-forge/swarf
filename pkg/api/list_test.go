package api_test

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/stretchr/testify/require"

	"github.com/fil-forge/swarf/pkg/api"
)

// A list of revocations round trips through both encodings, with every
// embedded token keeping the signed bytes it was issued with.
func TestRevocationListRoundTrips(t *testing.T) {
	alice, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	revokeCmd, err := command.Parse("/ucan/revoke")
	require.NoError(t, err)
	revoked, err := delegation.Delegate(alice, bob.DID(), alice.DID(), cmd)
	require.NoError(t, err)
	proof, err := delegation.Delegate(alice, bob.DID(), alice.DID(), revokeCmd)
	require.NoError(t, err)
	cause, err := invocation.Invoke(bob, alice.DID(), revokeCmd, nil)
	require.NoError(t, err)
	recordedAt := time.Date(2026, 7, 17, 9, 0, 0, 0, time.UTC)
	in := []api.Revocation{
		{Revoke: revoked.Link(), Cause: cause, Path: []*delegation.Delegation{revoked}, Proof: []*delegation.Delegation{proof}, RecordedAt: api.Time(recordedAt)},
		{Revoke: revoked.Link(), Cause: cause, Path: []*delegation.Delegation{revoked}, RecordedAt: api.Time(recordedAt)},
	}

	for name, codec := range map[string]struct {
		write func(io.Writer, []api.Revocation) error
		read  func(io.Reader) ([]api.Revocation, error)
	}{
		"dag-json": {api.WriteRevocationsDagJSON, api.ReadRevocationsDagJSON},
		"dag-cbor": {api.WriteRevocationsCBOR, api.ReadRevocationsCBOR},
	} {
		t.Run(name, func(t *testing.T) {
			var data bytes.Buffer
			require.NoError(t, codec.write(&data, in))
			out, err := codec.read(&data)
			require.NoError(t, err)
			require.Len(t, out, len(in))
			for i := range in {
				require.Equal(t, in[i].Revoke, out[i].Revoke)
				require.Equal(t, cause.Bytes(), out[i].Cause.Bytes())
				require.Equal(t, alice.DID(), out[i].Cause.Subject())
				require.Len(t, out[i].Path, 1)
				require.Equal(t, revoked.Bytes(), out[i].Path[0].Bytes())
				require.Len(t, out[i].Proof, len(in[i].Proof))
				for j := range in[i].Proof {
					require.Equal(t, in[i].Proof[j].Bytes(), out[i].Proof[j].Bytes())
				}
				require.True(t, out[i].RecordedAt.Time().Equal(recordedAt))
			}

			var empty bytes.Buffer
			require.NoError(t, codec.write(&empty, nil))
			none, err := codec.read(&empty)
			require.NoError(t, err)
			require.Empty(t, none)
		})
	}
}

// A record missing a field every revocation has is refused when the list is
// read, in either encoding.
func TestRevocationListRefusesIncompleteRecords(t *testing.T) {
	_, err := api.ReadRevocationsDagJSON(strings.NewReader(`[{}]`))
	require.ErrorContains(t, err, "no revoked delegation")
	_, err = api.ReadRevocationsDagJSON(strings.NewReader(`[{"revoke":{"/":"bafyreiehytyi4q3t2amvf2abdlt5xnnqtaqkknf6yxhre4klpjnejlnsc4"},"cause":null,"path":[],"proof":[],"recorded_at":0}]`))
	require.ErrorContains(t, err, "no revocation invocation")
	_, err = api.ReadRevocationsCBOR(bytes.NewReader([]byte{0x81, 0xa0}))
	require.ErrorContains(t, err, "no revoked delegation")

	// A record complete but for recorded_at is refused in both encodings.
	alice, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/ucan/revoke")
	require.NoError(t, err)
	revoked, err := delegation.Delegate(alice, alice.DID(), alice.DID(), cmd)
	require.NoError(t, err)
	cause, err := invocation.Invoke(alice, alice.DID(), cmd, nil)
	require.NoError(t, err)
	undated := []api.Revocation{{Revoke: revoked.Link(), Cause: cause, Path: []*delegation.Delegation{revoked}}}
	var data bytes.Buffer
	require.NoError(t, api.WriteRevocationsDagJSON(&data, undated))
	withoutTime := regexp.MustCompile(`,"recorded_at":-?\d+`).ReplaceAllString(data.String(), "")
	require.NotContains(t, withoutTime, "recorded_at")
	_, err = api.ReadRevocationsDagJSON(strings.NewReader(withoutTime))
	require.ErrorContains(t, err, "no recording time")
	data.Reset()
	require.NoError(t, api.WriteRevocationsCBOR(&data, undated))
	_, err = api.ReadRevocationsCBOR(&data)
	require.ErrorContains(t, err, "no recording time", "the zero time encodes as a time before the epoch, which decodes to the same instant")

	// The Unix epoch itself is a recording time.
	dated := []api.Revocation{{Revoke: revoked.Link(), Cause: cause, Path: []*delegation.Delegation{revoked}, RecordedAt: api.Time(time.Unix(0, 0))}}
	data.Reset()
	require.NoError(t, api.WriteRevocationsCBOR(&data, dated))
	_, err = api.ReadRevocationsCBOR(&data)
	require.NoError(t, err)
}
