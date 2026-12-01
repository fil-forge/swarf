package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fil-forge/swarf/pkg/api"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/require"
)

func TestGetCommand(t *testing.T) {
	issuer, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/ucan/revoke")
	require.NoError(t, err)
	revoked, err := delegation.Delegate(issuer, issuer.DID(), issuer.DID(), cmd)
	require.NoError(t, err)
	revoke := revoked.Link()
	var pages [2]bytes.Buffer
	for i := range pages {
		cause, err := invocation.Invoke(issuer, did.Undef, cmd, nil)
		require.NoError(t, err)
		value := api.Revocation{Revoke: revoke, Cause: cause, Path: []*delegation.Delegation{revoked}, RecordedAt: api.Time(time.Now())}
		require.NoError(t, api.WriteRevocationsCBOR(&pages[i], []api.Revocation{value}))
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		require.Equal(t, "/revocations/"+revoke.String(), request.URL.Path)
		if request.URL.Query().Get("after") == "" {
			writer.Header().Set("Link", `<`+request.URL.Path+`?after=1>; rel="next"`)
			_, _ = writer.Write(pages[0].Bytes())
			return
		}
		_, _ = writer.Write(pages[1].Bytes())
	}))
	defer server.Close()

	command := newGetCommand()
	output := bytes.NewBuffer(nil)
	command.SetOut(output)
	command.SetArgs([]string{"--service-url", server.URL, revoke.String()})
	require.NoError(t, command.Execute())
	lines := strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n")
	require.Len(t, lines, 2, "one line per revocation, across both pages")
	for _, line := range lines {
		var printed api.Revocation
		require.NoError(t, printed.UnmarshalDagJSON(strings.NewReader(line)))
		require.Equal(t, revoke, printed.Revoke)
	}
}

func TestGetCommandPrintsNothingForAnUnrevokedDelegation(t *testing.T) {
	revoke := mustCID(t)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var empty bytes.Buffer
		require.NoError(t, api.WriteRevocationsCBOR(&empty, nil))
		_, _ = writer.Write(empty.Bytes())
	}))
	defer server.Close()

	command := newGetCommand()
	output := bytes.NewBuffer(nil)
	command.SetOut(output)
	command.SetArgs([]string{"--service-url", server.URL, revoke.String()})
	require.NoError(t, command.Execute())
	require.Empty(t, output.String())
}

func mustCID(t *testing.T) cid.Cid {
	t.Helper()
	value, err := cid.Decode("bafyreiehytyi4q3t2amvf2abdlt5xnnqtaqkknf6yxhre4klpjnejlnsc4")
	require.NoError(t, err)
	return value
}
