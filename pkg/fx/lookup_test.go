package fx

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	ucancmd "github.com/fil-forge/libforge/commands/ucan"
	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/swarf/pkg/api"
	swarfclient "github.com/fil-forge/swarf/pkg/client"
	"github.com/fil-forge/swarf/pkg/store"
	"github.com/fil-forge/swarf/pkg/store/memory"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/server"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/ipfs/go-cid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// lookupFixture is a service whose store holds count revocations of one
// delegation, each by its own invocation, stored in order, with a revocation
// of another delegation between the first and the rest.
type lookupFixture struct {
	e       *echo.Echo
	revoked ucan.Delegation
	causes  []ucan.Invocation
}

func newLookupFixture(t *testing.T, count int) lookupFixture {
	t.Helper()
	id, err := identity.New("", "")
	require.NoError(t, err)
	revocations := memory.New()
	issuer, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	audience, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	revoked, err := delegation.Delegate(issuer, audience.DID(), issuer.DID(), cmd)
	require.NoError(t, err)
	other, err := delegation.Delegate(issuer, audience.DID(), issuer.DID(), cmd)
	require.NoError(t, err)

	// Each revocation is its own /ucan/revoke invocation of the delegation,
	// told apart by its nonce.
	revoke := func(target ucan.Delegation) ucan.Invocation {
		cause, err := ucancmd.Revoke.Invoke(issuer, issuer.DID(), &ucancmd.RevokeArguments{Revoke: target.Link()}, invocation.WithAudience(id.DID()))
		require.NoError(t, err)
		return cause
	}
	var causes []ucan.Invocation
	for i := range count {
		cause := revoke(revoked)
		require.NoError(t, revocations.Add(t.Context(), cause, []ucan.Delegation{revoked}))
		causes = append(causes, cause)
		if i == 0 {
			otherCause := revoke(other)
			require.NoError(t, revocations.Add(t.Context(), otherCause, []ucan.Delegation{other}))
		}
	}
	return lookupFixture{e: newEchoServer(id, server.NewHTTP(id), revocations), revoked: revoked, causes: causes}
}

func (f lookupFixture) get(t *testing.T, target string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, target, nil)
	for name, values := range header {
		request.Header[name] = values
	}
	response := httptest.NewRecorder()
	f.e.ServeHTTP(response, request)
	return response
}

func (f lookupFixture) path() string {
	return "/revocations/" + f.revoked.Link().String()
}

func TestListRevocationsServesDAGJSONByDefault(t *testing.T) {
	f := newLookupFixture(t, 2)
	response := f.get(t, f.path(), nil)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, mediaTypeDagJSON, response.Header().Get(echo.HeaderContentType))
	require.Equal(t, "no-cache", response.Header().Get(echo.HeaderCacheControl))
	require.Equal(t, echo.HeaderAccept, response.Header().Get(echo.HeaderVary))
	require.NotEmpty(t, response.Header().Get("ETag"))
	require.Empty(t, response.Header().Get("Link"))
	// The tokens are embedded as DAG-JSON, not as DAG-CBOR bytes.
	require.Contains(t, response.Body.String(), `"proof":[]`)
	require.Contains(t, response.Body.String(), `"cmd":"/ucan/revoke"`)

	revocations, err := api.ReadRevocationsDagJSON(response.Body)
	require.NoError(t, err)
	requireRevocations(t, f, f.causes, revocations)
}

func TestListRevocationsServesDAGCBORWhenAsked(t *testing.T) {
	f := newLookupFixture(t, 2)
	response := f.get(t, f.path(), http.Header{"Accept": {"application/json;q=0.5, application/vnd.ipld.dag-cbor"}})

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, mediaTypeDagCBOR, response.Header().Get(echo.HeaderContentType))
	revocations, err := api.ReadRevocationsCBOR(response.Body)
	require.NoError(t, err)
	requireRevocations(t, f, f.causes, revocations)
}

// Several Accept field lines count as one list, whichever comes first.
func TestListRevocationsReadsEveryAcceptLine(t *testing.T) {
	f := newLookupFixture(t, 1)
	for _, lines := range [][]string{
		{"text/html", mediaTypeDagCBOR},
		{mediaTypeDagJSON + ";q=0.5", mediaTypeDagCBOR},
	} {
		response := f.get(t, f.path(), http.Header{"Accept": lines})
		require.Equal(t, http.StatusOK, response.Code, "Accept: %q", lines)
		require.Equal(t, mediaTypeDagCBOR, response.Header().Get(echo.HeaderContentType), "Accept: %q", lines)
	}
}

func TestListRevocationsRefusesAnUnservableAccept(t *testing.T) {
	f := newLookupFixture(t, 1)
	response := f.get(t, f.path(), http.Header{"Accept": {"text/html"}})
	require.Equal(t, http.StatusNotAcceptable, response.Code)
}

func TestListRevocationsOfAnUnrevokedDelegationIsEmpty(t *testing.T) {
	f := newLookupFixture(t, 1)
	unrevoked := cid.MustParse("bafyreiehytyi4q3t2amvf2abdlt5xnnqtaqkknf6yxhre4klpjnejlnsc4")
	response := f.get(t, "/revocations/"+unrevoked.String(), nil)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "[]", response.Body.String())
}

func TestListRevocationsPages(t *testing.T) {
	f := newLookupFixture(t, 3)

	first := f.get(t, f.path()+"?limit=2", nil)
	require.Equal(t, http.StatusOK, first.Code)
	page, err := api.ReadRevocationsDagJSON(first.Body)
	require.NoError(t, err)
	requireRevocations(t, f, f.causes[:2], page)

	link := first.Header().Get("Link")
	target, rel, ok := strings.Cut(link, ">; ")
	require.True(t, ok, "Link: %s", link)
	require.Equal(t, `rel="next"`, rel)
	// The other delegation's revocation, at cursor 2, is skipped.
	require.Equal(t, "<?after=3&limit=2", target)

	second := f.get(t, f.path()+strings.TrimPrefix(target, "<"), nil)
	require.Equal(t, http.StatusOK, second.Code)
	page, err = api.ReadRevocationsDagJSON(second.Body)
	require.NoError(t, err)
	requireRevocations(t, f, f.causes[2:], page)
	require.Empty(t, second.Header().Get("Link"))
}

// A browser client on another origin can read the headers that name the next
// page and the tag to revalidate with.
func TestListRevocationsExposesPagingHeadersToBrowsers(t *testing.T) {
	f := newLookupFixture(t, 2)
	response := f.get(t, f.path()+"?limit=1", http.Header{"Origin": {"https://app.example.com"}})
	require.Equal(t, http.StatusOK, response.Code)
	require.NotEmpty(t, response.Header().Get("Link"))
	exposed := strings.Split(response.Header().Get(echo.HeaderAccessControlExposeHeaders), ",")
	for i := range exposed {
		exposed[i] = strings.TrimSpace(exposed[i])
	}
	require.Contains(t, exposed, "Link")
	require.Contains(t, exposed, "ETag")
}

func TestListRevocationsCapsTheLimit(t *testing.T) {
	f := newLookupFixture(t, listPageSize+1)
	response := f.get(t, f.path()+"?limit=1000", nil)
	require.Equal(t, http.StatusOK, response.Code)
	page, err := api.ReadRevocationsDagJSON(response.Body)
	require.NoError(t, err)
	require.Len(t, page, listPageSize)
	require.Contains(t, response.Header().Get("Link"), "limit=100>")
}

func TestListRevocationsRevalidates(t *testing.T) {
	f := newLookupFixture(t, 1)
	first := f.get(t, f.path(), nil)
	etag := first.Header().Get("ETag")

	unchanged := f.get(t, f.path(), http.Header{"If-None-Match": {etag}})
	require.Equal(t, http.StatusNotModified, unchanged.Code)
	require.Empty(t, unchanged.Body.Bytes())

	// Repeated If-None-Match field lines are one list.
	laterLine := f.get(t, f.path(), http.Header{"If-None-Match": {`"other"`, etag}})
	require.Equal(t, http.StatusNotModified, laterLine.Code)

	cbor := f.get(t, f.path(), http.Header{"Accept": {mediaTypeDagCBOR}, "If-None-Match": {etag}})
	require.Equal(t, http.StatusOK, cbor.Code, "the tag of one encoding does not match the other")
}

func TestListRevocationsETagChangesWithThePage(t *testing.T) {
	cursor := func(seq uint64) store.StreamRecord { return store.StreamRecord{Cursor: store.Cursor{Seq: seq}} }
	tags := map[string]string{}
	for name, tag := range map[string]string{
		"empty":         listETag(nil, store.Cursor{}, false, mediaTypeDagJSON),
		"one":           listETag([]store.StreamRecord{cursor(4)}, store.Cursor{}, false, mediaTypeDagJSON),
		"two":           listETag([]store.StreamRecord{cursor(4), cursor(7)}, store.Cursor{}, false, mediaTypeDagJSON),
		"one evicted":   listETag([]store.StreamRecord{cursor(7)}, store.Cursor{}, false, mediaTypeDagJSON),
		"more follow":   listETag([]store.StreamRecord{cursor(4), cursor(7)}, store.Cursor{}, true, mediaTypeDagJSON),
		"other encoder": listETag([]store.StreamRecord{cursor(4), cursor(7)}, store.Cursor{}, false, mediaTypeDagCBOR),
	} {
		require.NotContains(t, tags, tag, "%s has the tag of %s", name, tags[tag])
		tags[tag] = name
	}
}

func TestListRevocationsRefusesBadParameters(t *testing.T) {
	f := newLookupFixture(t, 1)
	for name, target := range map[string]string{
		"delegation": "/revocations/not-a-cid",
		"after":      f.path() + "?after=-1",
		"zero limit": f.path() + "?limit=0",
		"limit":      f.path() + "?limit=many",
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, http.StatusBadRequest, f.get(t, target, nil).Code)
		})
	}
}

func TestNegotiateMediaType(t *testing.T) {
	for accept, want := range map[string]string{
		"":                               mediaTypeDagJSON,
		"*/*":                            mediaTypeDagJSON,
		"application/*":                  mediaTypeDagJSON,
		mediaTypeDagCBOR:                 mediaTypeDagCBOR,
		"*/*, " + mediaTypeDagCBOR:       mediaTypeDagCBOR,
		mediaTypeDagCBOR + ";q=0.5, */*": mediaTypeDagJSON,
		mediaTypeDagJSON + ";q=0.1, " + mediaTypeDagCBOR + ";q=0.2":             mediaTypeDagCBOR,
		"text/html, " + mediaTypeDagJSON:                                        mediaTypeDagJSON,
		"text/html":                                                             "",
		mediaTypeDagCBOR + ";q=0":                                               "",
		mediaTypeDagCBOR + ";version=2":                                         "",
		mediaTypeDagCBOR + ";version=2, */*;q=0.1":                              mediaTypeDagJSON,
		mediaTypeDagCBOR + "; q=0.5; version=2, " + mediaTypeDagJSON + ";q=0.1": mediaTypeDagJSON,
		mediaTypeDagJSON + ";q=0, */*":                                          mediaTypeDagCBOR,
		mediaTypeDagJSON + ";q=0, application/*;q=0.5":                          mediaTypeDagCBOR,
		mediaTypeDagCBOR + ";q=0, */*":                                          mediaTypeDagJSON,
		mediaTypeDagJSON + ";q=0, " + mediaTypeDagCBOR + ";q=0, */*":            "",
		"application/*;q=0.2, */*;q=0.9":                                        mediaTypeDagJSON,
	} {
		got, ok := negotiateMediaType(accept)
		require.Equal(t, want != "", ok, "Accept: %q", accept)
		require.Equal(t, want, got, "Accept: %q", accept)
	}
}

// requireRevocations checks that revocations are the revocations of the
// fixture's delegation by causes, in order, each with the revoked delegation
// as its path and no proof.
func requireRevocations(t *testing.T, f lookupFixture, causes []ucan.Invocation, revocations []api.Revocation) {
	t.Helper()
	require.Len(t, revocations, len(causes))
	for i, revocation := range revocations {
		require.Equal(t, f.revoked.Link(), revocation.Revoke)
		require.Equal(t, causes[i].Link(), revocation.Cause.Link())
		require.Equal(t, causes[i].Subject(), revocation.Cause.Subject())
		require.Len(t, revocation.Path, 1)
		require.Equal(t, f.revoked.Link(), revocation.Path[0].Link())
		require.True(t, bytes.Equal(f.revoked.Bytes(), revocation.Path[0].Bytes()), "the delegation round trips to its signed bytes")
		require.Empty(t, revocation.Proof)
		require.False(t, revocation.RecordedAt.Time().IsZero())
	}
}

// listAll returns every record of revocations of revoked.
func listAll(t *testing.T, s store.RevocationStore, revoked cid.Cid) []store.StreamRecord {
	t.Helper()
	records, err := s.List(t.Context(), revoked, store.Cursor{}, 1000)
	require.NoError(t, err)
	return records
}

// only returns the one record of a revocation of revoked.
func only(t *testing.T, s store.RevocationStore, revoked cid.Cid) store.RevocationRecord {
	t.Helper()
	records := listAll(t, s, revoked)
	require.Len(t, records, 1)
	return records[0].RevocationRecord
}

// A client whose service URL has a path, served by a proxy that strips it,
// follows every page: the next-page link resolves against the URL the client
// requested, not the path Swarf saw.
func TestListRevocationsPagesBehindAPathPrefix(t *testing.T) {
	f := newLookupFixture(t, listPageSize+1)
	proxy := httptest.NewServer(http.StripPrefix("/swarf", f.e))
	defer proxy.Close()
	serviceURL, err := url.Parse(proxy.URL + "/swarf")
	require.NoError(t, err)
	client, err := swarfclient.New(did.Undef, *serviceURL)
	require.NoError(t, err)

	var listed []cid.Cid
	for revocation, err := range client.Revocations(t.Context(), f.revoked.Link()) {
		require.NoError(t, err)
		listed = append(listed, revocation.Cause.Link())
	}
	var expected []cid.Cid
	for _, cause := range f.causes {
		expected = append(expected, cause.Link())
	}
	require.Equal(t, expected, listed)
}
