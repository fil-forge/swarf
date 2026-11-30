package fx

import (
	"bufio"
	"context"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ucancmd "github.com/fil-forge/libforge/commands/ucan"
	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/swarf/pkg/api"
	swarfclient "github.com/fil-forge/swarf/pkg/client"
	"github.com/fil-forge/swarf/pkg/store"
	"github.com/fil-forge/swarf/pkg/store/memory"
	"github.com/fil-forge/ucantone/client"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/did/key"
	"github.com/fil-forge/ucantone/did/resolver"
	"github.com/fil-forge/ucantone/execution"
	"github.com/fil-forge/ucantone/execution/batch"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/server"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/fil-forge/ucantone/validator"
	"github.com/ipfs/go-cid"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestEchoPublicRoutes(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	e := newEchoServer(id, server.NewHTTP(id), memory.New())

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	e.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code)

	require.Contains(t, response.Body.String(), "swarf")

	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	e.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code)
	require.Contains(t, response.Body.String(), `"id"`)

	request = httptest.NewRequest(http.MethodGet, "/.well-known/did.json", nil)
	response = httptest.NewRecorder()
	e.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code)
	require.Contains(t, response.Body.String(), id.DID().String())
	require.Equal(t, "max-age=300", response.Header().Get("Cache-Control"))
	require.NotEmpty(t, response.Header().Get("Last-Modified"))
	etag := response.Header().Get("ETag")
	require.NotEmpty(t, etag)

	// A client that already holds the document gets a 304.
	request = httptest.NewRequest(http.MethodGet, "/.well-known/did.json", nil)
	request.Header.Set("If-None-Match", etag)
	response = httptest.NewRecorder()
	e.ServeHTTP(response, request)
	require.Equal(t, http.StatusNotModified, response.Code)
	require.Empty(t, response.Body.Bytes())
}

// A handler panic must not escape to net/http, which drops the connection
// without ever writing a response.
func TestAHandlerPanicBecomesAServerError(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	e := newEchoServer(id, server.NewHTTP(id), memory.New())
	e.GET("/panic", func(echo.Context) error { panic("handler exploded") })

	response := httptest.NewRecorder()
	require.NotPanics(t, func() {
		e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/panic", nil))
	})
	require.Equal(t, http.StatusInternalServerError, response.Code)
}

func TestFirehoseRouteStreamsRecords(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	command, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	revocation, err := invocation.Invoke(id, id.DID(), command, nil)
	require.NoError(t, err)
	witness, err := delegation.Delegate(id, did.Undef, id.DID(), command)
	require.NoError(t, err)
	recordedAt := time.Now().UTC().Round(0)
	source := &firehoseTestStore{
		record: store.RevocationRecord{Revoke: witness.Link(), Cause: revocation, Path: []ucan.Delegation{witness}, RecordedAt: recordedAt},
		cursor: store.Cursor{Seq: 42},
		head:   store.Cursor{Seq: 42},
	}
	e := newEchoServer(id, server.NewHTTP(id), source)
	request := httptest.NewRequest(http.MethodGet, "/revocations/after/0", nil)
	response := httptest.NewRecorder()
	e.ServeHTTP(response, request)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "text/event-stream", response.Header().Get(echo.HeaderContentType))
	require.Contains(t, response.Body.String(), "event: revocation")
	require.Equal(t, store.Cursor{}, source.after)
	// The event's id is the record's cursor, not its cause.
	data := strings.TrimSuffix(strings.TrimPrefix(response.Body.String(), "id: 42\nevent: revocation\ndata: "), "\n\n")
	var event api.FirehoseRevocation
	require.NoError(t, event.UnmarshalDagJSON(strings.NewReader(data)))
	require.Equal(t, witness.Link(), event.Revoke)
	require.Equal(t, []cid.Cid{witness.Link()}, event.Path)
	require.Equal(t, revocation.Link(), event.Cause)
	require.Equal(t, id.DID(), event.Authority)
	require.True(t, event.RecordedAt.Time().Equal(recordedAt))
	require.NotContains(t, response.Body.String(), `"revocation"`)
}

func TestFirehoseHeadRoute(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)

	t.Run("responds with the store's head", func(t *testing.T) {
		revocations := memory.New()
		e := newEchoServer(id, server.NewHTTP(id), revocations)
		head := func() string {
			t.Helper()
			response := httptest.NewRecorder()
			e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/revocations/head", nil))
			require.Equal(t, http.StatusOK, response.Code)
			require.True(t, strings.HasPrefix(response.Header().Get(echo.HeaderContentType), "text/plain"))
			require.Equal(t, "no-store", response.Header().Get(echo.HeaderCacheControl))
			return response.Body.String()
		}

		require.Equal(t, "0", head(), "an empty store's head is the zero cursor")
		batch := make([]store.Revocation, 3)
		for i := range batch {
			revocation, path := firehoseRevocation(t)
			batch[i] = store.Revocation{Cause: revocation, Path: path}
		}
		require.NoError(t, revocations.AddBatch(t.Context(), batch))
		want, err := revocations.Head(t.Context())
		require.NoError(t, err)
		require.Equal(t, store.Cursor{Seq: 3}, want)
		require.Equal(t, want.String(), head())
	})

	t.Run("reports a store failure", func(t *testing.T) {
		source := &firehoseTestStore{headErr: errors.New("connection refused")}
		e := newEchoServer(id, server.NewHTTP(id), source)
		response := httptest.NewRecorder()
		e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/revocations/head", nil))
		require.Equal(t, http.StatusInternalServerError, response.Code)
	})
}

// Resuming from a time is how revocations get missed, so there is no route
// that streams from one.
func TestFirehoseHasNoTimeQuery(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	e := newEchoServer(id, server.NewHTTP(id), &firehoseTestStore{})
	for _, path := range []string{"/revocations/0", "/revocations/2026-07-17T09:00:00Z"} {
		response := httptest.NewRecorder()
		e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusNotFound, response.Code, path)
	}
}

func TestFirehoseAfterRoute(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)

	t.Run("resumes after the cursor", func(t *testing.T) {
		source := &firehoseTestStore{err: context.Canceled, head: store.Cursor{Seq: 9}}
		e := newEchoServer(id, server.NewHTTP(id), source)
		response := httptest.NewRecorder()
		e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/revocations/after/7", nil))

		require.Equal(t, http.StatusOK, response.Code)
		require.Equal(t, "text/event-stream", response.Header().Get(echo.HeaderContentType))
		require.Equal(t, store.Cursor{Seq: 7}, source.after)
		require.Empty(t, response.Body.String())
	})

	t.Run("starts now at the store's head and sends it first", func(t *testing.T) {
		source := &firehoseTestStore{err: context.Canceled, head: store.Cursor{Seq: 9}}
		e := newEchoServer(id, server.NewHTTP(id), source)
		response := httptest.NewRecorder()
		e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/revocations/after/now", nil))

		require.Equal(t, http.StatusOK, response.Code)
		require.Equal(t, store.Cursor{Seq: 9}, source.after)
		// An event with only an id, so a client reconnecting before the first
		// record resumes from this head.
		require.Equal(t, "id: 9\n\n", response.Body.String())
	})

	t.Run("a reconnect resumes after its last event", func(t *testing.T) {
		for _, path := range []string{"/revocations/after/7", "/revocations/after/now"} {
			source := &firehoseTestStore{err: context.Canceled, head: store.Cursor{Seq: 9}}
			e := newEchoServer(id, server.NewHTTP(id), source)
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Last-Event-ID", "8")
			response := httptest.NewRecorder()
			e.ServeHTTP(response, request)

			require.Equal(t, http.StatusOK, response.Code, path)
			require.Equal(t, store.Cursor{Seq: 8}, source.after, path)
			require.Empty(t, response.Body.String(), path)
		}
	})

	t.Run("ignores a Last-Event-ID that is not a cursor", func(t *testing.T) {
		for _, lastEventID := range []string{"bafy", "8-bafz"} {
			source := &firehoseTestStore{err: context.Canceled, head: store.Cursor{Seq: 9}}
			e := newEchoServer(id, server.NewHTTP(id), source)
			request := httptest.NewRequest(http.MethodGet, "/revocations/after/7", nil)
			request.Header.Set("Last-Event-ID", lastEventID)
			response := httptest.NewRecorder()
			e.ServeHTTP(response, request)

			require.Equal(t, http.StatusOK, response.Code, lastEventID)
			require.Equal(t, store.Cursor{Seq: 7}, source.after, lastEventID)
		}
	})

	// The store changed since the stream began, so neither the head nor
	// :cursor, from the same stream, is a safe place to start.
	t.Run("refuses a Last-Event-ID ahead of the head", func(t *testing.T) {
		for _, path := range []string{"/revocations/after/7", "/revocations/after/now"} {
			source := &firehoseTestStore{head: store.Cursor{Seq: 9}}
			e := newEchoServer(id, server.NewHTTP(id), source)
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Last-Event-ID", "10")
			response := httptest.NewRecorder()
			e.ServeHTTP(response, request)

			require.Equal(t, http.StatusConflict, response.Code, path)
		}
	})

	// Streaming after a cursor ahead of the head would skip every record up
	// to it.
	t.Run("refuses a cursor ahead of the head", func(t *testing.T) {
		for _, cursor := range []string{"10", "18446744073709551615"} {
			source := &firehoseTestStore{head: store.Cursor{Seq: 9}}
			e := newEchoServer(id, server.NewHTTP(id), source)
			response := httptest.NewRecorder()
			e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/revocations/after/"+cursor, nil))
			require.Equal(t, http.StatusConflict, response.Code, cursor)
		}
	})

	t.Run("rejects a malformed cursor", func(t *testing.T) {
		for _, cursor := range []string{"bafy", "7-bafy", "7-", "-7", "+7", "later", "18446744073709551616"} {
			source := &firehoseTestStore{}
			e := newEchoServer(id, server.NewHTTP(id), source)
			response := httptest.NewRecorder()
			e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/revocations/after/"+cursor, nil))
			require.Equal(t, http.StatusBadRequest, response.Code, cursor)
		}
	})
}

// A store failure mid-stream has to reach whatever reports errors. The
// response commits 200 before the first record, so the status can never carry
// the failure -- the error the handler returns is the only thing an error
// handler or a request logger ever sees, and on nil a failed stream is
// indistinguishable from a clean one.
func TestFirehoseRouteReportsAStoreFailure(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	source := &firehoseTestStore{err: errors.New("getting revocations: connection refused")}
	e := newEchoServer(id, server.NewHTTP(id), source)
	logged := observeRequests(e)

	response := httptest.NewRecorder()
	e.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/revocations/after/0", nil))

	require.ErrorContains(t, logged().Error, "getting revocations: connection refused",
		"a store failure was invisible to the request logger")
	require.Equal(t, http.StatusOK, logged().Status,
		"the status is committed before the stream and cannot report this")
	require.Contains(t, response.Body.String(), "event: error",
		"the client must still be told")
}

// A canceled request is the consumer hanging up, not a failure, and must not
// be reported as one.
func TestFirehoseRouteDoesNotReportACanceledRequest(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	source := &firehoseTestStore{err: context.Canceled}
	e := newEchoServer(id, server.NewHTTP(id), source)
	logged := observeRequests(e)

	e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/revocations/after/0", nil))

	require.NoError(t, logged().Error)
}

// The store streams on a goroutine outside the request's panic recovery, so
// a panic there must end the request with an error, not the process.
func TestFirehoseRouteReportsAStorePanic(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	e := newEchoServer(id, server.NewHTTP(id), &panickingFirehoseStore{})
	logged := observeRequests(e)

	e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/revocations/after/0", nil))

	require.ErrorContains(t, logged().Error, "revocation stream panicked: store exploded")
}

// A stream started at "now" opens with the cursor "now" stands for, so a
// client that sees it open always has a position to resume from.
func TestQuietFirehoseStartedNowOpensWithItsCursor(t *testing.T) {
	source := &quietFirehoseStore{records: make(chan store.StreamRecord)}
	source.head = store.Cursor{Seq: 9}
	serverURL := serveFirehose(t, source, time.Hour)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/revocations/after/now", nil)
	require.NoError(t, err)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	lines := bufio.NewScanner(response.Body)
	require.True(t, lines.Scan(), "the stream opened without its cursor")
	require.Equal(t, "id: 9", lines.Text())
}

// A stream after a cursor with no record due must still open: a client, or a
// proxy in front of the service, that sees no response headers takes the
// request for a hung one and closes it.
func TestQuietFirehoseSendsHeadersAtOnce(t *testing.T) {
	source := &quietFirehoseStore{records: make(chan store.StreamRecord)}
	serverURL := serveFirehose(t, source, time.Hour)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/revocations/after/0", nil)
	require.NoError(t, err)

	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err, "the response headers never arrived")
	defer response.Body.Close()

	require.Equal(t, []string{"200 OK", "text/event-stream"},
		[]string{response.Status, response.Header.Get(echo.HeaderContentType)})
}

// Something on the path can close a connection that carries no bytes for a
// few minutes, so a quiet stream sends comments.
func TestQuietFirehoseSendsKeepAliveComments(t *testing.T) {
	source := &quietFirehoseStore{records: make(chan store.StreamRecord)}
	serverURL := serveFirehose(t, source, 10*time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/revocations/after/0", nil)
	require.NoError(t, err)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	lines := bufio.NewScanner(response.Body)
	var received []string
	for len(received) < 4 && lines.Scan() {
		received = append(received, lines.Text())
	}

	require.Equal(t, []string{": keep-alive", "", ": keep-alive", ""}, received)
}

// The client reads past the comments to the records, and resumes after the
// record's cursor rather than anything the comments might set.
func TestClientStreamsRecordsBetweenKeepAliveComments(t *testing.T) {
	source := &quietFirehoseStore{records: make(chan store.StreamRecord)}
	serverURL := serveFirehose(t, source, time.Millisecond)
	serviceURL, err := url.Parse(serverURL)
	require.NoError(t, err)
	id, err := identity.New("", "")
	require.NoError(t, err)
	firehose, err := swarfclient.New(id.DID(), *serviceURL)
	require.NoError(t, err)
	revocation, path := firehoseRevocation(t)
	go func() {
		// Long enough for several comments to go first.
		time.Sleep(50 * time.Millisecond)
		source.records <- store.StreamRecord{
			RevocationRecord: store.RevocationRecord{Revoke: path[len(path)-1].Link(), Cause: revocation, Path: path},
			Cursor:           store.Cursor{Seq: 5},
		}
	}()

	var received []swarfclient.Cursor
	for event, err := range firehose.StreamAfter(t.Context(), "0") {
		require.NoError(t, err)
		received = append(received, event.Cursor)
		break
	}

	require.Equal(t, []swarfclient.Cursor{"5"}, received)
}

// serveFirehose serves the firehose route over HTTP, as a client reaches it,
// sending a keep-alive comment every keepAlive, and returns the server's URL.
func serveFirehose(t *testing.T, source store.RevocationStore, keepAlive time.Duration) string {
	t.Helper()
	e := echo.New()
	e.GET("/revocations/after/:cursor", firehoseAfterHandler(source, keepAlive))
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	return srv.URL
}

// quietFirehoseStore streams the records sent on records, and otherwise
// blocks until the stream's context ends, as a store with no new records
// does.
type quietFirehoseStore struct {
	firehoseTestStore
	records chan store.StreamRecord
}

func (s *quietFirehoseStore) Stream(ctx context.Context, _ store.Cursor) iter.Seq2[store.StreamRecord, error] {
	return func(yield func(store.StreamRecord, error) bool) {
		for {
			select {
			case record := <-s.records:
				if !yield(record, nil) {
					return
				}
			case <-ctx.Done():
				yield(store.StreamRecord{}, ctx.Err())
				return
			}
		}
	}
}

// observeRequests reports what request-logging middleware sees, which is what
// logs and metrics are built on.
func observeRequests(e *echo.Echo) func() middleware.RequestLoggerValues {
	var values middleware.RequestLoggerValues
	e.Use(middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogStatus:   true,
		LogError:    true,
		HandleError: true,
		LogValuesFunc: func(_ echo.Context, v middleware.RequestLoggerValues) error {
			values = v
			return nil
		},
	}))
	return func() middleware.RequestLoggerValues { return values }
}

func TestRevocationRouteReturnsDAGJSON(t *testing.T) {
	id, err := identity.New("", "")
	require.NoError(t, err)
	command, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	revocation, err := invocation.Invoke(id, did.Undef, command, nil)
	require.NoError(t, err)
	source := &firehoseTestStore{record: store.RevocationRecord{Revoke: revocation.Link(), Cause: revocation}}
	e := newEchoServer(id, server.NewHTTP(id), source)
	request := httptest.NewRequest(http.MethodGet, "/revocation/"+revocation.Link().String(), nil)
	response := httptest.NewRecorder()
	e.ServeHTTP(response, request)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "application/vnd.ipld.dag-json", response.Header().Get(echo.HeaderContentType))
	require.Equal(t, "public, max-age=31536000, immutable", response.Header().Get(echo.HeaderCacheControl))
	require.Contains(t, response.Body.String(), `"revoke"`)
	require.Contains(t, response.Body.String(), `"cause"`)
}

func TestRevokeRoute(t *testing.T) {
	service, err := identity.New("", "")
	require.NoError(t, err)
	alice, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	carol, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	command, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	root, err := delegation.Delegate(alice, bob.DID(), alice.DID(), command)
	require.NoError(t, err)
	target, err := delegation.Delegate(bob, carol.DID(), alice.DID(), command)
	require.NoError(t, err)

	revocations := memory.New()
	executor := newRevokeExecutor(t, service, revocations)

	publish := func(revoker ucan.Issuer, revoked cid.Cid, path []cid.Cid, witnesses ...ucan.Delegation) error {
		revocation, err := ucancmd.Revoke.Invoke(
			revoker,
			revoker.DID(),
			&ucancmd.RevokeArguments{Revoke: revoked, Path: path},
			invocation.WithAudience(service.DID()),
			invocation.WithNoExpiration(),
		)
		require.NoError(t, err)
		response, err := executor.Execute(execution.NewRequest(t.Context(), revocation, execution.WithDelegations(witnesses...)))
		if err != nil {
			return err
		}
		_, err = ucancmd.Revoke.Unpack(response.Receipt())
		return err
	}

	// bob issued target, so bob may revoke it directly without a witness path.
	require.NoError(t, publish(bob, target.Link(), nil, target))
	record, err := revocations.Get(t.Context(), target.Link())
	require.NoError(t, err)
	require.Len(t, record.Path, 1)
	require.Equal(t, target.Link(), record.Path[0].Link())

	// carol did not issue target, so a direct revocation is rejected.
	require.Error(t, publish(carol, target.Link(), nil, target))

	// The revoked delegation must be included in request metadata.
	require.Error(t, publish(bob, target.Link(), nil))

	// A witness path proves authority over a delegation the revoker did not issue.
	require.NoError(t, publish(alice, target.Link(), []cid.Cid{root.Link(), target.Link()}, root, target))

	// A revocation issued under authority someone else delegated is refused,
	// though the proof is valid: zelda revokes as alice, who gave zelda
	// /ucan/revoke.
	zelda, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	other, err := delegation.Delegate(bob, carol.DID(), alice.DID(), command)
	require.NoError(t, err)
	mayRevoke, err := delegation.Delegate(alice, zelda.DID(), alice.DID(), ucancmd.Revoke.Command)
	require.NoError(t, err)
	delegated, err := ucancmd.Revoke.Invoke(
		zelda,
		alice.DID(),
		&ucancmd.RevokeArguments{Revoke: other.Link(), Path: []cid.Cid{root.Link(), other.Link()}},
		invocation.WithAudience(service.DID()),
		invocation.WithNoExpiration(),
		invocation.WithProofs(mayRevoke.Link()),
	)
	require.NoError(t, err)
	response, err := executor.Execute(execution.NewRequest(t.Context(), delegated, execution.WithDelegations(root, other, mayRevoke)))
	require.NoError(t, err)
	_, err = ucancmd.Revoke.Unpack(response.Receipt())
	require.ErrorContains(t, err, "delegated revocation is not supported")
	_, err = revocations.Get(t.Context(), other.Link())
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestRevokeRouteBatch(t *testing.T) {
	service, err := identity.New("", "")
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	carol, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	command, err := command.Parse("/test/invoke")
	require.NoError(t, err)

	const validCount = 5
	var delegations []ucan.Delegation
	var invocations []ucan.Invocation
	for range validCount {
		target, err := delegation.Delegate(bob, carol.DID(), bob.DID(), command)
		require.NoError(t, err)
		delegations = append(delegations, target)
		invocations = append(invocations, revokeInvocation(t, bob, service.DID(), target.Link()))
	}
	// carol did not issue the delegation she revokes, so her revocation is
	// rejected while the rest of the batch is stored.
	rejected := revokeInvocation(t, carol, service.DID(), delegations[0].Link())
	invocations = append(invocations, rejected)

	revocations := &countingStore{RevocationStore: memory.New()}
	executor := newRevokeExecutor(t, service, revocations)
	response, err := executor.ExecuteBatch(batch.NewRequest(t.Context(), invocations, batch.WithDelegations(delegations...)))
	require.NoError(t, err)

	t.Run("each valid revocation gets a success receipt", func(t *testing.T) {
		for _, inv := range invocations[:validCount] {
			receipt, ok := response.Receipt(inv.Task().Link())
			require.True(t, ok)
			_, err := ucancmd.Revoke.Unpack(receipt)
			require.NoError(t, err)
		}
	})

	t.Run("the invalid revocation gets a short-lived error receipt", func(t *testing.T) {
		receipt, ok := response.Receipt(rejected.Task().Link())
		require.True(t, ok)
		_, err := ucancmd.Revoke.Unpack(receipt)
		require.ErrorContains(t, err, "witness path required")
		// Validation can fail for a reason that passes, such as a DID that did
		// not resolve, so the client retries rather than caches the failure.
		require.NotNil(t, receipt.Expiration())
	})

	t.Run("the valid revocations are stored with one write", func(t *testing.T) {
		stored := make([]cid.Cid, 0, validCount)
		for _, batch := range revocations.batches {
			for _, revocation := range batch {
				stored = append(stored, revocation.Cause.Link())
			}
		}
		expected := make([]cid.Cid, 0, validCount)
		for _, inv := range invocations[:validCount] {
			expected = append(expected, inv.Link())
		}
		require.Equal(t, []int{validCount}, revocations.batchSizes())
		require.ElementsMatch(t, expected, stored)
	})
}

func TestRevokeRouteValidatesConcurrently(t *testing.T) {
	service, err := identity.New("", "")
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	carol, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	command, err := command.Parse("/test/invoke")
	require.NoError(t, err)

	const count = 4
	var delegations []ucan.Delegation
	var invocations []ucan.Invocation
	for range count {
		target, err := delegation.Delegate(bob, carol.DID(), bob.DID(), command)
		require.NoError(t, err)
		delegations = append(delegations, target)
		invocations = append(invocations, revokeInvocation(t, bob, service.DID(), target.Link()))
	}

	// Each resolution waits until count of them are in flight at once, so the
	// request completes only when the revocations are validated concurrently.
	var entered atomic.Int32
	release := make(chan struct{})
	barrier := did.ResolverFunc(func(ctx context.Context, id did.DID) (did.Document, error) {
		if entered.Add(1) == count {
			close(release)
		}
		select {
		case <-release:
			return key.Resolver.Resolve(ctx, id)
		case <-time.After(5 * time.Second):
			return did.Document{}, errors.New("timed out waiting for concurrent validations")
		}
	})

	revocations := memory.New()
	executor := newExecutor(t, newRevokeHandlerWithPathResolver(service, revocations, barrier))
	response, err := executor.ExecuteBatch(batch.NewRequest(t.Context(), invocations, batch.WithDelegations(delegations...)))
	require.NoError(t, err)
	for _, inv := range invocations {
		receipt, ok := response.Receipt(inv.Task().Link())
		require.True(t, ok)
		_, err := ucancmd.Revoke.Unpack(receipt)
		require.NoError(t, err)
	}
}

func TestRevokeRouteRecoversAValidationPanic(t *testing.T) {
	service, err := identity.New("", "")
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	carol, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	command, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	target, err := delegation.Delegate(bob, carol.DID(), bob.DID(), command)
	require.NoError(t, err)

	panicking := did.ResolverFunc(func(context.Context, did.DID) (did.Document, error) {
		panic("resolver exploded")
	})
	executor := newExecutor(t, newRevokeHandlerWithPathResolver(service, memory.New(), panicking))
	inv := revokeInvocation(t, bob, service.DID(), target.Link())
	response, err := executor.Execute(execution.NewRequest(t.Context(), inv, execution.WithDelegations(target)))
	require.NoError(t, err)
	_, err = ucancmd.Revoke.Unpack(response.Receipt())
	require.ErrorContains(t, err, "validating revocation failed")
	require.NotContains(t, err.Error(), "resolver exploded")
	require.NotNil(t, response.Receipt().Expiration())
}

func TestRevokeRouteStoreFailure(t *testing.T) {
	service, err := identity.New("", "")
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	command, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	target, err := delegation.Delegate(bob, bob.DID(), bob.DID(), command)
	require.NoError(t, err)

	revocations := &countingStore{RevocationStore: memory.New(), err: errors.New("database is down")}
	executor := newRevokeExecutor(t, service, revocations)
	inv := revokeInvocation(t, bob, service.DID(), target.Link())
	response, err := executor.Execute(execution.NewRequest(t.Context(), inv, execution.WithDelegations(target)))
	require.NoError(t, err)
	_, err = ucancmd.Revoke.Unpack(response.Receipt())
	require.ErrorContains(t, err, "storing revocations: database is down")
	// The receipt is short-lived, so the caller retries rather than caches it.
	require.NotNil(t, response.Receipt().Expiration())
}

// newRevokeExecutor returns a UCAN client whose requests are served in process
// by a server with the revoke route, storing revocations in revocations.
func newRevokeExecutor(t *testing.T, service identity.Identity, revocations store.RevocationStore) *client.HTTPClient {
	t.Helper()
	return newExecutor(t, newRevokeHandler(service, revocations))
}

func newRevokeHandler(service identity.Identity, revocations store.RevocationStore) *server.HTTPServer {
	return newRevokeHandlerWithPathResolver(service, revocations, resolver.ByMethod{"key": key.Resolver})
}

// newRevokeHandlerWithPathResolver serves the revoke route, validating
// revocation paths with pathResolver and invocations with did:key resolution.
func newRevokeHandlerWithPathResolver(service identity.Identity, revocations store.RevocationStore, pathResolver did.Resolver) *server.HTTPServer {
	srv := server.NewHTTP(service, server.WithValidationOptions(validator.WithDIDResolver(resolver.ByMethod{"key": key.Resolver})))
	srv.HandleRoute(revokeRoute(service, revocations, pathResolver, zap.NewNop()))
	return srv
}

func newExecutor(t *testing.T, transport http.RoundTripper) *client.HTTPClient {
	t.Helper()
	serviceURL, err := url.Parse("http://swarf.test")
	require.NoError(t, err)
	executor, err := client.NewHTTP(serviceURL, client.WithHTTPClient(&http.Client{Transport: transport}))
	require.NoError(t, err)
	return executor
}

func revokeInvocation(t *testing.T, revoker ucan.Issuer, service did.DID, revoked cid.Cid) ucan.Invocation {
	t.Helper()
	inv, err := ucancmd.Revoke.Invoke(
		revoker,
		revoker.DID(),
		&ucancmd.RevokeArguments{Revoke: revoked},
		invocation.WithAudience(service),
		invocation.WithNoNonce(),
		invocation.WithNoExpiration(),
	)
	require.NoError(t, err)
	return inv
}

// countingStore records every AddBatch call, failing each with err when set.
type countingStore struct {
	store.RevocationStore
	err     error
	mu      sync.Mutex
	batches [][]store.Revocation
}

func (s *countingStore) AddBatch(ctx context.Context, revocations []store.Revocation) error {
	s.mu.Lock()
	s.batches = append(s.batches, revocations)
	s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	return s.RevocationStore.AddBatch(ctx, revocations)
}

func (s *countingStore) batchSizes() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	sizes := make([]int, len(s.batches))
	for i, batch := range s.batches {
		sizes[i] = len(batch)
	}
	return sizes
}

func TestValidateRevocationPath(t *testing.T) {
	alice, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	carol, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	command, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	root, err := delegation.Delegate(alice, bob.DID(), alice.DID(), command)
	require.NoError(t, err)
	child, err := delegation.Delegate(bob, carol.DID(), alice.DID(), command)
	require.NoError(t, err)
	resolver := resolver.ByMethod{"key": key.Resolver}

	require.NoError(t, validateRevocationPath(t.Context(), []ucan.Delegation{root, child}, resolver))

	powerline, err := delegation.Delegate(bob, carol.DID(), did.Undef, command)
	require.NoError(t, err)
	require.NoError(t, validateRevocationPath(t.Context(), []ucan.Delegation{root, powerline}, resolver))

	invalidRoot, err := delegation.Delegate(alice, bob.DID(), did.Undef, command)
	require.NoError(t, err)
	require.Error(t, validateRevocationPath(t.Context(), []ucan.Delegation{invalidRoot}, resolver))

	wrongSubject, err := delegation.Delegate(bob, carol.DID(), bob.DID(), command)
	require.NoError(t, err)
	require.Error(t, validateRevocationPath(t.Context(), []ucan.Delegation{root, wrongSubject}, resolver))

	expired, err := delegation.Delegate(
		alice,
		bob.DID(),
		alice.DID(),
		command,
		delegation.WithExpiration(ucan.UnixTimestamp(time.Now().Add(-time.Minute).Unix())),
	)
	require.NoError(t, err)
	require.Error(t, validateRevocationPath(t.Context(), []ucan.Delegation{expired}, resolver))
}

// firehoseRevocation returns a revocation of a delegation of its own, issued
// by a fresh issuer.
func firehoseRevocation(t *testing.T) (ucan.Invocation, []ucan.Delegation) {
	t.Helper()
	issuer, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	command, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	revoked, err := delegation.Delegate(issuer, issuer.DID(), did.Undef, command)
	require.NoError(t, err)
	revocation, err := invocation.Invoke(issuer, did.Undef, command, nil)
	require.NoError(t, err)
	return revocation, []ucan.Delegation{revoked}
}

type firehoseTestStore struct {
	record store.RevocationRecord
	cursor store.Cursor
	head   store.Cursor
	// headErr, when set, is what Head returns.
	headErr error
	// err, when set, is yielded instead of record, as a store failing
	// mid-stream does.
	err error
	// after is what the last Stream call asked for.
	after store.Cursor
}

func (s *firehoseTestStore) Add(context.Context, ucan.Invocation, []ucan.Delegation) error {
	return nil
}

func (s *firehoseTestStore) AddBatch(context.Context, []store.Revocation) error {
	return nil
}

func (s *firehoseTestStore) Get(context.Context, cid.Cid) (store.RevocationRecord, error) {
	return s.record, nil
}

func (s *firehoseTestStore) EvictExpired(context.Context, time.Time) (int64, error) {
	return 0, nil
}

func (s *firehoseTestStore) Head(context.Context) (store.Cursor, error) {
	return s.head, s.headErr
}

func (s *firehoseTestStore) Stream(_ context.Context, after store.Cursor) iter.Seq2[store.StreamRecord, error] {
	s.after = after
	return func(yield func(store.StreamRecord, error) bool) {
		if s.err != nil {
			yield(store.StreamRecord{}, s.err)
			return
		}
		yield(store.StreamRecord{RevocationRecord: s.record, Cursor: s.cursor}, nil)
	}
}

// panickingFirehoseStore panics as soon as its stream is read.
type panickingFirehoseStore struct {
	firehoseTestStore
}

func (s *panickingFirehoseStore) Stream(context.Context, store.Cursor) iter.Seq2[store.StreamRecord, error] {
	return func(func(store.StreamRecord, error) bool) {
		panic("store exploded")
	}
}
