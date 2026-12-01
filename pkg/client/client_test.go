package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ucancmd "github.com/fil-forge/libforge/commands/ucan"
	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/swarf/internal/sse"
	"github.com/fil-forge/swarf/pkg/api"
	"github.com/fil-forge/ucantone/binding"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/server"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/require"
)

func TestPublish(t *testing.T) {
	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	alice, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	carol, err := ed25519.GenerateIssuer()
	require.NoError(t, err)

	cmd, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	// root: subject == issuer, delegating to bob, who re-delegates to carol.
	root, err := delegation.Delegate(alice, bob.DID(), alice.DID(), cmd)
	require.NoError(t, err)
	target, err := delegation.Delegate(bob, carol.DID(), alice.DID(), cmd)
	require.NoError(t, err)

	var gotIssuer did.DID
	var gotArgs *ucancmd.RevokeArguments
	var gotWitnesses []cid.Cid
	srv := server.NewHTTP(service)
	srv.Handle(ucancmd.Revoke.Command, ucancmd.Revoke.Handler(
		func(req *binding.Request[*ucancmd.RevokeArguments], res *binding.Response[*ucancmd.RevokeOK]) error {
			gotIssuer = req.Invocation().Issuer()
			gotArgs = req.Task().Arguments()
			for _, dlg := range req.Metadata().Delegations() {
				gotWitnesses = append(gotWitnesses, dlg.Link())
			}
			return res.SetSuccess(&ucancmd.RevokeOK{})
		}))

	serviceURL, err := url.Parse("http://swarf.test")
	require.NoError(t, err)
	client, err := New(service.DID(), *serviceURL, WithHTTPClient(&http.Client{Transport: srv}))
	require.NoError(t, err)

	// alice is an issuer in the witness path, so alice may revoke the
	// delegation bob issued.
	require.NoError(t, client.Publish(context.Background(), alice, target, WithWitnessPath(root)))
	require.Equal(t, alice.DID(), gotIssuer)
	require.Equal(t, target.Link(), gotArgs.Revoke)
	require.Equal(t, []cid.Cid{root.Link(), target.Link()}, gotArgs.Path)
	require.ElementsMatch(t, []cid.Cid{root.Link(), target.Link()}, gotWitnesses)

	t.Run("omits the path without a witness path", func(t *testing.T) {
		gotArgs = nil
		gotWitnesses = nil
		// bob issued target, so bob may revoke it directly without a witness path.
		require.NoError(t, client.Publish(context.Background(), bob, target))
		require.Equal(t, target.Link(), gotArgs.Revoke)
		require.Empty(t, gotArgs.Path)
		require.Equal(t, []cid.Cid{target.Link()}, gotWitnesses)
	})

	t.Run("tolerates the revoked delegation ending the witness path", func(t *testing.T) {
		gotArgs = nil
		gotWitnesses = nil
		require.NoError(t, client.Publish(context.Background(), alice, target, WithWitnessPath(root, target)))
		require.Equal(t, []cid.Cid{root.Link(), target.Link()}, gotArgs.Path)
		require.ElementsMatch(t, []cid.Cid{root.Link(), target.Link()}, gotWitnesses)
	})

	t.Run("requires a revoker", func(t *testing.T) {
		err := client.Publish(context.Background(), nil, target)
		require.ErrorContains(t, err, "revoker is required")
	})

	t.Run("requires a revoked delegation", func(t *testing.T) {
		err := client.Publish(context.Background(), bob, nil)
		require.ErrorContains(t, err, "revoked delegation is required")
	})
}

func TestPublishBatch(t *testing.T) {
	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	alice, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)

	cmd, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	first, err := delegation.Delegate(alice, bob.DID(), alice.DID(), cmd)
	require.NoError(t, err)
	second, err := delegation.Delegate(alice, bob.DID(), alice.DID(), cmd)
	require.NoError(t, err)

	var requests int
	// The server runs a batch's invocations concurrently, so the handler
	// appends under a lock.
	var mu sync.Mutex
	var revoked []cid.Cid
	srv := server.NewHTTP(service)
	srv.Handle(ucancmd.Revoke.Command, ucancmd.Revoke.Handler(
		func(req *binding.Request[*ucancmd.RevokeArguments], res *binding.Response[*ucancmd.RevokeOK]) error {
			mu.Lock()
			defer mu.Unlock()
			revoked = append(revoked, req.Task().Arguments().Revoke)
			return res.SetSuccess(&ucancmd.RevokeOK{})
		}))
	transport := http.RoundTripper(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		return srv.RoundTrip(r)
	}))

	serviceURL, err := url.Parse("http://swarf.test")
	require.NoError(t, err)
	client, err := New(service.DID(), *serviceURL, WithHTTPClient(&http.Client{Transport: transport}))
	require.NoError(t, err)

	require.NoError(t, client.PublishBatch(context.Background(), alice, []ucan.Delegation{first, second}))
	require.Equal(t, 1, requests, "one request carries every revocation")
	require.ElementsMatch(t, []cid.Cid{first.Link(), second.Link()}, revoked)

	t.Run("publishes nothing for no delegations", func(t *testing.T) {
		requests = 0
		require.NoError(t, client.PublishBatch(context.Background(), alice, nil))
		require.Equal(t, 0, requests)
	})

	t.Run("fails when a revocation is refused", func(t *testing.T) {
		refusing := server.NewHTTP(service)
		refusing.Handle(ucancmd.Revoke.Command, ucancmd.Revoke.Handler(
			func(req *binding.Request[*ucancmd.RevokeArguments], res *binding.Response[*ucancmd.RevokeOK]) error {
				if req.Task().Arguments().Revoke == second.Link() {
					return res.SetFailure(errors.New("refused"))
				}
				return res.SetSuccess(&ucancmd.RevokeOK{})
			}))
		client, err := New(service.DID(), *serviceURL, WithHTTPClient(&http.Client{Transport: refusing}))
		require.NoError(t, err)
		require.Error(t, client.PublishBatch(context.Background(), alice, []ucan.Delegation{first, second}))
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRevocationsAndStream(t *testing.T) {
	issuer, err := identity.New("", "")
	require.NoError(t, err)
	command, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	revocation, err := invocation.Invoke(issuer, did.Undef, command, nil)
	require.NoError(t, err)
	again, err := invocation.Invoke(issuer, did.Undef, command, nil, invocation.WithNonce([]byte("again")))
	require.NoError(t, err)
	revoked, err := delegation.Delegate(issuer, issuer.DID(), issuer.DID(), command)
	require.NoError(t, err)
	recordedAt := time.Now().UTC().Truncate(time.Second)
	// The lookup answers in two pages, the first linking to the second.
	pages := make([]bytes.Buffer, 2)
	for i, cause := range []*invocation.Invocation{revocation, again} {
		value := api.Revocation{Revoke: revoked.Link(), Cause: cause, Path: []*delegation.Delegation{revoked}, RecordedAt: api.Time(recordedAt)}
		require.NoError(t, api.WriteRevocationsCBOR(&pages[i], []api.Revocation{value}))
	}
	lookupPath := "/revocations/" + revoked.Link().String()
	streamValue := api.FirehoseRevocation{
		Revoke:     revocation.Link(),
		Path:       []cid.Cid{revocation.Link()},
		Cause:      revocation.Link(),
		Authority:  issuer.DID(),
		RecordedAt: api.Time(recordedAt),
	}
	var streamPayload bytes.Buffer
	require.NoError(t, streamValue.MarshalDagJSON(&streamPayload))
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case lookupPath:
			if request.Header.Get("Accept") != "application/vnd.ipld.dag-cbor" {
				http.Error(writer, "not acceptable", http.StatusNotAcceptable)
				return
			}
			writer.Header().Set("Content-Type", "application/vnd.ipld.dag-cbor")
			if request.URL.Query().Get("after") == "" {
				writer.Header().Set("Link", `<`+lookupPath+`?after=1&limit=1>; rel="next"`)
				_, _ = writer.Write(pages[0].Bytes())
				return
			}
			_, _ = writer.Write(pages[1].Bytes())
		case "/revocations/after/0":
			writer.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(writer, "event: revocation\ndata: %s\n\n", streamPayload.String())
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	serviceURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	client, err := New(issuer.DID(), *serviceURL)
	require.NoError(t, err)

	var causes []cid.Cid
	for record, err := range client.Revocations(context.Background(), revoked.Link()) {
		require.NoError(t, err)
		require.Equal(t, revoked.Link(), record.Revoke)
		require.True(t, record.RecordedAt.Time().Equal(recordedAt))
		causes = append(causes, record.Cause.Link())
	}
	require.Equal(t, []cid.Cid{revocation.Link(), again.Link()}, causes)

	// The stream reconnects when a connection ends, so stop after the
	// expected record instead of draining the iterator.
	var streamed int
	for event, err := range client.StreamAfter(context.Background(), "0") {
		require.NoError(t, err)
		record := event.Revocation
		require.Equal(t, revocation.Link(), record.Revoke)
		require.Equal(t, []cid.Cid{revocation.Link()}, record.Path)
		require.Equal(t, revocation.Link(), record.Cause)
		require.Equal(t, issuer.DID(), record.Authority)
		require.True(t, record.RecordedAt.Time().Equal(recordedAt))
		streamed++
		break
	}
	require.Equal(t, 1, streamed)
}

func TestHead(t *testing.T) {
	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	newClient := func(t *testing.T, handler http.HandlerFunc) *Client {
		t.Helper()
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		serviceURL, err := url.Parse(server.URL)
		require.NoError(t, err)
		client, err := New(service.DID(), *serviceURL)
		require.NoError(t, err)
		return client
	}

	for _, body := range []string{"42", "42\n"} {
		var path string
		client := newClient(t, func(writer http.ResponseWriter, request *http.Request) {
			path = request.URL.Path
			writer.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(writer, body)
		})
		head, err := client.Head(context.Background())
		require.NoError(t, err, "%q", body)
		require.Equal(t, Cursor("42"), head, "%q", body)
		require.Equal(t, "/revocations/head", path)
	}

	t.Run("reports an unexpected status", func(t *testing.T) {
		client := newClient(t, func(writer http.ResponseWriter, _ *http.Request) {
			http.Error(writer, "unavailable", http.StatusServiceUnavailable)
		})
		_, err := client.Head(context.Background())
		require.ErrorContains(t, err, "503 Service Unavailable")
	})

	t.Run("rejects a body that is not a cursor", func(t *testing.T) {
		for _, body := range []string{"", "now", "<html></html>", strings.Repeat("1", maxHeadBytes+1)} {
			client := newClient(t, func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(writer, body)
			})
			_, err := client.Head(context.Background())
			require.Error(t, err, "%d bytes", len(body))
		}
	})
}

// A reconnect asks for the same URL, resuming after the last event the
// service sent, not after the cursor the call started from.
func TestStreamReconnectResumesAfterLastEvent(t *testing.T) {
	recordA := firehoseRecord(t, time.Now().UTC().Truncate(time.Second))
	recordB := firehoseRecord(t, time.Now().UTC().Truncate(time.Second))
	recordC := firehoseRecord(t, time.Now().UTC().Truncate(time.Second))

	type request struct{ path, lastEventID string }
	var mu sync.Mutex
	var requests []request
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, request{r.URL.Path, r.Header.Get("Last-Event-ID")})
		connection := len(requests)
		mu.Unlock()
		writer.Header().Set("Content-Type", "text/event-stream")
		switch connection {
		case 1:
			_, _ = io.WriteString(writer, sseEventWithID(t, "6", recordA)+sseEventWithID(t, "7", recordB))
		case 2:
			_, _ = io.WriteString(writer, sseEventWithID(t, "8", recordC))
		default:
			<-r.Context().Done()
		}
	}))
	defer server.Close()

	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	serviceURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	client, err := New(service.DID(), *serviceURL)
	require.NoError(t, err)

	var received []cid.Cid
	for event, err := range client.StreamAfter(context.Background(), "5") {
		require.NoError(t, err)
		received = append(received, event.Revocation.Cause)
		if len(received) == 3 {
			break
		}
	}
	require.Equal(t, []cid.Cid{recordA.Cause, recordB.Cause, recordC.Cause}, received)

	mu.Lock()
	defer mu.Unlock()
	require.GreaterOrEqual(t, len(requests), 2)
	require.Equal(t, request{path: "/revocations/after/5"}, requests[0])
	require.Equal(t, request{path: "/revocations/after/5", lastEventID: "7"}, requests[1])
}

func TestStreamAfter(t *testing.T) {
	recordA := firehoseRecord(t, time.Now().UTC().Truncate(time.Second))
	recordB := firehoseRecord(t, time.Now().UTC().Truncate(time.Second))

	type request struct{ path, lastEventID string }
	var mu sync.Mutex
	var requests []request
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, request{r.URL.Path, r.Header.Get("Last-Event-ID")})
		connection := len(requests)
		mu.Unlock()
		writer.Header().Set("Content-Type", "text/event-stream")
		switch connection {
		case 1:
			// The service resolves Now and sends it as an event with only an
			// id, then the connection drops before any record.
			_, _ = io.WriteString(writer, "id: 9\n\n")
		case 2:
			_, _ = io.WriteString(writer, sseEventWithID(t, "10", recordA))
		case 3:
			_, _ = io.WriteString(writer, sseEventWithID(t, "11", recordB))
		default:
			<-r.Context().Done()
		}
	}))
	defer server.Close()

	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	serviceURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	client, err := New(service.DID(), *serviceURL)
	require.NoError(t, err)

	type delivered struct {
		cause  cid.Cid
		cursor Cursor
	}
	var received []delivered
	for event, err := range client.StreamAfter(context.Background(), Now) {
		require.NoError(t, err)
		received = append(received, delivered{event.Revocation.Cause, event.Cursor})
		if len(received) == 2 {
			break
		}
	}
	require.Equal(t, []delivered{{recordA.Cause, "10"}, {recordB.Cause, "11"}}, received)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []request{
		{path: "/revocations/after/now"},
		// The reconnect resumes from the head the service sent, not a later
		// one.
		{path: "/revocations/after/now", lastEventID: "9"},
		{path: "/revocations/after/now", lastEventID: "10"},
	}, requests[:3])

	t.Run("resumes after a stored cursor", func(t *testing.T) {
		var path string
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			writer.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(writer, sseEventWithID(t, "11", recordB))
		}))
		defer server.Close()
		serviceURL, err := url.Parse(server.URL)
		require.NoError(t, err)
		client, err := New(service.DID(), *serviceURL)
		require.NoError(t, err)

		for event, err := range client.StreamAfter(context.Background(), "10") {
			require.NoError(t, err)
			require.Equal(t, recordB.Cause, event.Revocation.Cause)
			require.Equal(t, Cursor("11"), event.Cursor)
			break
		}
		require.Equal(t, "/revocations/after/10", path)
	})

	t.Run("requires a cursor", func(t *testing.T) {
		for _, err := range client.StreamAfter(context.Background(), "") {
			require.ErrorContains(t, err, "cursor is required")
		}
	})
}

// A reconnect whose cursor the service refuses ends the stream with an error
// rather than retrying forever; a reconnect that fails any other way, a
// client error from a proxy included, is retried.
func TestStreamEndsWhenAReconnectIsRefused(t *testing.T) {
	record := firehoseRecord(t, time.Now().UTC().Truncate(time.Second))
	var mu sync.Mutex
	var connections int
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
		mu.Lock()
		connections++
		connection := connections
		mu.Unlock()
		switch connection {
		case 1:
			writer.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(writer, sseEventWithID(t, "1", record))
		case 2:
			http.Error(writer, "unavailable", http.StatusServiceUnavailable)
		case 3:
			http.Error(writer, "no route", http.StatusNotFound)
		default:
			http.Error(writer, "cursor is ahead of the revocation stream", http.StatusConflict)
		}
	}))
	defer server.Close()

	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	serviceURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	client, err := New(service.DID(), *serviceURL)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var delivered int
	var errs []error
	for _, err := range client.StreamAfter(ctx, "0") {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		delivered++
	}
	require.Equal(t, 1, delivered)
	require.Len(t, errs, 1)
	require.ErrorIs(t, errs[0], ErrCursorRefused)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 4, connections)
}

func TestStreamReconnectMidBatchResumesAfterLastEvent(t *testing.T) {
	// Revocations stored by one batch write share recorded_at, but each has a
	// cursor of its own. The stream drops after delivering part of such a
	// batch, and the reconnect resumes after the last event's cursor, so each
	// record arrives once.
	recordedAt := time.Now().UTC().Truncate(time.Second)
	batch := make([]api.FirehoseRevocation, 5)
	for i := range batch {
		batch[i] = firehoseRecord(t, recordedAt)
	}

	var mu sync.Mutex
	var lastEventIDs []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mu.Lock()
		lastEventIDs = append(lastEventIDs, request.Header.Get("Last-Event-ID"))
		connection := len(lastEventIDs)
		mu.Unlock()
		writer.Header().Set("Content-Type", "text/event-stream")
		switch connection {
		case 1:
			for i, record := range batch[:3] {
				_, _ = io.WriteString(writer, sseEventWithID(t, strconv.Itoa(i+1), record))
			}
		case 2:
			// As Swarf does, send only the records after Last-Event-ID.
			after, err := strconv.Atoi(request.Header.Get("Last-Event-ID"))
			if err != nil {
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			for i, record := range batch[after:] {
				_, _ = io.WriteString(writer, sseEventWithID(t, strconv.Itoa(after+i+1), record))
			}
		default:
			<-request.Context().Done()
		}
	}))
	defer server.Close()

	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	serviceURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	client, err := New(service.DID(), *serviceURL)
	require.NoError(t, err)

	var received []cid.Cid
	for event, err := range client.StreamAfter(context.Background(), "0") {
		require.NoError(t, err)
		received = append(received, event.Revocation.Cause)
		if len(received) == len(batch) {
			break
		}
	}
	expected := make([]cid.Cid, len(batch))
	for i, record := range batch {
		expected[i] = record.Cause
	}
	require.Equal(t, expected, received)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"", "3"}, lastEventIDs[:2])
}

func TestStreamReconnectCanceled(t *testing.T) {
	record := firehoseRecord(t, time.Now().UTC().Truncate(time.Second))
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(writer, sseEvent(t, record))
	}))
	defer server.Close()

	service, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	serviceURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	client, err := New(service.DID(), *serviceURL)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var errs []error
	for streamed, err := range client.StreamAfter(ctx, "0") {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		require.Equal(t, record.Cause, streamed.Revocation.Cause)
		// Cancel while the client waits to reconnect.
		cancel()
	}
	require.Len(t, errs, 1)
	require.ErrorIs(t, errs[0], context.Canceled)
}

func firehoseRecord(t *testing.T, recordedAt time.Time) api.FirehoseRevocation {
	t.Helper()
	issuer, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	revocation, err := invocation.Invoke(issuer, did.Undef, cmd, nil)
	require.NoError(t, err)
	return api.FirehoseRevocation{
		Revoke:     revocation.Link(),
		Path:       []cid.Cid{revocation.Link()},
		Cause:      revocation.Link(),
		RecordedAt: api.Time(recordedAt),
	}
}

func sseEvent(t *testing.T, record api.FirehoseRevocation) string {
	t.Helper()
	var payload bytes.Buffer
	require.NoError(t, record.MarshalDagJSON(&payload))
	return fmt.Sprintf("event: revocation\ndata: %s\n\n", payload.String())
}

func sseEventWithID(t *testing.T, id string, record api.FirehoseRevocation) string {
	t.Helper()
	return "id: " + id + "\n" + sseEvent(t, record)
}

// TestStreamLargeEvent covers the two halves of the 64 KiB scanner cap.
//
// A FirehoseRevocation carries a CID per delegation in the chain, so a long
// path pushes one SSE event past the default bufio.Scanner token limit. Before
// sse.Scanner raised the buffer, Scan stopped, ErrTooLong was discarded,
// streamConn returned nil, and the stream reconnected at the same cursor --
// forever, never yielding and never erroring. A hang, not a failure.
func TestStreamLargeEvent(t *testing.T) {
	issuer, err := identity.New("", "")
	require.NoError(t, err)
	cmd, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	revocation, err := invocation.Invoke(issuer, did.Undef, cmd, nil)
	require.NoError(t, err)
	recordedAt := time.Now().UTC().Truncate(time.Second)

	// ~2000 CIDs puts the encoded event well past 64 KiB and well under 4 MiB.
	path := make([]cid.Cid, 2000)
	for i := range path {
		path[i] = revocation.Link()
	}
	value := api.FirehoseRevocation{
		Revoke:     revocation.Link(),
		Path:       path,
		Cause:      revocation.Link(),
		RecordedAt: api.Time(recordedAt),
	}
	var payload bytes.Buffer
	require.NoError(t, value.MarshalDagJSON(&payload))
	require.Greater(t, payload.Len(), 64*1024,
		"the fixture must exceed the default scanner cap or it tests nothing")

	t.Run("over the default cap is delivered", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: revocation\ndata: %s\n\n", payload.String())
		}))
		defer server.Close()
		serviceURL, err := url.Parse(server.URL)
		require.NoError(t, err)
		client, err := New(issuer.DID(), *serviceURL)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var streamed int
		for event, err := range client.StreamAfter(ctx, "0") {
			require.NoError(t, err)
			require.Len(t, event.Revocation.Path, len(path))
			streamed++
			break
		}
		require.Equal(t, 1, streamed, "the oversized event was dropped")
	})

	t.Run("past sse.MaxEventBytes errors rather than hanging", func(t *testing.T) {
		huge := strings.Repeat("a", sse.MaxEventBytes+1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: revocation\ndata: %s\n\n", huge)
		}))
		defer server.Close()
		serviceURL, err := url.Parse(server.URL)
		require.NoError(t, err)
		client, err := New(issuer.DID(), *serviceURL)
		require.NoError(t, err)

		// Without the ErrTooLong branch this reconnects forever; the timeout
		// is what distinguishes "surfaced an error" from "hung".
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var got error
		for _, err := range client.StreamAfter(ctx, "0") {
			got = err
			break
		}
		require.Error(t, got)
		require.NotErrorIs(t, got, context.DeadlineExceeded,
			"the stream hung instead of reporting the oversized event")
	})

	// Same limit, reached the other way. bufio.Scanner can only cap a line, so
	// an event assembled from many small data lines slipped past the cap
	// entirely -- the consumer buffered it whole, however large it was.
	t.Run("past sse.MaxEventBytes across many data lines errors too", func(t *testing.T) {
		line := "data: " + strings.Repeat("a", 1024) + "\n"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "event: revocation\n")
			for range 16 * 1024 {
				_, _ = fmt.Fprint(w, line)
			}
			_, _ = fmt.Fprint(w, "\n")
		}))
		defer server.Close()
		serviceURL, err := url.Parse(server.URL)
		require.NoError(t, err)
		client, err := New(issuer.DID(), *serviceURL)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var got error
		for _, err := range client.StreamAfter(ctx, "0") {
			got = err
			break
		}
		require.Error(t, got)
		require.NotErrorIs(t, got, context.DeadlineExceeded,
			"the stream hung instead of reporting the oversized event")
		// Not merely "some error": without the bound this event is buffered
		// whole and then fails to decode, which would satisfy the assertion
		// above while the megabytes were still read into memory.
		require.ErrorContains(t, got, "exceeds",
			"the event was buffered and rejected by the decoder, not by the size bound")
	})
}

func TestNextLink(t *testing.T) {
	base, err := url.Parse("https://swarf.example.com/revocations/bafy?limit=2")
	require.NoError(t, err)
	for name, test := range map[string]struct {
		headers []string
		want    string
	}{
		"none":       {nil, ""},
		"query only": {[]string{`<?after=7&limit=2>; rel="next"`}, "https://swarf.example.com/revocations/bafy?after=7&limit=2"},
		"relative":   {[]string{`</revocations/bafy?after=7&limit=2>; rel="next"`}, "https://swarf.example.com/revocations/bafy?after=7&limit=2"},
		"among others": {
			[]string{`<https://example.com/docs>; rel="help", </revocations/bafy?after=9>; rel="prev next"`},
			"https://swarf.example.com/revocations/bafy?after=9",
		},
		"not next": {[]string{`</revocations/bafy?after=1>; rel="prev"`}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := nextLink(base, test.headers)
			require.NoError(t, err)
			require.Equal(t, test.want, got)
		})
	}
}

// A page holding a record without a required field is refused as malformed,
// rather than yielding a record that panics whoever reads the field.
func TestRevocationsRefusesAnIncompleteRecord(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		// A DAG-CBOR array holding one empty map.
		_, _ = writer.Write([]byte{0x81, 0xa0})
	}))
	defer server.Close()
	serviceURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	client, err := New(did.Undef, *serviceURL)
	require.NoError(t, err)
	revoked := cid.MustParse("bafyreiehytyi4q3t2amvf2abdlt5xnnqtaqkknf6yxhre4klpjnejlnsc4")
	for _, err := range client.Revocations(context.Background(), revoked) {
		require.ErrorContains(t, err, "no revoked delegation")
		return
	}
	require.Fail(t, "Revocations yielded nothing")
}

// A lookup redirected elsewhere takes its next page from where it was
// redirected to, since a relative link resolves against the final URL.
func TestRevocationsFollowsLinksFromTheRedirectedURL(t *testing.T) {
	issuer, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/ucan/revoke")
	require.NoError(t, err)
	revoked, err := delegation.Delegate(issuer, issuer.DID(), issuer.DID(), cmd)
	require.NoError(t, err)
	pages := make([]bytes.Buffer, 2)
	for i := range pages {
		cause, err := invocation.Invoke(issuer, did.Undef, cmd, nil)
		require.NoError(t, err)
		value := api.Revocation{Revoke: revoked.Link(), Cause: cause, Path: []*delegation.Delegation{revoked}, RecordedAt: api.Time(time.Now())}
		require.NoError(t, api.WriteRevocationsCBOR(&pages[i], []api.Revocation{value}))
	}
	var mu sync.Mutex
	var requested []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mu.Lock()
		requested = append(requested, request.URL.RequestURI())
		mu.Unlock()
		// The old location redirects and keeps no query, so a page link
		// resolved against it would only ever reach the first page.
		if strings.HasPrefix(request.URL.Path, "/old/") {
			http.Redirect(writer, request, "/new/"+strings.TrimPrefix(request.URL.Path, "/old/"), http.StatusMovedPermanently)
			return
		}
		if request.URL.Query().Get("after") == "" {
			writer.Header().Set("Link", `<?after=1>; rel="next"`)
			_, _ = writer.Write(pages[0].Bytes())
			return
		}
		_, _ = writer.Write(pages[1].Bytes())
	}))
	defer server.Close()
	serviceURL, err := url.Parse(server.URL + "/old")
	require.NoError(t, err)
	client, err := New(did.Undef, *serviceURL)
	require.NoError(t, err)

	var listed int
	for _, err := range client.Revocations(context.Background(), revoked.Link()) {
		require.NoError(t, err)
		listed++
	}
	require.Equal(t, 2, listed)
	path := "/revocations/" + revoked.Link().String()
	require.Equal(t, []string{"/old" + path, "/new" + path, "/new" + path + "?after=1"}, requested)
}
