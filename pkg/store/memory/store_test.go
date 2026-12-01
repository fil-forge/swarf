package memory_test

import (
	"context"
	"iter"
	"testing"
	"time"

	"github.com/fil-forge/swarf/pkg/store"
	"github.com/fil-forge/swarf/pkg/store/memory"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/require"
)

func TestMemoryRevocationStoreList(t *testing.T) {
	store := memory.New()
	revocation, path := revocationPath(t)

	add(t, store, revocation, path)

	record := only(t, store, path[len(path)-1].Link())
	require.Equal(t, path[len(path)-1].Link(), record.Revoke)
	require.Equal(t, revocation.Link(), record.Cause.Link())
	require.Len(t, record.Path, len(path))
	require.Equal(t, path[0].Link(), record.Path[0].Link())
	require.False(t, record.RecordedAt.IsZero())

	record.Path[0] = nil
	again := only(t, store, path[len(path)-1].Link())
	require.NotNil(t, again.Path[0])
}

func TestMemoryRevocationStoreListEmpty(t *testing.T) {
	s := memory.New()
	_, path := revocationPath(t)

	require.Empty(t, listAll(t, s, path[0].Link()))
}

// A delegation revoked by several invocations has a record for each, listed
// in the order they were stored, a page at a time.
func TestMemoryRevocationStoreListsEveryRevocation(t *testing.T) {
	s := memory.New()
	firstRevocation, path := revocationPath(t)
	add(t, s, firstRevocation, path)
	otherRevocation, otherPath := revocationPath(t)
	add(t, s, otherRevocation, otherPath)
	var expected []cid.Cid
	expected = append(expected, firstRevocation.Link())
	for range 3 {
		again, _ := revocationPath(t)
		add(t, s, again, path)
		expected = append(expected, again.Link())
	}

	var listed []cid.Cid
	var after store.Cursor
	for {
		page, err := s.List(context.Background(), path[0].Link(), after, 2)
		require.NoError(t, err)
		require.LessOrEqual(t, len(page), 2)
		if len(page) == 0 {
			break
		}
		for _, record := range page {
			listed = append(listed, record.Cause.Link())
		}
		after = page[len(page)-1].Cursor
	}
	require.Equal(t, expected, listed)
}

func TestMemoryRevocationStoreStream(t *testing.T) {
	s := memory.New()
	firstRevocation, firstPath := revocationPath(t)
	add(t, s, firstRevocation, firstPath)
	secondRevocation, secondPath := revocationPath(t)
	add(t, s, secondRevocation, secondPath)

	ctx, cancel := context.WithCancel(context.Background())
	records, done := collectStream(s.Stream(ctx, store.Cursor{}))
	require.Equal(t, firstRevocation.Link(), (<-records).Cause.Link())
	require.Equal(t, secondRevocation.Link(), (<-records).Cause.Link())

	thirdRevocation, thirdPath := revocationPath(t)
	add(t, s, thirdRevocation, thirdPath)
	require.Equal(t, thirdRevocation.Link(), (<-records).Cause.Link())
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

func TestMemoryRevocationStoreHead(t *testing.T) {
	s := memory.New()
	head, err := s.Head(context.Background())
	require.NoError(t, err)
	require.Equal(t, store.Cursor{}, head, "an empty store's head is the zero cursor")

	require.NoError(t, s.AddBatch(context.Background(), revocationBatch(t, 3)))
	ctx, cancel := context.WithCancel(context.Background())
	records, done := collectStream(s.Stream(ctx, store.Cursor{}))
	var last store.StreamRecord
	for range 3 {
		last = <-records
	}
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)

	head, err = s.Head(context.Background())
	require.NoError(t, err)
	require.Equal(t, last.Cursor, head, "the head is the last record's cursor")
}

func TestMemoryRevocationStoreStreamAfterCursor(t *testing.T) {
	s := memory.New()
	firstRevocation, firstPath := revocationPath(t)
	add(t, s, firstRevocation, firstPath)
	secondRevocation, secondPath := revocationPath(t)
	add(t, s, secondRevocation, secondPath)

	ctx, cancel := context.WithCancel(context.Background())
	records, done := collectStream(s.Stream(ctx, store.Cursor{}))
	first := <-records
	require.Equal(t, firstRevocation.Link(), first.Cause.Link())
	second := <-records
	require.Equal(t, secondRevocation.Link(), second.Cause.Link())
	require.Positive(t, second.Cursor.Compare(first.Cursor))
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)

	// Every cursor the store issues is at or before its head, which is how
	// Swarf tells a cursor another store issued.
	head, err := s.Head(context.Background())
	require.NoError(t, err)
	require.LessOrEqual(t, second.Cursor.Compare(head), 0)

	// A stream after the first record's cursor starts at the second.
	resumedCtx, resumedCancel := context.WithCancel(context.Background())
	resumed, resumedDone := collectStream(s.Stream(resumedCtx, first.Cursor))
	require.Equal(t, secondRevocation.Link(), (<-resumed).Cause.Link())
	thirdRevocation, thirdPath := revocationPath(t)
	add(t, s, thirdRevocation, thirdPath)
	require.Equal(t, thirdRevocation.Link(), (<-resumed).Cause.Link())
	resumedCancel()
	require.ErrorIs(t, <-resumedDone, context.Canceled)

	// A cursor past every record yields nothing until a record passes it.
	aheadCtx, aheadCancel := context.WithCancel(context.Background())
	ahead, aheadDone := collectStream(s.Stream(aheadCtx, store.Cursor{Seq: 4}))
	fourthRevocation, fourthPath := revocationPath(t)
	add(t, s, fourthRevocation, fourthPath)
	fifthRevocation, fifthPath := revocationPath(t)
	add(t, s, fifthRevocation, fifthPath)
	require.Equal(t, fifthRevocation.Link(), (<-ahead).Cause.Link())
	aheadCancel()
	require.ErrorIs(t, <-aheadDone, context.Canceled)
}

func TestMemoryRevocationStoreStreamAfterHead(t *testing.T) {
	s := memory.New()
	firstRevocation, firstPath := revocationPath(t)
	add(t, s, firstRevocation, firstPath)

	head, err := s.Head(context.Background())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	records, done := collectStream(s.Stream(ctx, head))

	secondRevocation, secondPath := revocationPath(t)
	add(t, s, secondRevocation, secondPath)
	require.Equal(t, secondRevocation.Link(), (<-records).Cause.Link())
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

func TestMemoryRevocationStoreStreamBroadcasts(t *testing.T) {
	s := memory.New()
	firstRevocation, firstPath := revocationPath(t)
	add(t, s, firstRevocation, firstPath)

	firstCtx, firstCancel := context.WithCancel(context.Background())
	firstRecords, firstDone := collectStream(s.Stream(firstCtx, store.Cursor{}))
	secondCtx, secondCancel := context.WithCancel(context.Background())
	secondRecords, secondDone := collectStream(s.Stream(secondCtx, store.Cursor{}))
	<-firstRecords
	<-secondRecords

	revocation, path := revocationPath(t)
	add(t, s, revocation, path)
	require.Equal(t, revocation.Link(), (<-firstRecords).Cause.Link())
	require.Equal(t, revocation.Link(), (<-secondRecords).Cause.Link())

	firstCancel()
	secondCancel()
	require.ErrorIs(t, <-firstDone, context.Canceled)
	require.ErrorIs(t, <-secondDone, context.Canceled)
}

func TestMemoryRevocationStoreStreamCanceled(t *testing.T) {
	s := memory.New()
	revocation, path := revocationPath(t)
	add(t, s, revocation, path)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, err := range s.Stream(ctx, store.Cursor{}) {
		require.ErrorIs(t, err, context.Canceled)
		return
	}
	require.Fail(t, "Stream did not return context.Canceled")
}

func TestMemoryRevocationStoreAddRejectsInvalidPath(t *testing.T) {
	err := memory.New().Add(context.Background(), nil, nil)
	require.Error(t, err)
}

func TestMemoryRevocationStoreAddBatch(t *testing.T) {
	s := memory.New()
	batch := revocationBatch(t, 5)
	require.NoError(t, s.AddBatch(context.Background(), batch))

	first := only(t, s, batch[0].Path[0].Link())

	t.Run("records share one timestamp", func(t *testing.T) {
		for _, revocation := range batch {
			record := only(t, s, revocation.Path[0].Link())
			require.Equal(t, first.RecordedAt, record.RecordedAt)
		}
	})

	t.Run("stream delivers each record once, with consecutive cursors", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		records, done := collectStream(s.Stream(ctx, store.Cursor{}))
		var delivered []string
		var cursors []store.Cursor
		for range batch {
			record := <-records
			delivered = append(delivered, record.Cause.Link().String())
			cursors = append(cursors, record.Cursor)
		}
		var expected []string
		var expectedCursors []store.Cursor
		for i, revocation := range batch {
			expected = append(expected, revocation.Cause.Link().String())
			expectedCursors = append(expectedCursors, store.Cursor{Seq: uint64(i + 1)})
		}
		require.Equal(t, expected, delivered)
		require.Equal(t, expectedCursors, cursors)
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
	})
}

func TestMemoryRevocationStoreAddBatchKeepsStoredRecord(t *testing.T) {
	s := memory.New()
	batch := revocationBatch(t, 1)
	require.NoError(t, s.AddBatch(context.Background(), batch))
	first := only(t, s, batch[0].Path[0].Link())

	require.NoError(t, s.AddBatch(context.Background(), batch))
	retried := only(t, s, batch[0].Path[0].Link())
	require.Equal(t, first.RecordedAt, retried.RecordedAt)
}

func TestMemoryRevocationStoreStreamSkipsRetriedRecord(t *testing.T) {
	s := memory.New()
	batch := revocationBatch(t, 1)
	require.NoError(t, s.AddBatch(context.Background(), batch))

	ctx, cancel := context.WithCancel(context.Background())
	records, done := collectStream(s.Stream(ctx, store.Cursor{}))
	<-records
	require.NoError(t, s.AddBatch(context.Background(), batch))

	select {
	case record := <-records:
		require.Failf(t, "stream re-delivered a retried record", "cause: %s", record.Cause.Link())
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

func TestMemoryRevocationStoreAddBatchRejectsInvalidPath(t *testing.T) {
	s := memory.New()
	batch := revocationBatch(t, 2)
	batch[1].Path = nil
	require.ErrorContains(t, s.AddBatch(context.Background(), batch), "batch index 1")

	require.Empty(t, listAll(t, s, batch[0].Path[0].Link()), "a rejected batch stores nothing")
}

func add(t *testing.T, s store.RevocationStore, revocation ucan.Invocation, path []ucan.Delegation) {
	t.Helper()
	require.NoError(t, s.Add(context.Background(), revocation, path))
}

func collectStream(stream iter.Seq2[store.StreamRecord, error]) (<-chan store.StreamRecord, <-chan error) {
	records := make(chan store.StreamRecord)
	done := make(chan error, 1)
	go func() {
		for record, err := range stream {
			if err != nil {
				done <- err
				return
			}
			records <- record
		}
		done <- nil
	}()
	return records, done
}

func revocationPath(t *testing.T) (ucan.Invocation, []ucan.Delegation) {
	t.Helper()

	issuer, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	delegation, err := delegation.Delegate(issuer, issuer.DID(), did.Undef, cmd)
	require.NoError(t, err)
	revocation, err := invocation.Invoke(issuer, did.Undef, cmd, nil)
	require.NoError(t, err)
	return revocation, []ucan.Delegation{delegation}
}

func revocationBatch(t *testing.T, size int) []store.Revocation {
	t.Helper()
	batch := make([]store.Revocation, size)
	for i := range batch {
		revocation, path := revocationPath(t)
		batch[i] = store.Revocation{Cause: revocation, Path: path}
	}
	return batch
}

func TestMemoryRevocationStoreEvictExpired(t *testing.T) {
	s := memory.New()
	ctx := context.Background()
	now := time.Now()
	expired := revocationExpiring(t, delegation.WithExpiration(ucan.UnixTimestamp(now.Add(-time.Hour).Unix())))
	live := revocationExpiring(t, delegation.WithExpiration(ucan.UnixTimestamp(now.Add(time.Hour).Unix())))
	forever := revocationExpiring(t, delegation.WithNoExpiration())
	// The expired record is stored last, so it holds the head.
	require.NoError(t, s.AddBatch(ctx, []store.Revocation{live, forever, expired}))
	head, err := s.Head(ctx)
	require.NoError(t, err)

	evicted, err := s.EvictExpired(ctx, now)
	require.NoError(t, err)
	require.EqualValues(t, 1, evicted)

	require.Empty(t, listAll(t, s, expired.Path[0].Link()))
	for _, kept := range []store.Revocation{live, forever} {
		only(t, s, kept.Path[0].Link())
	}
	after, err := s.Head(ctx)
	require.NoError(t, err)
	require.Equal(t, head, after, "evicting the last record leaves the head where it was")

	evicted, err = s.EvictExpired(ctx, now)
	require.NoError(t, err)
	require.Zero(t, evicted)
}

// revocationExpiring returns a revocation of a delegation issued with option,
// which sets when it expires.
func revocationExpiring(t *testing.T, option delegation.Option) store.Revocation {
	t.Helper()
	issuer, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	cmd, err := command.Parse("/test/revoke")
	require.NoError(t, err)
	revoked, err := delegation.Delegate(issuer, issuer.DID(), did.Undef, cmd, option)
	require.NoError(t, err)
	cause, err := invocation.Invoke(issuer, did.Undef, cmd, nil)
	require.NoError(t, err)
	return store.Revocation{Cause: cause, Path: []ucan.Delegation{revoked}}
}

// listAll returns every record of revocations of revoked.
func listAll(t *testing.T, s store.RevocationStore, revoked cid.Cid) []store.StreamRecord {
	t.Helper()
	records, err := s.List(context.Background(), revoked, store.Cursor{}, 1000)
	require.NoError(t, err)
	require.NotNil(t, records)
	return records
}

// only returns the one record of a revocation of revoked.
func only(t *testing.T, s store.RevocationStore, revoked cid.Cid) store.RevocationRecord {
	t.Helper()
	records := listAll(t, s, revoked)
	require.Len(t, records, 1)
	return records[0].RevocationRecord
}
