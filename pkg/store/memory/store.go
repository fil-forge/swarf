package memory

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"sync"
	"time"

	"github.com/fil-forge/swarf/pkg/store"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/ipfs/go-cid"
)

// Store stores revocation records in process memory.
type Store struct {
	mu sync.RWMutex
	// records holds each record under the CID of its revocation invocation,
	// so a delegation revoked by several invocations has a record for each.
	records        map[cid.Cid]memoryRecord
	subscribers    map[uint64]chan struct{}
	nextSeq        uint64
	nextSubscriber uint64
}

type memoryRecord struct {
	record store.RevocationRecord
	seq    uint64
}

// New creates an empty revocation store.
func New() *Store {
	return &Store{
		records:     make(map[cid.Cid]memoryRecord),
		subscribers: make(map[uint64]chan struct{}),
	}
}

var _ store.RevocationStore = (*Store)(nil)

// Add stores a revocation record for the final delegation in path.
func (s *Store) Add(ctx context.Context, revocation ucan.Invocation, path []ucan.Delegation) error {
	return s.AddBatch(ctx, []store.Revocation{{Cause: revocation, Path: path}})
}

// AddBatch stores a revocation record for the final delegation in each path,
// all recorded at the same time.
func (s *Store) AddBatch(ctx context.Context, revocations []store.Revocation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(revocations) == 0 {
		return nil
	}
	for i, revocation := range revocations {
		if len(revocation.Path) == 0 {
			return fmt.Errorf("revocation at batch index %d: revocation path must contain the revoked delegation", i)
		}
	}

	recordedAt := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.records == nil {
		s.records = make(map[cid.Cid]memoryRecord)
	}
	for _, revocation := range revocations {
		revoked := revocation.Path[len(revocation.Path)-1].Link()
		cause := revocation.Cause.Link()
		// A repeat of a stored revocation keeps its first record, as the
		// Postgres store does, so a retry is not streamed again.
		if _, ok := s.records[cause]; ok {
			continue
		}
		s.nextSeq++
		s.records[cause] = memoryRecord{
			record: store.RevocationRecord{
				Revoke:     revoked,
				Cause:      revocation.Cause,
				Path:       slices.Clone(revocation.Path),
				RecordedAt: recordedAt,
			},
			seq: s.nextSeq,
		}
	}
	for _, notification := range s.subscribers {
		select {
		case notification <- struct{}{}:
		default:
		}
	}
	return nil
}

// List returns up to limit of the records of revocations of revoked after
// the after cursor, in cursor order.
func (s *Store) List(ctx context.Context, revoked cid.Cid, after store.Cursor, limit int) ([]store.StreamRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	var entries []memoryRecord
	for _, entry := range s.records {
		if entry.record.Revoke == revoked && entry.cursor().Compare(after) > 0 {
			entries = append(entries, entry)
		}
	}
	s.mu.RUnlock()
	slices.SortFunc(entries, func(a, b memoryRecord) int {
		return a.cursor().Compare(b.cursor())
	})
	records := make([]store.StreamRecord, 0, min(len(entries), max(limit, 0)))
	for _, entry := range entries {
		if len(records) == limit {
			break
		}
		records = append(records, store.StreamRecord{RevocationRecord: copyRecord(entry.record), Cursor: entry.cursor()})
	}
	return records, nil
}

// Head returns the cursor of the last record added, or the zero cursor when
// none has been.
func (s *Store) Head(ctx context.Context) (store.Cursor, error) {
	if err := ctx.Err(); err != nil {
		return store.Cursor{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return store.Cursor{Seq: s.nextSeq}, nil
}

// Stream yields the revocation records after the after cursor, in cursor
// order, and remains open until ctx is canceled. A record's cursor is the
// sequence number AddBatch gave it, and AddBatch gives each record its number
// under the same lock that makes it visible, so no record can appear behind
// one already streamed.
func (s *Store) Stream(ctx context.Context, after store.Cursor) iter.Seq2[store.StreamRecord, error] {
	return func(yield func(store.StreamRecord, error) bool) {
		if err := ctx.Err(); err != nil {
			yield(store.StreamRecord{}, err)
			return
		}

		s.mu.Lock()
		entries, scanned := s.recordsAfterLocked(after)
		s.nextSubscriber++
		subscriber := s.nextSubscriber
		notification := make(chan struct{}, 1)
		if s.subscribers == nil {
			s.subscribers = make(map[uint64]chan struct{})
		}
		s.subscribers[subscriber] = notification
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.subscribers, subscriber)
			s.mu.Unlock()
		}()

		for {
			for _, entry := range entries {
				if err := ctx.Err(); err != nil {
					yield(store.StreamRecord{}, err)
					return
				}
				record := store.StreamRecord{
					RevocationRecord: copyRecord(entry.record),
					Cursor:           entry.cursor(),
				}
				if !yield(record, nil) {
					return
				}
			}

			select {
			case <-ctx.Done():
				yield(store.StreamRecord{}, ctx.Err())
				return
			case <-notification:
				s.mu.RLock()
				entries, scanned = s.recordsAfterLocked(scanned)
				s.mu.RUnlock()
			}
		}
	}
}

// EvictExpired removes the records whose revoked delegation expired before
// the given time. The head is the last sequence number given out, which
// removing records does not change.
func (s *Store) EvictExpired(ctx context.Context, before time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var evicted int64
	for cause, entry := range s.records {
		if exp := store.Expiration(entry.record.Path); exp != nil && exp.Before(before) {
			delete(s.records, cause)
			evicted++
		}
	}
	return evicted, nil
}

// recordsAfterLocked returns the records after the after cursor, in cursor
// order, and the cursor the next scan starts after: the later of after and the
// last record added.
func (s *Store) recordsAfterLocked(after store.Cursor) ([]memoryRecord, store.Cursor) {
	entries := make([]memoryRecord, 0, len(s.records))
	for _, entry := range s.records {
		if entry.cursor().Compare(after) > 0 {
			entries = append(entries, entry)
		}
	}
	slices.SortFunc(entries, func(a, b memoryRecord) int {
		return a.cursor().Compare(b.cursor())
	})
	scanned := store.Cursor{Seq: s.nextSeq}
	if scanned.Compare(after) < 0 {
		scanned = after
	}
	return entries, scanned
}

func (r memoryRecord) cursor() store.Cursor {
	return store.Cursor{Seq: r.seq}
}

func copyRecord(record store.RevocationRecord) store.RevocationRecord {
	record.Path = slices.Clone(record.Path)
	return record
}
