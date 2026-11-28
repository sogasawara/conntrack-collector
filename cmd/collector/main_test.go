package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"conntrack-collector/internal/model"
	"conntrack-collector/internal/store"

	"github.com/ClickHouse/clickhouse-go/v2"
)

// fakeDB fails inserts with err until it is cleared.
type fakeDB struct {
	err      error
	attempts int
	inserted []int // size of each successful insert
}

func (f *fakeDB) InsertFlows(ctx context.Context, flows []model.Flow) error {
	f.attempts++
	if f.err != nil {
		return f.err
	}
	f.inserted = append(f.inserted, len(flows))
	return nil
}

func newTestWriter(db flowInserter) (*batchWriter, *counters) {
	c := &counters{}
	return &batchWriter{db: db, stats: c, batchSize: 10, maxPending: 25}, c
}

func add(w *batchWriter, n int) {
	for i := 0; i < n; i++ {
		w.pending = append(w.pending, model.Flow{})
	}
}

func TestWriterKeepsBatchWhileUnreachable(t *testing.T) {
	db := &fakeDB{err: errors.New("dial tcp: connection refused")}
	w, c := newTestWriter(db)

	add(w, 10)
	w.flush(false)
	if len(w.pending) != 10 || c.flowsLost.Load() != 0 {
		t.Fatalf("batch was not kept: pending=%d lost=%d", len(w.pending), c.flowsLost.Load())
	}

	// Still inside the backoff: no new attempt.
	w.flush(false)
	if db.attempts != 1 {
		t.Fatalf("retried during backoff: %d attempts", db.attempts)
	}

	// An unreachable server is retried for as long as it takes.
	for i := 0; i < 3*maxServerRejections; i++ {
		w.retryAt = time.Time{}
		w.flush(false)
	}
	if len(w.pending) != 10 || c.flowsLost.Load() != 0 {
		t.Fatalf("batch given up on while the server was unreachable")
	}

	// It comes back: everything held, plus what arrived meanwhile, goes in.
	add(w, 5)
	db.err = nil
	w.retryAt = time.Time{}
	w.flush(false)
	if len(w.pending) != 0 || c.flowsInserted.Load() != 15 || len(db.inserted) != 1 || db.inserted[0] != 15 {
		t.Fatalf("recovery failed: pending=%d inserted=%d batches=%v", len(w.pending), c.flowsInserted.Load(), db.inserted)
	}
	if w.failures != 0 || !w.retryAt.IsZero() {
		t.Errorf("retry state not reset after success")
	}
}

func TestWriterDiscardsUnusableBatch(t *testing.T) {
	db := &fakeDB{err: fmt.Errorf("%w: append failed", store.ErrInvalidBatch)}
	w, c := newTestWriter(db)

	add(w, 10)
	w.flush(false)
	if len(w.pending) != 0 || c.flowsLost.Load() != 10 || db.attempts != 1 {
		t.Fatalf("invalid batch should be dropped at once: pending=%d lost=%d attempts=%d", len(w.pending), c.flowsLost.Load(), db.attempts)
	}
}

func TestWriterGivesUpOnRepeatedServerRejection(t *testing.T) {
	db := &fakeDB{err: fmt.Errorf("send: %w", &clickhouse.Exception{Code: 252, Message: "Too many parts"})}
	w, c := newTestWriter(db)

	add(w, 10)
	for i := 1; i <= maxServerRejections; i++ {
		w.retryAt = time.Time{}
		w.flush(false)
		wantPending := 10
		if i == maxServerRejections {
			wantPending = 0
		}
		if len(w.pending) != wantPending {
			t.Fatalf("attempt %d: pending=%d, want %d", i, len(w.pending), wantPending)
		}
	}
	if c.flowsLost.Load() != 10 {
		t.Errorf("lost=%d, want 10", c.flowsLost.Load())
	}
}

func TestWriterBoundsBufferAndFlushesOnClose(t *testing.T) {
	db := &fakeDB{err: errors.New("connection refused")}
	w, c := newTestWriter(db)

	ch := make(chan model.Flow, 100)
	for i := 0; i < 40; i++ {
		ch <- model.Flow{}
	}
	close(ch)
	w.run(ch, time.Hour)

	// 25 fit in the buffer, 15 were dropped, and the final flush gave up.
	if got := c.flowsDropped.Load(); got != 15 {
		t.Errorf("dropped=%d, want 15", got)
	}
	if got := c.flowsLost.Load(); got != 25 {
		t.Errorf("lost=%d, want 25", got)
	}
	if c.flowsInserted.Load() != 0 || len(w.pending) != 0 {
		t.Errorf("unexpected state: inserted=%d pending=%d", c.flowsInserted.Load(), len(w.pending))
	}
}

func TestWriterNormalFlow(t *testing.T) {
	db := &fakeDB{}
	w, c := newTestWriter(db)

	ch := make(chan model.Flow, 100)
	for i := 0; i < 34; i++ {
		ch <- model.Flow{}
	}
	close(ch)
	w.run(ch, time.Hour)

	if c.flowsInserted.Load() != 34 || c.flowsDropped.Load() != 0 || c.flowsLost.Load() != 0 {
		t.Fatalf("inserted=%d dropped=%d lost=%d", c.flowsInserted.Load(), c.flowsDropped.Load(), c.flowsLost.Load())
	}
	if fmt.Sprint(db.inserted) != "[10 10 10 4]" {
		t.Errorf("batches = %v", db.inserted)
	}
}

func TestRetryBackoff(t *testing.T) {
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	for i, w := range want {
		if got := retryBackoff(i + 1); got != w {
			t.Errorf("retryBackoff(%d) = %v, want %v", i+1, got, w)
		}
	}
	if got := retryBackoff(1000); got != maxRetryBackoff {
		t.Errorf("retryBackoff(1000) = %v", got)
	}
}

func TestLogLimiter(t *testing.T) {
	l := newLogLimiter(3, time.Hour)
	for i := 0; i < 10; i++ {
		l.Printf("message %d", i)
	}
	if l.count != 3 || l.suppressed != 7 {
		t.Errorf("count=%d suppressed=%d, want 3 and 7", l.count, l.suppressed)
	}
	// A new window starts counting again.
	l.windowStart = time.Now().Add(-2 * time.Hour)
	l.Printf("next window")
	if l.count != 1 || l.suppressed != 0 {
		t.Errorf("after window: count=%d suppressed=%d", l.count, l.suppressed)
	}
}
