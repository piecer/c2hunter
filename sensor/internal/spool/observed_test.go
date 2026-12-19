package spool

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestObservedLossFollowsOnlyItsBatchThroughRetryAndEviction(t *testing.T) {
	now := time.Now()
	q, err := Open(t.TempDir(), Limits{MaxBytes: 4}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var a, b atomic.Uint64
	put := func(id string, n *atomic.Uint64) {
		t.Helper()
		if err := q.PutObserved(Batch{ID: id, CreatedAt: now, Data: []byte("abc")}, n); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	put("first", &a)
	if err := q.Retry("first"); err != nil {
		t.Fatal(err)
	}
	put("second", &b)
	if a.Load() != 1 || b.Load() != 0 {
		t.Fatal("wrong eviction owner")
	}
	if err := q.ACK("second"); err != nil {
		t.Fatal(err)
	}
	put("third", &a)
	if a.Load() != 1 || b.Load() != 0 || q.Loss().Batches != 1 {
		t.Fatal("ACK was counted as loss")
	}
}
