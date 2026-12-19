package runtime

import (
	"errors"
	"sync/atomic"
	"time"

	"c2hunter/sensor/internal/spool"
)

type queuedWrite struct {
	batch  spool.Batch
	losses *atomic.Uint64
	done   chan struct{}
}

func (m *BatchManager) enqueue(item queuedWrite) bool {
	select {
	case m.queue <- item:
		return true
	default:
		m.recordLocalLoss(item.batch, "flow batch queue is full")
		return false
	}
}

type observedStore interface {
	PutObserved(spool.Batch, *atomic.Uint64) error
}

func (item queuedWrite) put(store BatchStore) error {
	if item.done == nil {
		return store.Put(item.batch)
	}
	defer close(item.done)
	var err error
	if observed, ok := store.(observedStore); ok {
		err = observed.PutObserved(item.batch, item.losses)
	} else {
		err = store.Put(item.batch)
	}
	if err != nil && !errors.Is(err, spool.ErrMaintenance) && !isDuplicate(err) {
		item.losses.Add(1)
	}
	return err
}

func (v *flowStream) enqueue(m *BatchManager, b spool.Batch) {
	if v.spoolLosses == nil {
		v.spoolLosses = new(atomic.Uint64)
	}
	item := queuedWrite{batch: b, losses: v.spoolLosses, done: make(chan struct{})}
	if !m.enqueue(item) {
		v.queueLosses++
		return
	}
	// There is exactly one FIFO writer. Its last completion covers prior puts.
	v.lastWrite = item.done
}

// Observe known losses through the declaration only. A pending write is not
// evidence of zero losses. Upload, late eviction and replay can follow end.
func (v *flowStream) observedSpoolLoss() *uint64 {
	if v.lastWrite == nil {
		return observation(0)
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-v.lastWrite:
		return observation(v.spoolLosses.Load())
	case <-timer.C:
		return nil
	}
}
