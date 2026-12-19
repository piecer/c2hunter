package runtime

import (
	"context"
	"sync"
	"time"
)

type streamRetirement struct {
	at      time.Time
	through uint64
}

// One producer. Reserve space before taking the lock so even a full FIFO
// cannot block the poll. The send and its count are indivisible to retire.
type streamHandoffs struct {
	mu        sync.Mutex
	slots     chan struct{}
	sent      uint64
	requested bool
}

// A restarted pipeline has a new FIFO. Do not reset on the first Run:
// a poll can be queued even before the supervisor's goroutine starts.
func (h *streamHandoffs) reset(request <-chan streamRetirement) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent, h.requested = 0, false
	select {
	case <-request:
	default:
	}
}

func (h *streamHandoffs) send(ctx context.Context, events chan<- packetEvent, event packetEvent) bool {
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	h.mu.Lock()
	events <- event // guaranteed space: each receive releases one slot
	h.sent++
	h.mu.Unlock()
	return true
}

func (h *streamHandoffs) retire(request chan<- streamRetirement, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.requested {
		h.requested = true
		request <- streamRetirement{at: at, through: h.sent}
	}
}

// A select may pick a packet (or progress) over a pending removal. Check
// again after the receive but before dispatch, including in the fence and
// post-join drain. Only already handed-off events precede the immutable cut.
func (s *streamSession) checkRetirement() {
	select {
	case cut := <-s.pipeline.streamRetire:
		s.pendingRetire = &cut
	default:
	}
	s.retireReady()
}

func (s *streamSession) cancelling(v *flowStream) bool {
	end := v.job.EndTime
	return s.pendingRetire != nil && (end.IsZero() || end.After(s.pendingRetire.at))
}

func (s *streamSession) retireReady() {
	cut := s.pendingRetire
	if cut == nil || s.received != cut.through {
		return
	}
	for _, v := range s.active {
		if s.cancelling(v) {
			s.finishAt(v, "CANCELLED", cut.at)
		}
	}
	s.pendingRetire = nil
}
