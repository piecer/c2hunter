package runtime

import (
	"context"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flowbatch"
)

func (s *streamSession) advance(now time.Time) {
	var sampledAt time.Time
	var baseline *uint64
	for _, v := range s.active {
		if v.pendingStart.IsZero() || now.Before(v.pendingStart) {
			continue
		}
		if sampledAt.IsZero() {
			s.pipeline.sampleDrops(s.reader)
			baseline = s.pipeline.dropObservation()
			sampledAt = s.pipeline.cfg.Now()
		}
		// A delayed timer (including a blocked registration or update) cannot
		// attribute a change between the two observations to either side.
		unchanged := baseline != nil && v.dropStart != nil && *baseline == *v.dropStart
		if sampledAt.After(v.pendingStart) && !unchanged {
			v.dropStart = nil
		} else {
			v.dropStart = baseline
		}
		v.pendingStart = time.Time{}
	}
}

// Socket drops cover a source interval, not an attribution to a flow predicate.
// A reset, missing observation or interval without a baseline is unknown.
func (s *streamSession) kernelLoss(v *flowStream) *uint64 {
	if v.boundary != nil {
		return v.boundary.kernel
	}
	if !v.pendingStart.IsZero() || v.dropStart == nil {
		return nil
	}
	p := s.pipeline
	if !s.joined {
		p.sampleDrops(s.reader)
	}
	p.dropMu.Lock()
	defer p.dropMu.Unlock()
	n := p.cachedDrop.Load()
	if !p.dropKnown || n < *v.dropStart {
		return nil
	}
	// Registration can block the event loop past this edge. A positive
	// delta first seen afterwards cannot be assigned to the closed interval,
	// even if a periodic sampler already refreshed the cached value.
	if end := v.job.EndTime; !end.IsZero() && n > *v.dropStart && p.dropChangedAt.After(end) {
		return nil
	}
	return observation(n - *v.dropStart)
}

// A writer belongs to exactly one job/interface activation. Drain it after the
// last enqueue, independently of other windows on this source.
func (s *streamSession) startWriter(v *flowStream) {
	p := s.pipeline
	w := v.job.PCAP
	if w == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	v.writerCancel = cancel
	v.writerDone = make(chan error, 1)
	p.mu.Lock()
	if p.streamWriters == nil {
		p.streamWriters = make(map[*PCAPWriter]struct{})
	}
	p.streamWriters[w] = struct{}{}
	p.mu.Unlock()
	s.finishing.Add(1)
	go func() {
		defer s.finishing.Done()
		err := w.Run(ctx)
		snap := w.Snapshot()
		p.update(func(out *CaptureSnapshot) {
			delete(p.streamWriters, w)
			out.PCAPDroppedPackets += snap.PCAPDroppedPackets
			if snap.LastError != "" {
				out.LastError = snap.LastError
			}
		})
		v.writerDone <- err
	}()
}

func (s *streamSession) stopWriter(v *flowStream) {
	if v.writerCancel == nil {
		return
	}
	v.writerCancel()
	for _, other := range s.active {
		if other.job.PCAP != nil {
			return
		}
	}
	if live, ok := s.reader.(*capture.LiveReader); ok {
		live.SetRetainRawFrame(false)
	}
}

func (v *flowStream) observeWriter(end *flowbatch.StreamEnd) {
	if v.job.PCAP == nil {
		end.PCAPDrops = observation(0)
		return
	}
	// The session still owns the writer and joins it before archive shutdown.
	select {
	case err := <-v.writerDone:
		if err != nil {
			end.StopReason = "ERROR"
			return
		}
		end.PCAPDrops = observation(v.job.PCAP.Snapshot().PCAPDroppedPackets)
	case <-time.After(250 * time.Millisecond):
		// A write still in flight could fail. The final count is not known yet.
	}
}

func (p *Pipeline) dropObservation() *uint64 {
	p.dropMu.Lock()
	defer p.dropMu.Unlock()
	if !p.dropKnown {
		return nil
	}
	return observation(p.cachedDrop.Load())
}
