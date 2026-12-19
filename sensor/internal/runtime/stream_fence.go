package runtime

import (
	"context"
	"errors"
	"time"
)

// Allow the live source's current 500ms poll and a full post-boundary
// poll, with one poll of headroom. A timer is never evidence of progress.
const readerFenceTimeout = 1500 * time.Millisecond

type streamBoundary struct {
	until  time.Time
	kernel *uint64
}

// Freeze the counter at the window edge, not after a later poll or sibling
// window. Only the event loop mutates these observations and the active set.
func (s *streamSession) markBoundaries(now time.Time) {
	s.checkRetirement()
	s.advance(now)
	until := time.Now().Add(readerFenceTimeout)
	for _, v := range s.active {
		if v.boundary == nil && !s.cancelling(v) && !v.job.EndTime.IsZero() && !now.Before(v.job.EndTime) {
			v.boundary = &streamBoundary{until: until, kernel: s.kernelLoss(v)}
		}
	}
}

func (s *streamSession) acceptEvent(event packetEvent) error {
	<-s.pipeline.handoffs.slots
	s.checkRetirement()
	s.received++
	// An earlier cut has already retired its jobs. If this failure is
	// inside the cut, leave the remaining jobs for the error declaration.
	if hardReadFailure(event.err) {
		return event.err
	}
	if !event.progress.IsZero() {
		s.expireWindows(event.progress)
	} else if event.err == nil {
		s.dispatch(event.packet)
	}
	s.retireReady()
	return event.err
}

// Wait only for this cohort. Later deadlines still sample their own edges;
// neither a busy reader nor another deadline can extend the original wait.
func (s *streamSession) fence(ctx context.Context, events <-chan packetEvent, expiredThrough time.Time) error {
	// More windows may expire while cancelled siblings flush, but a clock
	// rollback must not leave a removed epoch live for the next poll to replace.
	// Compare wall time like the controller deadlines, not two monotonic Now readings.
	through := s.pipeline.cfg.Now()
	if through.Before(expiredThrough.UTC()) {
		through = expiredThrough
	}
	s.markBoundaries(through)
	for {
		until, interrupt := s.fenceLimit(through)
		if until.IsZero() {
			return nil
		}
		if err := s.waitBoundary(ctx, events, until, interrupt); err != nil {
			return err
		}
	}
}

func (s *streamSession) fenceLimit(through time.Time) (time.Time, bool) {
	var until time.Time
	interrupt := true
	for _, v := range s.active {
		if v.boundary == nil || v.job.EndTime.After(through) {
			interrupt = false
			continue
		}
		lateStart := !v.job.StartTime.IsZero() && v.job.StartTime.Before(s.acquired)
		sameFence := until.IsZero() || until.Equal(v.boundary.until)
		if v.boundary.kernel != nil || !lateStart || !sameFence {
			interrupt = false
		}
		if until.IsZero() || v.boundary.until.Before(until) {
			until = v.boundary.until
		}
	}
	return until, interrupt
}

func (s *streamSession) waitBoundary(ctx context.Context, events <-chan packetEvent, until time.Time, interrupted bool) error {
	// Preserve prompt shutdown for already partial windows (late acquisition
	// and no loss measurement). Still accept the last read before its ordered
	// cancellation reply. Missing counters alone never cut a full window short.
	if interrupted {
		s.interrupt()
	}
	limit := time.NewTimer(time.Until(until))
	defer limit.Stop()
	next := time.NewTimer(time.Hour)
	defer next.Stop()
	tick := s.schedule(next, false)
	for s.waiting(until) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case cut := <-s.pipeline.streamRetire:
			s.pendingRetire = &cut
			s.retireReady()
			tick = s.schedule(next, false)
		case <-s.budgetWake:
			s.finishExhausted()
			tick = s.schedule(next, false)
		case <-tick:
			s.markBoundaries(s.pipeline.cfg.Now())
			tick = s.schedule(next, false)
		case <-limit.C:
			s.unproved(until)
			return nil
		case event := <-events:
			err := s.acceptEvent(event)
			if interrupted && errors.Is(err, context.Canceled) {
				s.unproved(until)
				return nil
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *streamSession) waiting(until time.Time) bool {
	for _, v := range s.active {
		if v.boundary != nil && v.boundary.until.Equal(until) {
			return true
		}
	}
	return false
}

func (s *streamSession) unproved(until time.Time) {
	for _, v := range s.active {
		if v.boundary != nil && v.boundary.until.Equal(until) {
			s.finish(v, "CANCELLED")
		}
	}
}
