package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"c2hunter/sensor/internal/batch"
	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
)

const declarationTimeout = 3 * time.Second

type flowStream struct {
	spoolLosses           *atomic.Uint64
	lastWrite             <-chan struct{}
	job                   CaptureStream
	retired               chan struct{}
	writerCancel          context.CancelFunc
	writerDone            chan error
	dropStart             *uint64
	boundary              *streamBoundary
	durationLimited       bool
	pendingStart          time.Time
	aggregate             *flow.Aggregator
	queue                 *batch.Queue[flow.Record]
	origin                flowbatch.Stream
	sequence, queueLosses uint64
}

// Only the event loop mutates membership, aggregates and sequences. A retiring
// stream is detached before its bounded declaration can run concurrently.
type streamSession struct {
	pipeline   *Pipeline
	reader     capture.Reader
	acquired   time.Time
	interrupt  context.CancelFunc
	joined     bool
	stoppedAt  time.Time
	controller StreamController
	active     map[string]*flowStream
	known      map[string]string // committed ID -> epoch (empty for inherited completion)
	finishing  sync.WaitGroup
	failure    error
	budgetWake chan struct{}
	lastReason capture.StopReason

	received      uint64
	pendingRetire *streamRetirement
}

func (p *Pipeline) runStreams(ctx context.Context, reader capture.Reader, acquired time.Time, streams []CaptureStream) error {
	session := &streamSession{
		pipeline: p, reader: reader, acquired: acquired, controller: p.manager.cfg.Uploader.(StreamController),
		active:     make(map[string]*flowStream),
		budgetWake: make(chan struct{}, 1),
	}
	defer session.finishing.Wait()
	if err := session.open(ctx, streams, acquired); err != nil {
		if ctx.Err() != nil {
			p.setStopReason(capture.StopContext)
			session.finishAll("CANCELLED")
			return nil
		}
		p.fail("stream registration failed: " + err.Error())
		session.finishAll("ERROR")
		return err
	}
	session.commitMembership(p.cfg.Streams)
	// No handoffs exist yet. Apply an empty poll queued during registration
	// before the first packet or progress event can reach a removed job.
	session.checkRetirement()
	if len(session.active) == 0 {
		p.setStopReason(session.lastReason)
		return session.failure
	}
	events, interrupt, join := p.startInterruptibleReader(ctx, reader)
	session.interrupt = interrupt
	defer join()
	reason, err := session.consume(ctx, events)
	session.stoppedAt = p.cfg.Now().UTC()
	join()
	session.joined = true
	if reason == capture.StopContext {
		// No producer remains. Allocate every accepted, buffered event before end.
		if readErr := session.drainBuffered(events); hardReadFailure(readErr) {
			reason, err = readStop(ctx, readErr)
		} else {
			session.checkRetirement()
		}
	}
	if err != nil {
		p.fail(err.Error())
	}
	p.setStopReason(reason)
	session.finishAll(declarationReason(reason))
	return errors.Join(err, session.failure)
}

func (s *streamSession) open(ctx context.Context, jobs []CaptureStream, acquired time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, declarationTimeout)
	defer cancel()
	results := make(chan error, len(jobs))
	var sampledAt time.Time
	var before *uint64
	for _, job := range jobs {
		stream := &flowStream{job: job, origin: flowbatch.Stream{Version: flowbatch.DeliveryVersion, CaptureID: job.CaptureID, BootID: processBootID, StreamEpoch: streamUUID()}}
		cfg := s.pipeline.cfg
		stream.limitDuration(s.pipeline.localStart, cfg.Limits.Duration)
		stream.aggregate = flow.NewAggregatorWithPayloadPreview(cfg.SensorID, job.CaptureID, cfg.IdleTimeout, cfg.PayloadPreviewBytes)
		stream.aggregate.EnableObservations(job.Observations)
		maxBytes := cfg.BatchMaxBytes
		stream.aggregate.SetObservationRoom(func(r flow.Record) int { return maxBytes - recordSize(r) })
		stream.queue = batch.NewQueue[flow.Record](cfg.BatchMaxItems, cfg.BatchMaxBytes, recordSize)
		s.active[job.CaptureID] = stream
		s.watchBudget(stream)
		if !job.StartTime.After(acquired) {
			stream.dropStart = observation(0)
		} else {
			stream.pendingStart = job.StartTime
			if sampledAt.IsZero() {
				s.pipeline.sampleDrops(s.reader)
				before = s.pipeline.dropObservation()
				sampledAt = cfg.Now()
			}
			if !sampledAt.After(job.StartTime) {
				stream.dropStart = before
			}
		}
		s.startWriter(stream)
		request := flowbatch.StreamOpen{Stream: stream.origin, Interface: s.pipeline.cfg.Interface, ConfigVersion: job.ConfigVersion, StartedAt: acquired}
		go func() { results <- s.controller.OpenFlowStream(ctx, s.pipeline.cfg.SensorID, request) }()
	}
	var failures []error
	for range jobs {
		if err := <-results; err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (s *streamSession) schedule(timer *time.Timer, includeClosing bool) <-chan time.Time {
	var next time.Time
	for _, v := range s.active {
		if (!includeClosing && v.boundary != nil) || s.cancelling(v) {
			continue
		}
		if at := v.pendingStart; !at.IsZero() && (next.IsZero() || at.Before(next)) {
			next = at
		}
		if end := v.job.EndTime; !end.IsZero() && (next.IsZero() || end.Before(next)) {
			next = end
		}
	}
	if next.IsZero() {
		return nil
	}
	timer.Reset(next.Sub(s.pipeline.cfg.Now()))
	return timer.C
}

func (s *streamSession) consume(ctx context.Context, events <-chan packetEvent) (capture.StopReason, error) {
	cfg := s.pipeline.cfg
	idle := cfg.IdleTicks
	if idle == nil {
		interval := cfg.IdleTimeout / 2
		if interval <= 0 {
			interval = 30 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		idle = ticker.C
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	tick := s.schedule(timer, true)
	for len(s.active) > 0 {
		select {
		case <-ctx.Done():
			return capture.StopContext, nil
		case cut := <-s.pipeline.streamRetire:
			s.pendingRetire = &cut
			s.retireReady()
			tick = s.schedule(timer, true)
		case update := <-s.pipeline.streamUpdates:
			if err := s.update(ctx, update, events); err != nil {
				return readStop(ctx, err)
			}
			tick = s.schedule(timer, true)
		case <-s.budgetWake:
			s.finishExhausted()
			tick = s.schedule(timer, true)
		case <-tick:
			if err := s.fence(ctx, events, time.Time{}); err != nil {
				return readStop(ctx, err)
			}
			tick = s.schedule(timer, true)
		case at := <-idle:
			s.flushIdle(at)
		case event := <-events:
			if err := s.acceptEvent(event); err != nil {
				return readStop(ctx, err)
			}
		}
	}
	return s.lastReason, nil
}

// Only used before staging updates and after join, never as proof of expiry.
func (s *streamSession) drainBuffered(events <-chan packetEvent) error {
	for range cap(events) {
		select {
		case event := <-events:
			if err := s.acceptEvent(event); err != nil {
				return err
			}
		default:
			return nil
		}
	}
	return nil
}

func hardReadFailure(err error) bool {
	return err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

func readStop(ctx context.Context, err error) (capture.StopReason, error) {
	if ctx.Err() != nil && !hardReadFailure(err) {
		return capture.StopContext, nil
	}
	if errors.Is(err, io.EOF) {
		return capture.StopEndOfInput, nil
	}
	return "", fmt.Errorf("capture read failed: %w", err)
}

func declarationReason(reason capture.StopReason) string {
	switch reason {
	case capture.StopMaxPackets, capture.StopMaxBytes, capture.StopEndTime:
		return string(reason)
	case capture.StopContext, capture.StopUser:
		return "CANCELLED"
	default:
		return "ERROR"
	}
}

func (s *streamSession) finishAll(reason string) {
	for _, v := range s.active {
		s.finish(v, reason)
	}
}

func observation(n uint64) *uint64 {
	if n > flowbatch.MaxDeliveryInteger {
		return nil
	}
	return &n
}

func (s *streamSession) finish(v *flowStream, reason string) {
	s.finishAt(v, reason, time.Time{})
}

// A queued poll decides cancellation at the poll, not at the later flush.
// Keep the actual declaration time and let real finalization failures win.
func (s *streamSession) finishAt(v *flowStream, reason string, decision time.Time) {
	delete(s.active, v.job.CaptureID)
	if v.retired != nil {
		close(v.retired)
	}
	p := s.pipeline
	if len(s.active) == 0 {
		p.revokeReader()
	}
	p.update(func(snap *CaptureSnapshot) {
		snap.ActiveJobs = slices.DeleteFunc(snap.ActiveJobs, func(id string) bool { return id == v.job.CaptureID })
	})
	endedAt := s.stoppedAt
	if endedAt.IsZero() {
		endedAt = p.cfg.Now().UTC()
	}
	kernel := s.kernelLoss(v)
	if reason == "CANCELLED" {
		if decision.IsZero() {
			decision = endedAt
		}
		reason = v.cancelReason(decision)
		// Wall time alone cannot certify the read boundary. Preserve an
		// already unknown interval; otherwise report the failed fence.
		if reason == "END_TIME" && kernel != nil {
			reason = "ERROR"
		}
	}
	if err := v.flush(p, v.aggregate.Flush()); err != nil {
		s.recordFailure(err)
		reason = "ERROR"
	}
	s.lastReason = capture.StopReason(reason)
	if reason == "END_TIME" && v.durationLimited {
		// The local cap is not proof of completing the requested window.
		// Keep DURATION locally; v1 has no duration-specific wire reason.
		s.lastReason = capture.StopDuration
		reason = "CANCELLED"
	}
	s.stopWriter(v)
	end := flowbatch.StreamEnd{
		Stream: v.origin, FinalSequence: v.sequence, EndedAt: endedAt, StopReason: reason,
		KernelDrops: kernel, QueueLosses: observation(v.queueLosses),
	}
	s.finishing.Add(1)
	go func() {
		defer s.finishing.Done()
		v.observeWriter(&end)
		end.SpoolLosses = v.observedSpoolLoss()
		ctx, cancel := context.WithTimeout(context.Background(), declarationTimeout)
		defer cancel()
		err := s.controller.EndFlowStream(ctx, p.cfg.SensorID, end)
		s.recordEnd(end, err)
	}()
}

// A poll or shutdown can win the select after the window has already closed.
func (v *flowStream) cancelReason(now time.Time) string {
	if stop := v.job.Budget.StopReason(); stop != "" {
		return string(stop)
	}
	if !v.job.EndTime.IsZero() && !now.Before(v.job.EndTime) {
		return "END_TIME"
	}
	return "CANCELLED"
}

// A legacy limit notification describes the capture stop, not storage success.
func (s *streamSession) recordEnd(end flowbatch.StreamEnd, err error) {
	s.pipeline.update(func(snap *CaptureSnapshot) {
		if s.known[end.CaptureID] != end.StreamEpoch {
			return
		}
		if err != nil {
			snap.LastError = fmt.Sprintf("stream end declaration failed: %v", err)
		}
		if end.StopReason == "MAX_PACKETS" || end.StopReason == "MAX_BYTES" {
			snap.CompletedJobs = append(snap.CompletedJobs, CaptureCompletion{JobID: end.CaptureID, StopReason: capture.StopReason(end.StopReason)})
		}
	})
}

// An idle interface must retire too when a peer spends the shared job budget.
func (s *streamSession) watchBudget(v *flowStream) {
	if v.job.Budget == nil {
		return
	}
	v.retired = make(chan struct{})
	s.finishing.Add(1)
	go func() {
		defer s.finishing.Done()
		select {
		case <-v.retired:
			return
		case <-v.job.Budget.Done():
			select {
			case s.budgetWake <- struct{}{}:
			default:
			}
		}
	}()
}

func (s *streamSession) finishExhausted() {
	for _, v := range s.active {
		if reason := v.job.Budget.StopReason(); reason != "" {
			s.finish(v, string(reason))
		}
	}
}
