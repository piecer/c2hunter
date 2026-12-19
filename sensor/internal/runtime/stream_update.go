package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flow"
)

type streamUpdate struct {
	jobs    []CaptureStream
	barrier *streamBarrier
}

var errStreamRetired = errors.New("capture stream participant retired")

func (p *Pipeline) streamStopped() <-chan struct{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.streamDone
}

func (p *Pipeline) streamTerminal() bool {
	select {
	case <-p.streamStopped():
		return true
	default:
		return false
	}
}

// Every interface stages additions before any existing job can be removed.
// Rejected polls retire only staged streams and leave the old revision live.
type streamBarrier struct {
	grants   observationLedger
	prepared chan error
	decided  chan struct{}
	failure  error
	done     sync.WaitGroup
}

func (b *streamBarrier) reject(err error) {
	b.prepared <- err
	b.done.Done()
}

func (b *streamBarrier) decide(ctx context.Context, pipelines []*Pipeline) {
	// Always collect every vote and release staged peers. A real registration
	// failure must not turn into a replacement just because another reader left.
	for range pipelines {
		if err := <-b.prepared; err != nil && (b.failure == nil || b.failure == errStreamRetired) {
			b.failure = err
		}
	}
	if b.failure == nil || b.failure == errStreamRetired {
		if err := ctx.Err(); err != nil {
			b.failure = err
		} else if slices.ContainsFunc(pipelines, (*Pipeline).streamTerminal) {
			b.failure = errStreamRetired
		}
	}
	close(b.decided)
	b.done.Wait()
}

// Usage is independent of the terminal report: a failed final flush still
// spent the packet. Retain only budgets, never readers or retired writers.
type streamAllowance struct {
	observations *flow.ObservationBudget
	capture      *CaptureBudget
	pcap         *PCAPBudget
}

func allowanceFor(job CaptureStream) streamAllowance {
	a := streamAllowance{capture: job.Budget, observations: job.Observations}
	if job.PCAP != nil {
		a.pcap = job.PCAP.cfg.Budget
	}
	return a
}

func (a streamAllowance) bind(job *CaptureStream) {
	if b := job.Budget; b != nil && a.capture != nil && b.maxPackets == a.capture.maxPackets && b.maxBytes == a.capture.maxBytes {
		job.Budget = a.capture
	}
	if job.PCAP != nil && a.pcap != nil {
		if b := job.PCAP.cfg.Budget; b != nil && b.maxPackets == a.pcap.maxPackets && b.maxBytes == a.pcap.maxBytes {
			job.PCAP.cfg.Budget = a.pcap
		}
	}
}

type assignment struct{ sensor, capture string }

// After the old owner joins, transfer the committed allowances and the full
// pending notice set, not just the page exposed in the last heartbeat.
func (previous *CaptureGroup) assignments() (map[assignment]streamAllowance, map[assignment]CaptureCompletion) {
	if previous == nil {
		return nil, nil
	}
	pending := make(map[assignment]CaptureCompletion)
	spent := make(map[assignment]streamAllowance)
	for _, member := range previous.members {
		if p, ok := member.(*Pipeline); ok && len(p.cfg.Streams) > 0 {
			p.mu.RLock()
			for id, a := range p.allowances {
				spent[assignment{p.cfg.SensorID, id}] = a
			}
			for _, c := range p.snapshot.CompletedJobs {
				pending[assignment{p.cfg.SensorID, c.JobID}] = c
			}
			p.mu.RUnlock()
		}
	}
	return spent, pending
}

func (g *CaptureGroup) inheritAssignments(previous *CaptureGroup, grants observationLedger) {
	spent, pending := previous.assignments()
	for _, member := range g.members {
		if p, ok := member.(*Pipeline); ok && len(p.cfg.Streams) > 0 {
			p.update(func(snapshot *CaptureSnapshot) {
				snapshot.CompletedJobs = nil
				p.allowances = make(map[string]streamAllowance, len(p.cfg.Streams))
				for i := range p.cfg.Streams {
					job := &p.cfg.Streams[i]
					key := assignment{p.cfg.SensorID, job.CaptureID}
					spent[key].bind(job)
					job.Observations = grants[key]
					p.allowances[job.CaptureID] = allowanceFor(*job)
					if c, stopped := pending[key]; stopped {
						snapshot.CompletedJobs = append(snapshot.CompletedJobs, c)
					}
				}
			})
		}
	}
}

func remainingStreams(jobs []CaptureStream, completed []CaptureCompletion) ([]CaptureStream, []string) {
	stopped := make(map[string]bool, len(completed))
	for _, c := range completed {
		stopped[c.JobID] = true
	}
	var streams []CaptureStream
	var ids []string
	for _, job := range jobs {
		if !stopped[job.CaptureID] && job.Budget.StopReason() == "" {
			streams = append(streams, job)
			ids = append(ids, job.CaptureID)
		}
	}
	return streams, ids
}

// WaitForStreamDrain gives an expired group its bounded reader fence before
// ordinary replacement. Only the reader can prove progress; a timeout leaves
// the normal cancel-and-join path responsible for any remaining work.
func (s *Supervisor) WaitForStreamDrain(at time.Time) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	s.mu.RLock()
	owner, group := s.owner, s.group
	s.mu.RUnlock()
	if owner == nil {
		return
	}
	for _, member := range group.members {
		if p, ok := member.(*Pipeline); ok && len(p.cfg.Streams) != 0 {
			p.handoffs.retire(p.streamRetire, at)
		}
	}
	select {
	case <-owner.done:
	case <-owner.lifetime.ctx.Done():
	case <-time.After(declarationTimeout + readerFenceTimeout):
	}
}

// UpdateStreams handles job-only polls. No source, spool, or ongoing aggregate
// changes owner. A terminal/non-stream group needs a normal Apply instead.
func (s *Supervisor) UpdateStreams(version int64, byInterface map[string][]CaptureStream) (bool, error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	pipelines, owner, err := s.streamOwners(byInterface)
	if err != nil || owner == nil {
		return false, err
	}
	grants := s.stageObservations(s.group, byInterface)
	if !grants.canUpdate(pipelines, byInterface) {
		return false, nil
	}
	s.mu.Lock()
	s.updating = true
	s.mu.Unlock()
	barrier := &streamBarrier{grants: grants, prepared: make(chan error, len(pipelines)), decided: make(chan struct{})}
	barrier.done.Add(len(pipelines))
	for _, p := range pipelines {
		go p.updateStreams(owner, streamUpdate{jobs: byInterface[p.cfg.Interface], barrier: barrier})
	}
	barrier.decide(owner.lifetime.ctx, pipelines)
	if barrier.failure == nil {
		s.commitObservations(grants)
	}
	s.mu.Lock()
	s.updating = false
	if barrier.failure == nil {
		s.generation++
		s.version = version
	}
	s.mu.Unlock()
	if barrier.failure == errStreamRetired {
		return false, nil
	}
	return true, barrier.failure
}

func (s *Supervisor) streamOwners(jobs map[string][]CaptureStream) ([]*Pipeline, *captureOwner, error) {
	s.mu.RLock()
	owner, group, generation := s.owner, s.group, s.generation
	s.mu.RUnlock()
	if owner == nil || !owner.lifetime.live() || generation >= maxReadinessInteger {
		return nil, nil, nil
	}
	var pipelines []*Pipeline
	for _, member := range group.members {
		p, ok := member.(*Pipeline)
		if !ok {
			continue
		}
		streams := jobs[p.cfg.Interface]
		if len(p.cfg.Streams) == 0 || len(streams) == 0 {
			return nil, nil, nil
		}
		if _, err := streamIDs(streams, p.manager.cfg.Uploader); err != nil {
			return nil, nil, err
		}
		pipelines = append(pipelines, p)
	}
	if len(pipelines) == 0 || len(pipelines) != len(jobs) || slices.ContainsFunc(pipelines, (*Pipeline).streamTerminal) {
		return nil, nil, nil
	}
	return pipelines, owner, nil
}

func (p *Pipeline) updateStreams(owner *captureOwner, update streamUpdate) {
	select {
	case p.streamUpdates <- update:
	case <-p.streamStopped():
		update.barrier.reject(errStreamRetired)
	case <-owner.done:
		update.barrier.reject(errStreamRetired)
	case <-owner.lifetime.ctx.Done():
		update.barrier.reject(owner.lifetime.ctx.Err())
	case <-time.After(declarationTimeout + time.Second):
		update.barrier.reject(fmt.Errorf("capture stream update timed out"))
	}
}

func (s *streamSession) stage(ctx context.Context, additions []CaptureStream) error {
	if len(additions) == 0 {
		return nil
	}
	p := s.pipeline
	if live, ok := s.reader.(*capture.LiveReader); ok && hasStreamPCAP(additions) {
		live.SetRetainRawFrame(true)
	}
	now := p.cfg.Now().UTC()
	p.sampleDrops(s.reader)
	baseline := p.dropObservation()
	err := s.open(ctx, additions, now)
	for _, job := range additions {
		if !job.StartTime.After(now) {
			v := s.active[job.CaptureID]
			v.dropStart = baseline
			v.job.StartTime = now
		}
	}
	return err
}

func (s *streamSession) update(ctx context.Context, update streamUpdate, events <-chan packetEvent) error {
	barrier := update.barrier
	if err := s.drainBuffered(events); err != nil {
		if errors.Is(err, io.EOF) {
			barrier.reject(errStreamRetired)
		} else {
			barrier.reject(err)
		}
		return err
	}
	if s.pipeline.streamTerminal() {
		barrier.reject(errStreamRetired)
		return nil
	}
	defer barrier.done.Done()
	jobs := update.jobs
	var additions []CaptureStream
	for _, job := range jobs {
		if _, assigned := s.known[job.CaptureID]; !assigned {
			job.Observations = barrier.grants[assignment{s.pipeline.cfg.SensorID, job.CaptureID}]
			additions = append(additions, job)
		}
	}
	barrier.prepared <- s.stage(ctx, additions)
	<-barrier.decided
	if barrier.failure != nil {
		for _, job := range additions {
			s.finish(s.active[job.CaptureID], "ERROR")
		}
		return nil
	}
	s.commitMembership(jobs)
	// Cancel unexpired removals before dispatching any further events. A
	// window that expired during registration still needs its reader fence.
	now := s.pipeline.cfg.Now()
	for id, v := range s.active {
		if s.known[id] == "" && (v.job.EndTime.IsZero() || now.Before(v.job.EndTime)) {
			s.finish(v, "CANCELLED")
		}
	}
	return s.fence(ctx, events, now)
}

// A limit completion remains pending even after its stream stops. Only a
// committed removal revokes that epoch, atomically with pruning its notice.
func (s *streamSession) commitMembership(jobs []CaptureStream) {
	next := make(map[string]string, len(jobs))
	allowances := make(map[string]streamAllowance, len(jobs))
	var active []string
	for _, job := range jobs {
		id := job.CaptureID
		next[id] = s.known[id]
		// Keep the actual reservations, not fresh limits from the poll.
		if v := s.active[id]; v != nil {
			next[id] = v.origin.StreamEpoch
			active = append(active, id)
			allowances[id] = allowanceFor(v.job)
		} else if a, retained := s.pipeline.allowances[id]; retained {
			allowances[id] = a
		} else {
			allowances[id] = allowanceFor(job)
		}
	}
	s.pipeline.update(func(snapshot *CaptureSnapshot) {
		s.known = next
		s.pipeline.allowances = allowances
		snapshot.ActiveJobs = active
		snapshot.CompletedJobs = slices.DeleteFunc(snapshot.CompletedJobs, func(c CaptureCompletion) bool {
			_, assigned := next[c.JobID]
			return !assigned
		})
	})
}
