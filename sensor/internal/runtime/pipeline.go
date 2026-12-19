package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"c2hunter/sensor/internal/batch"
	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/metadata"
	"c2hunter/sensor/internal/packet"
	"c2hunter/sensor/internal/spool"
)

type FlowUploader interface {
	UploadFlowBatch(context.Context, flowbatch.Batch) (flowbatch.ACK, error)
}

type PCAPSink interface {
	Enqueue(packet.Packet) bool
}

type PipelineConfig struct {
	Streams                      []CaptureStream
	SensorID, JobID              string
	ActiveJobIDs                 []string
	Interface, Direction         string
	IdleTimeout                  time.Duration
	PayloadPreviewBytes          int
	BatchMaxItems, BatchMaxBytes int
	PacketQueueSize              int
	Source                       func() (capture.Reader, error)
	Filter                       *packet.Filter
	Limits                       capture.Limits
	CaptureBudget                *CaptureBudget
	Spool                        *spool.Spool
	Uploader                     FlowUploader
	BatchManager                 *BatchManager
	PCAPSink                     PCAPSink
	PCAPSinks                    []PCAPSink
	Now                          func() time.Time
	IdleTicks                    <-chan time.Time
}

type CaptureCompletion struct {
	JobID      string
	StopReason capture.StopReason
}

type CaptureSnapshot struct {
	CaptureReadiness   *CaptureReadiness `json:"capture_readiness"`
	observation        *captureObservation
	ReceivedPackets    uint64
	DroppedPackets     uint64
	DecodeErrors       uint64
	PendingBytes       uint64
	LostBatches        uint64
	LostBytes          uint64
	PCAPDroppedPackets uint64
	ActiveJobs         []string
	CompletedJobs      []CaptureCompletion
	LastError          string
	StopReason         capture.StopReason
	Interfaces         []InterfaceSnapshot
}

type InterfaceSnapshot struct {
	Interface       string `json:"interface"`
	Direction       string `json:"direction,omitempty"`
	Status          string `json:"status"`
	ReceivedPackets uint64 `json:"received_packets"`
	DroppedPackets  uint64 `json:"dropped_packets"`
	DecodeErrors    uint64 `json:"decode_errors"`
	LastError       string `json:"last_error,omitempty"`
}

type Pipeline struct {
	streamUpdates chan streamUpdate
	streamRetire  chan streamRetirement
	handoffs      streamHandoffs
	streamDone    chan struct{} // closed with readerTerminal, before slow joins
	cfg           PipelineConfig
	manager       *BatchManager
	// Instance-local encoding boundary permits deterministic persistence fault tests.
	encodeBatch    func(flowbatch.Batch) ([]byte, error)
	ownsManager    bool
	mu             sync.RWMutex
	snapshot       CaptureSnapshot
	readerReady    bool
	readerTerminal bool
	readerContext  context.Context
	// cachedDrop holds the latest dropped-packet count from periodic refresh.
	cachedDrop    atomic.Uint64
	dropMu        sync.Mutex
	dropKnown     bool
	dropChangedAt time.Time // first observation of the current cumulative value
	streamWriters map[*PCAPWriter]struct{}
	allowances    map[string]streamAllowance
	localStart    time.Time // reader's first in-window packet, before filtering
}

type CaptureBudget struct {
	mu                   sync.Mutex
	maxPackets, maxBytes uint64
	packets, bytes       uint64
	done                 chan struct{}
	stopReason           capture.StopReason
	stopOnce             sync.Once
}

func NewCaptureBudget(maxPackets, maxBytes uint64) *CaptureBudget {
	return &CaptureBudget{
		maxPackets: maxPackets,
		maxBytes:   maxBytes,
		done:       make(chan struct{}),
	}
}

func (b *CaptureBudget) Done() <-chan struct{} {
	if b == nil {
		return nil
	}
	return b.done
}

func (b *CaptureBudget) StopReason() capture.StopReason {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stopReason
}

func (b *CaptureBudget) stopLocked(reason capture.StopReason) {
	b.stopReason = reason
	b.stopOnce.Do(func() { close(b.done) })
}

// Reserve accounts one accepted packet. stopAfter is set when this packet
// exactly consumes the budget; rejected packets are never processed further.
func (b *CaptureBudget) Reserve(wireBytes uint64) (accepted bool, stopAfter capture.StopReason) {
	if b == nil {
		return true, ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopReason != "" {
		return false, b.stopReason
	}
	if b.maxPackets > 0 && b.packets >= b.maxPackets {
		b.stopLocked(capture.StopMaxPackets)
		return false, capture.StopMaxPackets
	}
	if b.maxBytes > 0 && (wireBytes > b.maxBytes-b.bytes) {
		b.stopLocked(capture.StopMaxBytes)
		return false, capture.StopMaxBytes
	}
	b.packets++
	b.bytes += wireBytes
	if b.maxPackets > 0 && b.packets >= b.maxPackets {
		b.stopLocked(capture.StopMaxPackets)
		return true, capture.StopMaxPackets
	}
	if b.maxBytes > 0 && b.bytes >= b.maxBytes {
		b.stopLocked(capture.StopMaxBytes)
		return true, capture.StopMaxBytes
	}
	return true, ""
}

type packetEvent struct {
	packet   packet.Packet
	err      error
	progress time.Time
}

func NewPipeline(cfg PipelineConfig) (*Pipeline, error) {
	if cfg.SensorID == "" || cfg.JobID == "" {
		return nil, fmt.Errorf("sensor and capture job IDs are required")
	}
	if cfg.Source == nil {
		return nil, fmt.Errorf("packet source is required")
	}
	if cfg.BatchMaxItems <= 0 || cfg.BatchMaxBytes <= 0 || cfg.PacketQueueSize <= 0 {
		return nil, fmt.Errorf("pipeline queue and batch limits must be positive")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	manager := cfg.BatchManager
	ownsManager := false
	if manager == nil {
		if cfg.Spool == nil || cfg.Uploader == nil {
			return nil, fmt.Errorf("batch manager or spool and uploader are required")
		}
		var err error
		manager, err = NewBatchManager(BatchManagerConfig{
			Store: cfg.Spool, Uploader: cfg.Uploader,
			QueueSize: cfg.PacketQueueSize, UploadInterval: time.Second, Now: cfg.Now,
		})
		if err != nil {
			return nil, err
		}
		ownsManager = true
	}
	if len(cfg.Streams) > 0 {
		ids, err := streamIDs(cfg.Streams, manager.cfg.Uploader)
		if err != nil {
			return nil, err
		}
		cfg.ActiveJobIDs = ids
		// Ownership handoff may rebind a budget, never the caller's job list.
		cfg.Streams = append([]CaptureStream(nil), cfg.Streams...)
	}
	return &Pipeline{
		streamUpdates: make(chan streamUpdate), streamRetire: make(chan streamRetirement, 1), streamDone: make(chan struct{}),
		cfg: cfg, manager: manager, ownsManager: ownsManager, encodeBatch: flowbatch.Encode,
	}, nil
}

func (p *Pipeline) beginCapture() ([]CaptureStream, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	streams := p.cfg.Streams
	ids := append([]string(nil), p.cfg.ActiveJobIDs...)
	if len(streams) == 0 {
		p.snapshot.CompletedJobs = nil
		if len(ids) == 0 {
			ids = []string{p.cfg.JobID}
		}
	} else {
		streams, ids = remainingStreams(streams, p.snapshot.CompletedJobs)
		if len(streams) == 0 {
			return nil, nil // No reader for inherited limit completions alone.
		}
	}
	p.snapshot.ActiveJobs = ids
	p.snapshot.LastError = ""
	p.snapshot.StopReason = ""
	p.snapshot.Interfaces = []InterfaceSnapshot{{Interface: p.cfg.Interface, Direction: p.cfg.Direction, Status: "CAPTURING"}}
	return streams, ids
}

func (p *Pipeline) beginReader(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readerTerminal {
		p.streamDone = make(chan struct{})
		p.handoffs.reset(p.streamRetire)
	}
	p.readerContext = ctx
	p.readerReady = false
	p.readerTerminal = false
}

func (p *Pipeline) Run(ctx context.Context) error {
	p.beginReader(ctx)
	defer p.revokeReader() // Also signal early returns without a reader.
	if p.ownsManager {
		managerCtx, stopManager := context.WithCancel(context.WithoutCancel(ctx))
		p.manager.Start(managerCtx)
		defer func() {
			stopManager()
			<-p.manager.Done()
		}()
	}
	streams, activeJobs := p.beginCapture()
	if len(activeJobs) == 0 {
		return nil
	}
	defer p.update(func(s *CaptureSnapshot) {
		s.ActiveJobs = nil
		if len(s.Interfaces) > 0 && s.Interfaces[0].Status == "CAPTURING" {
			s.Interfaces[0].Status = "ONLINE"
		}
	})

	if ctx.Err() != nil {
		p.setStopReason(capture.StopContext)
		return nil
	}
	reader, err := p.cfg.Source()
	var acquired time.Time
	if err == nil && len(p.cfg.Streams) > 0 {
		acquired = p.cfg.Now().UTC()
	}
	if err == nil && nilCaptureReader(reader) {
		err = errors.New("packet source returned nil reader")
	}
	if err != nil {
		p.fail("capture open failed: " + err.Error())
		return err
	}
	if ctx.Err() != nil {
		if reader != nil {
			_ = reader.Close()
		}
		p.setStopReason(capture.StopContext)
		return nil
	}
	if retainer, ok := reader.(capture.RawFrameRetainer); ok {
		retainer.SetRetainRawFrame(p.cfg.PCAPSink != nil || len(p.cfg.PCAPSinks) > 0 || hasStreamPCAP(streams))
	}

	if len(p.cfg.Streams) > 0 {
		defer reader.Close()
		return p.runStreams(ctx, reader, acquired, streams)
	}
	events, joinReader := p.startReader(ctx, reader)
	defer func() { joinReader(); _ = reader.Close() }()

	aggregator := flow.NewAggregatorWithPayloadPreview(p.cfg.SensorID, p.cfg.JobID, p.cfg.IdleTimeout, p.cfg.PayloadPreviewBytes)
	queue := batch.NewQueue[flow.Record](p.cfg.BatchMaxItems, p.cfg.BatchMaxBytes, recordSize)
	started := p.cfg.Limits.StartedAt
	var capturedPackets, capturedBytes uint64

	var ticker *time.Ticker
	idleTicks := p.cfg.IdleTicks
	if idleTicks == nil {
		interval := p.cfg.IdleTimeout / 2
		if interval <= 0 {
			interval = 30 * time.Second
		}
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		idleTicks = ticker.C
	}

	var captureBudgetDone <-chan struct{}
	if p.cfg.CaptureBudget != nil {
		captureBudgetDone = p.cfg.CaptureBudget.Done()
	}

	finish := func(reason capture.StopReason) error {
		joinReader()
		p.setStopReason(reason)
		if reason == capture.StopMaxPackets || reason == capture.StopMaxBytes {
			completed := make([]CaptureCompletion, 0, len(activeJobs))
			for _, jobID := range activeJobs {
				if jobID == "" {
					continue
				}
				completed = append(completed, CaptureCompletion{JobID: jobID, StopReason: reason})
			}
			p.update(func(s *CaptureSnapshot) {
				s.CompletedJobs = completed
			})
		}
		if err := p.addRecords(queue, aggregator.Flush()); err != nil {
			return err
		}
		if err := p.persist(queue.Flush()); err != nil {
			return err
		}
		p.refreshSpoolMetrics()
		return nil
	}

	for {
		if reason := p.asynchronousStop(ctx, started); reason != "" {
			return finish(reason)
		}
		select {
		case <-ctx.Done():
			return finish(capture.StopContext)
		case <-captureBudgetDone:
			reason := p.cfg.CaptureBudget.StopReason()
			if reason == "" {
				reason = capture.StopMaxPackets
			}
			return finish(reason)
		case tick := <-idleTicks:
			if err := p.addRecords(queue, aggregator.Expire(tick)); err != nil {
				return err
			}
			if err := p.persist(queue.Flush()); err != nil {
				return err
			}
		case event := <-events:
			if event.err != nil {
				if errors.Is(event.err, io.EOF) {
					return finish(capture.StopEndOfInput)
				}
				p.fail("capture read failed: " + event.err.Error())
				_ = finish("")
				return event.err
			}
			pkt := event.packet
			if !p.cfg.Limits.StartTime.IsZero() && pkt.Timestamp.Before(p.cfg.Limits.StartTime) {
				continue
			}
			if !p.cfg.Limits.EndTime.IsZero() && !pkt.Timestamp.Before(p.cfg.Limits.EndTime) {
				return finish(capture.StopEndTime)
			}
			if started.IsZero() {
				started = pkt.Timestamp
			}
			if p.cfg.Limits.Duration > 0 && !pkt.Timestamp.Before(started.Add(p.cfg.Limits.Duration)) {
				return finish(capture.StopDuration)
			}
			if p.cfg.Filter != nil && !p.cfg.Filter.Match(pkt) {
				continue
			}
			budgetStop := capture.StopReason("")
			if pkt.WireLength < 0 {
				p.update(func(s *CaptureSnapshot) {
					s.DecodeErrors++
					s.LastError = "packet wire length cannot be negative"
				})
				continue
			}
			// #nosec G115 -- the negative case is rejected immediately above.
			wireBytes := uint64(pkt.WireLength)
			if p.cfg.CaptureBudget != nil {
				accepted, reason := p.cfg.CaptureBudget.Reserve(wireBytes)
				if !accepted {
					return finish(reason)
				}
				budgetStop = reason
			}
			if budgetStop != "" || (p.cfg.Limits.MaxPackets > 0 && capturedPackets+1 >= p.cfg.Limits.MaxPackets) || (p.cfg.Limits.MaxBytes > 0 && capturedBytes+wireBytes >= p.cfg.Limits.MaxBytes) {
				p.revokeReader()
			}
			if p.cfg.PCAPSink != nil {
				p.cfg.PCAPSink.Enqueue(pkt)
			}
			for _, sink := range p.cfg.PCAPSinks {
				sink.Enqueue(pkt)
			}
			protocolMetadata, _ := metadata.Parse(servicePort(pkt), pkt.Payload)
			if err := p.addRecords(queue, aggregator.AddWithMetadata(pkt, protocolMetadata)); err != nil {
				return err
			}
			capturedPackets++
			capturedBytes += wireBytes
			p.update(func(s *CaptureSnapshot) {
				s.ReceivedPackets++
				if len(s.Interfaces) > 0 {
					s.Interfaces[0].ReceivedPackets++
				}
			})
			if budgetStop != "" {
				return finish(budgetStop)
			}
			if p.cfg.Limits.MaxPackets > 0 && capturedPackets >= p.cfg.Limits.MaxPackets {
				return finish(capture.StopMaxPackets)
			}
			if p.cfg.Limits.MaxBytes > 0 && capturedBytes >= p.cfg.Limits.MaxBytes {
				return finish(capture.StopMaxBytes)
			}
		}
	}
}

func nilCaptureReader(reader capture.Reader) bool {
	if reader == nil {
		return true
	}
	value := reflect.ValueOf(reader)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// Reader startup and terminal publication share one latch. No acknowledgement
// in the parent can revive a reader which already terminated.
func (p *Pipeline) markReaderStarted() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.readerTerminal && p.readerContext != nil && p.readerContext.Err() == nil {
		p.readerReady = true
	}
}
func (p *Pipeline) revokeReader() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.readerTerminal && p.streamDone != nil {
		close(p.streamDone)
	}
	p.readerTerminal = true
	p.readerReady = false
}

func (p *Pipeline) readPackets(ctx, next context.Context, reader capture.Reader, events chan<- packetEvent) {
	streaming := len(p.cfg.Streams) != 0
	for {
		if ctx.Err() != nil {
			p.revokeReader()
			return
		}
		var started time.Time
		if streaming {
			started = p.cfg.Now()
		}
		pkt, err := reader.Next(next)
		event := packetEvent{packet: pkt, err: err}
		switch {
		case errors.Is(err, capture.ErrPollTimeout):
			if !streaming {
				continue
			}
			// Same FIFO as packets: an idle poll begun after the boundary
			// cannot overtake earlier reads, decoding or blocked handoff.
			event = packetEvent{progress: started}
		case errors.Is(err, capture.ErrUnsupportedPacket):
			continue
		case errors.Is(err, capture.ErrMalformedPacket):
			p.update(func(s *CaptureSnapshot) { s.DecodeErrors++ })
			continue
		case err != nil:
			if streaming && errors.Is(err, io.EOF) {
				event.progress = p.cfg.Now()
			}
			p.revokeReader()
		}
		if !p.sendEvent(ctx, events, event) || event.err != nil {
			return
		}
	}
}

func (p *Pipeline) sendEvent(ctx context.Context, events chan<- packetEvent, event packetEvent) bool {
	if len(p.cfg.Streams) != 0 {
		return p.handoffs.send(ctx, events, event)
	}
	select {
	case events <- event:
		return true
	case <-ctx.Done():
		return false
	}
}

// Serialize the periodic and stream-boundary samples. Never poll per packet.
func (p *Pipeline) sampleDrops(reader capture.Reader) {
	p.dropMu.Lock()
	defer p.dropMu.Unlock()
	n, known := capture.SampleDrops(reader)
	if known && len(p.cfg.Streams) != 0 && (!p.dropKnown || n != p.cachedDrop.Load()) {
		p.dropChangedAt = p.cfg.Now()
	}
	p.dropKnown = known
	if known {
		p.cachedDrop.Store(n)
	}
}

func (p *Pipeline) asynchronousStop(ctx context.Context, started time.Time) capture.StopReason {
	if ctx.Err() != nil {
		return capture.StopContext
	}
	if p.cfg.Limits.UserStopped != nil && p.cfg.Limits.UserStopped() {
		return capture.StopUser
	}
	if p.cfg.Limits.DiskAvailable != nil && !p.cfg.Limits.DiskAvailable() {
		return capture.StopDisk
	}
	if p.cfg.Limits.Timeout > 0 && !started.IsZero() && !p.cfg.Now().Before(started.Add(p.cfg.Limits.Timeout)) {
		return capture.StopTimeout
	}
	return ""
}

func (p *Pipeline) addRecords(queue *batch.Queue[flow.Record], records []flow.Record) error {
	for _, record := range records {
		full, err := queue.Add(record)
		if err != nil {
			p.fail("batch queue failed: " + err.Error())
			return err
		}
		if err := p.persist(full); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pipeline) persist(records []flow.Record) error {
	if len(records) == 0 {
		return nil
	}
	completed, err := flowbatch.New(records)
	if err != nil {
		p.revokeReader()
		return err
	}
	data, err := p.encodeBatch(completed)
	if err != nil {
		p.revokeReader()
		return err
	}
	if !p.manager.Enqueue(spool.Batch{ID: completed.BatchID, Data: data, CreatedAt: p.cfg.Now()}) {
		return nil
	}
	p.refreshSpoolMetrics()
	return nil
}

func (p *Pipeline) refreshSpoolMetrics() {
	manager := p.manager.Snapshot()
	p.update(func(s *CaptureSnapshot) {
		s.PendingBytes = manager.PendingBytes
		s.LostBatches = manager.LostBatches
		s.LostBytes = manager.LostBytes
	})
}

func (p *Pipeline) Snapshot() CaptureSnapshot {
	out := p.snapshotWithReadiness(&readinessBudget{})
	if out.observation == nil {
		out.observation = &captureObservation{interfaces: []CaptureReadyInterface{}}
	}
	return out
}
func (p *Pipeline) snapshotWithReadiness(budget *readinessBudget) CaptureSnapshot {
	p.mu.RLock()
	out := p.snapshot
	out.observation = nil
	if budget != nil && !budget.failed {
		ids := p.cfg.ActiveJobIDs
		if len(p.cfg.Streams) > 0 && len(out.ActiveJobs) > 0 {
			ids = out.ActiveJobs
		}
		if len(ids) == 0 {
			ids = []string{p.cfg.JobID}
		}
		if budget.admit(1, len(ids)) {
			ready := p.readerReady && p.readerContext != nil && p.readerContext.Err() == nil
			if p.cfg.CaptureBudget != nil {
				select {
				case <-p.cfg.CaptureBudget.Done():
					ready = false
				default:
				}
			}
			out.observation = pipelineObservation(p.cfg.Interface, p.cfg.Direction, ids, ready)
			if !out.observation.complete {
				budget.failed = true
			}
		}
	}
	out.ActiveJobs = append([]string(nil), out.ActiveJobs...)
	out.CompletedJobs = append([]CaptureCompletion(nil), out.CompletedJobs...)
	out.Interfaces = append([]InterfaceSnapshot(nil), out.Interfaces...)
	// Observing loss must not depend on a successful batch flush.
	out.DroppedPackets = p.cachedDrop.Load() + out.DecodeErrors
	for w := range p.streamWriters {
		out.PCAPDroppedPackets += w.Snapshot().PCAPDroppedPackets
	}
	if len(out.Interfaces) > 0 {
		// A pipeline owns one interface; CaptureGroup aggregates pipelines.
		out.Interfaces[0].DecodeErrors = out.DecodeErrors
		out.Interfaces[0].DroppedPackets = out.DroppedPackets
	}
	p.mu.RUnlock()
	manager := p.manager.Snapshot()
	out.PendingBytes = manager.PendingBytes
	out.LostBatches = manager.LostBatches
	out.LostBytes = manager.LostBytes
	if manager.LastError != "" {
		out.LastError = manager.LastError
	}

	return out
}

func (p *Pipeline) update(change func(*CaptureSnapshot)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(&p.snapshot)
}
func (p *Pipeline) fail(message string) {
	p.revokeReader()
	p.update(func(s *CaptureSnapshot) {
		s.LastError = message
		if len(s.Interfaces) > 0 {
			s.Interfaces[0].Status, s.Interfaces[0].LastError = "ERROR", message
		}
	})
}
func (p *Pipeline) setStopReason(reason capture.StopReason) {
	p.update(func(s *CaptureSnapshot) { s.StopReason = reason })
}

func servicePort(pkt packet.Packet) uint16 {
	for _, port := range []uint16{pkt.DestinationPort, pkt.SourcePort} {
		switch port {
		case 53, 80, 443, 8000, 8080, 8443:
			return port
		}
	}
	return pkt.DestinationPort
}

func recordSize(record flow.Record) int {
	completed, err := flowbatch.New([]flow.Record{record})
	if err != nil {
		return -1
	}
	data, err := flowbatch.Encode(completed)
	if err != nil {
		return -1
	}
	return len(data)
}

func isDuplicate(err error) bool {
	return err != nil && strings.Contains(err.Error(), "already exists")
}

func (p *Pipeline) startReader(ctx context.Context, reader capture.Reader) (<-chan packetEvent, func()) {
	events, _, join := p.startInterruptibleReader(ctx, reader)
	return events, join
}

func (p *Pipeline) startInterruptibleReader(ctx context.Context, reader capture.Reader) (<-chan packetEvent, context.CancelFunc, func()) {
	readerCtx, cancelReader := context.WithCancel(ctx)
	// Interrupting Next alone leaves its final successful send deliverable.
	nextCtx, interrupt := context.WithCancel(readerCtx)

	events := make(chan packetEvent, p.cfg.PacketQueueSize)
	if len(p.cfg.Streams) != 0 {
		p.handoffs.slots = make(chan struct{}, cap(events))
	}
	readerDone := make(chan struct{})
	readerStarted := make(chan struct{})
	go func() {
		defer close(readerDone)
		p.markReaderStarted()
		close(readerStarted)
		p.readPackets(readerCtx, nextCtx, reader, events)
	}()

	// Explicit handoff: the reader owns start publication; the parent never
	// writes ready=true, even when EOF wins the scheduling race.
	<-readerStarted

	// Snapshot readers use the cached
	// cumulative count, including the final sample at shutdown.
	statsDone := make(chan struct{})
	go func() {
		tick := time.NewTicker(1 * time.Second)
		defer tick.Stop()
		defer close(statsDone)
		for {
			select {
			case <-readerCtx.Done():
				p.sampleDrops(reader)
				return
			case <-tick.C:
				p.sampleDrops(reader)
			}
		}
	}()

	// All post-launch returns revoke and join both users before Close. In
	// particular, queue/encoding failures must not bypass the ring ownership fence.
	joinReader := func() {
		p.revokeReader()
		cancelReader()
		<-readerDone
		<-statsDone
	}
	return events, interrupt, joinReader
}
