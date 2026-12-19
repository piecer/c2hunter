package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

const streamA = "01234567-89ab-4cde-8123-456789abcdef"
const streamB = "12345678-9abc-4def-9234-56789abcdef0"

type streamProbe struct {
	uploadStub
	lock   sync.Mutex
	opens  []flowbatch.StreamOpen
	ends   []flowbatch.StreamEnd
	gate   chan struct{}
	reject bool
}

func (s *streamProbe) OpenFlowStream(ctx context.Context, id string, v flowbatch.StreamOpen) error {
	if _, ok := ctx.Deadline(); !ok || id != "sensor-a" {
		return errors.New("unbounded or wrong open")
	}
	s.lock.Lock()
	s.opens = append(s.opens, v)
	s.lock.Unlock()
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.reject {
		return errors.New("refused")
	}
	return nil
}

func (s *streamProbe) EndFlowStream(ctx context.Context, id string, v flowbatch.StreamEnd) error {
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil || id != "sensor-a" {
		return errors.New("unbounded, cancelled or wrong end")
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.ends = append(s.ends, v)
	return nil
}

type streamReader struct {
	packets chan packet.Packet
	idle    chan struct{}
	closed  bool
	started bool
}

func (r *streamReader) Next(ctx context.Context) (packet.Packet, error) {
	r.started = true
	select {
	case p := <-r.packets:
		return p, nil
	case <-r.idle:
		return packet.Packet{}, capture.ErrPollTimeout
	case <-ctx.Done():
		return packet.Packet{}, ctx.Err()
	}
}

func (r *streamReader) Close() error { r.closed = true; return nil }

func streamConfig(t *testing.T, u FlowUploader, r capture.Reader, jobs ...CaptureStream) PipelineConfig {
	t.Helper()
	for i := range jobs {
		if jobs[i].ConfigVersion == 0 {
			jobs[i].ConfigVersion = 1
		}
	}
	m, err := NewBatchManager(BatchManagerConfig{QueueSize: 8, Store: &batchStoreStub{}, Uploader: u})
	if err != nil {
		t.Fatal(err)
	}
	return PipelineConfig{SensorID: "sensor-a", JobID: "source", Interface: "eth0", Direction: "OUTBOUND", IdleTimeout: time.Minute,
		BatchMaxItems: 10, BatchMaxBytes: 64 << 10, PacketQueueSize: 8, Source: func() (capture.Reader, error) { return r, nil }, BatchManager: m, Streams: jobs}
}

func TestStreamRequiresRegisteredRevisionBeforeOpeningSource(t *testing.T) {
	cfg := streamConfig(t, &streamProbe{}, &streamReader{}, CaptureStream{CaptureID: streamA})
	cfg.Streams[0].ConfigVersion = 0
	if _, err := NewPipeline(cfg); err == nil {
		t.Fatal("accepted zero config version")
	}
}

func runStream(t *testing.T, ctx context.Context, c PipelineConfig) (*Pipeline, <-chan error) {
	t.Helper()
	p, err := NewPipeline(c)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewCaptureGroup([]CaptureRuntime{p, p.manager})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.Run(ctx) }()
	return p, done
}

func TestStreamAcquisitionZeroAndDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{gate: make(chan struct{})}
		r := &streamReader{}
		start := time.Now().UTC()
		limit := start.Add(10 * time.Second)
		c := streamConfig(t, u, r, CaptureStream{CaptureID: streamA, ConfigVersion: 5, StartTime: start, EndTime: limit})
		acquired := make(chan struct{})
		c.Source = func() (capture.Reader, error) { <-acquired; return r, nil }
		p, done := runStream(t, ctx, c)
		synctest.Wait()
		if len(u.opens) != 0 || r.started {
			t.Fatal("open or read before acquisition")
		}
		time.Sleep(time.Second)
		close(acquired)
		synctest.Wait()
		if r.started || len(u.opens) != 1 || p.Snapshot().observation.interfaces[0].CaptureReady {
			t.Fatal("registration did not gate processing and readiness")
		}
		open := u.opens[0]
		checkOpen(t, open, start.Add(time.Second))
		close(u.gate)
		synctest.Wait()
		if !r.started || !p.Snapshot().observation.interfaces[0].CaptureReady {
			t.Fatal("not ready after open")
		}
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if len(u.ends) != 1 || !r.closed || len(u.snapshot()) != 0 {
			t.Fatal("quiet deadline did not emit exactly one end")
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		checkEmptyEnd(t, u, open, limit)
	})
}

func checkStreamBatch(t *testing.T, b flowbatch.Batch, origin flowbatch.Stream, seq, count uint64, first time.Time) {
	t.Helper()
	body, sensor, _, err := b.DeliveryRequest()
	if err != nil || sensor != "sensor-a" {
		t.Fatal("not a custody batch", err)
	}
	var req struct {
		Delivery flowbatch.Delivery `json:"delivery"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	want := flowbatch.Delivery{Version: origin.Version, CaptureID: origin.CaptureID, BootID: origin.BootID, StreamEpoch: origin.StreamEpoch, Sequence: seq}
	if req.Delivery != want || len(b.Flows) != 1 || b.Flows[0].PacketCount != count || !b.Flows[0].Timestamp.Equal(first) {
		t.Fatalf("want %+v count=%d @%s; got %s", want, count, first, body)
	}
}

func (u *streamProbe) origin(id string) flowbatch.Stream {
	u.lock.Lock()
	defer u.lock.Unlock()
	for _, o := range u.opens {
		if o.CaptureID == id {
			return o.Stream
		}
	}
	return flowbatch.Stream{}
}

func TestStreamOverlappingBoundariesDoNotFlushSibling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{}
		r := &streamReader{packets: make(chan packet.Packet, 10), idle: make(chan struct{}, 1)}
		start := time.Now().UTC()
		at := func(n int) time.Time { return start.Add(time.Duration(n) * time.Second) }
		c := streamConfig(t, u, r, CaptureStream{CaptureID: streamA, StartTime: at(1), EndTime: at(4)}, CaptureStream{CaptureID: streamB, StartTime: at(3), EndTime: at(6)})
		p, done := runStream(t, ctx, c)
		synctest.Wait()
		for i := range 5 {
			time.Sleep(time.Until(at(i)))
			r.packets <- testPacket(at(i), "data")
		}
		// A FIFO idle poll begun after the boundary packet proves progress.
		synctest.Wait()
		r.idle <- struct{}{}
		synctest.Wait()
		if len(u.ends) != 1 || len(u.snapshot()) != 1 || u.ends[0].CaptureID != streamA || u.ends[0].FinalSequence != 1 {
			t.Fatalf("wrong early flush: %+v", u.ends)
		}
		checkStreamBatch(t, u.snapshot()[0], u.origin(streamA), 1, 3, at(1))
		if ids := p.Snapshot().observation.interfaces[0].JobIDs; len(ids) != 1 || ids[0] != streamB {
			t.Fatalf("stale ready IDs: %v", ids)
		}
		for _, i := range []int{5, 6, 7} {
			time.Sleep(time.Until(at(i)))
			r.packets <- testPacket(at(i), "data")
		}
		synctest.Wait()
		r.idle <- struct{}{}
		synctest.Wait()
		checkSiblingEnd(t, u, at)
		if err := <-done; err != nil || p.Snapshot().ReceivedPackets != 5 {
			t.Fatalf("source counts: %+v %v", p.Snapshot(), err)
		}
	})
}

func TestStreamLimitsSharedOnlyWithinJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{}
		a, b := &streamReader{packets: make(chan packet.Packet, 4)}, &streamReader{}
		common := CaptureStream{CaptureID: streamA, Budget: NewCaptureBudget(1, 0)}
		c := streamConfig(t, u, a, common, CaptureStream{CaptureID: streamB, Budget: NewCaptureBudget(0, 250)})
		second := streamConfig(t, u, b, common)
		second.Interface = "eth1"
		p, done := runStream(t, ctx, c)
		_, other := runStream(t, ctx, second)
		synctest.Wait()
		for range 3 {
			a.packets <- testPacket(time.Now(), "data")
		}
		synctest.Wait()
		if len(u.ends) != 3 || len(u.snapshot()) != 2 || p.Snapshot().ReceivedPackets != 2 {
			t.Fatalf("independent limits: %+v %+v", u.ends, p.Snapshot())
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err := <-other; err != nil {
			t.Fatal(err)
		}
		if len(p.Snapshot().CompletedJobs) != 2 {
			t.Fatal("missing job-specific completions")
		}
		checkJobLimits(t, u)
	})
}

func checkJobLimits(t *testing.T, u *streamProbe) {
	t.Helper()
	seen := map[string]bool{}
	for _, end := range u.ends {
		if seen[end.StreamEpoch] {
			t.Fatal("reused epoch")
		}
		seen[end.StreamEpoch] = true
		want := "MAX_PACKETS"
		if end.CaptureID == streamB {
			want = "MAX_BYTES"
		}
		if end.StopReason != want {
			t.Fatalf("wrong reason: %+v", end)
		}
	}
	var count uint64
	for _, b := range u.snapshot() {
		count += b.Flows[0].PacketCount
	}
	if count != 3 {
		t.Fatalf("packet attribution=%d", count)
	}
}

func checkOpen(t *testing.T, open flowbatch.StreamOpen, acquired time.Time) {
	if open.Interface != "eth0" || open.ConfigVersion != 5 || open.CaptureID != streamA || open.Version != flowbatch.DeliveryVersion || !open.StartedAt.Equal(acquired) || !flowbatch.ValidCaptureID(open.BootID) || !flowbatch.ValidCaptureID(open.StreamEpoch) {
		t.Fatalf("open: %+v", open)
	}

}

func checkEmptyEnd(t *testing.T, u *streamProbe, open flowbatch.StreamOpen, limit time.Time) {
	end := u.ends[0]
	if end.Stream != open.Stream || end.StopReason != "END_TIME" || !end.EndedAt.Equal(limit) || end.FinalSequence != 0 || end.KernelDrops != nil || end.QueueLosses == nil || *end.QueueLosses != 0 {
		t.Fatalf("end: %+v", end)
	}

}

func checkSiblingEnd(t *testing.T, u *streamProbe, at func(int) time.Time) {
	if len(u.ends) != 2 || len(u.snapshot()) != 2 || u.ends[1].FinalSequence != 1 || u.ends[1].StreamEpoch == u.ends[0].StreamEpoch || u.ends[1].BootID != u.ends[0].BootID {
		t.Fatalf("wrong final flush: %+v", u.ends)
	}
	checkStreamBatch(t, u.snapshot()[1], u.origin(streamB), 1, 3, at(3))

}
