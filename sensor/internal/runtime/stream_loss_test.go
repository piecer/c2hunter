package runtime

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/packet"
	pcapstore "c2hunter/sensor/internal/pcap"
	"c2hunter/sensor/internal/spool"
)

type lossReader struct {
	streamReader
	dropped atomic.Uint64
	poll    bool
}

func (r *lossReader) DroppedPackets() uint64 { return r.dropped.Load() }

// Poll the fixture source once after a burst. Queued packets always win;
// only a separate empty Next proves progress, never the preceding timestamp.
// Supply idle to control polls manually, including a deliberate stall.
func (r *lossReader) Next(ctx context.Context) (packet.Packet, error) {
	if r.poll {
		select {
		case p := <-r.packets:
			return p, nil
		default:
			r.poll = false
			return packet.Packet{}, capture.ErrPollTimeout
		}
	}
	p, err := r.streamReader.Next(ctx)
	r.poll = err == nil && r.idle == nil
	return p, err
}

func TestStreamEndSampleDuringSiblingRegistration(t *testing.T) {
	for _, mode := range []string{"prompt", "blocked", "already-observed"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkEndSample(t, mode) })
		})
	}
}

func checkEndSample(t *testing.T, mode string) {
	start := time.Now()
	a := CaptureStream{CaptureID: streamA, ConfigVersion: 1, StartTime: start, EndTime: start.Add(time.Second)}
	b := CaptureStream{CaptureID: streamB, ConfigVersion: 1, StartTime: start.Add(750 * time.Millisecond)}
	u := &streamProbe{}
	r := &lossReader{streamReader: streamReader{packets: make(chan packet.Packet, 1), idle: make(chan struct{}, 1)}}
	p, err := NewPipeline(streamConfig(t, u, r, a))
	if err != nil {
		t.Fatal(err)
	}
	sup := NewSupervisor()
	if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()
	defer func() { cancel(); <-done }()
	synctest.Wait()
	time.Sleep(500 * time.Millisecond)
	if mode == "already-observed" {
		r.dropped.Store(7)
	}
	u.gate = make(chan struct{})
	poll := make(chan error, 1)
	go func() {
		_, err := sup.UpdateStreams(1, map[string][]CaptureStream{"eth0": {a, b}})
		poll <- err
	}()
	synctest.Wait()
	if len(u.opens) != 2 {
		t.Fatal("sibling registration did not start")
	}
	if mode == "prompt" {
		close(u.gate)
	}
	time.Sleep(550 * time.Millisecond)
	r.packets <- testPacket(time.Now(), "after A")
	synctest.Wait()
	time.Sleep(150 * time.Millisecond)
	r.dropped.Store(7)
	time.Sleep(100 * time.Millisecond)
	if mode != "prompt" {
		close(u.gate)
	}
	r.idle <- struct{}{}
	if err := <-poll; err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if len(u.ends) != 1 || u.ends[0].CaptureID != streamA || u.ends[0].StopReason != "END_TIME" {
		t.Fatalf("missing proved end: %+v", u.ends)
	}
	checkWindowLoss(t, mode, u.ends[0].KernelDrops)
}

func checkWindowLoss(t *testing.T, mode string, drops *uint64) {
	t.Helper()
	if mode == "blocked" {
		if drops != nil {
			t.Errorf("late sample attributed %d drops to an already expired window", *drops)
		}
		return
	}
	var want uint64
	if mode == "already-observed" {
		want = 7
	}
	if drops == nil || *drops != want {
		t.Errorf("expected measured drops=%d, got %v", want, drops)
	}
}

func TestStreamScopedLossAtCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rotator, err := pcapstore.NewRotator(pcapstore.FileFactory{Directory: t.TempDir(), Prefix: "eth0"}, pcapstore.Limits{MaxBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		writer, err := NewPCAPWriter(PCAPWriterConfig{QueueSize: 2, Rotator: rotator})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{}
		r := &lossReader{streamReader: streamReader{packets: make(chan packet.Packet, 2)}}
		start := time.Now()
		c := streamConfig(t, u, r, CaptureStream{CaptureID: streamA, PCAP: writer, StartTime: start}, CaptureStream{CaptureID: streamB, StartTime: start.Add(time.Minute)})
		p, done := runStream(t, ctx, c)
		synctest.Wait()
		r.packets <- testPacket(start.Add(-time.Second), "ignored")
		r.packets <- testPacket(start, "missing raw frame")
		synctest.Wait()
		r.dropped.Store(7)
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(u.ends) != 2 || p.Snapshot().PCAPDroppedPackets != 1 || p.Snapshot().DroppedPackets != 7 {
			t.Fatalf("loss not measured %+v %+v", u.ends, p.Snapshot())
		}
		checkDropScope(t, u)
	})
}

func TestStreamQueueLossAndDelayedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		defer func() {
			if gate != nil {
				close(gate)
			}
		}()
		store := &batchStoreStub{putGate: gate, putStart: make(chan struct{}, 1)}
		u := &streamProbe{}
		r := &streamReader{packets: make(chan packet.Packet, 8)}
		c := streamConfig(t, u, r, CaptureStream{CaptureID: streamA, Budget: NewCaptureBudget(4, 0)})
		c.BatchMaxItems = 1
		c.IdleTimeout = time.Second
		c.BatchManager, _ = NewBatchManager(BatchManagerConfig{Store: store, Uploader: u, QueueSize: 1})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p, done := runStream(t, ctx, c)
		synctest.Wait()
		for i := range 4 {
			r.packets <- testPacket(time.Now().Add(time.Duration(i)*time.Second), "data")
			synctest.Wait()
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(store.putStart) != 1 || len(u.ends) != 1 {
			t.Fatal("end blocked behind spool")
		}
		e := u.ends[0]
		if e.FinalSequence != 4 || e.QueueLosses == nil || *e.QueueLosses != 2 || e.SpoolLosses != nil || p.Snapshot().LostBatches != 2 {
			t.Fatalf("wrong gap or uncertain loss: %+v", e)
		}
		close(gate)
		gate = nil
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(u.snapshot()) != 2 {
			t.Fatal("wrong admitted count")
		}
		for i, b := range u.snapshot() {
			checkStreamBatch(t, b, e.Stream, uint64(i+1), 1, time.Now().Add(time.Duration(i-1)*time.Second))
		}
	})
}

func TestStreamSpoolLossIsNotGlobal(t *testing.T) {
	for _, kind := range []string{"failed", "healthy"} {
		t.Run(kind, func(t *testing.T) {
			u := &streamProbe{}
			source := &packetSourceStub{packets: []packet.Packet{testPacket(time.Now(), "ok")}}
			cfg := streamConfig(t, u, source, CaptureStream{CaptureID: streamA, Budget: NewCaptureBudget(1, 0)})
			var store BatchStore
			var want uint64
			if kind == "failed" {
				store = &batchStoreStub{putErr: errors.New("unwritable")}
				want = 1
			} else {
				now := time.Now()
				s, err := spool.Open(t.TempDir(), spool.Limits{MaxAge: time.Hour, MaxBytes: 1 << 20}, time.Now)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Put(spool.Batch{ID: "old", Data: []byte("old"), CreatedAt: now.Add(-2 * time.Hour)}); err != nil || s.Loss().Batches != 1 {
					t.Fatal("old loss not established", err)
				}
				store = s
			}
			cfg.BatchManager, _ = NewBatchManager(BatchManagerConfig{Store: store, Uploader: u, QueueSize: 2})
			_, done := runStream(t, t.Context(), cfg)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if len(u.ends) != 1 || u.ends[0].SpoolLosses == nil || *u.ends[0].SpoolLosses != want {
				t.Fatalf("expected %d scoped loss; got %+v", want, u.ends)
			}
		})
	}
}

func checkDropScope(t *testing.T, u *streamProbe) {
	for _, v := range u.ends {
		if v.StopReason != "CANCELLED" {
			t.Fatalf("cancellation: %+v", v)
		}
		if v.CaptureID == streamA {
			if v.KernelDrops == nil || *v.KernelDrops != 7 || v.PCAPDrops == nil || *v.PCAPDrops != 1 || v.FinalSequence != 1 {
				t.Fatalf("wrong job loss: %+v", v)
			}
		} else if v.FinalSequence != 0 || v.KernelDrops != nil || v.PCAPDrops == nil || *v.PCAPDrops != 0 {
			t.Fatalf("sibling contaminated: %+v", v)
		}
	}

}

func TestStreamFutureJobSamplesItsOwnKernelInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		r := &lossReader{}
		r.dropped.Store(11)
		u := &streamProbe{}
		c := streamConfig(t, u, r, CaptureStream{CaptureID: streamA, StartTime: start, EndTime: start.Add(3 * time.Second)}, CaptureStream{CaptureID: streamB, StartTime: start.Add(time.Second), EndTime: start.Add(2 * time.Second)})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, done := runStream(t, ctx, c)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		r.dropped.Store(13)
		time.Sleep(time.Second)
		synctest.Wait()
		r.dropped.Store(17)
		time.Sleep(time.Second)
		synctest.Wait()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(u.ends) != 2 || u.ends[0].KernelDrops == nil || *u.ends[0].KernelDrops != 2 || u.ends[1].KernelDrops == nil || *u.ends[1].KernelDrops != 17 {
			t.Fatalf("wrong interval loss: %+v", u.ends)
		}
	})
}

func TestStreamEndDoesNotWaitForBlockedPCAP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &blockingPCAPFactory{opened: make(chan struct{}), release: make(chan struct{})}
		rot, err := pcapstore.NewRotator(f, pcapstore.Limits{MaxBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		writer, err := NewPCAPWriter(PCAPWriterConfig{Rotator: rot, QueueSize: 1})
		if err != nil {
			t.Fatal(err)
		}
		u := &streamProbe{}
		pkt := testPacket(time.Now(), "pcap")
		pkt.RawFrame = []byte{1}
		c := streamConfig(t, u, &packetSourceStub{packets: []packet.Packet{pkt}}, CaptureStream{CaptureID: streamA, Budget: NewCaptureBudget(1, 0), PCAP: writer})
		_, done := runStream(t, t.Context(), c)
		<-f.opened
		time.Sleep(time.Second)
		synctest.Wait()
		if len(u.ends) != 1 || u.ends[0].PCAPDrops != nil || u.ends[0].FinalSequence != 1 {
			t.Error("blocked PCAP suppressed end or reported fake zero")
		}
		select {
		case <-done:
			t.Fatal("released outstanding PCAP owner")
		default:
		}
		close(f.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
