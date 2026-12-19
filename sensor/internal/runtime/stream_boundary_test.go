package runtime

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/packet"
)

func TestStreamDelayedOpenDoesNotSubtractWindowDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{gate: make(chan struct{})}
		r := &lossReader{}
		now := time.Now()
		job := CaptureStream{CaptureID: streamA, StartTime: now.Add(500 * time.Millisecond), EndTime: now.Add(4 * time.Second)}
		p, done := runStream(t, t.Context(), streamConfig(t, u, r, job))
		synctest.Wait()
		if len(u.opens) != 1 || !u.opens[0].StartedAt.Equal(now) || r.started {
			t.Fatal("expected acquisition and pending registration before start")
		}
		time.Sleep(750 * time.Millisecond)
		r.dropped.Store(7)
		time.Sleep(250 * time.Millisecond)
		close(u.gate)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(u.ends) != 1 || u.ends[0].StopReason != "END_TIME" || p.Snapshot().DroppedPackets != 7 {
			t.Fatalf("wrong source observation or end: %+v %+v", p.Snapshot(), u.ends)
		}
		if n := u.ends[0].KernelDrops; n != nil && *n != 7 {
			t.Fatalf("seven in-window drops before open ACK, declared %d; want seven or unknown", *n)
		}
	})
}

func TestStreamBoundaryReorderedPacketsNeedReaderProgress(t *testing.T) {
	for _, order := range []string{"ordered", "reversed"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := &streamProbe{}
				r := &lossReader{streamReader: streamReader{packets: make(chan packet.Packet, 2), idle: make(chan struct{}, 1)}}
				start := time.Now()
				end := start.Add(time.Second)
				p, done := runStream(t, t.Context(), streamConfig(t, u, r,
					CaptureStream{CaptureID: streamA, StartTime: start, EndTime: end},
					CaptureStream{CaptureID: streamB, StartTime: start, EndTime: end.Add(time.Second)},
				))
				time.Sleep(1010 * time.Millisecond)
				before := end.Add(-time.Microsecond)
				first, second := before, end.Add(time.Microsecond)
				if order == "reversed" {
					first, second = second, first
				}
				r.packets <- testPacket(first, "data")
				r.packets <- testPacket(second, "data")
				synctest.Wait()
				if len(u.ends) != 0 {
					t.Errorf("a packet timestamp retired the earlier job: %+v", u.ends)
				}
				r.idle <- struct{}{}
				synctest.Wait()
				time.Sleep(time.Second)
				// The first poll spans B's end. Only the next begins after it.
				r.idle <- struct{}{}
				r.idle <- struct{}{}
				if err := <-done; err != nil || !r.closed || p.Snapshot().ReceivedPackets != 2 {
					t.Fatalf("unexpected reader result: %v %+v", err, p.Snapshot())
				}
				batches := u.snapshot()
				if len(u.ends) != 2 || len(batches) != 2 || u.ends[0].StopReason != "END_TIME" || u.ends[1].StopReason != "END_TIME" {
					t.Fatalf("missing natural ends or batches: %+v batches=%d", u.ends, len(batches))
				}
				checkStreamBatch(t, batches[0], u.origin(streamA), 1, 1, before)
				checkStreamBatch(t, batches[1], u.origin(streamB), 1, 2, first)
			})
		})
	}
}

type boundaryReader struct {
	lossReader
	at time.Time
}

func (r *boundaryReader) Next(ctx context.Context) (packet.Packet, error) {
	if !r.at.IsZero() {
		<-ctx.Done()
		return packet.Packet{}, ctx.Err()
	}
	time.Sleep(990 * time.Millisecond)
	r.at = time.Now()
	pkt := testPacket(r.at, "in flight")
	select {
	case <-time.After(20 * time.Millisecond):
		return pkt, nil
	case <-ctx.Done():
		return packet.Packet{}, ctx.Err()
	}
}

func TestStreamBoundaryWaitsForInFlightPacket(t *testing.T) {
	for _, name := range []string{"overlap", "last"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := &streamProbe{}
				r := &boundaryReader{}
				start := time.Now()
				jobs := []CaptureStream{{CaptureID: streamA, StartTime: start, EndTime: start.Add(time.Second)}}
				if name == "overlap" {
					jobs = append(jobs, CaptureStream{CaptureID: streamB, StartTime: start, EndTime: start.Add(2 * time.Second)})
				}
				p, done := runStream(t, t.Context(), streamConfig(t, u, r, jobs...))
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if !r.closed || !r.at.Equal(start.Add(990*time.Millisecond)) || p.Snapshot().ReceivedPackets != 1 {
					t.Fatalf("missing in-flight packet or join: %+v", p.Snapshot())
				}
				batches := u.snapshot()
				if len(u.ends) != len(jobs) || len(batches) != len(jobs) {
					t.Fatalf("expected a batch per eligible window: ends=%+v batches=%d", u.ends, len(batches))
				}
				for i, job := range jobs {
					if u.ends[i].CaptureID != job.CaptureID || u.ends[i].FinalSequence != 1 {
						t.Fatalf("wrong final range: %+v", u.ends)
					}
					checkStreamBatch(t, batches[i], u.origin(job.CaptureID), 1, 1, r.at)
				}
			})
		})
	}
}

func TestStreamBoundaryStalledReadCannotDeclareClean(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		r := &lossReader{}
		start := time.Now()
		job := CaptureStream{CaptureID: streamA, StartTime: start, EndTime: start.Add(time.Second)}
		_, done := runStream(t, t.Context(), streamConfig(t, u, r, job))
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !r.closed || !r.started || len(u.ends) != 1 || time.Since(job.EndTime) > declarationTimeout {
			t.Fatal("unbounded or unjoined retirement")
		}
		end := u.ends[0]
		if end.StopReason == "END_TIME" && end.KernelDrops != nil && end.QueueLosses != nil && end.PCAPDrops != nil && end.SpoolLosses != nil {
			t.Fatalf("no reader progress but declared all losses known: %+v", end)
		}
	})
}

func TestStreamBoundaryMissingCounterStillDrainsLastRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		r := &boundaryReader{}
		// The ability to measure socket loss is independent of read progress.
		wrapped := struct{ capture.Reader }{r}
		start := time.Now()
		job := CaptureStream{CaptureID: streamA, StartTime: start, EndTime: start.Add(time.Second)}
		_, done := runStream(t, t.Context(), streamConfig(t, u, wrapped, job))
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !r.closed || len(u.ends) != 1 || u.ends[0].FinalSequence != 1 || u.ends[0].KernelDrops != nil {
			t.Fatalf("lost last read or invented measurement: %+v", u.ends)
		}
	})
}

func TestStreamBoundaryNestedDeadlinesRetainTheirOwnFence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		r := &lossReader{streamReader: streamReader{packets: make(chan packet.Packet, 1), idle: make(chan struct{})}}
		start := time.Now()
		first := start.Add(time.Second)
		// The third window ends 1ms before the first 1.5s fence times out.
		third := first.Add(1499 * time.Millisecond)
		id := streamUUID()
		_, done := runStream(t, t.Context(), streamConfig(t, u, r,
			CaptureStream{CaptureID: streamA, StartTime: start, EndTime: first},
			CaptureStream{CaptureID: streamB, StartTime: start, EndTime: first.Add(time.Millisecond)},
			CaptureStream{CaptureID: id, StartTime: start, EndTime: third},
		))
		time.Sleep(time.Until(third.Add(-10 * time.Millisecond)))
		pkt := testPacket(time.Now(), "third window only")
		time.Sleep(20 * time.Millisecond)
		r.packets <- pkt
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(u.ends) != 3 || len(u.snapshot()) != 1 {
			t.Fatalf("older deadline retired the latest stream too early: %+v", u.ends)
		}
		checkStreamBatch(t, u.snapshot()[0], u.origin(id), 1, 1, pkt.Timestamp)
	})
}

type idleBoundarySource struct {
	polls  int
	closed bool
}

func (r *idleBoundarySource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	time.Sleep(500 * time.Millisecond)
	r.polls++
	return nil, gopacket.CaptureInfo{}, capture.ErrPollTimeout
}

func (r *idleBoundarySource) DroppedPackets() uint64 { return 0 }
func (r *idleBoundarySource) Close() error           { r.closed = true; return nil }

type queuedEOFReader struct {
	lossReader
	eof chan struct{}
}

func (r *queuedEOFReader) Next(ctx context.Context) (packet.Packet, error) {
	select {
	case <-r.eof:
		return packet.Packet{}, io.EOF
	case <-ctx.Done():
		return packet.Packet{}, ctx.Err()
	}
}

func TestStreamBoundaryQueuedEOFCannotProveLaterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{}
		r := &queuedEOFReader{eof: make(chan struct{})}
		start := time.Now()
		a := CaptureStream{CaptureID: streamA, ConfigVersion: 1, StartTime: start, EndTime: start.Add(time.Second)}
		p, err := NewPipeline(streamConfig(t, u, r, a))
		if err != nil {
			t.Fatal(err)
		}
		sup := NewSupervisor()
		if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- sup.Run(ctx) }()
		synctest.Wait()
		u.gate = make(chan struct{})
		poll := make(chan error, 1)
		go func() {
			_, err := sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {a, {CaptureID: streamB, ConfigVersion: 2}}})
			poll <- err
		}()
		synctest.Wait()
		close(r.eof)
		synctest.Wait()
		time.Sleep(1100 * time.Millisecond)
		close(u.gate)
		if err := <-poll; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		cancel()
		if err := <-done; err != nil || len(u.ends) != 2 || !r.closed {
			t.Fatalf("missing reader shutdown or end: %v, %+v", err, u.ends)
		}
		for _, end := range u.ends {
			if end.CaptureID == streamA && end.StopReason == "END_TIME" && end.KernelDrops != nil {
				t.Fatalf("EOF before deadline was mistaken for progress: %+v", end)
			}
		}
	})
}

func TestStreamBoundaryPollFencesOnlyExpiredRemovals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		sup, r, a, stop := completionSession(t, u)
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 1, EndTime: time.Now().Add(time.Second)}
		updateJobs(t, sup, 1, a, b)
		c := CaptureStream{CaptureID: streamUUID(), ConfigVersion: 2}
		u.gate = make(chan struct{})
		poll := make(chan error, 1)
		go func() {
			_, err := sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {c}})
			poll <- err
		}()
		synctest.Wait()
		time.Sleep(time.Second)
		close(u.gate)
		synctest.Wait()
		time.Sleep(10 * time.Millisecond)
		r.packets <- testPacket(b.EndTime.Add(-10*time.Millisecond), "before expiry")
		synctest.Wait()
		r.packets <- testPacket(time.Now(), "after removal")
		synctest.Wait()
		r.idle <- struct{}{}
		err := <-poll
		stop()
		if err != nil || len(u.ends) != 3 {
			t.Fatalf("poll did not commit: %v, %+v", err, u.ends)
		}
		for _, end := range u.ends {
			if end.CaptureID == streamB && (end.FinalSequence != 1 || end.StopReason != "END_TIME") {
				t.Errorf("expired removal missed in-flight packet: %+v", end)
			}
			if end.CaptureID == streamA && (end.StopReason != "CANCELLED" || end.FinalSequence != 0) {
				t.Errorf("unexpired removal continued during sibling fence: %+v", end)
			}
		}
	})
}

func TestStreamBoundaryQuietLiveReaderProvesIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		source := &idleBoundarySource{}
		r, err := capture.NewLiveReaderWithSource("eth0", source, nil)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		job := CaptureStream{CaptureID: streamA, StartTime: start, EndTime: start.Add(750 * time.Millisecond)}
		_, done := runStream(t, t.Context(), streamConfig(t, u, r, job))
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !source.closed || source.polls < 3 || len(u.ends) != 1 || time.Since(job.EndTime) > declarationTimeout {
			t.Fatalf("missing post-boundary poll or join: %+v", source)
		}
		end := u.ends[0]
		if end.StopReason != "END_TIME" || end.FinalSequence != 0 || end.KernelDrops == nil || *end.KernelDrops != 0 || end.QueueLosses == nil || end.PCAPDrops == nil || end.SpoolLosses == nil {
			t.Fatalf("proved quiet window must close cleanly: %+v", end)
		}
	})
}
