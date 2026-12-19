package runtime

import (
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

func retirementPipeline(t *testing.T, cfg PipelineConfig) *Pipeline {
	t.Helper()
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStreamUpdateLosesDurationParticipant(t *testing.T) {
	for _, mode := range []string{"before", "during", "refused"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkDurationParticipant(t, mode) })
		})
	}
}

func checkDurationParticipant(t *testing.T, mode string) {
	sup, u := NewSupervisor(), &streamProbe{}
	hot := &streamReader{packets: make(chan packet.Packet, 1), idle: make(chan struct{}, 2)}
	quiet := &streamReader{}
	a := CaptureStream{CaptureID: streamA, ConfigVersion: 1}
	b := CaptureStream{CaptureID: streamB, ConfigVersion: 2}
	cfg := streamConfig(t, u, hot, a)
	cfg.Limits.Duration = time.Second
	p := retirementPipeline(t, cfg)
	cfg.Interface = "eth1"
	cfg.Source = func() (capture.Reader, error) { return quiet, nil }
	q := retirementPipeline(t, cfg)
	if err := sup.Apply(1, []CaptureRuntime{p, q, p.manager}); err != nil {
		t.Fatal(err)
	}
	defer startAllowanceTest(t, sup)()
	hot.packets <- testPacket(time.Now(), "arm")
	synctest.Wait()
	time.Sleep(time.Second)
	synctest.Wait() // Hot is inside its duration fence; quiet can stage.
	finishHot := func() {
		hot.idle <- struct{}{}
		hot.idle <- struct{}{}
		synctest.Wait()
	}
	if mode == "before" {
		finishHot()
	}
	u.reject = mode == "refused"
	poll := time.Now()
	done := make(chan struct{})
	var handled bool
	var err error
	go func() {
		handled, err = sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {b}, "eth1": {b}})
		close(done)
	}()
	synctest.Wait()
	if mode != "before" {
		finishHot()
	}
	<-done
	if !hot.closed || quiet.closed || p.Snapshot().StopReason != capture.StopDuration || sup.Version() != 1 {
		t.Fatalf("wrong ownership or revision: hot=%+v quiet=%+v version=%d", p.Snapshot(), q.Snapshot(), sup.Version())
	}
	if mode == "before" && len(u.opens) != 2 {
		t.Error("staged on a group with a retired member")
	}
	checkReplacementDecision(t, mode, handled, err, poll)
}

func checkReplacementDecision(t *testing.T, mode string, handled bool, err error, poll time.Time) {
	t.Helper()
	if mode == "refused" {
		if !handled || err == nil || err.Error() != "refused" {
			t.Fatalf("registration error lost: %v, %v", handled, err)
		}
	} else if handled || err != nil || time.Since(poll) != 0 {
		t.Fatalf("want prompt replacement; got handled=%v err=%v after %s", handled, err, time.Since(poll))
	}
}

func TestStreamReaderEndsDuringStaging(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		r := &queuedEOFReader{eof: make(chan struct{})}
		a := CaptureStream{CaptureID: streamA, ConfigVersion: 1}
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 2}
		p := retirementPipeline(t, streamConfig(t, u, r, a))
		if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
			t.Fatal(err)
		}
		defer startAllowanceTest(t, sup)()
		u.gate = make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			if ok, err := sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {b}}); ok || err != nil {
				t.Errorf("expected replacement after EOF: %v, %v", ok, err)
			}
		}()
		synctest.Wait()
		close(r.eof)
		synctest.Wait()
		close(u.gate)
		<-done
		synctest.Wait()
		if len(u.opens) != 2 || len(u.ends) != 2 || sup.Version() != 1 || !r.closed {
			t.Fatalf("staging did not roll back: version=%d ends=%+v", sup.Version(), u.ends)
		}
	})
}

func requestRetirement(sup *Supervisor) <-chan struct{} {
	done := make(chan struct{})
	at := time.Now()
	go func() { sup.WaitForStreamDrain(at); close(done) }()
	synctest.Wait()
	return done
}

func TestStreamEmptyPollDuringRegistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{gate: make(chan struct{})}
		r := &lossReader{streamReader: streamReader{packets: make(chan packet.Packet, 1)}}
		start := time.Now()
		a := CaptureStream{CaptureID: streamA, StartTime: start, EndTime: start.Add(time.Second)}
		b := CaptureStream{CaptureID: streamB, StartTime: start, EndTime: start.Add(2 * time.Second)}
		p := retirementPipeline(t, streamConfig(t, u, r, a, b))
		if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
			t.Fatal(err)
		}
		defer startAllowanceTest(t, sup)()
		time.Sleep(1250 * time.Millisecond)
		done := requestRetirement(sup)
		if len(p.streamRetire) != 1 || r.started {
			t.Fatal("poll did not queue before initial ACK")
		}
		time.Sleep(time.Second)
		r.packets <- testPacket(start, "backdated")
		close(u.gate)
		<-done
		synctest.Wait()
		if !r.closed || len(u.ends) != 2 {
			t.Fatalf("missing ends: %+v", u.ends)
		}
		for _, e := range u.ends {
			if e.CaptureID == streamA && (e.StopReason != "END_TIME" || e.FinalSequence != 1) {
				t.Errorf("expired peer did not drain: %+v", e)
			}
			if e.CaptureID == streamB && (e.StopReason != "CANCELLED" || e.FinalSequence != 0) {
				t.Errorf("registration delay changed cancellation: %+v", e)
			}
		}
	})
}

func TestStreamEmptyPollHandoffCut(t *testing.T) {
	for _, mode := range []string{"empty", "mixed", "mixed-full"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkHandoffCut(t, mode) })
		})
	}
}

func checkHandoffCut(t *testing.T, mode string) {
	sup, u := NewSupervisor(), &streamProbe{}
	r := &streamReader{packets: make(chan packet.Packet, 8), idle: make(chan struct{}, 1)}
	start := time.Now()
	a := CaptureStream{CaptureID: streamA, EndTime: start.Add(2 * time.Second), Budget: NewCaptureBudget(0, 0)}
	b := CaptureStream{CaptureID: streamB, Budget: NewCaptureBudget(0, 0)}
	jobs := []CaptureStream{b}
	if mode != "empty" {
		jobs = append(jobs, a)
	}
	cfg := streamConfig(t, u, r, jobs...)
	cfg.BatchMaxItems, cfg.IdleTimeout, cfg.IdleTicks = 1, time.Second, make(chan time.Time)
	if mode == "mixed-full" {
		cfg.PacketQueueSize = 4
	}
	p := retirementPipeline(t, cfg)
	gate := make(chan struct{})
	held := false
	p.encodeBatch = func(b flowbatch.Batch) ([]byte, error) { held = true; <-gate; return flowbatch.Encode(b) }
	if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
		t.Fatal(err)
	}
	defer startAllowanceTest(t, sup)()
	r.packets <- testPacket(start, "first")
	synctest.Wait()
	time.Sleep(2 * time.Second)
	synctest.Wait() // For mixed jobs, stall dispatch inside waitBoundary.
	for range 6 {
		r.packets <- testPacket(start.Add(1500*time.Millisecond), "before")
	}
	synctest.Wait()
	if !held || len(r.packets) != 0 {
		close(gate)
		t.Fatal("did not stall with queued handoffs")
	}
	done := requestRetirement(sup)
	if len(p.streamRetire) != 1 {
		close(gate)
		t.Fatal("retirement blocked on the FIFO")
	}
	r.packets <- testPacket(start.Add(time.Second), "after")
	synctest.Wait()
	close(gate)
	synctest.Wait()
	r.idle <- struct{}{}
	<-done
	synctest.Wait()
	want := uint64(7)
	if mode == "mixed-full" {
		want-- // Last pre-poll read was still blocked sending into the full FIFO.
	}
	if !r.closed || len(u.ends) != len(jobs) {
		t.Fatalf("retirement incomplete: %+v", u.ends)
	}
	checkRetirementCounts(t, u.ends, a, b, want)
}

func checkRetirementCounts(t *testing.T, ends []flowbatch.StreamEnd, a, b CaptureStream, want uint64) {
	t.Helper()
	if b.Budget.packets != want {
		t.Errorf("cancelled job got %d packets, want %d", b.Budget.packets, want)
	}
	if len(ends) == 2 && a.Budget.packets != 8 {
		t.Errorf("expired peer got %d packets, want 8", a.Budget.packets)
	}
	for _, e := range ends {
		if e.CaptureID == streamB && e.StopReason != "CANCELLED" || e.CaptureID == streamA && e.StopReason != "END_TIME" {
			t.Errorf("wrong reason: %+v", e)
		}
	}
}
