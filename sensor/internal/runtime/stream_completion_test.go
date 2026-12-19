package runtime

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

func completionSession(t *testing.T, u FlowUploader) (*Supervisor, *streamReader, CaptureStream, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	r := &streamReader{packets: make(chan packet.Packet, 1), idle: make(chan struct{}, 1)}
	a := CaptureStream{CaptureID: streamA, ConfigVersion: 1}
	p, err := NewPipeline(streamConfig(t, u, r, a))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	sup := NewSupervisor()
	if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()
	synctest.Wait()
	return sup, r, a, func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func replaceStreams(t *testing.T, sup *Supervisor, u *streamProbe, jobs ...CaptureStream) *streamReader {
	t.Helper()
	r := &streamReader{packets: make(chan packet.Packet, 1)}
	p, err := NewPipeline(streamConfig(t, u, r, jobs...))
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return r
}

func TestStreamOnlyPendingLimitsDoNotReacquire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		sup := NewSupervisor()
		a := CaptureStream{CaptureID: streamA, ConfigVersion: 1, Budget: NewCaptureBudget(0, 1)}
		r := replaceStreams(t, sup, u, a)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- sup.Run(ctx) }()
		defer func() { cancel(); <-done }()
		r.packets <- testPacket(time.Now(), "over byte budget")
		synctest.Wait()
		if !r.closed || len(u.ends) != 1 || u.ends[0].StopReason != "MAX_BYTES" {
			t.Fatalf("expected terminal byte limit: %+v", u.ends)
		}
		for range 2 {
			a.Budget = NewCaptureBudget(0, 1)
			next := replaceStreams(t, sup, u, a)
			snap := sup.Snapshot()
			if next.started || next.closed || len(u.opens) != 1 || len(snap.ActiveJobs) != 0 || len(snap.CompletedJobs) != 1 || snap.CompletedJobs[0].StopReason != capture.StopMaxBytes {
				t.Fatalf("pending completion restarted or lost: %+v", snap)
			}
		}
	})
}

func TestStreamTerminalReplacementKeepsLimitUntilRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		sup := NewSupervisor()
		a := CaptureStream{CaptureID: streamA, ConfigVersion: 1, Budget: NewCaptureBudget(1, 0)}
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 1}
		r := replaceStreams(t, sup, u, a)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- sup.Run(ctx) }()
		defer func() { cancel(); <-done }()
		r.packets <- testPacket(time.Now(), "limit")
		synctest.Wait()
		want := CaptureCompletion{JobID: streamA, StopReason: capture.StopMaxPackets}
		if got := sup.Snapshot().CompletedJobs; !r.closed || len(got) != 1 || got[0] != want {
			t.Fatalf("missing terminal completion: %+v", got)
		}
		// The next poll rebuilds budgets before the first heartbeat.
		a.Budget = NewCaptureBudget(1, 0)
		if ok, err := sup.UpdateStreams(1, map[string][]CaptureStream{"eth0": {a, b}}); ok || err != nil {
			t.Fatalf("terminal owner should require replacement: %t, %v", ok, err)
		}
		r = replaceStreams(t, sup, u, a, b)
		checkPendingReplacement(t, sup, want)
		if ok, err := sup.UpdateStreams(1, map[string][]CaptureStream{"eth0": {a, b}}); !ok || err != nil {
			t.Fatalf("replacement should accept in-place update: %t, %v", ok, err)
		}
		r.packets <- testPacket(time.Now(), "peer only")
		synctest.Wait()
		checkReplacement(t, sup, u, want)
		updateJobs(t, sup, 1, b)
		if got := sup.Snapshot().CompletedJobs; len(got) != 0 {
			t.Fatalf("notice survived committed removal: %+v", got)
		}
		updateJobs(t, sup, 1, a, b)
		r.packets <- testPacket(time.Now(), "new admission")
		synctest.Wait()
		if got := sup.Snapshot().CompletedJobs; len(got) != 1 || got[0] != want || len(u.opens) != 3 {
			t.Fatalf("re-admission after removal failed: %+v opens=%+v", got, u.opens)
		}
	})
}

func checkPendingReplacement(t *testing.T, sup *Supervisor, want CaptureCompletion) {
	t.Helper()
	snap := sup.Snapshot()
	if len(snap.CompletedJobs) != 1 || snap.CompletedJobs[0] != want || len(snap.ActiveJobs) != 1 || snap.ActiveJobs[0] != streamB {
		t.Fatalf("replacement lost notice or activated exhausted job: %+v", snap)
	}
}

func checkReplacement(t *testing.T, sup *Supervisor, u *streamProbe, want CaptureCompletion) {
	t.Helper()
	checkPendingReplacement(t, sup, want)
	snap := sup.Snapshot()
	if len(u.opens) != 2 || u.opens[1].CaptureID != streamB || len(u.snapshot()) != 1 || snap.ReceivedPackets != 1 {
		t.Fatalf("expected one upload and only the peer to open: %+v batches=%d", u.opens, len(u.snapshot()))
	}
	if rows := snap.CaptureReadiness.Interfaces; len(rows) != 1 || !rows[0].CaptureReady || len(rows[0].JobIDs) != 1 || rows[0].JobIDs[0] != streamB {
		t.Fatalf("wrong replacement readiness: %+v", rows)
	}
}

func TestStreamCompletionRetiresOnlyOnCommittedRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		sup, r, a, stop := completionSession(t, u)
		defer stop()
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 1, Budget: NewCaptureBudget(1, 0)}
		updateJobs(t, sup, 1, a, b)
		r.packets <- testPacket(time.Now(), "limit")
		synctest.Wait()
		u.reject = true
		c := CaptureStream{CaptureID: streamUUID(), ConfigVersion: 1}
		if ok, err := sup.UpdateStreams(1, map[string][]CaptureStream{"eth0": {a, c}}); !ok || err == nil {
			t.Fatal("expected rejected replacement")
		}
		synctest.Wait()
		if got := sup.Snapshot().CompletedJobs; len(got) != 1 || got[0].JobID != streamB || got[0].StopReason != capture.StopMaxPackets {
			t.Fatalf("rollback lost current completion: %+v", got)
		}
		u.reject = false
		updateJobs(t, sup, 1, a)
		if got := sup.Snapshot().CompletedJobs; len(got) != 0 {
			t.Fatalf("removed completion still pending: %+v", got)
		}
	})
}

type heldEndProbe struct {
	streamProbe
	entered chan struct{}
	release chan struct{}
}

func (u *heldEndProbe) EndFlowStream(ctx context.Context, id string, end flowbatch.StreamEnd) error {
	if end.StopReason == "MAX_PACKETS" {
		close(u.entered)
		select {
		case <-u.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return u.streamProbe.EndFlowStream(ctx, id, end)
}

func TestStreamCompletionRejectsRetiredEpochCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &heldEndProbe{entered: make(chan struct{}), release: make(chan struct{})}
		sup, r, a, stop := completionSession(t, u)
		defer stop()
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 1, Budget: NewCaptureBudget(1, 0)}
		updateJobs(t, sup, 1, a, b)
		r.packets <- testPacket(time.Now(), "old")
		<-u.entered
		updateJobs(t, sup, 1, a)
		b.Budget = NewCaptureBudget(0, 1)
		updateJobs(t, sup, 1, a, b)
		close(u.release)
		synctest.Wait()
		if got := sup.Snapshot().CompletedJobs; len(got) != 0 {
			t.Errorf("retired epoch published after re-add: %+v", got)
		}
		r.packets <- testPacket(time.Now(), "new")
		synctest.Wait()
		if got := sup.Snapshot().CompletedJobs; len(got) != 1 || got[0].JobID != streamB || got[0].StopReason != capture.StopMaxBytes {
			t.Fatalf("wrong current completion: %+v", got)
		}
	})
}

func TestStreamCompletionHeartbeatPagesAcrossInterfaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &captureRuntimeStub{}, &captureRuntimeStub{}
		want := make(map[string]bool)
		for i := range 257 {
			id := fmt.Sprintf("abcdabcd-1234-4000-8000-%012d", i)
			want[id] = true
			member := []*captureRuntimeStub{a, b}[i%2]
			member.snapshot.CompletedJobs = append(member.snapshot.CompletedJobs, CaptureCompletion{JobID: id, StopReason: capture.StopMaxPackets})
		}
		b.snapshot.CompletedJobs = append(b.snapshot.CompletedJobs, a.snapshot.CompletedJobs[0])
		sup := NewSupervisor()
		if err := sup.Apply(1, []CaptureRuntime{a, b}); err != nil {
			t.Fatal(err)
		}
		transport := &transportStub{}
		r, err := New(Config{Registration: registration(), HeartbeatInterval: time.Second, Capture: sup}, transport)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan bool, 1)
		go func() { done <- r.runHeartbeats(ctx) }()
		for range 3 {
			time.Sleep(time.Second)
			synctest.Wait()
			if n := len(r.Health().Capture.CompletedJobs); n > 128 {
				t.Errorf("aggregate page exceeds 128: %d", n)
			}
		}
		cancel()
		<-done
		if len(transport.heartbeats) != 3 {
			t.Fatalf("heartbeat count = %d", len(transport.heartbeats))
		}
		for _, h := range transport.heartbeats {
			if len(h.CompletedCaptureJobs) > 128 {
				t.Fatalf("invalid heartbeat: %d completions", len(h.CompletedCaptureJobs))
			}
			for _, v := range h.CompletedCaptureJobs {
				if !want[v.JobID] || v.StopReason != "MAX_PACKETS" {
					t.Fatalf("duplicate or unexpected completion: %+v", v)
				}
				delete(want, v.JobID)
			}
		}
		if len(want) != 0 {
			t.Fatalf("lost %d pending notices", len(want))
		}
	})
}
