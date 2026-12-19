package runtime

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/packet"
)

func startAllowanceTest(t *testing.T, sup *Supervisor) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()
	synctest.Wait()
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestSpentBudgetSurvivesFailedFinalBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		a := CaptureStream{CaptureID: streamA, ConfigVersion: 1, Budget: NewCaptureBudget(1, 0)}
		r := &streamReader{packets: make(chan packet.Packet, 1)}
		cfg := streamConfig(t, u, r, a)
		cfg.BatchMaxBytes = 512
		p, err := NewPipeline(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
			t.Fatal(err)
		}
		stop := startAllowanceTest(t, sup)
		defer stop()
		r.packets <- testPacket(time.Now(), "spent")
		synctest.Wait()
		if !r.closed || len(u.ends) != 1 || u.ends[0].StopReason != "ERROR" || a.Budget.StopReason() != capture.StopMaxPackets {
			t.Fatalf("expected an exhausted assignment and failed flush: %+v", u.ends)
		}
		if len(sup.Snapshot().CompletedJobs) != 0 {
			t.Fatal("failed flush must not advertise a successful limit completion")
		}
		for range 2 {
			a.Budget = NewCaptureBudget(1, 0)
			next := replaceStreams(t, sup, u, a, CaptureStream{CaptureID: streamB})
			next.packets <- testPacket(time.Now(), "peer")
			synctest.Wait()
			snap := sup.Snapshot()
			if len(snap.ActiveJobs) != 1 || snap.ActiveJobs[0] != streamB || len(snap.CompletedJobs) != 0 {
				t.Fatalf("failed assignment readmitted or misreported: %+v", snap)
			}
		}
		if len(u.opens) != 3 || u.opens[1].CaptureID != streamB || u.opens[2].CaptureID != streamB {
			t.Fatalf("spent stream reopened: %+v", u.opens)
		}
	})
}

func TestPartialAllowanceSurvivesOwnerReplacement(t *testing.T) {
	for _, reason := range []capture.StopReason{capture.StopMaxBytes, capture.StopMaxPackets} {
		t.Run(string(reason), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkPartialAllowance(t, reason) })
		})
	}
}

func checkPartialAllowance(t *testing.T, reason capture.StopReason) {
	newBudget := func() *CaptureBudget {
		if reason == capture.StopMaxBytes {
			return NewCaptureBudget(0, 200)
		}
		return NewCaptureBudget(2, 0)
	}
	sup, u := NewSupervisor(), &streamProbe{}
	a := CaptureStream{CaptureID: streamA, ConfigVersion: 1}
	b := CaptureStream{CaptureID: streamB, ConfigVersion: 1, Budget: newBudget()}
	r := replaceStreams(t, sup, u, a)
	stop := startAllowanceTest(t, sup)
	defer stop()
	// The new job wasn't in the initial config. A matching poll must not
	// replace its live budget with the freshly decoded one either.
	updateJobs(t, sup, 1, a, b)
	r.packets <- testPacket(time.Now(), "before")
	synctest.Wait()
	b.Budget = newBudget()
	updateJobs(t, sup, 1, b)
	b.Budget = newBudget()
	next := replaceStreams(t, sup, u, b)
	next.packets <- testPacket(time.Now(), "after")
	synctest.Wait()
	snap := sup.Snapshot()
	if !next.closed || len(snap.CompletedJobs) != 1 || snap.CompletedJobs[0].StopReason != reason {
		t.Fatalf("second packet should exhaust the original quota: %+v", snap)
	}
}
