package runtime

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/packet"
)

func TestStreamPollAddsAndRemovesWithoutRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r := &streamReader{packets: make(chan packet.Packet, 8)}
		u := &streamProbe{}
		a := CaptureStream{CaptureID: streamA, ConfigVersion: 4}
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 5}
		p, err := NewPipeline(streamConfig(t, u, r, a))
		if err != nil {
			t.Fatal(err)
		}
		sup := NewSupervisor()
		if err := sup.Apply(4, []CaptureRuntime{p, p.manager}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- sup.Run(ctx) }()
		synctest.Wait()
		first := time.Now()
		r.packets <- testPacket(first, "one")
		synctest.Wait()
		time.Sleep(time.Second)
		updateJobs(t, sup, 5, a, b)
		r.packets <- testPacket(time.Now(), "two")
		synctest.Wait()
		updateJobs(t, sup, 6, a)
		r.packets <- testPacket(time.Now(), "three")
		synctest.Wait()
		if len(u.opens) != 2 || len(u.ends) != 1 || u.ends[0].CaptureID != streamB || u.ends[0].StopReason != "CANCELLED" || r.closed {
			t.Fatalf("unrelated stream interrupted: %+v %+v", u.opens, u.ends)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		batches := u.snapshot()
		if len(batches) != 2 || len(u.ends) != 2 {
			t.Fatalf("missing streams: %v %+v", len(batches), u.ends)
		}
		checkStreamBatch(t, batches[0], u.origin(streamB), 1, 1, first.Add(time.Second))
		checkStreamBatch(t, batches[1], u.origin(streamA), 1, 3, first)
	})
}

func updateJobs(t *testing.T, sup *Supervisor, version int64, jobs ...CaptureStream) {
	t.Helper()
	ok, err := sup.UpdateStreams(version, map[string][]CaptureStream{"eth0": jobs})
	if !ok || err != nil {
		t.Fatalf("did not apply jobs in place: %v", err)
	}
	synctest.Wait()
	snap := sup.Snapshot().CaptureReadiness
	if snap == nil || !snap.Complete || snap.ConfigVersion != version || len(snap.Interfaces) != 1 || len(snap.Interfaces[0].JobIDs) != len(jobs) || !snap.Interfaces[0].CaptureReady {
		t.Fatalf("stale readiness %+v", snap)
	}
}

func TestStreamFailedAdditionDoesNotCommitOrSuppressNextPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{}
		r := &streamReader{}
		a := CaptureStream{CaptureID: streamA, ConfigVersion: 1}
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 2}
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
		u.reject = true
		if _, err := sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {a, b}}); err == nil {
			t.Fatal("failure hidden")
		}
		synctest.Wait()
		if sup.Version() != 1 {
			t.Error("failed update published config version")
		}
		u.reject = false
		updateJobs(t, sup, 2, a, b)
		if len(u.opens) != 3 || u.opens[1].StreamEpoch == u.opens[2].StreamEpoch {
			t.Fatalf("addition not retried: %+v", u.opens)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestPollExpiryHasPriorityOverRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{}
		r := &streamReader{}
		clock := time.Now()
		a := CaptureStream{CaptureID: streamA, EndTime: clock.Add(time.Second), ConfigVersion: 1}
		b := CaptureStream{CaptureID: streamB, ConfigVersion: 1}
		cfg := streamConfig(t, u, r, a, b)
		cfg.Now = func() time.Time { return clock }
		p, err := NewPipeline(cfg)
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
		// A controller poll can observe expiry before the local timer is selected.
		clock = a.EndTime
		updateJobs(t, sup, 2, b)
		if len(u.ends) != 1 || u.ends[0].StopReason != "END_TIME" {
			t.Fatalf("expiry misclassified: %+v", u.ends)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
