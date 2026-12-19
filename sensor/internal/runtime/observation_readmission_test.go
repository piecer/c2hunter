package runtime

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

// Check actual committed bodies, distinguishing an omitted field from null or
// an empty string. Each admission in these tests produces one ordinary row.
func checkObservationEpochs(t *testing.T, u *streamProbe, id string, want ...string) {
	t.Helper()
	epochs := make(map[string]bool)
	var states []string
	for _, b := range u.snapshot() {
		body, sensor, _, err := b.DeliveryRequest()
		var doc struct {
			Delivery flowbatch.Delivery `json:"delivery"`
			Records  []struct {
				Observation json.RawMessage `json:"c2_observation"`
			} `json:"records"`
		}
		if err != nil || sensor != "sensor-a" || json.Unmarshal(body, &doc) != nil || doc.Delivery.BootID != flowbatch.ProcessBootID() {
			t.Fatal("invalid custody or changed boot")
		}
		if doc.Delivery.CaptureID != id {
			continue
		}
		if len(doc.Records) != 1 || epochs[doc.Delivery.StreamEpoch] {
			t.Fatal("missing ordinary row or reused epoch")
		}
		epochs[doc.Delivery.StreamEpoch] = true
		var value struct{ State string }
		if raw := doc.Records[0].Observation; raw != nil {
			var text string
			if json.Unmarshal(raw, &text) != nil || json.Unmarshal([]byte(text), &value) != nil || value.State == "" {
				t.Fatal("invalid observation")
			}
		}
		states = append(states, value.State)
	}
	if !slices.Equal(states, want) {
		t.Fatalf("observation states %q, want %q", states, want)
	}
}

func TestObservationReadmissionAfterIdleOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		defer startAllowanceTest(t, sup)()
		for range 3 {
			job := observationStream()
			job.Budget = NewCaptureBudget(1, 0)
			r := replaceStreams(t, sup, u, job)
			r.packets <- observationPacket()
			synctest.Wait()
			if !r.closed || len(sup.Snapshot().CompletedJobs) != 1 {
				t.Fatal("new packet allowance did not retire exactly once")
			}
			idle := &waitingCaptureRuntime{stopped: make(chan struct{})}
			if err := sup.Apply(1, []CaptureRuntime{idle}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if len(sup.Snapshot().CompletedJobs) != 0 {
				t.Fatal("removed completion survived idle transition")
			}
		}
		if len(u.opens) != 3 || len(u.ends) != 3 {
			t.Fatal("missing acquisition or retirement")
		}
		checkObservationEpochs(t, u, streamA, "COMPLETE", "LIMIT", "")
	})
}

func TestObservationReadmissionByPoll(t *testing.T) {
	for _, limit := range []string{"rows", "bytes"} {
		t.Run(limit, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkObservationPoll(t, limit) })
		})
	}
}

func checkObservationPoll(t *testing.T, limit string) {
	sup, u := NewSupervisor(), &streamProbe{}
	sibling := CaptureStream{CaptureID: streamB, ConfigVersion: 1}
	r := replaceStreams(t, sup, u, sibling)
	stop := startAllowanceTest(t, sup)
	for range 3 {
		job := observationStream()
		if limit == "bytes" {
			job.Observations = flow.NewObservationBudget(4096, 512)
		}
		updateJobs(t, sup, 1, sibling, job)
		r.packets <- observationPacket()
		synctest.Wait()
		updateJobs(t, sup, 1, sibling)
	}
	stop()
	if len(u.opens) != 4 || len(u.ends) != 4 || !r.closed {
		t.Fatal("sibling restarted or stream not retired")
	}
	checkObservationEpochs(t, u, streamB, "")
	checkObservationEpochs(t, u, streamA, "COMPLETE", "LIMIT", "")
}

func TestObservationReadmissionAcrossInterfaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		sibling := CaptureStream{CaptureID: streamB, ConfigVersion: 1, StartTime: time.Now().Add(time.Hour)}
		r0 := &streamReader{packets: make(chan packet.Packet, 1)}
		r1 := &streamReader{packets: make(chan packet.Packet, 1)}
		p := retirementPipeline(t, streamConfig(t, u, r0, sibling, observationStream()))
		cfg := streamConfig(t, u, r1, sibling, observationStream())
		cfg.Interface, cfg.BatchManager = "eth1", p.manager
		q := retirementPipeline(t, cfg)
		if err := sup.Apply(1, []CaptureRuntime{p, q, p.manager}); err != nil {
			t.Fatal(err)
		}
		stop := startAllowanceTest(t, sup)
		poll := func(jobs map[string][]CaptureStream) {
			t.Helper()
			if ok, err := sup.UpdateStreams(2, jobs); !ok || err != nil {
				t.Fatalf("expected in-place update: %v", err)
			}
			synctest.Wait()
		}
		remove := map[string][]CaptureStream{"eth0": {sibling}, "eth1": {sibling}}
		r1.packets <- observationPacket()
		synctest.Wait()
		poll(remove)
		a, b := observationStream(), observationStream()
		jobs := map[string][]CaptureStream{"eth0": {sibling, a}, "eth1": {sibling, b}}
		poll(jobs)
		if jobs["eth0"][1].Observations != a.Observations || jobs["eth1"][1].Observations != b.Observations {
			t.Fatal("poll modified caller-owned offers")
		}
		r0.packets <- observationPacket()
		synctest.Wait()
		poll(remove)
		r := replaceStreams(t, sup, u, observationStream())
		if !r0.closed || !r1.closed {
			t.Fatal("old interfaces not joined")
		}
		r.packets <- observationPacket()
		synctest.Wait()
		stop()
		checkObservationEpochs(t, u, streamA, "COMPLETE", "LIMIT", "")
	})
}

func TestObservationReadmissionOnlyReusesMatchingDebit(t *testing.T) {
	sup := NewSupervisor()
	// Inspect replacement bindings without opening any capture files.
	if err := sup.Apply(1, []CaptureRuntime{&captureRuntimeStub{}}); err != nil {
		t.Fatal(err)
	}
	apply := func(sensor string) CaptureStream {
		t.Helper()
		job := observationStream()
		job.Budget = NewCaptureBudget(1, 0)
		job.PCAP = &PCAPWriter{cfg: PCAPWriterConfig{Budget: NewPCAPBudget(1, 0)}}
		cfg := streamConfig(t, &streamProbe{}, &streamReader{}, job)
		cfg.SensorID = sensor
		p := retirementPipeline(t, cfg)
		if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
			t.Fatal(err)
		}
		return p.cfg.Streams[0]
	}
	first := apply("sensor-a")
	first.Budget.Reserve(1)
	first.PCAP.cfg.Budget.Reserve(1)
	retained := apply("sensor-a")
	if retained.Budget.StopReason() == "" || !retained.PCAP.cfg.Budget.Exhausted() {
		t.Fatal("replacement reset continuous packet or PCAP limit")
	}
	other := apply("sensor-b")
	if other.Observations == nil || other.Observations == first.Observations {
		t.Fatal("different sensors shared observation credit")
	}
	back := apply("sensor-a")
	if back.Budget.StopReason() != "" || back.PCAP.cfg.Budget.Exhausted() || back.PCAP == first.PCAP {
		t.Fatal("retired packet or PCAP state survived removal")
	}
	if back.Observations == nil || back.Observations != first.Observations {
		t.Fatal("returning sensor lost its own grant")
	}
}

func TestObservationReadmissionOfferMismatch(t *testing.T) {
	for _, change := range []string{"absent", "changed"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sup, u := NewSupervisor(), &streamProbe{}
				sibling := CaptureStream{CaptureID: streamB, ConfigVersion: 1}
				r := replaceStreams(t, sup, u, sibling, observationStream())
				stop := startAllowanceTest(t, sup)
				r.packets <- observationPacket()
				synctest.Wait()
				job := CaptureStream{CaptureID: streamA, ConfigVersion: 1}
				if change == "changed" {
					job.Observations = flow.NewObservationBudget(3, 512)
				}
				if ok, err := sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {sibling, job}}); ok || err != nil || sup.Version() != 1 {
					t.Error("changed live policy did not require owner replacement")
				}
				updateJobs(t, sup, 3, sibling)
				updateJobs(t, sup, 4, sibling, job)
				r.packets <- observationPacket()
				synctest.Wait()
				updateJobs(t, sup, 5, sibling)
				r = replaceStreams(t, sup, u, observationStream())
				r.packets <- observationPacket()
				synctest.Wait()
				stop()
				checkObservationEpochs(t, u, streamA, "COMPLETE", "", "")
			})
		})
	}
}

func TestObservationReadmissionAtHistoryBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		// Leave two slots. Apply one assignment at a time without starting
		// thousands of readers, then exercise both sides of the real cutoff.
		cfg := streamConfig(t, u, &streamReader{}, observationStream())
		for i := range 4096 - 2 {
			cfg.Streams[0] = observationStream()
			cfg.Streams[0].CaptureID = fmt.Sprintf("abcdabcd-1234-4000-8000-%012d", i)
			p := retirementPipeline(t, cfg)
			if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
				t.Fatal(err)
			}
		}
		sibling, overflow := observationStream(), observationStream()
		sibling.CaptureID, overflow.CaptureID = streamB, streamUUID()
		r := replaceStreams(t, sup, u, sibling)
		stop := startAllowanceTest(t, sup)
		u.reject = true
		if ok, err := sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {sibling, overflow}}); !ok || err == nil {
			t.Fatal("expected rejected addition at last slot")
		}
		synctest.Wait()
		u.reject = false
		updateJobs(t, sup, 3, sibling, observationStream())
		r.packets <- observationPacket()
		synctest.Wait()
		updateJobs(t, sup, 4, sibling, overflow)
		r.packets <- observationPacket()
		synctest.Wait()
		r = replaceStreams(t, sup, u, observationStream())
		r.packets <- observationPacket()
		synctest.Wait()
		stop()
		checkObservationEpochs(t, u, overflow.CaptureID, "")
		checkObservationEpochs(t, u, streamA, "COMPLETE", "LIMIT")
		checkObservationEpochs(t, u, streamB, "COMPLETE")
	})
}
