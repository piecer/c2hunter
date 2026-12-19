package runtime

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/packet"
)

func observationPacket() packet.Packet {
	p := testPacket(time.Now().UTC(), "GET / HTTP/1.1\r\n")
	p.CapturedLength, p.ObservationComplete = p.WireLength, true
	return p
}

func observationStream() CaptureStream {
	return CaptureStream{CaptureID: streamA, ConfigVersion: 1, Observations: flow.NewObservationBudget(2, 512)}
}

func TestObservationOwnerReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		r := replaceStreams(t, sup, u, observationStream())
		stop := startAllowanceTest(t, sup)
		for range 2 {
			r.packets <- observationPacket()
			synctest.Wait()
			updateJobs(t, sup, 1, observationStream())
			r = replaceStreams(t, sup, u, observationStream())
		}
		r.packets <- observationPacket()
		synctest.Wait()
		stop()
		batches := u.snapshot()
		if len(batches) != 3 {
			t.Fatalf("lost ordinary records during replacement: %d", len(batches))
		}
		if !strings.Contains(batches[0].Flows[0].C2Observation, `"HTTP_REQUEST"`) || !strings.Contains(batches[1].Flows[0].C2Observation, `"LIMIT"`) || batches[2].Flows[0].C2Observation != "" {
			t.Fatal("poll or owner replacement refreshed observation grant")
		}
	})
}

func TestObservationNoRetroactiveGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		r := replaceStreams(t, sup, u, CaptureStream{CaptureID: streamA, ConfigVersion: 1})
		stop := startAllowanceTest(t, sup)
		r.packets <- observationPacket()
		synctest.Wait()
		r = replaceStreams(t, sup, u, observationStream())
		r.packets <- observationPacket()
		synctest.Wait()
		stop()
		batches := u.snapshot()
		if len(batches) != 2 || batches[0].Flows[0].C2Observation != "" || batches[1].Flows[0].C2Observation != "" {
			t.Fatal("retroactive observation grant")
		}
	})
}

func TestObservationChangedOrAbsentGrantDoesNotRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sup, u := NewSupervisor(), &streamProbe{}
		r := replaceStreams(t, sup, u, observationStream())
		stop := startAllowanceTest(t, sup)
		for _, budget := range []*flow.ObservationBudget{flow.NewObservationBudget(4096, 1<<20), nil, flow.NewObservationBudget(2, 512)} {
			r.packets <- observationPacket()
			synctest.Wait()
			r = replaceStreams(t, sup, u, CaptureStream{CaptureID: streamA, ConfigVersion: 1, Observations: budget})
		}
		r.packets <- observationPacket()
		synctest.Wait()
		stop()
		batches := u.snapshot()
		if len(batches) != 4 || batches[0].Flows[0].C2Observation == "" {
			t.Fatal("missing captured rows")
		}
		for _, b := range batches[1:] {
			if b.Flows[0].C2Observation != "" {
				t.Fatal("grant mutation reopened observation authority")
			}
		}
	})
}

func TestObservationBatchItemBoundary(t *testing.T) {
	for _, mode := range []string{"exact", "one-short", "legacy-exact", "too-small"} {
		t.Run(mode, func(t *testing.T) { synctest.Test(t, func(t *testing.T) { checkBatchBoundary(t, mode) }) })
	}
}

func checkBatchBoundary(t *testing.T, mode string) {
	p := observationPacket()
	a := flow.NewAggregator("sensor-a", streamA, time.Minute)
	a.EnableObservations(flow.NewObservationBudget(2, 512))
	a.Add(p)
	r := a.Flush()[0]
	with := recordSize(r)
	r.C2Observation = ""
	without := recordSize(r)
	if with <= without || with-without > 4096 {
		t.Fatal("wrong wire delta")
	}
	cfgMax := map[string]int{"exact": with, "one-short": with - 1, "legacy-exact": without, "too-small": without - 1}
	u := &streamProbe{}
	reader := &streamReader{packets: make(chan packet.Packet, 1)}
	cfg := streamConfig(t, u, reader, observationStream())
	cfg.BatchMaxBytes = cfgMax[mode]
	ctx, cancel := context.WithCancel(t.Context())
	_, done := runStream(t, ctx, cfg)
	reader.packets <- p
	synctest.Wait()
	cancel()
	err := <-done
	batches := u.snapshot()
	if mode == "too-small" {
		if len(batches) != 0 || len(u.ends) != 1 || u.ends[0].StopReason != "ERROR" {
			t.Fatal("legacy item limit bypassed")
		}
		return
	}
	if err != nil || len(batches) != 1 || len(batches[0].Flows) != 1 {
		t.Fatalf("optional sidecar broke delivery: %v", err)
	}
	if (batches[0].Flows[0].C2Observation != "") != (mode == "exact") {
		t.Fatal("incorrect item-size fallback")
	}
	if mode != "exact" {
		agg := flow.NewAggregator("sensor-a", streamA, time.Minute)
		agg.EnableObservations(cfg.Streams[0].Observations)
		agg.Add(p)
		if !strings.Contains(agg.Flush()[0].C2Observation, `"COMPLETE"`) {
			t.Error("omitted observation spent credit")
		}
	}
}
