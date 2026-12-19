package flow

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"c2hunter/sensor/internal/packet"
)

const emptyObservation = `{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":0,"bursts":[],"parser":"NONE","meta":[]}`
const limitedObservation = `{"v":1,"kind":"AGGREGATE","state":"LIMIT","payload_packets":null,"bursts":[],"parser":"UNSUPPORTED","meta":[]}`
const unsupportedObservation = `{"v":1,"kind":"AGGREGATE","state":"UNSUPPORTED","payload_packets":null,"bursts":[],"parser":"UNSUPPORTED","meta":[]}`

func observedAggregator(b *ObservationBudget) *Aggregator {
	a := NewAggregator("sensor", "capture", 366*24*time.Hour)
	a.EnableObservations(b)
	return a
}

func observedPacket(body string) packet.Packet {
	p := flowPacket(time.Unix(100, 456789).UTC(), "192.0.2.1", "198.51.100.1", 40000, 5678, body)
	p.CapturedLength, p.EvidenceComplete, p.ObservationComplete = p.WireLength, true, true
	p.TCPFlags = packet.TCPFlags{ACK: true}
	return p
}

func observeOne(b *ObservationBudget, p packet.Packet) string {
	a := observedAggregator(b)
	a.Add(p)
	return a.Flush()[0].C2Observation
}

func TestObservationBurstTimingAndUnknown(t *testing.T) {
	b := NewObservationBudget(4096, 1<<20)
	p := observedPacket("")
	if observeOne(nil, p) != "" || observeOne(b, p) != emptyObservation {
		t.Fatal("ACK-only and legacy absence confused")
	}
	a := observedAggregator(b)
	a.Add(p)
	base := p.Timestamp
	p.Payload = []byte("ab")
	for _, ns := range []time.Duration{999, 999, 50000999, 100001000, 100001001, 100001000, 200000000} {
		p.Timestamp = base.Add(ns)
		a.Add(p)
	}
	got := a.Flush()[0]
	const want = `{"v":1,"kind":"AGGREGATE","state":"SAMPLED","payload_packets":7,"bursts":[[0,50000,3,6],[100001,100001,2,4]],"parser":"UNSUPPORTED","meta":[]}`
	if got.C2Observation != want || got.PayloadPacketCount != 7 || got.PacketCount != 8 || got.tracker != nil {
		t.Fatal("incorrect retransmission, inversion or floor grouping")
	}
	a.Add(observedPacket(""))
	p.Timestamp = base.Add(-1)
	a.Add(p)
	p.Timestamp = base.Add(time.Second)
	a.Add(p)
	if v := a.Flush()[0].C2Observation; !strings.Contains(v, `"state":"SAMPLED","payload_packets":2,"bursts":[]`) {
		t.Fatal("pre-origin inversion lost")
	}
	a.Add(p)
	p.EvidenceComplete, p.ObservationComplete = false, false
	a.Add(p)
	if a.Flush()[0].C2Observation != unsupportedObservation {
		t.Fatal("partial row marked known")
	}
	p.Protocol, p.EvidenceComplete, p.ObservationComplete = packet.ICMP, true, true
	if observeOne(b, p) != unsupportedObservation {
		t.Fatal("non-transport count invented")
	}
}

func TestObservationPrefixBounds(t *testing.T) {
	for _, tc := range []struct {
		count int
		step  time.Duration
		state string
		kept  int
	}{
		{128, 51 * time.Millisecond, "COMPLETE", 128}, {129, 51 * time.Millisecond, "SAMPLED", 128}, {128, 48 * time.Hour, "SAMPLED", -1},
	} {
		a := observedAggregator(NewObservationBudget(4096, 1<<20))
		p := observedPacket("a")
		for range tc.count {
			a.Add(p)
			p.Timestamp = p.Timestamp.Add(tc.step)
		}
		r := a.Flush()[0]
		var v observationWire
		if err := json.Unmarshal([]byte(r.C2Observation), &v); err != nil {
			t.Fatal("missing bounded prefix", err)
		}
		if v.State != tc.state || int(*v.Packets) != tc.count || len(v.Bursts) == 0 || len(r.C2Observation) > 4000 {
			t.Fatal("incorrect prefix state or size")
		}
		if tc.kept > 0 && len(v.Bursts) != tc.kept {
			t.Fatal("wrong retained count")
		}
		if tc.kept < 0 {
			checkEncodedPrefix(t, v, tc.step)
		}
	}
}

func checkEncodedPrefix(t *testing.T, v observationWire, step time.Duration) {
	t.Helper()
	for i, burst := range v.Bursts {
		us := uint64((time.Duration(i) * step).Microseconds())
		if burst != [4]uint64{us, us, 1, 1} {
			t.Fatal("non-prefix samples")
		}
	}
	us := uint64((time.Duration(len(v.Bursts)) * step).Microseconds())
	v.Bursts = append(v.Bursts, [4]uint64{us, us, 1, 1})
	if tooBig, _ := json.Marshal(v); len(tooBig) <= 4000 {
		t.Fatal("nonmaximal encoded prefix")
	}
}

func TestObservationGrantExactPersistentBudget(t *testing.T) {
	p := observedPacket("")
	cost := 3*(len(emptyObservation)+64) + len(limitedObservation) + 64
	for _, tc := range []struct{ rows, bytes, complete int }{{3, 1 << 20, 2}, {4096, 512, 2}, {4096, cost, 3}, {4096, cost - 1, 2}, {4096, 1 << 20, 4095}} {
		b := NewObservationBudget(tc.rows, tc.bytes)
		for range tc.complete {
			if observeOne(b, p) != emptyObservation {
				t.Fatal("early exhaustion")
			}
		}
		if observeOne(b, p) != limitedObservation || observeOne(b, p) != "" || observeOne(b, p) != "" {
			t.Fatal("missing one terminal LIMIT or grant refreshed")
		}
	}
	for _, tc := range [][2]int{{0, 0}, {4097, 512}, {2, 1048577}, {1, 512}, {2, 511}} {
		if observeOne(NewObservationBudget(tc[0], tc[1]), p) != "" {
			t.Fatal("invalid grant")
		}
	}
}

func TestObservationTrackerLimitsAndRelease(t *testing.T) {
	b := NewObservationBudget(4096, 1<<20)
	a := observedAggregator(b)
	p := observedPacket("x")
	for range 8 {
		a.Add(p)
		p.SourcePort++
	}
	if observeOne(b, p) != limitedObservation {
		t.Fatal("ninth peer tracker admitted across interfaces")
	}
	p.SourceIP, p.DestinationIP = p.DestinationIP, p.SourceIP
	if !strings.Contains(observeOne(b, p), `"COMPLETE"`) {
		t.Fatal("reverse charged to forward peer")
	}
	p.SourceIP, p.DestinationIP = p.DestinationIP, p.SourceIP
	if len(a.Expire(p.Timestamp.Add(366*24*time.Hour))) != 8 || !strings.Contains(observeOne(b, p), `"COMPLETE"`) {
		t.Fatal("expiry leaked tracker credit")
	}
	for i := range 2048 {
		p.SourceIP = netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
		a.Add(p)
	}
	p.SourceIP = netip.MustParseAddr("203.0.113.10")
	if observeOne(b, p) != limitedObservation {
		t.Fatal("2049th tracker admitted")
	}
	for _, r := range a.Flush() {
		if r.tracker != nil || !strings.Contains(r.C2Observation, `"COMPLETE"`) {
			t.Fatal("tracker leaked or premature cutoff")
		}
	}
	if b.active != 0 || b.peers != nil {
		t.Error("retired grant retained the peer index after the last tracker")
	}
	if !strings.Contains(observeOne(b, p), `"COMPLETE"`) {
		t.Fatal("flush leaked tracker credit")
	}
	// Charge 1 KiB extra per live tracker for allocation rounding and peer indexing.
	bound := 2048*(reflect.TypeFor[observationTracker]().Size()+1024) + reflect.TypeFor[ObservationBudget]().Size()
	t.Logf("conservative active detail bound = %d bytes", bound)
	if bound > 16<<20 {
		t.Fatal("active observation allocation too large")
	}
}

func TestObservationSafeCumulativePacketCount(t *testing.T) {
	b := NewObservationBudget(4096, 1<<20)
	b.packets = (1 << 53) - 2
	p := observedPacket("x")
	if !strings.Contains(observeOne(b, p), `"COMPLETE"`) || observeOne(b, p) != limitedObservation || observeOne(b, p) != "" {
		t.Fatal("cumulative packet count crossed safe integer boundary")
	}
}

func TestObservationTrackerAllocation(t *testing.T) {
	// Isolate the new trackers and peer index from legacy record allocations.
	var held [2048]*observationTracker
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b := NewObservationBudget(4096, 1<<20)
	for i := range held {
		key := Key{SourceIP: netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})}
		held[i] = b.acquire(key)
		if held[i] == nil {
			t.Fatal("premature admission cutoff")
		}
	}
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(held)
	runtime.KeepAlive(b)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("allocated for 2048 trackers and peer index: %d bytes", allocated)
	if allocated > 16<<20 {
		t.Fatal("tracker allocation exceeded active budget")
	}
}

func TestObservationConcurrentInterfaces(t *testing.T) {
	b := NewObservationBudget(64, 1<<20)
	results := make(chan string, 96)
	var wg sync.WaitGroup
	for i := range cap(results) {
		wg.Go(func() {
			p := observedPacket("x")
			p.SourceIP = netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
			results <- observeOne(b, p)
		})
	}
	wg.Wait()
	close(results)
	counts := map[string]int{}
	for v := range results {
		counts[v]++
	}
	if counts[limitedObservation] != 1 || counts[""] != 32 || len(counts) != 3 {
		t.Fatal("concurrent grants over- or underspent")
	}
}
