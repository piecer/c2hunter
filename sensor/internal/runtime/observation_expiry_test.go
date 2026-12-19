package runtime

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

// Step only the sensor wall clock, not the reader fence's elapsed-time clock.
// The first drop sample of a removal-only poll is the unexpired sibling's.
type expiryReader struct {
	streamReader
	offset atomic.Int64
	rewind atomic.Bool
	drops  atomic.Uint64
}

func (r *expiryReader) SampleDrops() (uint64, bool) {
	if r.rewind.Swap(false) {
		r.offset.Store(0)
	}
	return r.drops.Load(), true
}

func TestObservationReadmissionAfterMixedRemoval(t *testing.T) {
	for _, mode := range []string{"during", "after", "during-with-failed-stage"} {
		for _, observe := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/observe=%v", mode, observe), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) { checkExpiryReadmission(t, mode, observe) })
			})
		}
	}
}

func checkExpiryReadmission(t *testing.T, mode string, observe bool) {
	sup, u := NewSupervisor(), &streamProbe{}
	r := &expiryReader{streamReader: streamReader{packets: make(chan packet.Packet, 8), idle: make(chan struct{}, 2)}}
	base := time.Now().UTC()
	a := CaptureStream{CaptureID: streamA, ConfigVersion: 1, StartTime: base.Add(-time.Minute), EndTime: base.Add(3 * time.Second)}
	b := CaptureStream{CaptureID: streamB, ConfigVersion: 1, StartTime: a.StartTime, EndTime: a.EndTime.Add(time.Minute)}
	c := b
	c.CaptureID = streamUUID()
	if observe {
		a.Observations = flow.NewObservationBudget(4096, 1<<20)
	}
	cfg := streamConfig(t, u, r, a, b, c)
	cfg.Now = func() time.Time { return base.Add(time.Duration(r.offset.Load())) }
	p := retirementPipeline(t, cfg)
	if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(startAllowanceTest(t, sup))
	defer stop()
	for i := range 8 {
		pkt := observationPacket()
		pkt.SourcePort += uint16(i)
		r.packets <- pkt
	}
	synctest.Wait()
	if p.Snapshot().ReceivedPackets != 8 || len(u.opens) != 3 {
		t.Fatal("initial flows not admitted")
	}
	checkExpiryDebit(t, sup, a, 8, 0)
	removeAtExpiry(t, sup, u, r, b, c, mode)
	checkExpiryDebit(t, sup, a, 0, 8)

	r.offset.Store(int64(time.Second)) // A is eligible again on the next revision.
	next := a
	next.ConfigVersion, b.ConfigVersion = 2, 2
	if observe {
		next.Observations = flow.NewObservationBudget(4096, 1<<20)
	}
	if mode == "during-with-failed-stage" {
		refuseExpiryReadmission(t, sup, u, b, next)
		checkExpiryDebit(t, sup, a, 0, 8)
	}
	updateJobs(t, sup, 2, b, next)
	pkt := observationPacket()
	pkt.Timestamp = cfg.Now()
	r.packets <- pkt
	synctest.Wait()
	checkExpiryDebit(t, sup, a, 1, 8)
	if err := sup.Apply(3, []CaptureRuntime{&waitingCaptureRuntime{stopped: make(chan struct{})}}); err != nil {
		t.Fatal(err)
	}
	stop()
	if !r.closed || len(sup.Snapshot().ActiveJobs) != 0 {
		t.Fatal("reader not retired")
	}
	checkExpiryDebit(t, sup, a, 0, 9)
	checkExpiryDeliveries(t, u, c.CaptureID, mode, observe)
}

func refuseExpiryReadmission(t *testing.T, sup *Supervisor, u *streamProbe, b, next CaptureStream) {
	t.Helper()
	u.reject = true
	ok, err := sup.UpdateStreams(2, map[string][]CaptureStream{"eth0": {b, next}})
	synctest.Wait()
	u.reject = false
	if !ok || err == nil || err.Error() != "refused" || sup.Version() != 1 || len(u.opens) != 4 {
		t.Fatalf("staged replacement did not roll back: %v", err)
	}
	if ids := sup.Snapshot().ActiveJobs; len(ids) != 1 || ids[0] != streamB || len(u.ends) != 3 {
		t.Errorf("failed stage changed membership or lost an epoch: jobs=%v ends=%d", ids, len(u.ends))
	}
}

func removeAtExpiry(t *testing.T, sup *Supervisor, u *streamProbe, r *expiryReader, b, c CaptureStream, mode string) {
	t.Helper()
	r.offset.Store(int64(3 * time.Second))
	r.rewind.Store(mode != "after")
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		ok, err := sup.UpdateStreams(1, map[string][]CaptureStream{"eth0": {b}})
		if !ok {
			t.Error("removal required replacement")
		}
		done <- err
	}()
	synctest.Wait()
	completeExpiryReads(t, r, u, c, done, mode)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	want := readerFenceTimeout
	if mode == "after" {
		want = 0 // The second poll began at expiry and proved progress.
	}
	if elapsed := time.Since(start); elapsed != want || len(u.ends) != 2 {
		t.Errorf("expiry fence took %s, want %s; ends=%d, want 2", elapsed, want, len(u.ends))
	}
	if ids := sup.Snapshot().ActiveJobs; len(ids) != 1 || ids[0] != streamB {
		t.Fatalf("wrong committed membership: %v", ids)
	}
}

func completeExpiryReads(t *testing.T, r *expiryReader, u *streamProbe, c CaptureStream, done <-chan error, mode string) {
	t.Helper()
	if r.rewind.Load() || len(u.ends) != 1 || u.ends[0].CaptureID != c.CaptureID || u.ends[0].StopReason != "CANCELLED" {
		t.Error("unexpired sibling must retire before fencing the expired window")
	}
	r.drops.Store(5) // After the edge: only the surviving B should report these.
	if mode == "during-with-failed-stage" {
		// Complete the read that was outstanding at removal, in A's first flow.
		r.packets <- observationPacket()
		synctest.Wait()
	}
	r.idle <- struct{}{}
	synctest.Wait()
	if len(done) != 0 || len(u.ends) != 1 {
		t.Error("a read begun before expiry cannot prove progress")
	}
	r.idle <- struct{}{}
}

// Observe the private grant only after synctest.Wait or join. A successful
// same-peer retry alone would not detect a partial leak or a refreshed grant.
func checkExpiryDebit(t *testing.T, sup *Supervisor, a CaptureStream, active, spent int64) {
	t.Helper()
	b, ok := sup.grants[assignment{"sensor-a", streamA}]
	if !ok || b != a.Observations {
		t.Fatal("lost original boot grant")
	}
	if b == nil {
		return
	}
	v := reflect.ValueOf(b).Elem()
	peers := v.FieldByName("peers")
	n, left := v.FieldByName("active").Int(), v.FieldByName("rows").Int()
	t.Logf("active=%d peers=%d nil=%v grantRows=%d", n, peers.Len(), peers.IsNil(), left)
	if n != active || left != 4096-spent || peers.IsNil() != (active == 0) || peers.Len() != min(1, int(active)) {
		t.Errorf("active=%d peers=%d nil=%v rows=%d; want active=%d spent=%d", n, peers.Len(), peers.IsNil(), left, active, spent)
	}
}

type expiryEpoch struct {
	rows    int
	packets uint64
	drops   uint64
	reason  string
}

func checkExpiryDeliveries(t *testing.T, u *streamProbe, sibling, mode string, observe bool) {
	t.Helper()
	old := u.origin(streamA)
	last := u.opens[len(u.opens)-1].Stream
	first := expiryEpoch{8, 8, 0, "CANCELLED"}
	if mode == "after" {
		first.reason = "END_TIME"
	}
	if mode == "during-with-failed-stage" {
		first.packets++
	}
	want := map[flowbatch.Stream]expiryEpoch{
		old:               first,
		last:              {1, 1, 0, "CANCELLED"},
		u.origin(streamB): {8, first.packets + 1, 5, "CANCELLED"},
		u.origin(sibling): {8, 8, 0, "CANCELLED"},
	}
	if mode == "during-with-failed-stage" {
		want[u.opens[3].Stream] = expiryEpoch{reason: "ERROR"}
	}
	if last.CaptureID != streamA || last == old || len(u.opens) != len(want) || len(u.ends) != len(want) {
		t.Errorf("opens=%d ends=%d, want %d distinct epochs", len(u.opens), len(u.ends), len(want))
	}
	checkExpiryEnds(t, u.ends, want)
	batches := u.snapshot()
	for _, batch := range batches {
		checkExpiryRows(t, batch, want, observe)
	}
	t.Logf("opens=%d ends=%d batches=%d", len(u.opens), len(u.ends), len(batches))
	if len(want) != 0 || len(batches) != 4 {
		t.Errorf("missing epochs=%d batches=%d, want four complete deliveries", len(want), len(batches))
	}
}

func checkExpiryEnds(t *testing.T, ends []flowbatch.StreamEnd, want map[flowbatch.Stream]expiryEpoch) {
	t.Helper()
	seen := make(map[flowbatch.Stream]bool)
	for _, end := range ends {
		e, ok := want[end.Stream]
		if !ok || seen[end.Stream] || end.Validate() != nil || end.StopReason != e.reason {
			t.Errorf("unexpected or duplicate end: %+v", end)
		}
		seen[end.Stream] = true
		if end.KernelDrops == nil || *end.KernelDrops != e.drops {
			t.Errorf("wrong drop interval: want %d", e.drops)
		}
		for _, loss := range []*uint64{end.QueueLosses, end.PCAPDrops, end.SpoolLosses} {
			if loss == nil || *loss != 0 {
				t.Error("missing or nonzero local loss count")
			}
		}
		if end.FinalSequence != min(1, uint64(e.rows)) {
			t.Errorf("unexpected final sequence %d for %d rows", end.FinalSequence, e.rows)
		}
		if e.rows == 0 {
			delete(want, end.Stream) // Rejected stage: no delivery.
		}
	}
}

func checkExpiryRows(t *testing.T, batch flowbatch.Batch, want map[flowbatch.Stream]expiryEpoch, observe bool) {
	t.Helper()
	body, sensor, _, err := batch.DeliveryRequest()
	var doc struct {
		Delivery struct {
			flowbatch.Stream
			Sequence uint64 `json:"sequence"`
		} `json:"delivery"`
		Records []struct {
			Port    uint16          `json:"source_port"`
			Packets uint64          `json:"packet_count"`
			Field   json.RawMessage `json:"c2_observation"`
		} `json:"records"`
	}
	if err != nil || sensor != "sensor-a" || json.Unmarshal(body, &doc) != nil || doc.Delivery.BootID != processBootID {
		t.Fatal("invalid custody or changed boot")
	}
	e, ok := want[doc.Delivery.Stream]
	if !ok || doc.Delivery.Sequence != 1 || len(doc.Records) != e.rows {
		t.Errorf("wrong delivery or row count: %d, want %d", len(doc.Records), e.rows)
	}
	delete(want, doc.Delivery.Stream)
	var packets uint64
	ports := make(map[uint16]bool)
	for _, row := range doc.Records {
		ports[row.Port] = true
		packets += row.Packets
		checkExpiryField(t, row.Field, row.Packets, observe && doc.Delivery.CaptureID == streamA)
	}
	if len(ports) != e.rows || packets != e.packets {
		t.Errorf("rows=%d packets=%d, want %d/%d", len(ports), packets, e.rows, e.packets)
	}
	if doc.Delivery.CaptureID == streamA {
		t.Logf("A epoch: rows=%d packets=%d", len(ports), packets)
	}
}

func checkExpiryField(t *testing.T, raw json.RawMessage, packets uint64, observe bool) {
	t.Helper()
	if !observe {
		if raw != nil {
			t.Error("observation present when disabled")
		}
		return
	}
	var text string
	var field struct {
		State   string
		Packets uint64 `json:"payload_packets"`
	}
	if json.Unmarshal(raw, &text) != nil || json.Unmarshal([]byte(text), &field) != nil || field.State != "COMPLETE" || field.Packets != packets {
		t.Errorf("observation=%s packets=%d, want COMPLETE/%d", field.State, field.Packets, packets)
	}
}
