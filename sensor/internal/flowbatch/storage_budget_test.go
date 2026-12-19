package flowbatch_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
	"c2hunter/sensor/internal/spool"
)

type storageSize struct{ wire, data, disk int }

func (s storageSize) delta(b storageSize) storageSize {
	return storageSize{s.wire - b.wire, s.data - b.data, s.disk - b.disk}
}

func storageRows(t *testing.T, a *flow.Aggregator, count, bursts int) []flow.Record {
	t.Helper()
	rows := make([]flow.Record, 0, count)
	p := packet.Packet{Protocol: packet.TCP, DestinationPort: 80, WireLength: 80, CapturedLength: 80, ObservationComplete: true, Payload: []byte("GET / HTTP/1.1\r\n")}
	for i := range count {
		p.Timestamp = time.Unix(int64(i), 123456789).UTC()
		for range bursts {
			a.Add(p)
			p.Timestamp = p.Timestamp.Add(100 * time.Millisecond)
		}
		rows = append(rows, a.Flush()...)
	}
	if len(rows) != count {
		t.Fatal("lost synthetic rows")
	}
	return rows
}

func storageRoundTrip(t *testing.T, rows []flow.Record, sequence uint64, observed bool) storageSize {
	t.Helper()
	origin := flowbatch.Delivery{Version: flowbatch.DeliveryVersion, CaptureID: "01234567-89ab-1cde-8123-456789abcdef", BootID: "12345678-9abc-2def-9234-56789abcdef0", StreamEpoch: "23456789-abcd-3ef0-a345-6789abcdef01", Sequence: sequence}
	b, err := flowbatch.NewWithDelivery(rows, origin)
	if err != nil {
		t.Fatal(err)
	}
	body, _, digest, err := b.DeliveryRequest()
	if err != nil {
		t.Fatal(err)
	}
	data, err := flowbatch.Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	clock := func() time.Time { return time.Unix(1800000000, 123456789).UTC() }
	open := func() *spool.Spool {
		s, err := spool.Open(dir, spool.Limits{MaxBytes: 1 << 20}, clock)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	item := spool.Batch{ID: b.BatchID, Data: data, CreatedAt: clock()}
	if err := s.Put(item); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(filepath.Join(dir, b.BatchID+".json"))
	if err != nil || !json.Valid(disk) {
		t.Fatal("invalid spool file")
	}
	checkStorageFormat(t, item, body, disk, observed)
	checkStoredRetry(t, s, open, item, digest, body)
	return storageSize{len(body), len(data), len(disk)}
}

func checkStoredRetry(t *testing.T, s *spool.Spool, open func() *spool.Spool, item spool.Batch, digest string, body []byte) {
	t.Helper()
	if err := s.Retry(item.ID); err != nil {
		t.Fatal(err)
	}
	s = open()
	pending, err := s.Pending()
	if err != nil || len(pending) != 1 || pending[0].Attempts != 1 || !bytes.Equal(pending[0].Data, item.Data) {
		t.Fatal("retry changed spool bytes")
	}
	used, loss := s.Stats()
	if used != uint64(len(item.Data)) || loss != (spool.LossReport{}) {
		t.Fatal("spool accounting changed")
	}
	replay, err := flowbatch.Decode(pending[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	got, _, hash, err := replay.DeliveryRequest()
	if err != nil || hash != digest || !bytes.Equal(body, got) {
		t.Fatal("delivery bytes changed")
	}
}

func checkStorageFormat(t *testing.T, item spool.Batch, body, disk []byte, observed bool) {
	t.Helper()
	if observed {
		if bytes.Count(item.Data, body) != 1 || bytes.Count(disk, body) != 1 {
			t.Error("observed storage must retain the exact body once without base64")
		}
		return
	}
	legacy, err := json.Marshal(item)
	if err != nil || !bytes.Equal(disk, legacy) {
		t.Fatal("non-observed spool encoding changed")
	}
}

func TestObservedStorageBudget(t *testing.T) {
	a := flow.NewAggregator("sensor-한글<>&\u2028", "job", time.Minute)
	a.EnableObservations(flow.NewObservationBudget(4096, 1<<20))
	var total storageSize
	var charge, limited, absent int
	for i := range 12 {
		rows := storageRows(t, a, 100, 40)
		plain := append([]flow.Record(nil), rows...)
		cost := 0
		for j, r := range rows {
			if r.C2Observation == "" {
				absent++
				continue
			}
			if strings.Contains(r.C2Observation, `"LIMIT"`) {
				limited++
			}
			cost += len(r.C2Observation) + 64
			plain[j].C2Observation = ""
		}
		on := storageRoundTrip(t, rows, uint64(i+1), cost != 0)
		off := storageRoundTrip(t, plain, uint64(i+1), false)
		d := on.delta(off)
		if max(d.wire, d.data, d.disk) > cost {
			t.Errorf("partition %d: delta=%+v charge=%d", i, d, cost)
		}
		charge += cost
		total.wire += d.wire
		total.data += d.data
		total.disk += d.disk
	}
	t.Logf("delta=%+v charge=%d limited=%d absent=%d", total, charge, limited, absent)
	if limited != 1 || absent == 0 || charge > 1<<20 || max(total.wire, total.data, total.disk) > charge {
		t.Fatal("persistent job budget breached or exhaustion not exercised")
	}
}

func TestObservedStorageLongSingleton(t *testing.T) {
	a := flow.NewAggregator("test", "job", time.Minute)
	a.EnableObservations(flow.NewObservationBudget(2, 1<<20))
	rows := storageRows(t, a, 1, 128)
	cost := len(rows[0].C2Observation) + 64
	on := storageRoundTrip(t, rows, 1, true)
	rows[0].C2Observation = ""
	d := on.delta(storageRoundTrip(t, rows, 1, false))
	t.Logf("singleton delta=%+v charge=%d", d, cost)
	if cost < 3000 || max(d.wire, d.data, d.disk) > cost {
		t.Fatal("long singleton not exercised or over budget")
	}
}
