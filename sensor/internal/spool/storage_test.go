package spool

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
)

func observedItem(t *testing.T) Batch {
	t.Helper()
	origin := flowbatch.Delivery{Version: flowbatch.DeliveryVersion, CaptureID: "01234567-89ab-1cde-8123-456789abcdef", BootID: "12345678-9abc-2def-9234-56789abcdef0", StreamEpoch: "23456789-abcd-3ef0-a345-6789abcdef01", Sequence: 1}
	const marker = `{"v":1,"kind":"AGGREGATE","state":"LIMIT","payload_packets":null,"bursts":[],"parser":"UNSUPPORTED","meta":[]}`
	b, err := flowbatch.NewWithDelivery([]flow.Record{{Key: flow.Key{SensorID: "test"}, C2Observation: marker}}, origin)
	if err != nil {
		t.Fatal(err)
	}
	data, err := flowbatch.Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	return Batch{ID: b.BatchID, Data: data, CreatedAt: time.Unix(100, 1).UTC(), Attempts: 2, NextAttempt: time.Unix(200, 987654321).UTC()}
}

func TestObservedDiskRejectsDamagedFrames(t *testing.T) {
	b := observedItem(t)
	s, err := Open(t.TempDir(), Limits{MaxBytes: int64(len(b.Data))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(b); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(s.path(b.ID))
	if err != nil || !bytes.Contains(disk, b.Data) {
		t.Fatal("missing raw frame")
	}
	var old Batch
	if json.Unmarshal(disk, &old) == nil {
		t.Fatal("old reader accepted observed envelope")
	}
	got, err := s.read(b.ID)
	if err != nil || got.Attempts != b.Attempts || got.CreatedAt != b.CreatedAt || got.NextAttempt != b.NextAttempt || !bytes.Equal(got.Data, b.Data) {
		t.Fatal("metadata or exact data lost")
	}
	checkDamagedDisk(t, s, b, disk)
}

func checkDamagedDisk(t *testing.T, s *Spool, b Batch, disk []byte) {
	t.Helper()
	for name, bad := range map[string][]byte{
		"unknown":   bytes.Replace(disk, []byte(`"attempts":2`), []byte(`"CANARY":null,"attempts":2`), 1),
		"duplicate": bytes.Replace(disk, []byte(`"attempts":2`), []byte(`"attempts":1,"attempts":2`), 1),
		"missing":   bytes.Replace(disk, []byte(`"attempts":2,`), nil, 1),
		"negative":  bytes.Replace(disk, []byte(`"attempts":2`), []byte(`"attempts":-1`), 1),
		"null":      bytes.Replace(disk, []byte(`"attempts":2`), []byte(`"attempts":null`), 1),
		"alias":     bytes.Replace(disk, []byte(`"attempts"`), []byte(`"Attempts"`), 1),
		"no-frame":  bytes.Replace(disk, b.Data, []byte(`null`), 1),
		"extra":     bytes.Replace(disk, b.Data, append([]byte(`{},`), b.Data...), 1),
		"padded":    bytes.Replace(disk, b.Data, append([]byte(` `), b.Data...), 1),
		"trailing":  append(bytes.Clone(disk), ' '),
		"version":   bytes.Replace(disk, []byte("v2"), []byte("v3"), 1),
		"body":      bytes.Replace(disk, []byte("LIMIT"), []byte("CANARY"), 1),
		"inner-id":  bytes.Replace(disk, b.Data, bytes.Replace(b.Data, []byte(b.ID), bytes.Repeat([]byte{'1'}, 64), 1), 1),
	} {
		if bytes.Equal(disk, bad) || os.WriteFile(s.path(b.ID), bad, 0600) != nil {
			t.Fatalf("%s: failed to corrupt file", name)
		}
		if got, err := s.read(b.ID); err != errCorrupt || got.Data != nil {
			t.Errorf("%s: bad spool item not refused", name)
		}
	}
	if pending, err := s.Pending(); err != nil || len(pending) != 0 || s.Loss().Batches != 1 {
		t.Fatal("corrupt envelope escaped quarantine")
	}
}

func TestOpaqueDiskBytesPreserved(t *testing.T) {
	b := observedItem(t)
	for _, data := range [][]byte{nil, {}, []byte("caller"), []byte(`{"c2_observation":null}`), []byte(`["flow-batch-spool-v2","unrelated"]`), append(bytes.Clone(b.Data), '\n')} {
		s, err := Open(t.TempDir(), Limits{MaxBytes: 1 << 20}, nil)
		if err != nil {
			t.Fatal(err)
		}
		item := b
		item.Data = data
		want, err := json.Marshal(item)
		if err != nil || s.Put(item) != nil {
			t.Fatal("opaque item rejected")
		}
		got, err := os.ReadFile(s.path(b.ID))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("caller bytes or legacy disk format changed")
		}
	}
}

func TestObservedDiskRefusesForeignID(t *testing.T) {
	b := observedItem(t)
	b.ID = "other"
	s, err := Open(t.TempDir(), Limits{MaxBytes: 1 << 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(b); err == nil {
		t.Error("foreign observed frame downgraded to opaque data")
	}
	legacy, err := json.Marshal(b)
	if err != nil || os.WriteFile(s.path(b.ID), legacy, 0600) != nil {
		t.Fatal("could not insert foreign envelope")
	}
	if _, err := s.read(b.ID); err != errCorrupt {
		t.Error("legacy envelope concealed a foreign frame")
	}
}
