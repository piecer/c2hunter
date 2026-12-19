package flowbatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"c2hunter/sensor/internal/flow"
)

func testOrigin() Delivery {
	return Delivery{Version: DeliveryVersion, CaptureID: "01234567-89ab-1cde-8123-456789abcdef", BootID: "12345678-9abc-2def-9234-56789abcdef0", StreamEpoch: "23456789-abcd-3ef0-a345-6789abcdef01", Sequence: 1}
}

func testDelivery(t *testing.T) Batch {
	t.Helper()
	b, err := NewWithDelivery([]flow.Record{{Key: flow.Key{SensorID: "sensor-a"}}}, testOrigin())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDeliveryOriginBounds(t *testing.T) {
	cases := map[string]func(*Delivery){
		"version":       func(d *Delivery) { d.Version = "v2" },
		"zero":          func(d *Delivery) { d.Sequence = 0 },
		"unsafe":        func(d *Delivery) { d.Sequence = 9007199254740992 },
		"uppercase":     func(d *Delivery) { d.CaptureID = strings.ToUpper(d.CaptureID) },
		"missing-boot":  func(d *Delivery) { d.BootID = "" },
		"epoch-width":   func(d *Delivery) { d.StreamEpoch += "0" },
		"epoch-hex":     func(d *Delivery) { d.StreamEpoch = "g3456789-abcd-3ef0-a345-6789abcdef01" },
		"uuid-dashes":   func(d *Delivery) { d.BootID = "123456789-abc-2def-9234-56789abcdef0" },
		"metadata-size": func(d *Delivery) { d.Version = strings.Repeat("x", 4097) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := testOrigin()
			mutate(&d)
			if _, err := NewWithDelivery(nil, d); err == nil {
				t.Fatal("invalid origin admitted")
			}
		})
	}
	for _, sequence := range []uint64{1, 9007199254740991} {
		d := testOrigin()
		d.Sequence = sequence
		if _, err := NewWithDelivery(nil, d); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeliveryIdentityBindsOriginAndActualFlows(t *testing.T) {
	records := []flow.Record{{Key: flow.Key{SensorID: "sensor-a"}}}
	a, err := NewWithDelivery(records, testOrigin())
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewWithDelivery(records, testOrigin())
	if err != nil || a.BatchID != b.BatchID || len(a.BatchID) != 64 {
		t.Fatal("unstable/unsafe identity", err)
	}
	changed := testOrigin()
	changed.Sequence++
	c, err := NewWithDelivery(records, changed)
	if err != nil || a.BatchID == c.BatchID {
		t.Fatal("origin not committed", err)
	}
	records[0].TotalBytes++
	c, err = NewWithDelivery(records, testOrigin())
	if err != nil || a.BatchID == c.BatchID {
		t.Fatal("actual content not committed", err)
	}
}

func TestDeliveryRejectsPublicMutation(t *testing.T) {
	cases := map[string]func(*Batch){
		"id":      func(b *Batch) { b.BatchID = "arbitrary" },
		"sensor":  func(b *Batch) { b.Flows[0].SensorID = "other" },
		"record":  func(b *Batch) { b.Flows[0].TotalBytes++ },
		"nested":  func(b *Batch) { b.Flows[0].PacketSizes[0]++ },
		"pointer": func(b *Batch) { *b.Flows[0].TcpFlags.SYN++ },
		"length":  func(b *Batch) { b.Flows = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b := testDelivery(t)
			mutate(&b)
			if _, err := Encode(b); err == nil {
				t.Error("mutated batch encoded")
			}
			if _, _, _, err := b.DeliveryRequest(); err == nil {
				t.Error("mutated batch upload prepared")
			}
		})
	}
}

func TestDeliveryOwnsInputAndReturnedBytes(t *testing.T) {
	ratio := 0.25
	records := []flow.Record{{Key: flow.Key{SensorID: "sensor-a"}, RSTRatio: &ratio}}
	b, err := NewWithDelivery(records, testOrigin())
	if err != nil {
		t.Fatal(err)
	}
	body, _, _, err := b.DeliveryRequest()
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(body)
	ratio = 0.75
	records[0].Key.SensorID = "other"
	if *b.Flows[0].TcpFlags.RSTRatio != 0.25 {
		t.Error("caller pointer retained")
	}
	body[0] = '!'
	again, _, _, err := b.DeliveryRequest()
	if err != nil || !bytes.Equal(original, again) {
		t.Fatal("input or output changed retained bytes", err)
	}
	disk, err := Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(disk, &wrapper); err != nil {
		t.Fatal(err)
	}
	if len(wrapper) != 4 || wrapper["flows"] != nil || wrapper["records"] != nil {
		t.Fatal("duplicated records in disk representation")
	}
	replay, err := Decode(disk)
	if err != nil {
		t.Fatal(err)
	}
	for i := range disk {
		disk[i] = '!'
	}
	replayBody, _, _, err := replay.DeliveryRequest()
	if err != nil || !bytes.Equal(original, replayBody) {
		t.Fatal("decode retained caller bytes", err)
	}
}

func diskFixture(t *testing.T) deliveryDisk {
	t.Helper()
	encoded, err := Encode(testDelivery(t))
	if err != nil {
		t.Fatal(err)
	}
	var disk deliveryDisk
	if err := json.Unmarshal(encoded, &disk); err != nil {
		t.Fatal(err)
	}
	return disk
}

func TestDeliveryDiskRejectsCorruption(t *testing.T) {
	cases := map[string]func(*deliveryDisk){
		"version":             func(d *deliveryDisk) { d.Version = "flow-batch-spool-v2" },
		"wrapper-id":          func(d *deliveryDisk) { d.BatchID = strings.Repeat("a", 64) },
		"wire-hash":           func(d *deliveryDisk) { d.WireSHA256 = strings.Repeat("0", 64) },
		"wire-hash-uppercase": func(d *deliveryDisk) { d.WireSHA256 = strings.ToUpper(d.WireSHA256) },
		"body-id": func(d *deliveryDisk) {
			d.Body = bytes.Replace(d.Body, []byte(d.BatchID), []byte(strings.Repeat("a", 64)), 1)
			d.WireSHA256 = wireDigest(d.Body)
		},
		"actual-record": func(d *deliveryDisk) {
			d.Body = bytes.Replace(d.Body, []byte(`"total_bytes":0`), []byte(`"total_bytes":1`), 1)
			d.WireSHA256 = wireDigest(d.Body)
		},
		"origin": func(d *deliveryDisk) {
			d.Body = bytes.Replace(d.Body, []byte(`"sequence":1`), []byte(`"sequence":2`), 1)
			d.WireSHA256 = wireDigest(d.Body)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := diskFixture(t)
			mutate(&d)
			raw, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decode(raw); err == nil {
				t.Fatal("corrupt delivery admitted")
			}
		})
	}
}

func TestDeliveryClosedDiskShape(t *testing.T) {
	disk := diskFixture(t)
	valid, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]string{
		"unknown": `"extra":0,`, "duplicate": `"version":"flow-batch-spool-v1",`,
		"null-version": `"version":null,`, "wrong-type-version": `"version":1,`,
		"case-alias": `"Version":"flow-batch-spool-v1",`,
	}
	for name, prefix := range mutations {
		t.Run(name, func(t *testing.T) {
			raw := append([]byte("{"+prefix), valid[1:]...)
			if _, err := Decode(raw); err == nil {
				t.Fatal("nonclosed wrapper admitted")
			}
		})
	}
	for _, version := range []string{`null`, `1`, `false`, `""`, `"unknown"`} {
		raw := []byte(fmt.Sprintf(`{"batch_id":"legacy","flows":[],"version":%s}`, version))
		if _, err := Decode(raw); err == nil {
			t.Errorf("version %s downgraded", version)
		}
	}
	if _, err := Decode(append(valid, []byte(" {}")...)); err == nil {
		t.Error("trailing wrapper admitted")
	}
	if _, err := Decode(append([]byte(strings.Repeat(" ", 4097)), valid...)); err == nil {
		t.Error("oversized wrapper metadata admitted")
	}
}

func TestDeliveryClosedBodyShape(t *testing.T) {
	cases := map[string]func(string) string{
		"unknown":            func(s string) string { return `{"extra":0,` + s[1:] },
		"duplicate":          func(s string) string { return `{"batch_id":"wrong",` + s[1:] },
		"trailing":           func(s string) string { return s + ` {}` },
		"null-records":       func(s string) string { return strings.Replace(s, `"records":[`, `"records":null,"ignored":[`, 1) },
		"record-null":        func(s string) string { return strings.Replace(s, `"records":[{`, `"records":[null,{`, 1) },
		"record-unknown":     func(s string) string { return strings.Replace(s, `"sensor_id":`, `"unknown":1,"sensor_id":`, 1) },
		"record-duplicate":   func(s string) string { return strings.Replace(s, `"sensor_id":`, `"sensor_id":"old","sensor_id":`, 1) },
		"record-case":        func(s string) string { return strings.Replace(s, `"sensor_id":`, `"Sensor_ID":`, 1) },
		"record-missing":     func(s string) string { return strings.Replace(s, `"total_bytes":0,`, ``, 1) },
		"record-null-number": func(s string) string { return strings.Replace(s, `"total_bytes":0`, `"total_bytes":null`, 1) },
		"flags-unknown":      func(s string) string { return strings.Replace(s, `"tcp_flags":{`, `"tcp_flags":{"extra":0,`, 1) },
		"delivery-null":      func(s string) string { return strings.Replace(s, `"delivery":{`, `"delivery":null,"ignored":{`, 1) },
		"delivery-unknown":   func(s string) string { return strings.Replace(s, `"delivery":{`, `"delivery":{"extra":0,`, 1) },
		"delivery-duplicate": func(s string) string { return strings.Replace(s, `"sequence":1`, `"sequence":1,"sequence":1`, 1) },
		"delivery-missing":   func(s string) string { return strings.Replace(s, `"sequence":1`, `"missing":1`, 1) },
		"delivery-oversize": func(s string) string {
			return strings.Replace(s, `"delivery":{`, `"delivery":{`+strings.Repeat(" ", 4097), 1)
		},
	}
	for _, value := range []string{`0`, `9007199254740992`, `-1`, `1.1`, `1.0`, `1e0`, `true`, `"1"`, `null`} {
		cases["sequence-"+value] = func(s string) string { return strings.Replace(s, `"sequence":1`, `"sequence":`+value, 1) }
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := diskFixture(t)
			d.Body = []byte(mutate(string(d.Body)))
			d.WireSHA256 = wireDigest(d.Body)
			raw, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decode(raw); err == nil {
				t.Fatal("nonclosed body admitted")
			}
		})
	}
}

func TestDeliveryMissingVersionDoesNotDowngrade(t *testing.T) {
	raw, err := Encode(testDelivery(t))
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"version":"flow-batch-spool-v1",`), nil, 1)
	if _, err := Decode(raw); err == nil {
		t.Fatal("missing version downgraded")
	}
	for _, marker := range []string{`"body":null`, `"wire_sha256":null`} {
		if _, err := Decode([]byte(`{"batch_id":"legacy",` + marker + `}`)); err == nil {
			t.Fatal("present versioned marker downgraded", marker)
		}
	}
}

func TestDeliveryMetadataExactBoundaryAndNoncanonicalReplay(t *testing.T) {
	origin, err := json.Marshal(testOrigin())
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{4096, 4097} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			d := diskFixture(t)
			padded := append([]byte{'{'}, []byte(strings.Repeat(" ", size-len(origin)))...)
			padded = append(padded, origin[1:]...)
			d.Body = bytes.Replace(d.Body, origin, padded, 1)
			d.WireSHA256 = wireDigest(d.Body)
			raw, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			b, err := Decode(raw)
			if size > 4096 {
				if err == nil {
					t.Fatal("oversize origin admitted")
				}
				return
			}
			if err != nil {
				t.Fatal("exactly 4096-byte origin rejected", err)
			}
			body, _, _, err := b.DeliveryRequest()
			if err != nil || !bytes.Equal(body, d.Body) {
				t.Fatal("reconstructed body", err)
			}
			encoded, err := Encode(b)
			if err != nil || !bytes.Equal(encoded, raw) {
				t.Fatal("reconstructed spool", err)
			}
		})
	}
}

func TestLegacyEncodeDecodeNewBytesFrozen(t *testing.T) {
	b, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	const expected = `{"batch_id":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945","flows":[]}`
	got, err := Encode(b)
	if err != nil || !bytes.Equal(got, []byte(expected)) || b.HasDelivery() {
		t.Fatalf("legacy New/Encode drift: %s %v", got, err)
	}
	decoded, err := Decode(got)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Encode(decoded)
	if err != nil || !bytes.Equal(got, again) || decoded.HasDelivery() {
		t.Fatal("legacy replay drift", err)
	}
	if _, err := Decode([]byte(`{"batch_id":"old","batch_id":"legacy","flows":null,"unknown":true}`)); err != nil {
		t.Fatal("legacy decode admission changed", err)
	}
}

func TestDeliveryFloatAndTimeBoundariesPreserveBytes(t *testing.T) {
	for _, value := range []float64{0, math.Copysign(0, -1), math.SmallestNonzeroFloat64, math.MaxFloat64} {
		record := flow.Record{Key: flow.Key{SensorID: "sensor-a"}, StartTime: time.Date(1, 1, 1, 0, 0, 0, 1, time.FixedZone("boundary", 23*3600+59*60)), RSTRatio: &value}
		b, err := NewWithDelivery([]flow.Record{record}, testOrigin())
		if err != nil {
			t.Fatal(err)
		}
		before, _, _, err := b.DeliveryRequest()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Encode(b)
		if err != nil {
			t.Fatal(err)
		}
		replay, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		after, _, _, err := replay.DeliveryRequest()
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("float/time boundary wire drift", err)
		}
	}
	for _, value := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := NewWithDelivery([]flow.Record{{RSTRatio: &value}}, testOrigin()); err == nil {
			t.Fatal("nonfinite float admitted")
		}
	}
}
