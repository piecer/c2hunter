package flowbatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"c2hunter/sensor/internal/flow"
)

func storedFrame(id string, wire []byte) []byte {
	return []byte(fmt.Sprintf(`["flow-batch-spool-v2","%s","%s",%s]`, id, wireDigest(wire), wire))
}

func TestObservedStorageExactFrame(t *testing.T) {
	b, err := NewWithDelivery([]flow.Record{observationRecord(""), observationRecord(canonicalObservation)}, testOrigin())
	if err != nil {
		t.Fatal(err)
	}
	wire, _, hash, err := b.DeliveryRequest()
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encode(b)
	if err != nil || !bytes.Equal(data, storedFrame(b.BatchID, wire)) {
		t.Fatal("missing exact versioned observed storage")
	}
	replay, err := Decode(data)
	if err != nil || !replay.HasDelivery() || replay.BatchID != b.BatchID || replay.Flows[1].C2Observation != canonicalObservation {
		t.Fatal("lost observed delivery")
	}
	data[len(data)-2] = '!'
	got, _, digest, err := replay.DeliveryRequest()
	if err != nil || hash != digest || !bytes.Equal(got, wire) {
		t.Fatal("decode retained caller-owned bytes")
	}
	again, err := Encode(replay)
	if err != nil || !bytes.Equal(again, storedFrame(b.BatchID, wire)) {
		t.Fatal("storage changed across replay")
	}
	replay.Flows[1].C2Observation = ""
	if _, err := Encode(replay); err == nil {
		t.Fatal("public mutation accepted")
	}
}

func TestObservedStorageClosedFrame(t *testing.T) {
	var disk deliveryDisk
	if err := json.Unmarshal(observationDisk(t, canonicalObservation), &disk); err != nil {
		t.Fatal(err)
	}
	frame := storedFrame(disk.BatchID, disk.Body)
	plain := diskFixture(t)
	cases := map[string][]byte{
		"version":       bytes.Replace(frame, []byte("v2"), []byte("v3"), 1),
		"wrapper-id":    bytes.Replace(frame, []byte(disk.BatchID), bytes.Repeat([]byte{'0'}, 64), 1),
		"digest":        bytes.Replace(frame, []byte(disk.WireSHA256), bytes.Repeat([]byte{'0'}, 64), 1),
		"truncated":     frame[:len(frame)-1],
		"extra-member":  append(bytes.Clone(frame[:len(frame)-1]), []byte(",null]")...),
		"trailing":      append(bytes.Clone(frame), ' '),
		"raw-request":   disk.Body,
		"without-proof": storedFrame(plain.BatchID, plain.Body),
	}
	for name, replacement := range map[string][2]string{
		"origin":      {`"sequence":1`, `"sequence":2`},
		"flow":        {`"total_bytes":64`, `"total_bytes":65`},
		"whitespace":  {`"records":`, `"records": `},
		"escape":      {`"test"`, `"\u0074est"`},
		"unknown":     {`"sensor_id":`, `"CANARY":0,"sensor_id":`},
		"duplicate":   {`"packet_count":1`, `"packet_count":1,"packet_count":1`},
		"empty":       {`"c2_observation":`, `"c2_observation":"","c2_observation":`},
		"null":        {`"c2_observation":`, `"c2_observation":null,"c2_observation":`},
		"case-alias":  {`"c2_observation":`, `"C2_observation":`},
		"end-padding": {`"sequence":1}}`, `"sequence":1}} `},
	} {
		mutated := bytes.Replace(disk.Body, []byte(replacement[0]), []byte(replacement[1]), 1)
		if bytes.Equal(mutated, disk.Body) {
			t.Fatalf("unused mutation %s", name)
		}
		cases[name] = storedFrame(disk.BatchID, mutated)
	}
	for _, value := range []string{"", "null", `{"CANARY":true}`, strings.Replace(canonicalObservation, "AGGREGATE", "PACKET", 1)} {
		var forged deliveryDisk
		if err := json.Unmarshal(observationDisk(t, value), &forged); err != nil {
			t.Fatal(err)
		}
		cases[fmt.Sprint(len(cases))] = storedFrame(forged.BatchID, forged.Body)
	}
	for name, data := range cases {
		if b, err := Decode(data); err == nil || b.BatchID != "" || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: malformed data accepted or disclosed", name)
		}
	}
}

func TestObservedStorageV1Preserved(t *testing.T) {
	var observed deliveryDisk
	if err := json.Unmarshal(observationDisk(t, canonicalObservation), &observed); err != nil {
		t.Fatal(err)
	}
	padded := observed
	padded.Body = append([]byte(" \n"), bytes.Replace(observed.Body, []byte("test"), []byte(`\u0074est`), 1)...)
	padded.Body = append(padded.Body, '\t')
	padded.WireSHA256 = wireDigest(padded.Body)
	for _, disk := range []deliveryDisk{diskFixture(t), observed, padded} {
		original, err := json.Marshal(disk)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Decode(original)
		if err != nil {
			t.Fatal(err)
		}
		body, _, digest, err := b.DeliveryRequest()
		if err != nil || !bytes.Equal(body, disk.Body) || digest != disk.WireSHA256 {
			t.Fatal("v1 body changed")
		}
		got, err := Encode(b)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatal("existing spool rewritten as a new version")
		}
	}
}

func TestObservedStorageDoesNotReserveUnrelatedLegacyKeys(t *testing.T) {
	for _, input := range []string{
		`{"batch_id":"old","delivery":null,"records":null}`,
		`{"batch_id":"old","flows":[],"delivery":false,"records":[]}`,
		`{"batch_id":"old","flows":null,"delivery":false,"records":[],"c2_observation":null}`,
	} {
		b, err := Decode([]byte(input))
		if err != nil || b.BatchID != "old" || b.HasDelivery() {
			t.Error("unobserved legacy admission changed")
		}
	}
}

func TestLegacyObservationSizingIsNotReplayAuthority(t *testing.T) {
	// recordSize uses New and Encode even for records destined for custody.
	b, err := New([]flow.Record{observationRecord(""), observationRecord(canonicalObservation)})
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encode(b)
	if err != nil || !bytes.Contains(data, []byte(`"c2_observation":`)) {
		t.Fatal("size estimate lost the observation")
	}
	for _, input := range [][]byte{
		data,
		bytes.Replace(data, []byte(`}]}`), []byte(`,"c2_observation":""}]}`), 1),
		[]byte(`{"batch_id":"old","flows":[{}, {"c2_observation":null}],"flows":[]}`),
		[]byte(`{"batch_id":"old","flows":[{"c2_observation":{"CANARY":true}}]}`),
	} {
		if !json.Valid(input) {
			t.Fatal("malformed test document")
		}
		if got, err := Decode(input); err == nil || got.BatchID != "" || got.Flows != nil || strings.Contains(err.Error(), "CANARY") {
			t.Error("unversioned observation admitted or disclosed")
		}
	}
}

func TestLegacyObservationNameOutsideFlow(t *testing.T) {
	data := []byte(`{"batch_id":"old","flows":[{"sensor_id":"first"}],"FLOWS":[{
		"sensor_id":"last","C2Observation":"extension","domain":"c2_observation",
		"tcp_flags":{"c2_observation":null,"syn":7,"ack":2},
		"tcp_syn_only_observations":[{"c2_observation":"","sequence":42}]
	}]}`)
	b, err := Decode(data)
	if err != nil || len(b.Flows) != 1 || b.HasDelivery() {
		t.Fatal("legacy extensions or repeated flows rejected")
	}
	r := b.Flows[0]
	if r.SensorID != "last" || r.Domain != "c2_observation" || r.C2Observation != "" {
		t.Fatal("legacy row projection changed")
	}
	if r.TcpFlags == nil || r.TcpFlags.SYN == nil || *r.TcpFlags.SYN != 7 || r.TcpFlags.ACK == nil || *r.TcpFlags.ACK != 2 {
		t.Fatal("nested counters changed")
	}
	if r.TCPSYNOnlyObservations == nil || len(*r.TCPSYNOnlyObservations) != 1 || (*r.TCPSYNOnlyObservations)[0].Sequence != 42 {
		t.Fatal("nested observations changed")
	}
}
