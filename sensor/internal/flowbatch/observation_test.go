package flowbatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/packet"
)

const canonicalObservation = `{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,"bursts":[[0,0,1,20]],"parser":"HEADER","meta":["HTTP_REQUEST",1,0]}`

func observationRecord(value string) flow.Record {
	at := time.Unix(1, 987654321).UTC()
	return flow.Record{Key: flow.Key{SensorID: "test", Protocol: packet.TCP, SourcePort: 55000, DestinationPort: 80}, StartTime: at, EndTime: at, PacketCount: 1, PayloadPacketCount: 1, TotalBytes: 64, C2Observation: value}
}

// Independently recompute a syntactically valid spool commitment, so a bad
// sidecar cannot be mistaken for a checksum failure.
func observationDisk(t *testing.T, value string) []byte {
	t.Helper()
	return observationRecordDisk(t, observationRecord(value))
}

func observationRecordDisk(t *testing.T, record flow.Record) []byte {
	t.Helper()
	rows := []FlowRecord{fromRecord(record)}
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	id := deliveryID(testOrigin(), wireDigest(encoded))
	body, err := json.Marshal(deliveryBody{id, rows, testOrigin()})
	if err != nil {
		t.Fatal(err)
	}
	if record.C2Observation == "" {
		body = bytes.Replace(body, []byte(`"sensor_id":`), []byte(`"c2_observation":"","sensor_id":`), 1)
	}
	disk, err := json.Marshal(deliveryDisk{spoolVersion, id, body, wireDigest(body)})
	if err != nil {
		t.Fatal(err)
	}
	return disk
}

func TestObservationCommittedDeliveryRejectsMalformedValues(t *testing.T) {
	if _, err := Decode(observationDisk(t, canonicalObservation)); err != nil {
		t.Fatal("valid commitment rejected", err)
	}
	if _, err := Decode(observationDisk(t, "")); err == nil {
		t.Error("explicit empty value repaired to omission")
	}
	bad := []string{"null", "{}", strings.Repeat("a", 4001), `{"CANARY":true,` + canonicalObservation[1:], `{"v":1,` + canonicalObservation[1:]}
	for _, pair := range [][2]string{{"AGGREGATE", "PACKET"}, {"COMPLETE", "SAMPLED"}, {"[0,0,1,20]", "[0,1,1,20]"}, {"[0,0,1,20]", "[0,0,1,65]"}, {"1,0]", "8,0]"}, {"1,0]", "1.0,0]"}, {"HTTP_REQUEST", "DNS_QUERY"}, {"HEADER", "INCOMPLETE"}, {`"v":1`, `"v": 1`}, {`"payload_packets":1`, `"payload_packets":null`}} {
		bad = append(bad, strings.Replace(canonicalObservation, pair[0], pair[1], 1))
	}
	for i, value := range bad {
		if _, err := NewWithDelivery([]flow.Record{observationRecord(value)}, testOrigin()); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("invalid original %d admitted or exposed", i)
		}
		if _, err := Decode(observationDisk(t, value)); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("invalid replay %d admitted or exposed", i)
		}
	}
}

func FuzzObservationStorage(f *testing.F) {
	f.Add(canonicalObservation)
	f.Add(strings.Replace(canonicalObservation, "1,0]", "true,0]", 1))
	f.Add(`{"v":1,"v":1}`)
	f.Add(strings.Repeat("[", 4001))
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 4096 || value == "" {
			return
		}
		b, err := NewWithDelivery([]flow.Record{observationRecord(value)}, testOrigin())
		if err != nil {
			return
		}
		disk, err := Encode(b)
		if err != nil {
			t.Fatal("admitted observation failed encoding")
		}
		replay, err := Decode(disk)
		if err != nil || replay.Flows[0].C2Observation != value || len(value) > 4000 {
			t.Fatal("observation changed on replay")
		}
	})
}

func TestObservationCommitmentBindsCanonicalBytes(t *testing.T) {
	b, err := NewWithDelivery([]flow.Record{observationRecord(canonicalObservation)}, testOrigin())
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewWithDelivery([]flow.Record{observationRecord("")}, testOrigin())
	if err != nil {
		t.Fatal(err)
	}
	before, _, _, _ := legacy.DeliveryRequest()
	after, _, _, _ := b.DeliveryRequest()
	if b.BatchID == legacy.BatchID || len(after)-len(before) > len(canonicalObservation)+64 || len(after) <= len(before) {
		t.Fatal("invalid wire charge or identity")
	}
	b.Flows[0].C2Observation = ""
	if _, _, _, err := b.DeliveryRequest(); err == nil {
		t.Fatal("public sidecar mutation not detected")
	}
}

func checkObservationAdmission(t *testing.T, record flow.Record, want bool) {
	t.Helper()
	_, createErr := NewWithDelivery([]flow.Record{record}, testOrigin())
	replay, replayErr := Decode(observationRecordDisk(t, record))
	if (createErr == nil) != want || (replayErr == nil) != want {
		t.Errorf("want admission=%t, creation=%v replay=%v", want, createErr, replayErr)
	} else if want && replay.Flows[0].C2Observation != record.C2Observation {
		t.Error("replay changed observation")
	}
}

func TestObservationHeaderMinimum(t *testing.T) {
	for _, tc := range []struct {
		protocol packet.Protocol
		port     uint16
		meta     string
		minimum  int
	}{
		{packet.UDP, 53, `["DNS_QUERY",1,0]`, 17},
		{packet.UDP, 53, `["DNS_RESPONSE",65535,15]`, 17},
		{packet.TCP, 80, `["HTTP_REQUEST",1,0]`, 16},
		{packet.TCP, 8000, `["HTTP_REQUEST",2,0]`, 17},
		{packet.TCP, 8080, `["HTTP_REQUEST",3,0]`, 17},
		{packet.TCP, 80, `["HTTP_REQUEST",4,0]`, 16},
		{packet.TCP, 80, `["HTTP_REQUEST",5,0]`, 19},
		{packet.TCP, 80, `["HTTP_REQUEST",6,0]`, 20},
		{packet.TCP, 80, `["HTTP_REQUEST",7,0]`, 18},
		{packet.TCP, 80, `["HTTP_RESPONSE",599,0]`, 14},
		{packet.TCP, 443, `["TLS_CLIENT_HELLO",0,0]`, 43},
		{packet.TCP, 8443, `["TLS_SERVER_HELLO",4,0]`, 43},
	} {
		for _, size := range []int{tc.minimum - 1, tc.minimum, 16384, 16385} {
			t.Run(fmt.Sprintf("%s-%d", tc.meta, size), func(t *testing.T) {
				value := strings.Replace(canonicalObservation, `["HTTP_REQUEST",1,0]`, tc.meta, 1)
				r := observationRecord(strings.Replace(value, `1,20]`, fmt.Sprintf("1,%d]", size), 1))
				r.Key.Protocol, r.Key.DestinationPort = tc.protocol, tc.port
				r.TotalBytes = 16450
				checkObservationAdmission(t, r, size >= tc.minimum && size <= 16384)
			})
		}
	}
}

func TestObservationTypedHeader(t *testing.T) {
	for _, meta := range []string{
		`["TLS_CLIENT_HELLO",null,0]`, `["TLS_CLIENT_HELLO",true,0]`,
		`["TLS_CLIENT_HELLO",3,null]`, `["TLS_CLIENT_HELLO",3,false]`,
		`["TLS_CLIENT_HELLO",5,0]`, `["HTTP_REQUEST",1,0]`,
	} {
		value := strings.Replace(canonicalObservation, `["HTTP_REQUEST",1,0]`, meta, 1)
		r := observationRecord(strings.Replace(value, `1,20]`, `1,43]`, 1))
		r.Key.DestinationPort = 443
		checkObservationAdmission(t, r, false)
	}
	// The first payload fits GET but not PATCH at the same service and size.
	get := strings.Replace(canonicalObservation, `1,20]`, `1,16]`, 1)
	checkObservationAdmission(t, observationRecord(get), true)
	checkObservationAdmission(t, observationRecord(strings.Replace(get, `1,0]`, `7,0]`, 1)), false)
}

func TestObservationFirstBurst(t *testing.T) {
	// A direct (n-1)*65535 in the upper bound would wrap to less than n.
	const large = (1<<64)/65535 + 2
	for _, tc := range []struct {
		name, state string
		packets     uint64
		bursts      string
		want        bool
	}{
		{"too short", "COMPLETE", 2, `[[0,0,2,43]]`, false},
		{"minimum plus one byte", "COMPLETE", 2, `[[0,0,2,44]]`, true},
		{"maximum plus full packet", "COMPLETE", 2, `[[0,0,2,81919]]`, true},
		{"too long", "COMPLETE", 2, `[[0,0,2,81920]]`, false},
		{"later burst cannot help", "COMPLETE", 2, `[[0,0,1,42],[50001,50001,1,43]]`, false},
		{"later burst not parsed", "COMPLETE", 2, `[[0,0,1,43],[50001,50001,1,65535]]`, true},
		{"partial prefix", "SAMPLED", 3, `[[0,0,2,43]]`, false},
		{"empty prefix", "SAMPLED", 1, `[]`, true},
		{"large count", "COMPLETE", large, fmt.Sprintf(`[[0,0,%d,%d]]`, large, large+42), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := observationRecord(fmt.Sprintf(`{"v":1,"kind":"AGGREGATE","state":"%s","payload_packets":%d,"bursts":%s,"parser":"HEADER","meta":["TLS_CLIENT_HELLO",3,0]}`, tc.state, tc.packets, tc.bursts))
			r.Key.SourcePort, r.Key.DestinationPort = 8443, 9000
			r.PacketCount, r.PayloadPacketCount = tc.packets, tc.packets
			r.EndTime = r.StartTime.Add(time.Second)
			r.TotalBytes = tc.packets + 100000
			checkObservationAdmission(t, r, tc.want)
		})
	}
}

func TestObservationServiceParser(t *testing.T) {
	for _, tc := range []struct {
		protocol packet.Protocol
		src, dst uint16
		eligible bool
	}{
		{packet.TCP, 9000, 80, true}, {packet.TCP, 8000, 9000, true},
		{packet.TCP, 8080, 443, true}, {packet.TCP, 9000, 443, true},
		{packet.TCP, 8443, 9000, true}, {packet.UDP, 53, 9000, true},
		{packet.TCP, 53, 9000, false}, {packet.UDP, 443, 80, false},
	} {
		for _, parser := range []string{"INCOMPLETE", "UNSUPPORTED"} {
			t.Run(fmt.Sprintf("%d-%d-%d-%s", tc.protocol, tc.src, tc.dst, parser), func(t *testing.T) {
				r := observationRecord(fmt.Sprintf(`{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,"bursts":[[0,0,1,1]],"parser":"%s","meta":[]}`, parser))
				r.Key.Protocol, r.Key.SourcePort, r.Key.DestinationPort = tc.protocol, tc.src, tc.dst
				want := (parser == "INCOMPLETE") == tc.eligible
				checkObservationAdmission(t, r, want)
				r.C2Observation = fmt.Sprintf(`{"v":1,"kind":"AGGREGATE","state":"SAMPLED","payload_packets":1,"bursts":[],"parser":"%s","meta":[]}`, parser)
				checkObservationAdmission(t, r, want)
			})
		}
	}
}
