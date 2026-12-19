package capture

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
)

func observationFrame(t *testing.T, src, dst uint16, udp bool, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{198, 51, 100, 1}, Protocol: layers.IPProtocolTCP}
	var transport gopacket.SerializableLayer = &layers.TCP{SrcPort: layers.TCPPort(src), DstPort: layers.TCPPort(dst), ACK: true}
	if udp {
		ip.Protocol = layers.IPProtocolUDP
		transport = &layers.UDP{SrcPort: layers.UDPPort(src), DstPort: layers.UDPPort(dst)}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, eth, ip, transport, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func observationDelivery(t *testing.T, frame []byte, wire int) flowbatch.FlowRecord {
	t.Helper()
	at := time.Unix(100, 123456789).UTC()
	p, err := decodePacket(frame, gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: wire}, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	const id = "01234567-89ab-4cde-8123-456789abcdef"
	a := flow.NewAggregator("test", id, time.Minute)
	a.EnableObservations(flow.NewObservationBudget(4096, 1<<20))
	a.Add(p)
	b, err := flowbatch.NewWithDelivery(a.Flush(), flowbatch.Delivery{Version: flowbatch.DeliveryVersion, CaptureID: id, BootID: id, StreamEpoch: id, Sequence: 1})
	if err != nil {
		t.Fatal(err)
	}
	data, err := flowbatch.Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := flowbatch.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	body, _, _, err := replay.DeliveryRequest()
	if err != nil || !bytes.Contains(body, []byte(`"c2_observation":"{\"v\":1,`)) || !replay.Flows[0].Timestamp.Equal(at) {
		t.Fatal("lost string sidecar or timestamp on replay")
	}
	return replay.Flows[0]
}

func TestObservationProtocolHeaderWire(t *testing.T) {
	query := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 28, 0, 1}
	response := bytes.Clone(query)
	response[2], response[3] = 0x81, 0x83
	client := append([]byte{22, 3, 1, 0, 38, 1, 0, 0, 34, 3, 3}, make([]byte, 32)...)
	server := bytes.Clone(client)
	server[2], server[5] = 3, 2
	for _, tc := range []struct {
		src, dst uint16
		udp      bool
		payload  []byte
		meta     string
	}{
		{50000, 53, true, query, `["DNS_QUERY",28,0]`}, {53, 50000, true, response, `["DNS_RESPONSE",28,3]`},
		{50000, 80, false, []byte("GET /private HTTP/1.1\r\nHost: example.test\r\n"), `["HTTP_REQUEST",1,0]`},
		{8000, 50000, false, []byte("HTTP/1.0 204 No Content\r\n"), `["HTTP_RESPONSE",204,0]`},
		{50000, 443, false, client, `["TLS_CLIENT_HELLO",1,0]`}, {8443, 50000, false, server, `["TLS_SERVER_HELLO",3,0]`},
	} {
		frame := observationFrame(t, tc.src, tc.dst, tc.udp, tc.payload)
		r := observationDelivery(t, frame, len(frame))
		want := fmt.Sprintf(`{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,"bursts":[[0,0,1,%d]],"parser":"HEADER","meta":%s}`, len(tc.payload), tc.meta)
		if r.C2Observation != want {
			t.Errorf("header mismatch for %s", tc.meta)
		}
	}
}

func TestObservationIPv6ExtensionAndFragment(t *testing.T) {
	// One eight-byte destination option (or atomic fragment), then UDP.
	frame := make([]byte, 14+40+8+8+4)
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	ip := frame[14:]
	ip[0], ip[5], ip[6], ip[7] = 0x60, 20, 60, 64
	ip[23], ip[39], ip[40] = 1, 2, 17
	copy(ip[48:], []byte{0x12, 0x34, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4})
	r := observationDelivery(t, frame, len(frame))
	if r.Protocol != "UDP" || r.DDoSPacketEvidence != nil || !strings.Contains(r.C2Observation, `"bursts":[[0,0,1,4]],"parser":"INCOMPLETE"`) {
		t.Error("valid v6 extension chain mislabeled or legacy evidence changed")
	}
	ip[6] = 44
	if !strings.Contains(observationDelivery(t, frame, len(frame)).C2Observation, `"state":"UNSUPPORTED"`) {
		t.Error("v6 fragment accepted")
	}
}

func TestObservationIPv6OptionBoundaries(t *testing.T) {
	// Opaque routing and AH bytes look like overruns if parsed as TLVs.
	data := []byte{51, 0, 1, 255, 0, 0, 0, 0, 60, 1, 1, 255, 0, 0, 0, 0, 0, 0, 0, 0}
	for range 5 {
		data = append(data, 60, 0, 0, 30, 0, 1, 0, 0)
	}
	// The eighth and largest extension ends at the UDP header, not the frame end.
	data = append(data, 17, 255)
	data = append(data, make([]byte, 2044)...)
	data = append(data, 30, 0, 0, 1, 0, 53, 0, 8, 0, 0)
	if proto, n := observationIPv6Transport(43, data); proto != 17 || n != 8 {
		t.Fatal("rejected exact-fit framing or interpreted routing/AH as options")
	}
	data[len(data)-9] = 1
	if proto, _ := observationIPv6Transport(43, data); proto != 0 {
		t.Fatal("last option borrowed a transport byte")
	}
	data[len(data)-10] = 0
	if proto, _ := observationIPv6Transport(43, data); proto != 0 {
		t.Fatal("last option has no length byte")
	}
}

func TestObservationTransportAbstention(t *testing.T) {
	const unknown = `{"v":1,"kind":"AGGREGATE","state":"UNSUPPORTED","payload_packets":null,"bursts":[],"parser":"UNSUPPORTED","meta":[]}`
	valid := observationFrame(t, 40000, 53, true, []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1, 42})
	for _, length := range []uint16{0, 8, 27} {
		frame := bytes.Clone(valid)
		binary.BigEndian.PutUint16(frame[38:40], length)
		r := observationDelivery(t, frame, len(frame))
		if r.C2Observation != unknown || r.DDoSPacketEvidence == nil {
			t.Errorf("UDP length %d changed legacy evidence or fabricated a payload count", length)
		}
	}
	if observationDelivery(t, valid, len(valid)+1).C2Observation != unknown {
		t.Fatal("snaplen truncation ignored")
	}
	fragment := bytes.Clone(valid)
	fragment[20] |= 0x20
	if observationDelivery(t, fragment, len(fragment)).C2Observation != unknown {
		t.Fatal("fragment accepted")
	}
	if got := observationDelivery(t, valid, len(valid)).C2Observation; !strings.Contains(got, `"COMPLETE"`) {
		t.Fatal("refused valid datagram")
	}
}
