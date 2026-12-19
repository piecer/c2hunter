package capture

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/metadata"
	"c2hunter/sensor/internal/packet"
	"c2hunter/sensor/internal/payloadfeature"
)

func paddedHopTCP(port uint16, hopLength byte, body, padding []byte) []byte {
	hopBytes := (int(hopLength) + 1) * 8
	frame := make([]byte, 14+40+hopBytes+20+len(body)+len(padding))
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	ip := frame[14:]
	ip[0], ip[6], ip[7], ip[23], ip[39] = 0x60, 0, 64, 1, 2
	binary.BigEndian.PutUint16(ip[4:6], uint16(hopBytes+20+len(body)))
	ip[40], ip[41] = 6, hopLength // Hop-by-Hop options are all Pad1.
	tcp := ip[40+hopBytes:]
	binary.BigEndian.PutUint16(tcp, 40000)
	binary.BigEndian.PutUint16(tcp[2:], port)
	tcp[12], tcp[13] = 0x50, 0x10
	copy(tcp[20:], body)
	copy(tcp[20+len(body):], padding)
	return frame
}

func TestObservationPaddedHopByHopTCP(t *testing.T) {
	hello := append([]byte{22, 3, 3, 0, 38, 1, 0, 0, 34, 3, 3}, make([]byte, 32)...)
	for _, tc := range []struct {
		name string
		port uint16
		body []byte
		want string
	}{
		{"HTTP", 80, []byte("GET / HTTP/1.1\r\n"), `"payload_packets":1,"bursts":[[0,0,1,16]],"parser":"HEADER","meta":["HTTP_REQUEST",1,0]`},
		{"TLS", 443, hello, `"payload_packets":1,"bursts":[[0,0,1,43]],"parser":"HEADER","meta":["TLS_CLIENT_HELLO",3,0]`},
		{"ACK", 80, nil, `"payload_packets":0,"bursts":[],"parser":"NONE","meta":[]`},
		{"short TLS", 443, hello[:42], `"payload_packets":1,"bursts":[[0,0,1,42]],"parser":"INCOMPLETE","meta":[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := paddedHopTCP(tc.port, 0, tc.body, make([]byte, 8))
			control := bytes.Clone(frame)
			control[14+6] = 60 // Destination Options: same TCP segment, no decoder overrun.
			want := observationDelivery(t, control, len(control))
			if !strings.Contains(want.C2Observation, `"state":"COMPLETE",`+tc.want) || want.PayloadHash != payloadfeature.Compute(tc.body).Hash {
				t.Fatal("invalid destination-options control")
			}
			got := observationDelivery(t, frame, len(frame))
			if got.TransportPayloadPacketCount == nil {
				t.Fatal("missing TCP parent count")
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("padding changed delivered parent or observation; payload count=%d, complete=%t", *got.TransportPayloadPacketCount, strings.Contains(got.C2Observation, `"COMPLETE"`))
			}
		})
	}
}

func decodePaddedTCP(t *testing.T, frame []byte) packet.Packet {
	t.Helper()
	d := newPacketDecoder()
	d.retainRawFrame = true
	info := gopacket.CaptureInfo{Timestamp: time.Unix(100, 1), CaptureLength: len(frame), Length: len(frame)}
	p, err := d.Decode(frame, info, "test", nil)
	if err != nil || p.EvidenceComplete || p.ObservationComplete {
		t.Fatal("legacy framing changed")
	}
	return p
}

func TestObservationPaddedHopByHopFirstPayload(t *testing.T) {
	body := []byte("GET / HTTP/1.1\r\n")
	ack := decodePaddedTCP(t, paddedHopTCP(80, 0, nil, make([]byte, 12)))
	data := decodePaddedTCP(t, paddedHopTCP(80, 0, body, make([]byte, 12)))
	a := flow.NewAggregator("test", "on", time.Minute)
	a.EnableObservations(flow.NewObservationBudget(4096, 1<<20))
	a.Add(ack)
	data.Timestamp = ack.Timestamp.Add(10 * time.Microsecond)
	a.Add(data)
	ack.Timestamp = data.Timestamp.Add(time.Second)
	a.Add(ack)
	r := a.Flush()[0]
	if r.PacketCount != 3 || r.PayloadPacketCount != 1 || r.MinPayloadLength != 0 || r.MaxPayloadLength != 16 || r.AvgPayloadLength != 16.0/3 {
		t.Fatal("padded ACK counted as data")
	}
	if r.FirstPayloadHash != payloadfeature.Compute(body).Hash || r.LastPayloadHash != r.FirstPayloadHash || !strings.Contains(r.C2Observation, `"bursts":[[10,10,1,16]],"parser":"HEADER","meta":["HTTP_REQUEST",1,0]`) {
		t.Fatal("link padding changed first/last payload or burst timing")
	}
}

func TestObservationPaddedHopByHopIsolation(t *testing.T) {
	body := []byte("GET / HTTP/1.1\r\n")
	pad := make([]byte, 32)
	copy(pad, "Host: example.test\r\n\r\n")
	frame := paddedHopTCP(80, 3, body, pad)
	original := bytes.Clone(frame)
	p := decodePaddedTCP(t, frame)
	parsed, err := metadata.Parse(80, p.Payload)
	if err != nil || parsed.HTTP == nil || parsed.HTTP.Host == "" {
		t.Fatal("fixture did not reproduce shared metadata parsed through padding")
	}
	on := flow.NewAggregatorWithPayloadPreview("test", "on", time.Minute, 256)
	on.EnableObservations(flow.NewObservationBudget(4096, 1<<20))
	off := flow.NewAggregatorWithPayloadPreview("test", "off", time.Minute, 256)
	on.AddWithMetadata(p, parsed)
	off.AddWithMetadata(p, parsed)
	legacy, observed := off.Flush()[0], on.Flush()[0]
	full := append(bytes.Clone(body), pad...)
	if !bytes.Equal(p.Payload, full) || !bytes.Equal(p.RawFrame, original) || !bytes.Equal(frame, original) {
		t.Fatal("shared packet or retained frame changed")
	}
	if legacy.C2Observation != "" || legacy.PayloadSampleHex != hex.EncodeToString(full) || legacy.FirstPayloadHash != payloadfeature.Compute(full).Hash || legacy.ProtocolMetadata.HTTP == nil {
		t.Fatal("disabled processing changed")
	}
	if observed.PayloadSampleHex != hex.EncodeToString(body) || observed.ProtocolMetadata.Kind != "" || observed.AvgPayloadLength != float64(len(body)) {
		t.Error("link padding entered the observed preview, protocol metadata or statistics")
	}
}

func TestObservationPaddedHopByHopRefusals(t *testing.T) {
	base := paddedHopTCP(80, 0, nil, make([]byte, 8))
	partialTCP := bytes.Clone(base)
	partialTCP[14+40+8+12] = 0x60 // Only link padding would complete the TCP header.
	badOption := bytes.Clone(base)
	badOption[14+42], badOption[14+43] = 1, 5 // PadN overruns the eight-byte extension.
	fragment := paddedHopTCP(80, 1, nil, make([]byte, 8))
	fragment[14+40], fragment[14+41], fragment[14+48] = 44, 0, 6
	for _, tc := range []struct {
		frame []byte
		wire  int
	}{
		{base, len(base) + 1}, {partialTCP, len(partialTCP)}, {badOption, len(badOption)}, {fragment, len(fragment)},
	} {
		got := observationDelivery(t, tc.frame, tc.wire)
		if !strings.Contains(got.C2Observation, `"state":"UNSUPPORTED","payload_packets":null`) {
			t.Error("accepted truncated, inconsistent or fragmented framing")
		}
	}
	short := base[:len(base)-1]
	_, err := decodePacket(short, gopacket.CaptureInfo{CaptureLength: len(short), Length: len(short)}, "test", nil)
	if !errors.Is(err, ErrMalformedPacket) {
		t.Fatal("legacy decoder drop was not preserved")
	}
}
