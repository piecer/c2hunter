package flow

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"c2hunter/sensor/internal/packet"
)

func checkHeader(t *testing.T, protocol packet.Protocol, port uint16, body []byte, want string) {
	t.Helper()
	p := observedPacket(string(body))
	p.Protocol, p.SourcePort = protocol, port
	p.WireLength = 60 + len(body)
	p.CapturedLength = p.WireLength
	got := observeOne(NewObservationBudget(20, 65536), p)
	parser, meta := "HEADER", want
	if want == "INCOMPLETE" || want == "UNSUPPORTED" {
		parser, meta = want, "[]"
	}
	if !strings.HasSuffix(got, fmt.Sprintf(`"parser":%q,"meta":%s}`, parser, meta)) {
		t.Errorf("port %d length %d: expected %s", port, len(body), want)
	}
}

func TestObservationHTTPStrictFirstLine(t *testing.T) {
	for i, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"} {
		checkHeader(t, packet.TCP, 8080, []byte(method+" /~ HTTP/1.0\r\n"), fmt.Sprintf(`["HTTP_REQUEST",%d,0]`, i+1))
	}
	for _, line := range []string{"GET  HTTP/1.1\r\n", "GET  / HTTP/1.1\r\n", "GET / x HTTP/1.1\r\n", "GET /\t HTTP/1.1\r\n", "GET /\x7f HTTP/1.1\r\n", "GET / HTTP/1.2\r\n", "GET / HTTP/1.0\n", "CONNECT / HTTP/1.1\r\n", "HTTP/1.0 099\r\n", "HTTP/1.1 2a0\r\n", "HTTP/1.0 600\r\n", "HTTP/1.0 200x\r\n", "HTTP/1.1 200 \x80\r\n"} {
		checkHeader(t, packet.TCP, 80, []byte(line), "INCOMPLETE")
	}
	for _, code := range []int{100, 599} {
		checkHeader(t, packet.TCP, 80, fmt.Appendf(nil, "HTTP/1.1 %d\r\n", code), fmt.Sprintf(`["HTTP_RESPONSE",%d,0]`, code))
	}
	full := make([]byte, 16384)
	copy(full, "GET / HTTP/1.1\r\n")
	checkHeader(t, packet.TCP, 80, full, `["HTTP_REQUEST",1,0]`)
	checkHeader(t, packet.TCP, 80, append(full, 0), "INCOMPLETE")
	checkHeader(t, packet.UDP, 80, full, "UNSUPPORTED")
	checkHeader(t, packet.TCP, 53, full, "UNSUPPORTED")
}

func TestObservationDNSBounds(t *testing.T) {
	dns := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1}
	for _, change := range [][2]byte{{2, 2}, {2, 8}, {3, 1}, {5, 0}, {5, 2}, {12, 64}, {12, 192}, {16, 0}, {18, 2}} {
		bad := bytes.Clone(dns)
		bad[change[0]] = change[1]
		checkHeader(t, packet.UDP, 53, bad, "INCOMPLETE")
	}
	checkHeader(t, packet.UDP, 53, dns[:18], "INCOMPLETE")
	for _, n := range []int{61, 62} {
		data := bytes.Clone(dns[:12])
		for _, count := range []int{63, 63, 63, n} {
			data = append(data, byte(count))
			data = append(data, bytes.Repeat([]byte{'x'}, count)...)
		}
		data = append(data, 0, 255, 255, 0, 1)
		want := `["DNS_QUERY",65535,0]`
		if n == 62 {
			want = "INCOMPLETE"
		}
		checkHeader(t, packet.UDP, 53, data, want)
	}
}

func TestObservationTLSBounds(t *testing.T) {
	good := append([]byte{22, 3, 4, 0, 38, 1, 0, 0, 34, 3, 3}, make([]byte, 32)...)
	checkHeader(t, packet.TCP, 8443, append(good, 0), `["TLS_CLIENT_HELLO",4,0]`)
	for _, change := range [][2]byte{{0, 23}, {1, 2}, {2, 5}, {4, 39}, {4, 37}, {5, 3}, {6, 1}, {8, 33}, {8, 35}} {
		bad := bytes.Clone(good)
		bad[change[0]] = change[1]
		checkHeader(t, packet.TCP, 443, bad, "INCOMPLETE")
	}
	for i := 1; i < len(good); i++ {
		checkHeader(t, packet.TCP, 443, good[:i], "INCOMPLETE")
	}
}

func TestObservationFirstPayloadAcrossIdle(t *testing.T) {
	a := NewAggregator("test", "capture", time.Second)
	a.EnableObservations(NewObservationBudget(32, 65536))
	p := observedPacket("")
	p.DestinationPort = 80
	a.Add(p)
	p.Payload = []byte("GE")
	a.Add(p)
	p.Payload = []byte("GET / HTTP/1.1\r\n")
	a.Add(p)
	p.Timestamp = p.Timestamp.Add(time.Second)
	expired := a.Add(p)
	if len(expired) != 1 || !strings.Contains(expired[0].C2Observation, `"parser":"INCOMPLETE","meta":[]`) {
		t.Fatal("rescanned a later payload or combined packets")
	}
	clear(p.Payload)
	if !strings.Contains(a.Flush()[0].C2Observation, `"meta":["HTTP_REQUEST",1,0]`) {
		t.Fatal("failed first-payload snapshot on idle split")
	}
}

func FuzzObservationFirstPayload(f *testing.F) {
	f.Add(byte(0), []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 192, 12, 0, 1, 0, 1})
	f.Add(byte(1), []byte("GET / HTTP/1.1\r\n"))
	f.Add(byte(2), []byte{22, 3, 3, 0, 255, 1, 255, 255, 255})
	f.Add(byte(1), make([]byte, 16385))
	f.Fuzz(func(t *testing.T, selector byte, body []byte) {
		if len(body) > 65535 {
			return
		}
		p := observedPacket(string(body))
		p.WireLength = len(body) + 60
		p.CapturedLength = p.WireLength
		p.DestinationPort = []uint16{53, 80, 443}[selector%3]
		if p.DestinationPort == 53 {
			p.Protocol = packet.UDP
		}
		value := observeOne(NewObservationBudget(16, 1<<16), p)
		if len(value) == 0 || len(value) > 4000 || strings.ContainsAny(value, "\r\n\\ ") {
			t.Fatal("invalid wire alphabet or length")
		}
		if len(body) > 16384 && !strings.Contains(value, `"parser":"INCOMPLETE"`) {
			t.Fatal("oversized payload parsed")
		}
	})
}
