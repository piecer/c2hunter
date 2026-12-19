package flow

import (
	"bytes"
	"encoding/binary"

	"c2hunter/sensor/internal/packet"
)

// Only fixed codes from the first positive payload survive packet dispatch.
// An empty kind on an eligible port means incomplete, never a later retry.
type headerFact struct {
	kind         string
	code, detail int
}

func firstPayloadHeader(p packet.Packet) headerFact {
	hasPort := func(port uint16) bool { return p.SourcePort == port || p.DestinationPort == port }
	var parse func([]byte) headerFact
	switch {
	case p.Protocol == packet.UDP && hasPort(53):
		parse = dnsQuestion
	case p.Protocol == packet.TCP:
		parse = tcpHeaderParser(hasPort, p.Payload)
	}
	if parse == nil {
		return headerFact{kind: "UNSUPPORTED"}
	}
	if len(p.Payload) > 16384 {
		return headerFact{}
	}
	return parse(p.Payload)
}

func tcpHeaderParser(hasPort func(uint16) bool, payload []byte) func([]byte) headerFact {
	http := hasPort(80) || hasPort(8000) || hasPort(8080)
	tls := hasPort(443) || hasPort(8443)
	// If both endpoints match, only TLS handshake framing can start with 22.
	if tls && (!http || (len(payload) > 0 && payload[0] == 22)) {
		return tlsHello
	}
	if http {
		return httpLine
	}
	return nil
}

func (h headerFact) apply(w *observationWire) {
	switch h.kind {
	case "":
		w.Parser = "INCOMPLETE"
	case "UNSUPPORTED":
		w.Parser = "UNSUPPORTED"
	default:
		w.Parser = "HEADER"
		w.Meta = []any{h.kind, h.code, h.detail}
	}
}

func dnsQuestion(data []byte) headerFact {
	if len(data) < 17 || data[2]&0x7a != 0 || binary.BigEndian.Uint16(data[4:6]) != 1 {
		return headerFact{}
	}
	question := dnsQuestionOffset(data[12:])
	if question == 0 || len(data) < 12+question+4 {
		return headerFact{}
	}
	fields := data[12+question:]
	qtype := int(binary.BigEndian.Uint16(fields))
	if qtype == 0 || binary.BigEndian.Uint16(fields[2:]) != 1 {
		return headerFact{}
	}
	rcode := int(data[3] & 15)
	if data[2]&0x80 != 0 {
		return headerFact{"DNS_RESPONSE", qtype, rcode}
	}
	if rcode != 0 {
		return headerFact{}
	}
	return headerFact{"DNS_QUERY", qtype, 0}
}

func dnsQuestionOffset(qname []byte) int {
	// Walk only uncompressed labels. Never follow a pointer or store a name.
	for i := 0; i < len(qname) && i < 255; {
		size := int(qname[i])
		if size == 0 {
			return i + 1
		}
		if size > 63 {
			return 0
		}
		i += size + 1
	}
	return 0
}

func httpLine(data []byte) headerFact {
	line, _, ok := bytes.Cut(data, []byte("\r\n"))
	if !ok {
		return headerFact{}
	}
	first, rest, ok := bytes.Cut(line, []byte(" "))
	if !ok {
		return headerFact{}
	}
	if httpVersion(first) {
		return httpStatus(rest)
	}
	target, version, ok := bytes.Cut(rest, []byte(" "))
	if !ok || !httpVersion(version) || len(target) == 0 || !visible(target, 33) {
		return headerFact{}
	}
	for i, name := range [...]string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"} {
		if string(first) == name {
			return headerFact{"HTTP_REQUEST", i + 1, 0}
		}
	}
	return headerFact{}
}

func httpVersion(v []byte) bool {
	return string(v) == "HTTP/1.0" || string(v) == "HTTP/1.1"
}

func visible(b []byte, low byte) bool {
	for _, c := range b {
		if c < low || c > 126 {
			return false
		}
	}
	return true
}

func httpStatus(rest []byte) headerFact {
	code, reason, _ := bytes.Cut(rest, []byte(" "))
	if len(code) != 3 || !visible(reason, 32) {
		return headerFact{}
	}
	status := 0
	for _, c := range code {
		if c < '0' || c > '9' {
			return headerFact{}
		}
		status = status*10 + int(c-'0')
	}
	if status < 100 || status > 599 {
		return headerFact{}
	}
	return headerFact{"HTTP_RESPONSE", status, 0}
}

func tlsHello(data []byte) headerFact {
	if len(data) < 9 || data[0] != 22 || data[1] != 3 || data[2] > 4 {
		return headerFact{}
	}
	record := int(binary.BigEndian.Uint16(data[3:5]))
	message := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	if record > len(data)-5 || message < 34 || message+4 > record {
		return headerFact{}
	}
	switch data[5] {
	case 1:
		return headerFact{"TLS_CLIENT_HELLO", int(data[2]), 0}
	case 2:
		return headerFact{"TLS_SERVER_HELLO", int(data[2]), 0}
	default:
		return headerFact{}
	}
}
