package capture

import (
	"encoding/binary"

	"github.com/google/gopacket/layers"

	"c2hunter/sensor/internal/packet"
)

// The legacy evidence flag permits a short UDP length and rejects every IPv6
// extension. Check this transport independently without changing that behavior.
func (d *packetDecoder) observationFraming(p packet.Packet, captured int) (bool, uint16) {
	if p.CapturedLength != p.WireLength || captured != p.CapturedLength {
		return false, 0
	}
	ip := d.ethernet.Payload
	if decodedLayer(d.decoded, layers.LayerTypeDot1Q) {
		ip = d.vlan.Payload
	}
	if int(p.IPLength) > len(ip) {
		return false, 0
	}
	proto, length := observationTransport(ip[:p.IPLength], p.IPVersion)
	switch p.Protocol {
	case packet.UDP:
		return proto == 17 && length == int(d.udp.Length) && length == 8+len(p.Payload), 0
	case packet.TCP:
		if proto != 6 || d.tcp.DataOffset < 5 {
			return false, 0
		}
		extra := int(d.tcp.DataOffset)*4 + len(p.Payload) - length
		if extra > 0 {
			return false, d.hopByHopPadding(ip, p, extra)
		}
		return extra == 0, 0
	}
	return false, 0
}

// gopacket removes the first Hop-by-Hop header before applying the IPv6
// payload length. Only accept that exact overrun, starting at the IP end
// in the original frame, with all options and the TCP header inside it.
func (d *packetDecoder) hopByHopPadding(ip []byte, p packet.Packet, extra int) uint16 {
	hop := d.ip6.HopByHop
	if p.IPVersion != 6 || hop == nil || ip[6] != 0 || extra != hop.ActualLength {
		return 0
	}
	if extra > len(ip)-int(p.IPLength) || extra > len(d.tcp.Payload) {
		return 0
	}
	if &d.tcp.Payload[len(d.tcp.Payload)-extra] != &ip[p.IPLength] {
		return 0
	}
	n := 2
	for _, option := range hop.Options {
		n += option.ActualLength
	}
	if n != extra {
		return 0
	}
	return (uint16(hop.HeaderLength) + 1) * 8
}

func observationTransport(ip []byte, version uint8) (byte, int) {
	if version == 4 {
		if len(ip) < 20 || ip[0]>>4 != 4 || int(binary.BigEndian.Uint16(ip[2:4])) != len(ip) || binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
			return 0, 0
		}
		return ip[9], len(ip) - int(ip[0]&15)*4
	}
	if len(ip) < 40 || ip[0]>>4 != 6 || len(ip) == 40 {
		return 0, 0
	}
	return observationIPv6Transport(ip[6], ip[40:])
}

func observationIPv6Transport(next byte, data []byte) (byte, int) {
	// Match the bounded packet parser: no ESP, fragment (even atomic), or
	// unknown extension can supply positive evidence.
	for range 8 {
		if len(data) < 2 {
			return 0, 0
		}
		var n int
		switch next {
		case 0, 43, 60:
			n = (int(data[1]) + 1) * 8
		case 51:
			n = (int(data[1]) + 2) * 4
		default:
			return next, len(data)
		}
		if n > len(data) {
			return 0, 0
		}
		if (next == 0 || next == 60) && !observationOptionsFit(data[2:n]) {
			return 0, 0
		}
		next, data = data[0], data[n:]
	}
	return next, len(data)
}

// Check only framing within this extension, never the next header or link padding.
func observationOptionsFit(options []byte) bool {
	for len(options) > 0 {
		if options[0] == 0 { // Pad1 has no length byte.
			options = options[1:]
			continue
		}
		if len(options) < 2 || int(options[1]) > len(options)-2 {
			return false
		}
		options = options[2+int(options[1]):]
	}
	return true
}
