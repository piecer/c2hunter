package flowbatch

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
)

var errObservation = errors.New("invalid delivery observation")

// A spool digest binds bytes, not their meaning. Recheck the same closed
// aggregate grammar on creation and replay; never reconstruct the HTTP body.
type storedObservation struct {
	Version int               `json:"v"`
	Kind    string            `json:"kind"`
	State   string            `json:"state"`
	Packets *uint64           `json:"payload_packets"`
	Bursts  [][4]uint64       `json:"bursts"`
	Parser  string            `json:"parser"`
	Meta    []json.RawMessage `json:"meta"`
}

func marshalCheckedFlows(rows []FlowRecord) ([]byte, error) {
	var count, charge int
	var packets uint64
	for i := range rows {
		r := &rows[i]
		value := r.C2Observation
		if value == "" {
			continue
		}
		count++
		charge += len(value) + 64
		if count > 4096 || charge > 1<<20 || len(value) > 4000 {
			return nil, errObservation
		}
		var w storedObservation
		if json.Unmarshal([]byte(value), &w) != nil || !w.valid(r) {
			return nil, errObservation
		}
		// Exact re-encoding also rules out duplicate/unknown keys, omitted
		// members, reordered or padded tokens, and repaired array lengths.
		canonical, err := json.Marshal(w)
		if err != nil || string(canonical) != value {
			return nil, errObservation
		}
		if w.Packets != nil {
			packets += *w.Packets
			if packets > MaxDeliveryInteger {
				return nil, errObservation
			}
		}
	}
	return json.Marshal(rows)
}

// An explicit empty string is not omission even if omitempty would remove it
// before computing the typed flow digest. Null already fails closedValue.
func closedMember(d *json.Decoder, name string, v reflect.Value) error {
	if err := closedValue(d, v); err != nil {
		return err
	}
	if name == "c2_observation" && (v.Len() == 0 || v.Len() > 4000) {
		return errObservation
	}
	return nil
}

func (w storedObservation) valid(r *FlowRecord) bool {
	if w.Version != 1 || w.Kind != "AGGREGATE" || w.Bursts == nil || w.Meta == nil || len(w.Bursts) > 128 {
		return false
	}
	if w.State == "UNSUPPORTED" || w.State == "LIMIT" {
		return w.Packets == nil && len(w.Bursts) == 0 && w.Parser == "UNSUPPORTED" && len(w.Meta) == 0
	}
	return w.validCount(r) && w.validBursts(r) && w.validParser(r)
}

func (w storedObservation) validCount(r *FlowRecord) bool {
	if (r.Protocol != "TCP" && r.Protocol != "UDP") || w.Packets == nil {
		return false
	}
	n := *w.Packets
	return n <= MaxDeliveryInteger && n <= r.PacketCount && (r.TransportPayloadPacketCount == nil || *r.TransportPayloadPacketCount == n)
}

func (w storedObservation) validBursts(r *FlowRecord) bool {
	var count, total, last uint64
	end := math.Ceil(min(r.DurationSeconds, 31536000) * 1e6)
	for i, b := range w.Bursts {
		if !validBurst(b, end) || (i > 0 && b[0] <= last+50000) {
			return false
		}
		last = b[1]
		count += b[2]
		total += b[3]
	}
	if total > r.TotalBytes {
		return false
	}
	return w.State == "COMPLETE" && count == *w.Packets || w.State == "SAMPLED" && count < *w.Packets
}

func validBurst(b [4]uint64, end float64) bool {
	start, stop, n, size := b[0], b[1], b[2], b[3]
	if start > stop || float64(stop) > end || n == 0 || n > size || size > MaxDeliveryInteger {
		return false
	}
	// Divide rounded up instead of overflowing n*65535 or n*50000.
	return (size+65534)/65535 <= n && (stop-start+49999)/50000 < n
}

type observationServices struct{ dns, http, tls bool }

func servicesFor(r *FlowRecord) observationServices {
	has := func(port uint16) bool { return r.SourcePort == port || r.DestinationPort == port }
	return observationServices{
		dns:  r.Protocol == "UDP" && has(53),
		http: r.Protocol == "TCP" && (has(80) || has(8000) || has(8080)),
		tls:  r.Protocol == "TCP" && (has(443) || has(8443)),
	}
}

func (w storedObservation) validParser(r *FlowRecord) bool {
	if *w.Packets == 0 {
		return w.Parser == "NONE" && len(w.Meta) == 0
	}
	services := servicesFor(r)
	if !services.dns && !services.http && !services.tls {
		return w.Parser == "UNSUPPORTED" && len(w.Meta) == 0
	}
	if w.Parser != "HEADER" {
		return w.Parser == "INCOMPLETE" && len(w.Meta) == 0
	}
	return w.validHeader(services)
}

func (w storedObservation) validHeader(services observationServices) bool {
	if len(w.Meta) != 3 || string(w.Meta[1]) == "null" || string(w.Meta[2]) == "null" {
		return false
	}
	var code, detail uint16
	if json.Unmarshal(w.Meta[1], &code) != nil || json.Unmarshal(w.Meta[2], &detail) != nil {
		return false
	}
	kind := string(w.Meta[0])
	if services.dns {
		query := kind == `"DNS_QUERY"` && detail == 0
		response := kind == `"DNS_RESPONSE"` && detail <= 15
		return code > 0 && (query || response) && w.headerFits(17)
	}
	return detail == 0 && w.validTCPHeader(services, kind, code)
}

func (w storedObservation) validTCPHeader(services observationServices, kind string, code uint16) bool {
	switch kind {
	case `"HTTP_REQUEST"`:
		for i, method := range [...]string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"} {
			if int(code) == i+1 {
				return services.http && w.headerFits(uint64(len(method))+13) // " / HTTP/1.0\r\n"
			}
		}
		return false
	case `"HTTP_RESPONSE"`:
		return services.http && code >= 100 && code <= 599 && w.headerFits(14)
	case `"TLS_CLIENT_HELLO"`, `"TLS_SERVER_HELLO"`:
		return services.tls && code <= 4 && w.headerFits(43)
	default:
		return false
	}
}

func (w storedObservation) headerFits(minimum uint64) bool {
	if len(w.Bursts) == 0 {
		return true // Empty SAMPLED prefix: no first length is known.
	}
	// validBurst already established size >= n >= 1. The other n-1 payloads
	// contribute 1..65535 bytes each; divide rounded up to avoid overflow.
	others, size := w.Bursts[0][2]-1, w.Bursts[0][3]
	return size-others >= minimum && (size <= 16384 || (size-16384+65534)/65535 <= others)
}
