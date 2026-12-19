package flow

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"sort"
	"sync"
	"time"

	"c2hunter/sensor/internal/metadata"
	"c2hunter/sensor/internal/packet"
)

const (
	maxObservationInteger = 1<<53 - 1
	maxObservationLength  = 4000
	observationOverhead   = 64
	limitMarker           = `{"v":1,"kind":"AGGREGATE","state":"LIMIT","payload_packets":null,"bursts":[],"parser":"UNSUPPORTED","meta":[]}`
)

type observationPeer [2]netip.Addr

// ObservationBudget belongs to one capture assignment, not one interface.
// Aggregators own their records; only admission needs synchronization.
type ObservationBudget struct {
	mu          sync.Mutex
	grant       [2]int
	rows, bytes int
	packets     uint64
	active      int
	peers       map[observationPeer]uint8
}

func NewObservationBudget(rows int, bytes int) *ObservationBudget {
	if rows < 2 || rows > 4096 || bytes < 512 || bytes > 1<<20 {
		return nil
	}
	return &ObservationBudget{grant: [2]int{rows, bytes}, rows: rows, bytes: bytes}
}

// SameGrant compares only the immutable offer, never its remaining credit.
func (b *ObservationBudget) SameGrant(next *ObservationBudget) bool {
	return b != nil && next != nil && b.grant == next.grant
}

func (b *ObservationBudget) available() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rows > 0
}

func (b *ObservationBudget) acquire(key Key) *observationTracker {
	b.mu.Lock()
	defer b.mu.Unlock()
	peer := observationPeer{key.SourceIP, key.DestinationIP}
	if b.rows <= 1 || b.active >= 2048 || b.peers[peer] >= 8 {
		return nil
	}
	if b.peers == nil {
		b.peers = make(map[observationPeer]uint8)
	}
	b.active++
	b.peers[peer]++
	return &observationTracker{}
}

func (b *ObservationBudget) release(key Key) {
	b.active--
	if b.active == 0 {
		// A retired grant can outlive its interfaces. Retain credit, not index capacity.
		b.peers = nil
		return
	}
	peer := observationPeer{key.SourceIP, key.DestinationIP}
	b.peers[peer]--
	if b.peers[peer] == 0 {
		delete(b.peers, peer)
	}
}

// EnableObservations is an opt-in before the first packet of a stream.
func (a *Aggregator) EnableObservations(b *ObservationBudget) {
	if len(a.active) == 0 && a.observations == nil {
		a.observations = b
	}
}

// SetObservationRoom supplies the remaining space in a legacy batch item.
// Measure the record before reserving credit; an omitted field costs nothing.
func (a *Aggregator) SetObservationRoom(room func(Record) int) {
	if a.observations != nil {
		a.observationRoom = room
	}
}

type observationTracker struct {
	header  headerFact
	bursts  [128][4]uint64
	n       int
	last    time.Duration
	sampled bool
}

type observationWire struct {
	Version int         `json:"v"`
	Kind    string      `json:"kind"`
	State   string      `json:"state"`
	Packets *uint64     `json:"payload_packets"`
	Bursts  [][4]uint64 `json:"bursts"`
	Parser  string      `json:"parser"`
	Meta    []any       `json:"meta"`
}

// Narrow only this aggregator's packet copy. The same input and metadata
// can also go to legacy jobs or raw storage on the shared reader.
func (a *Aggregator) applyObservationFraming(p *packet.Packet, parsed *metadata.Metadata) {
	if a.observations == nil || p.ObservationPadding == 0 {
		return
	}
	end := len(p.Payload) - int(p.ObservationPadding)
	if end < 0 || p.IPVersion != 6 || p.Protocol != packet.TCP || p.CapturedLength != p.WireLength {
		return
	}
	p.Payload = p.Payload[:end:end]
	p.ObservationComplete = true

	// Never inherit a header completed by padding. Reuse only the parser
	// already selected by the caller; Add without metadata stays that way.
	var port uint16
	switch parsed.Kind {
	case metadata.KindDNS:
		port = 53
	case metadata.KindHTTP:
		port = 80
	case metadata.KindTLS:
		port = 443
	case metadata.KindUnknown:
		port = 0
	default:
		return
	}
	*parsed, _ = metadata.Parse(port, p.Payload)
}

// Called before the legacy payload count advances. Empty packets never
// allocate detailed state, nor can they create or split a burst.
func (a *Aggregator) observe(r *Record, p packet.Packet) {
	if a.observations == nil || r.observationInvalid {
		return
	}
	if !p.ObservationComplete || (p.Protocol != packet.TCP && p.Protocol != packet.UDP) || len(p.Payload) > p.WireLength || len(p.Payload) > 65535 {
		r.observationInvalid = true
		return
	}
	if len(p.Payload) == 0 {
		return
	}
	if r.PayloadPacketCount == 0 {
		r.tracker = a.observations.acquire(r.Key)
		if r.tracker != nil {
			r.tracker.header = firstPayloadHeader(p)
		}
	}
	if r.tracker != nil {
		r.tracker.add(p.Timestamp.Sub(r.StartTime), uint64(len(p.Payload)))
	}
}

func (t *observationTracker) add(at time.Duration, size uint64) {
	if t.sampled || at < t.last || at > 365*24*time.Hour {
		t.sampled = true
		return
	}
	t.last = at
	us := uint64(at.Microseconds()) // #nosec G115 -- nondecreasing from zero, capped at one year
	if t.n > 0 && us-t.bursts[t.n-1][1] <= 50000 {
		b := &t.bursts[t.n-1]
		if b[3] > maxObservationInteger-size {
			t.sampled = true
			return
		}
		b[1] = us
		b[2]++
		b[3] += size
		return
	}
	if t.n == len(t.bursts) {
		t.sampled = true
		return
	}
	t.bursts[t.n] = [4]uint64{us, us, 1, size}
	t.n++
}

func (a *Aggregator) finishObservations(records []Record) {
	if a.observations == nil {
		return
	}
	for i := range records {
		r := &records[i]
		room := 4096
		if a.observationRoom != nil && a.observations.available() {
			room = a.observationRoom(*r)
		}
		r.C2Observation = a.observations.publish(r, room)
		r.tracker = nil
	}
}

func (r *Record) observationWire() observationWire {
	w := observationWire{Version: 1, Kind: "AGGREGATE", State: "COMPLETE", Packets: &r.PayloadPacketCount, Bursts: [][4]uint64{}, Parser: "NONE", Meta: []any{}}
	if r.observationInvalid {
		w.State, w.Packets, w.Parser = "UNSUPPORTED", nil, "UNSUPPORTED"
	} else if r.tracker == nil && r.PayloadPacketCount > 0 {
		w.State, w.Packets, w.Parser = "LIMIT", nil, "UNSUPPORTED"
	} else if t := r.tracker; t != nil {
		w.Bursts = t.bursts[:t.n]
		t.header.apply(&w)
		if t.sampled {
			w.State = "SAMPLED"
		}
	}
	return w
}

func (w observationWire) encode() []byte {
	// All fields have closed types and only constants enter the string slots.
	data, _ := json.Marshal(w)
	if len(data) <= maxObservationLength {
		return data
	}
	// Drop whole trailing bursts, never individual bytes of an event. The
	// shortened state label can itself free a byte; still drop >=1 event.
	w.State = "SAMPLED"
	bursts := w.Bursts
	n := sort.Search(len(bursts), func(i int) bool {
		w.Bursts = bursts[:i+1]
		candidate, _ := json.Marshal(w)
		return len(candidate) > maxObservationLength
	})
	w.Bursts = bursts[:min(n, len(bursts)-1)]
	data, _ = json.Marshal(w)
	return data
}

// Compact ASCII has no other escaped characters; this is the exact extra
// encoding/json cost, distinct from the conservative persistent grant charge.
func observationDelta(data []byte) int {
	return len(`,"c2_observation":""`) + len(data) + bytes.Count(data, []byte{'"'})
}

func (b *ObservationBudget) publish(r *Record, room int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.tracker != nil {
		b.release(r.Key)
	}
	if b.rows == 0 {
		return ""
	}
	w := r.observationWire()
	var packets uint64
	if w.Packets != nil {
		packets = *w.Packets
	}
	data := w.encode()
	charge := len(data) + observationOverhead
	if b.rows == 1 || charge+len(limitMarker)+observationOverhead > b.bytes || packets > maxObservationInteger-b.packets {
		if observationDelta([]byte(limitMarker)) > room {
			return ""
		}
		b.rows = 0
		b.bytes -= len(limitMarker) + observationOverhead
		return limitMarker
	}
	if observationDelta(data) > room {
		return ""
	}
	b.rows--
	b.bytes -= charge
	b.packets += packets
	return string(data)
}
