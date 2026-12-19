package flowbatch

import (
	"bytes"
	"encoding/json"
	"errors"
)

// An array is disjoint from both v1 and legacy objects. The fixed header
// plus closing bracket is shorter than the v1 wrapper even before base64.
const observedSpoolVersion = "flow-batch-spool-v2"
const observedPrefix = `["` + observedSpoolVersion + `","`

var errObservedStorage = errors.New("invalid observed delivery storage")

func hasObservations(rows []FlowRecord) bool {
	for i := range rows {
		if rows[i].C2Observation != "" {
			return true
		}
	}
	return false
}

func observedHeader(id, digest string) string {
	return observedPrefix + id + `","` + digest + `",`
}

func encodeObserved(d *preparedDelivery) []byte {
	header := observedHeader(d.batchID, d.wireSHA256)
	data := make([]byte, 0, len(header)+len(d.body)+1)
	data = append(data, header...)
	data = append(data, d.body...)
	return append(data, ']')
}

type legacyFlowsProbe struct{ present jsonPresence }

// Probe every occurrence of flows before the legacy projection can overwrite
// earlier arrays. Zero-sized rows let encoding/json match the same escaped and
// case-folded keys as FlowRecord without retaining another flow graph.
func (p *legacyFlowsProbe) UnmarshalJSON(data []byte) error {
	p.present = true
	var rows []struct {
		C2Observation forbiddenLegacyObservation `json:"c2_observation"`
	}
	return json.Unmarshal(data, &rows)
}

// A non-pointer field receives even explicit null. Reject on the first match.
type forbiddenLegacyObservation struct{}

func (forbiddenLegacyObservation) UnmarshalJSON([]byte) error { return errObservedStorage }

// A stripped observed request is not an empty legacy batch. Leave unrelated
// legacy extensions alone.
func (p deliveryProbe) strippedObserved(data []byte) bool {
	return bool(p.Delivery && p.Records && !p.Flows.present) && bytes.Contains(data, []byte(`"c2_observation"`))
}

func decodeObserved(data []byte) (Batch, error) {
	b, err := inspectObserved(data)
	if err != nil {
		return Batch{}, errObservedStorage
	}
	b.delivery.body = bytes.Clone(b.delivery.body)
	return b, nil
}

// The returned body borrows the frame until decodeObserved takes ownership.
// Check the same commitment, closed grammar and limits as the v1 reader.
func inspectObserved(data []byte) (Batch, error) {
	const idStart = len(observedPrefix)
	const digestStart = idStart + 64 + len(`","`)
	const bodyStart = digestStart + 64 + len(`",`)
	if len(data) <= bodyStart+1 || data[len(data)-1] != ']' {
		return Batch{}, errObservedStorage
	}
	id := string(data[idStart : idStart+64])
	digest := string(data[digestStart : digestStart+64])
	if string(data[:bodyStart]) != observedHeader(id, digest) {
		return Batch{}, errObservedStorage
	}
	return restoreDelivery(deliveryDisk{observedSpoolVersion, id, data[bodyStart : len(data)-1], digest})
}

// Compare against the typed rows already encoded for commitment validation.
// Never reconstruct, compact or replace the retained request on replay.
func canonicalObserved(body deliveryBody, rows, raw []byte) bool {
	if !hasObservations(body.Records) {
		return false
	}
	rest, prefix := bytes.CutPrefix(raw, []byte(`{"batch_id":"`+body.BatchID+`","records":`))
	rest, records := bytes.CutPrefix(rest, rows)
	origin, err := json.Marshal(body.Delivery)
	return prefix && records && err == nil && string(rest) == `,"delivery":`+string(origin)+`}`
}

// ObservedStorageID identifies only canonical observed frames. Other caller
// data stays opaque; an identified frame must match the enclosing spool ID.
func ObservedStorageID(data []byte) string {
	if !bytes.HasPrefix(data, []byte(observedPrefix)) {
		return ""
	}
	b, err := inspectObserved(data)
	if err != nil {
		return ""
	}
	return b.BatchID
}
