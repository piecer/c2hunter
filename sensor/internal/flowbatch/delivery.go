package flowbatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"c2hunter/sensor/internal/flow"
)

const DeliveryVersion = "flow-batch-custody-v1"
const spoolVersion = "flow-batch-spool-v1"
const maxDeliveryMetadata = 4096

// Detect reserved spool markers without retaining a second base64 body.
type jsonPresence bool

func (p *jsonPresence) UnmarshalJSON(_ []byte) error { *p = true; return nil }

type deliveryProbe struct {
	Version    jsonPresence     `json:"version"`
	Body       jsonPresence     `json:"body"`
	WireSHA256 jsonPresence     `json:"wire_sha256"`
	Delivery   jsonPresence     `json:"delivery"`
	Records    jsonPresence     `json:"records"`
	Flows      legacyFlowsProbe `json:"flows"`
}

var deliveryUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validateOrigin(d Delivery) error {
	if d.Version != DeliveryVersion || d.Sequence == 0 || d.Sequence > 9007199254740991 {
		return fmt.Errorf("invalid delivery version or sequence")
	}
	for _, id := range []string{d.CaptureID, d.BootID, d.StreamEpoch} {
		if !deliveryUUID.MatchString(id) {
			return fmt.Errorf("delivery IDs require canonical lowercase UUID text")
		}
	}
	metadata, err := json.Marshal(d)
	if err != nil || len(metadata) > maxDeliveryMetadata {
		return fmt.Errorf("delivery metadata exceeds limit")
	}
	return nil
}

// Delivery claims capture/stream origin, not exclusive job membership or completeness.
type Delivery struct {
	Version     string `json:"version"`
	CaptureID   string `json:"capture_id"`
	BootID      string `json:"boot_id"`
	StreamEpoch string `json:"stream_epoch"`
	Sequence    uint64 `json:"sequence"`
}

type deliveryBody struct {
	BatchID  string       `json:"batch_id"`
	Records  []FlowRecord `json:"records"`
	Delivery Delivery     `json:"delivery"`
}

type deliveryDisk struct {
	Version    string `json:"version"`
	BatchID    string `json:"batch_id"`
	Body       []byte `json:"body"`
	WireSHA256 string `json:"wire_sha256"`
}

type preparedDelivery struct {
	body        []byte
	batchID     string
	flowDigest  string
	wireSHA256  string
	sensorID    string
	recordCount int
	fromV1      bool
}

// NewWithDelivery is opt-in. New and runtime callers remain on the legacy path.
// The body is encoded once and never reconstructed on replay. Memory remains
// linear in the batch: retained body plus public flows, with transient JSON and
// base64 buffers. This API does not introduce a fixed whole-batch memory bound.
func NewWithDelivery(records []flow.Record, origin Delivery) (Batch, error) {
	if err := validateOrigin(origin); err != nil {
		return Batch{}, err
	}
	batch, err := New(records)
	if err != nil {
		return Batch{}, err
	}
	flowDigest := batch.BatchID
	batch.BatchID = deliveryID(origin, flowDigest)
	body, err := json.Marshal(deliveryBody{batch.BatchID, batch.Flows, origin})
	if err != nil {
		return Batch{}, err
	}
	// Detach nested pointers/slices from producer-owned records. Retain only one
	// public flow projection, never a second private flow graph.
	var detached deliveryBody
	if err := json.Unmarshal(body, &detached); err != nil {
		return Batch{}, err
	}
	batch.Flows = detached.Records
	batch.delivery = prepareDelivery(body, batch, flowDigest)
	return batch, nil
}

// The content digest is computed by New (or from decoded typed records), never
// accepted from an arbitrary caller. This is a Go producer commitment, not a
// cross-language canonicalization rule; receivers hash the entire wire body.
func deliveryID(origin Delivery, flowDigest string) string {
	identity, _ := json.Marshal(origin)
	h := sha256.New()
	h.Write([]byte("c2hunter/flow-batch-custody-v1\x00"))
	h.Write(identity)
	h.Write([]byte{0})
	h.Write([]byte(flowDigest))
	return hex.EncodeToString(h.Sum(nil))
}

func wireDigest(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func prepareDelivery(body []byte, batch Batch, flowDigest string) *preparedDelivery {
	sensor := ""
	if len(batch.Flows) > 0 {
		sensor = batch.Flows[0].SensorID
	}
	return &preparedDelivery{body: body, batchID: batch.BatchID, flowDigest: flowDigest, wireSHA256: wireDigest(body), sensorID: sensor, recordCount: len(batch.Flows)}
}

func (b Batch) HasDelivery() bool { return b.delivery != nil }

// DeliveryRequest returns a caller-owned copy of the retained HTTP bytes,
// the sensor from that body, and its whole-body SHA256. As with legacy Batch,
// concurrent mutation of public fields is not supported.
func (b Batch) DeliveryRequest() ([]byte, string, string, error) {
	if err := b.validatePrepared(); err != nil {
		return nil, "", "", err
	}
	if b.delivery.sensorID == "" {
		return nil, "", "", fmt.Errorf("flow batch sensor ID is required")
	}
	return bytes.Clone(b.delivery.body), b.delivery.sensorID, b.delivery.wireSHA256, nil
}

func (b Batch) validatePrepared() error {
	if b.delivery == nil {
		return fmt.Errorf("batch has no delivery")
	}
	if b.BatchID != b.delivery.batchID {
		return fmt.Errorf("prepared batch ID changed")
	}
	flows, err := json.Marshal(b.Flows)
	if err != nil {
		return err
	}
	if wireDigest(flows) != b.delivery.flowDigest {
		return fmt.Errorf("prepared flow records changed")
	}
	return nil
}

func encodeDelivery(b Batch) ([]byte, error) {
	if err := b.validatePrepared(); err != nil {
		return nil, err
	}
	if !b.delivery.fromV1 && hasObservations(b.Flows) {
		return encodeObserved(b.delivery), nil
	}
	return json.Marshal(deliveryDisk{spoolVersion, b.BatchID, b.delivery.body, b.delivery.wireSHA256})
}

func decodeDelivery(data []byte) (Batch, error) {
	var disk deliveryDisk
	if err := decodeClosed(data, &disk); err != nil {
		return Batch{}, err
	}
	if disk.Version != spoolVersion || len(data)-base64.StdEncoding.EncodedLen(len(disk.Body)) > maxDeliveryMetadata {
		return Batch{}, fmt.Errorf("invalid spool version or metadata size")
	}
	return restoreDelivery(disk)
}

func restoreDelivery(disk deliveryDisk) (Batch, error) {
	if disk.WireSHA256 != wireDigest(disk.Body) {
		return Batch{}, fmt.Errorf("flow body checksum mismatch")
	}
	var body deliveryBody
	if err := decodeClosed(disk.Body, &body); err != nil {
		return Batch{}, err
	}
	if err := validateOrigin(body.Delivery); err != nil {
		return Batch{}, err
	}
	if body.Records == nil {
		return Batch{}, fmt.Errorf("records must be an array")
	}
	flows, err := marshalCheckedFlows(body.Records)
	if err != nil {
		return Batch{}, err
	}
	digest := wireDigest(flows)
	if disk.BatchID != body.BatchID || body.BatchID != deliveryID(body.Delivery, digest) {
		return Batch{}, fmt.Errorf("delivery identity/content mismatch")
	}
	if disk.Version == observedSpoolVersion && !canonicalObserved(body, flows, disk.Body) {
		return Batch{}, errObservedStorage
	}
	batch := Batch{BatchID: body.BatchID, Flows: body.Records}
	batch.delivery = prepareDelivery(disk.Body, batch, digest)
	batch.delivery.fromV1 = disk.Version == spoolVersion
	return batch, nil
}

// decodeClosed decodes only the concrete wire structs in this file and their
// FlowRecord graph. It never materializes a second generic full-body graph.
// Exact JSON tags (not encoding/json's case folding) are authoritative.
func decodeClosed(data []byte, out any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("invalid UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := closedValue(d, reflect.ValueOf(out).Elem()); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON document or data")
	}
	return nil
}

func closedValue(d *json.Decoder, v reflect.Value) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	start := d.InputOffset() - 1 // opening brace, excluding the preceding colon
	if err := closedToken(d, v, token); err != nil {
		return err
	}
	if v.Type() == reflect.TypeFor[Delivery]() && d.InputOffset()-start > maxDeliveryMetadata {
		return fmt.Errorf("delivery metadata exceeds limit")
	}
	return nil
}

func closedToken(d *json.Decoder, v reflect.Value, token json.Token) error {
	if token == nil {
		return closedNull(v)
	}
	if v.Kind() == reflect.Pointer {
		v.Set(reflect.New(v.Type().Elem()))
		return closedToken(d, v.Elem(), token)
	}
	if v.Type() == reflect.TypeFor[time.Time]() {
		return closedScalar(v, token)
	}
	switch v.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return fmt.Errorf("expected object")
		}
		return closedObject(d, v)
	case reflect.Slice:
		if v.Type() == reflect.TypeFor[[]byte]() {
			return closedScalar(v, token)
		}
		if token != json.Delim('[') {
			return fmt.Errorf("expected array")
		}
		return closedArray(d, v)
	default:
		return closedScalar(v, token)
	}
}

func closedNull(v reflect.Value) error {
	// Existing flow evidence has nullable pointers (e.g. transaction), and
	// nullable nested slices. Required custody scalars/objects are never null.
	if v.Kind() == reflect.Pointer || v.Kind() == reflect.Slice {
		v.SetZero()
		return nil
	}
	return fmt.Errorf("null is not valid for %s", v.Type())
}

func closedScalar(v reflect.Value, token json.Token) error {
	if _, ok := token.(json.Delim); ok {
		return fmt.Errorf("unexpected container")
	}
	if v.Type() == reflect.TypeFor[[]byte]() {
		text, ok := token.(string)
		if !ok {
			return fmt.Errorf("body must be base64 text")
		}
		body, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return err
		}
		v.SetBytes(body)
		return nil
	}
	raw, err := json.Marshal(token)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v.Addr().Interface())
}

func closedArray(d *json.Decoder, v reflect.Value) error {
	v.Set(reflect.MakeSlice(v.Type(), 0, 0))
	for d.More() {
		item := reflect.New(v.Type().Elem()).Elem()
		if err := closedValue(d, item); err != nil {
			return err
		}
		v.Set(reflect.Append(v, item))
	}
	return closedEnd(d, ']')
}

func closedObject(d *json.Decoder, v reflect.Value) error {
	fields := make(map[string]int, v.NumField())
	required := make(map[string]bool, v.NumField())
	for i := 0; i < v.NumField(); i++ {
		tag := strings.Split(v.Type().Field(i).Tag.Get("json"), ",")
		fields[tag[0]] = i
		required[tag[0]] = len(tag) == 1
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		index, known := fields[name]
		if !ok || !known || seen[name] {
			return fmt.Errorf("unknown or duplicate structural key %q", name)
		}
		seen[name] = true
		if err := closedMember(d, name, v.Field(index)); err != nil {
			return err
		}
	}
	for name, needed := range required {
		if needed && !seen[name] {
			return fmt.Errorf("missing structural key %q", name)
		}
	}
	return closedEnd(d, '}')
}

func closedEnd(d *json.Decoder, want json.Delim) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	if token != want {
		return fmt.Errorf("invalid JSON container ending")
	}
	return nil
}

// Custody is a receipt for the exact HTTP body, not a durability/COMPLETE claim.
type Custody struct {
	Version    string `json:"version"`
	WireSHA256 string `json:"wire_sha256"`
}

type deliveryACK struct {
	BatchID     string  `json:"batch_id"`
	Accepted    bool    `json:"accepted"`
	Duplicate   bool    `json:"duplicate"`
	RecordCount int     `json:"record_count"`
	Custody     Custody `json:"custody"`
}

// DecodeDeliveryACK admits only a closed receipt for this prepared body.
func (b Batch) DecodeDeliveryACK(data []byte) (ACK, error) {
	if b.delivery == nil || len(data) > 64<<10 {
		return ACK{}, fmt.Errorf("missing delivery or oversized ACK")
	}
	var ack deliveryACK
	if err := decodeClosed(data, &ack); err != nil {
		return ACK{}, err
	}
	if ack.BatchID != b.delivery.batchID || ack.RecordCount != b.delivery.recordCount || ack.Accepted == ack.Duplicate {
		return ACK{}, fmt.Errorf("delivery ACK identity/count/disposition mismatch")
	}
	if ack.Custody.Version != DeliveryVersion || ack.Custody.WireSHA256 != b.delivery.wireSHA256 {
		return ACK{}, fmt.Errorf("delivery ACK custody mismatch")
	}
	return ACK{BatchID: ack.BatchID, Accepted: ack.Accepted, Duplicate: ack.Duplicate, RecordCount: ack.RecordCount, Custody: &ack.Custody}, nil
}
