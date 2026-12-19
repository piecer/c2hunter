package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"c2hunter/sensor/internal/direction"
	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/metadata"
	"c2hunter/sensor/internal/packet"
	"c2hunter/sensor/internal/spool"
)

func deliveryFixture(t *testing.T) flowbatch.Batch {
	t.Helper()
	a := flow.NewAggregator("sensor-a", "not-exclusive-job-membership", time.Minute)
	p := packet.Packet{Timestamp: time.Date(2026, 12, 18, 0, 0, 0, 123456789, time.FixedZone("offset", -7*3600)), Direction: direction.Outbound, IPVersion: 4, SourceIP: netip.MustParseAddr("10.0.0.2"), DestinationIP: netip.MustParseAddr("203.0.113.8"), SourcePort: 40000, DestinationPort: 443, Protocol: packet.TCP, WireLength: 60, TCPFlags: packet.TCPFlags{SYN: true}, Payload: []byte{0, 1, 2}}
	a.AddWithMetadata(p, metadata.Metadata{Kind: metadata.KindTLS, TLS: &metadata.TLS{SNI: "한글.example<>&"}})
	p.Timestamp = p.Timestamp.Add(1500 * time.Microsecond)
	p.WireLength = 61
	p.TCPFlags = packet.TCPFlags{ACK: true}
	a.Add(p)
	batch, err := flowbatch.NewWithDelivery(a.Flush(), flowbatch.Delivery{Version: "flow-batch-custody-v1", CaptureID: "01234567-89ab-1cde-8123-456789abcdef", BootID: "12345678-9abc-2def-9234-56789abcdef0", StreamEpoch: "23456789-abcd-3ef0-a345-6789abcdef01", Sequence: 9007199254740991})
	if err != nil {
		t.Fatal(err)
	}
	return batch
}

func putDeliverySpool(t *testing.T, batch flowbatch.Batch) (string, *spool.Spool, []byte) {
	t.Helper()
	disk, err := flowbatch.Encode(batch)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	queue, err := spool.Open(dir, spool.Limits{MaxBytes: 1 << 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Put(spool.Batch{ID: batch.BatchID, Data: disk}); err != nil {
		t.Fatal(err)
	}
	return dir, queue, disk
}

func reopenDeliverySpool(t *testing.T, dir string) (flowbatch.Batch, spool.Batch) {
	t.Helper()
	queue, err := spool.Open(dir, spool.Limits{MaxBytes: 1 << 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := queue.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	replay, err := flowbatch.Decode(pending[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	return replay, pending[0]
}

func assertDeliveryRequest(t *testing.T, r *http.Request, body []byte, digest string) {
	t.Helper()
	got, err := io.ReadAll(r.Body)
	if err != nil || !bytes.Equal(got, body) {
		t.Errorf("upload bytes differ: %v\ngot %s\nwant %s", err, got, body)
	}
	if r.URL.Path != "/api/v1/sensors/sensor-a/flow-batches" || r.Header.Get("X-C2Hunter-Flow-Wire-SHA256") != digest {
		t.Error("wrong route/hash")
	}
}

func TestDeliveryExactBodySpoolReopenUpload(t *testing.T) {
	batch := deliveryFixture(t)
	body, sensor, digest, err := batch.DeliveryRequest()
	if err != nil {
		t.Fatal(err)
	}
	if sensor != "sensor-a" || digest != fmt.Sprintf("%x", sha256.Sum256(body)) {
		t.Fatal("body identity/hash mismatch")
	}
	t.Logf("producer_wire=%s", body)
	t.Logf("producer_wire_sha256=%s", digest)
	dir, _, _ := putDeliverySpool(t, batch)
	replay, _ := reopenDeliverySpool(t, dir)
	replayBody, _, replayDigest, err := replay.DeliveryRequest()
	if err != nil || !bytes.Equal(body, replayBody) || digest != replayDigest {
		t.Fatalf("replay changed bytes: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertDeliveryRequest(t, r, body, digest)
		fmt.Fprintf(w, `{"batch_id":%q,"accepted":true,"duplicate":false,"record_count":1,"custody":{"version":"flow-batch-custody-v1","wire_sha256":%q}}`, batch.BatchID, digest)
	}))
	defer server.Close()
	client, err := NewHTTP(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.UploadFlowBatch(context.Background(), replay); err != nil {
		t.Fatal(err)
	}
}

func TestDeliveryRejectsUnqualifiedACK(t *testing.T) {
	b := deliveryFixture(t)
	_, _, digest, err := b.DeliveryRequest()
	if err != nil {
		t.Fatal(err)
	}
	valid := fmt.Sprintf(`{"batch_id":%q,"accepted":true,"duplicate":false,"record_count":1,"custody":{"version":"flow-batch-custody-v1","wire_sha256":%q}}`, b.BatchID, digest)
	cases := map[string]string{
		"legacy":            fmt.Sprintf(`{"batch_id":%q,"accepted":true,"duplicate":false}`, b.BatchID),
		"identity":          strings.Replace(valid, b.BatchID, strings.Repeat("0", 64), 1),
		"hash":              strings.Replace(valid, digest, strings.Repeat("0", 64), 1),
		"version":           strings.Replace(valid, "flow-batch-custody-v1", "v2", 1),
		"count":             strings.Replace(valid, `"record_count":1`, `"record_count":2`, 1),
		"count-type":        strings.Replace(valid, `"record_count":1`, `"record_count":"1"`, 1),
		"count-float":       strings.Replace(valid, `"record_count":1`, `"record_count":1.0`, 1),
		"both-true":         strings.Replace(valid, `"duplicate":false`, `"duplicate":true`, 1),
		"both-false":        strings.Replace(valid, `"accepted":true`, `"accepted":false`, 1),
		"missing-bool":      strings.Replace(valid, `"duplicate":false,`, ``, 1),
		"unknown":           `{"extra":0,` + valid[1:],
		"duplicate-key":     `{"accepted":false,` + valid[1:],
		"case-alias":        strings.Replace(valid, `"accepted"`, `"Accepted"`, 1),
		"custody-unknown":   strings.Replace(valid, `"custody":{`, `"custody":{"extra":0,`, 1),
		"custody-duplicate": strings.Replace(valid, `"custody":{`, `"custody":{"version":"v0",`, 1),
		"custody-missing":   strings.Replace(valid, `"version":"flow-batch-custody-v1",`, ``, 1),
		"trailing-document": valid + ` {}`,
		"trailing-garbage":  valid + ` !`,
		"oversized":         valid + strings.Repeat(" ", 64<<10),
		"empty":             "", "null": "null", "array": "[]", "malformed": "{",
	}
	for _, field := range []string{`"batch_id":` + fmt.Sprintf("%q", b.BatchID), `"accepted":true`, `"duplicate":false`, `"record_count":1`, `"version":"flow-batch-custody-v1"`, `"wire_sha256":` + fmt.Sprintf("%q", digest)} {
		key := strings.SplitN(field, ":", 2)[0]
		cases["null-"+key] = strings.Replace(valid, field, key+":null", 1)
	}
	cases["custody-null"] = strings.Replace(valid, `"custody":{`, `"custody":null,"ignored":{`, 1)
	for name, response := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); io.WriteString(w, response) }))
			defer server.Close()
			client, err := NewHTTP(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.UploadFlowBatch(context.Background(), b); err == nil {
				t.Fatal("unqualified ACK admitted")
			}
		})
	}
}

func TestDeliveryRejectsEmptySensorBeforeHTTP(t *testing.T) {
	for _, records := range [][]flow.Record{nil, {{}}} {
		b, err := flowbatch.NewWithDelivery(records, flowbatch.Delivery{Version: flowbatch.DeliveryVersion, CaptureID: "01234567-89ab-1cde-8123-456789abcdef", BootID: "12345678-9abc-2def-9234-56789abcdef0", StreamEpoch: "23456789-abcd-3ef0-a345-6789abcdef01", Sequence: 1})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("empty sensor reached HTTP")
			io.Copy(io.Discard, r.Body)
		}))
		client, err := NewHTTP(server.URL, server.Client())
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.UploadFlowBatch(context.Background(), b)
		server.Close()
		if err == nil {
			t.Fatal("empty sensor uploaded")
		}
	}
}

func lostReplyHandler(t *testing.T, b flowbatch.Batch, original []byte, digest string, requests *atomic.Int32) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		assertDeliveryRequest(t, r, original, digest)
		if r.Header.Get("X-Sensor-Token") != "test-token" {
			t.Error("retry token changed")
		}
		if requests.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close() // receiver consumed the body; its reply is deliberately lost.
			return
		}
		ack := fmt.Sprintf(`{"batch_id":%q,"accepted":false,"duplicate":true,"record_count":1,"custody":{"version":"flow-batch-custody-v1","wire_sha256":%q}}`, b.BatchID, digest)
		io.WriteString(w, ack+strings.Repeat(" ", (64<<10)-len(ack)))
	}
}

func assertDuplicateReceipt(t *testing.T, ack flowbatch.ACK, digest string) {
	t.Helper()
	if !ack.Duplicate || ack.Accepted || ack.RecordCount != 1 || ack.Custody == nil || ack.Custody.WireSHA256 != digest {
		t.Fatalf("duplicate receipt=%+v", ack)
	}
}

func TestDeliveryLostReplyReplaysExactSpoolBytes(t *testing.T) {
	b := deliveryFixture(t)
	original, _, digest, err := b.DeliveryRequest()
	if err != nil {
		t.Fatal(err)
	}
	dir, queue, data := putDeliverySpool(t, b)
	var requests atomic.Int32
	server := httptest.NewServer(lostReplyHandler(t, b, original, digest, &requests))
	defer server.Close()
	client, err := NewHTTP(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.SetIdentity("other-identity-must-not-route", "test-token")
	if _, err := client.UploadFlowBatch(context.Background(), b); err == nil {
		t.Fatal("lost reply reported success")
	}
	if err := queue.Retry(b.BatchID); err != nil {
		t.Fatal(err)
	}
	replay, pending := reopenDeliverySpool(t, dir)
	if pending.Attempts != 1 || !bytes.Equal(data, pending.Data) {
		t.Fatal("retry spool changed")
	}
	ack, err := client.UploadFlowBatch(context.Background(), replay)
	if err != nil {
		t.Fatal(err)
	}
	assertDuplicateReceipt(t, ack, digest)
	if requests.Load() != 2 {
		t.Fatalf("requests=%d", requests.Load())
	}
}

func TestDeliveryPublicMutationDoesNotReachHTTP(t *testing.T) {
	b := deliveryFixture(t)
	b.Flows[0].SensorID = "changed"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("mutated batch reached HTTP") }))
	defer server.Close()
	client, err := NewHTTP(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.UploadFlowBatch(context.Background(), b); err == nil {
		t.Fatal("mutated batch uploaded")
	}
}

func TestLegacyWireAndACKAdmissionFrozen(t *testing.T) {
	b := flowbatch.Batch{BatchID: "legacy", Flows: []flowbatch.FlowRecord{{SensorID: "sensor-a"}}}
	const expected = `{"batch_id":"legacy","records":[{"sensor_id":"sensor-a","timestamp":"0001-01-01T00:00:00Z","source_ip":"","destination_ip":"","source_port":0,"destination_port":0,"protocol":"","direction":"","packet_count":0,"total_bytes":0,"duration_seconds":0,"packet_sizes":null}]}`
	// Legacy unknown fields, trailing document, duplicate key and both false
	// were admitted before custody. They must not inherit the opt-in policy.
	response := `{"batch_id":"old","batch_id":"legacy","accepted":false,"duplicate":false,"record_count":"ignored","custody":42,"unknown":null} {}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(body, []byte(expected)) {
			t.Errorf("legacy wire drift: %s %v", body, err)
		}
		if r.Header.Get("X-C2Hunter-Flow-Wire-SHA256") != "" {
			t.Error("legacy opt-in header")
		}
		io.WriteString(w, response)
	}))
	defer server.Close()
	client, err := NewHTTP(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.UploadFlowBatch(context.Background(), b); err != nil {
		t.Fatal("legacy ACK admission changed", err)
	}
}
