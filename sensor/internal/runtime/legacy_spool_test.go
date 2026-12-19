package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/spool"
	"c2hunter/sensor/internal/transport"
)

func TestLegacyObservationSpoolRestart(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	a := flow.NewAggregator("sensor-a", streamA, time.Minute)
	a.Add(testPacket(at, ""))
	b, err := flowbatch.New(a.Flush())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := flowbatch.Encode(b)
	const start = `"flows":[{`
	if err != nil || bytes.Count(raw, []byte(start)) != 1 || bytes.Contains(raw, []byte(`"c2_observation"`)) {
		t.Fatal("expected one ordinary legacy flow")
	}
	wire := bytes.Replace(raw, []byte(`"flows":`), []byte(`"records":`), 1)
	for _, tc := range []struct {
		name, prefix string
		valid        bool
	}{
		{"absent", start, true},
		{"extension", start + `"extra":{"flows":[{"c2_observation":null}]},`, true},
		{"null", start + `"c2_observation":null,`, false},
		{"empty", start + `"c2_observation":"",`, false},
		{"nonempty", start + `"c2_observation":"CANARY",`, false},
		{"case", start + `"C2_ObSeRvAtIoN":"",`, false},
		{"escaped", `"fl\u006fws":[{"\u00632_observation":null,`, false},
		{"folded", `"FLOW\u017f":[{"c2_ob\u017fervation":null,`, false},
		{"duplicate", start + `"c2_observation":"CANARY","c2_observation":"",`, false},
		{"earlier-array", `"flows":[{}, {"c2_observation":null}],` + start, false},
		{"earlier-alias", `"FLOWS":[{"C2_observation":""}],` + start, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := bytes.Replace(raw, []byte(start), []byte(tc.prefix), 1)
			if !json.Valid(data) || (!tc.valid && bytes.Equal(raw, data)) {
				t.Fatal("invalid test mutation")
			}
			item := spool.Batch{ID: b.BatchID, CreatedAt: at, Data: data}
			checkLegacyRestart(t, item, wire, tc.valid)
		})
	}
}

func checkLegacyRestart(t *testing.T, item spool.Batch, wire []byte, valid bool) {
	t.Helper()
	dir := t.TempDir()
	now := func() time.Time { return item.CreatedAt }
	store := openTestSpool(t, dir, now)
	if err := store.Put(item); err != nil {
		t.Fatal(err)
	}
	if err := store.Retry(item.ID); err != nil {
		t.Fatal(err)
	}
	sink := &legacyReceipt{t: t, id: item.ID, wire: wire}
	uploader, err := transport.NewHTTP("https://controller.invalid", &http.Client{Transport: sink})
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewBatchManager(BatchManagerConfig{
		Store: openTestSpool(t, dir, now), Uploader: uploader, QueueSize: 1, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.drain(t.Context(), true)
	s := m.Snapshot()
	pending, err := openTestSpool(t, dir, now).Pending()
	if err != nil || s.LostBatches != 0 || s.LostBytes != 0 {
		t.Fatal("unexpected spool read failure or loss")
	}
	t.Logf("requests=%d pending=%d error=%t", sink.calls, len(pending), s.LastError != "")
	if valid {
		if sink.calls != 1 || len(pending) != 0 || s.PendingBytes != 0 || s.LastError != "" {
			t.Fatal("ordinary legacy upload did not drain")
		}
		return
	}
	checkLegacyRefusal(t, item, pending, s, sink.calls)
}

func checkLegacyRefusal(t *testing.T, item spool.Batch, pending []spool.Batch, s CaptureSnapshot, calls int) {
	t.Helper()
	if calls != 0 || len(pending) != 1 || s.PendingBytes != uint64(len(item.Data)) {
		t.Fatal("corrupt legacy batch uploaded or removed")
	}
	if !strings.HasPrefix(s.LastError, "spooled batch decode failed:") || strings.Contains(s.LastError, "CANARY") {
		t.Fatal("expected a redacted decode failure, not an upload attempt")
	}
	got := pending[0]
	if got.ID != item.ID || !bytes.Equal(got.Data, item.Data) || got.Attempts != 1 || !got.NextAttempt.Equal(item.CreatedAt.Add(time.Second)) {
		t.Fatal("decode failure changed pending bytes or retry state")
	}
}

type legacyReceipt struct {
	t     *testing.T
	id    string
	wire  []byte
	calls int
}

func (r *legacyReceipt) RoundTrip(req *http.Request) (*http.Response, error) {
	r.calls++
	defer req.Body.Close()
	body, err := io.ReadAll(req.Body)
	if err != nil || !bytes.Equal(body, r.wire) || req.Header.Get("X-C2Hunter-Flow-Wire-SHA256") != "" {
		r.t.Error("legacy request body or custody header changed")
	}
	if req.Method != http.MethodPost || req.URL.Path != "/api/v1/sensors/sensor-a/flow-batches" {
		r.t.Error("wrong legacy upload route")
	}
	ack := fmt.Sprintf(`{"batch_id":%q,"accepted":true}`, r.id)
	return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(ack))}, nil
}
