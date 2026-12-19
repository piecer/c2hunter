package transport

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

func TestFlowUploadRefusesRedirects(t *testing.T) {
	a := flow.NewAggregator("sensor-a", captureID, 0)
	a.EnableObservations(flow.NewObservationBudget(2, 512))
	a.Add(packet.Packet{Protocol: packet.TCP, WireLength: 60, CapturedLength: 60, ObservationComplete: true})
	b, err := flowbatch.NewWithDelivery(a.Flush(), flowbatch.Delivery{Version: flowbatch.DeliveryVersion, CaptureID: captureID, BootID: bootID, StreamEpoch: epochID, Sequence: 1})
	if err != nil || len(b.Flows) != 1 || b.Flows[0].C2Observation == "" {
		t.Fatal("missing observed batch")
	}
	dir, _, _ := putDeliverySpool(t, b)
	replay, _ := reopenDeliverySpool(t, dir)
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			checkUploadRedirect(t, replay, code, "https://other.invalid/receipt")
			checkUploadRedirect(t, b, code, "/receipt")
		})
	}
	checkUploadRedirect(t, replay, 307, "")
	checkUploadRedirect(t, replay, 308, "https://other.invalid/CANARY%zz")
	checkUploadRedirect(t, deliveryFixture(t), 307, "/receipt")
	legacy := flowbatch.Batch{BatchID: "legacy", Flows: []flowbatch.FlowRecord{{SensorID: "sensor-a"}}}
	checkUploadRedirect(t, legacy, 308, "/receipt")
}

func checkUploadRedirect(t *testing.T, b flowbatch.Batch, code int, location string) {
	t.Helper()
	body, _, digest, err := flowBatchRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	receipt := fmt.Sprintf(`{"batch_id":%q,"accepted":true,"duplicate":false,"record_count":1,"custody":{"version":"flow-batch-custody-v1","wire_sha256":%q}}`, b.BatchID, digest)
	policy := 0
	sink := &uploadSink{t: t, body: body, digest: digest, receipt: receipt, code: code, location: location}
	caller := &http.Client{Transport: sink, CheckRedirect: func(*http.Request, []*http.Request) error { policy++; return nil }}
	h, err := NewHTTP("https://controller.invalid", caller)
	if err != nil {
		t.Fatal(err)
	}
	h.SetIdentity("sensor-a", "synthetic")
	ack, err := h.UploadFlowBatch(t.Context(), b)
	if err == nil || ack != (flowbatch.ACK{}) || sink.calls != 1 || policy != 0 || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("redirect not safely refused: requests=%d policy=%d accepted=%t", sink.calls, policy, ack.Accepted)
	}
	if caller.CheckRedirect == nil || caller.CheckRedirect(nil, nil) != nil || policy != 1 {
		t.Error("caller redirect policy changed or invoked")
	}
	sink.code, sink.calls = 0, 0
	if ack, err := h.UploadFlowBatch(t.Context(), b); err != nil || !ack.Accepted || sink.calls != 1 {
		t.Fatal("direct retry not accepted")
	}
}

type uploadSink struct {
	t                         *testing.T
	body                      []byte
	digest, receipt, location string
	code, calls               int
}

func (s *uploadSink) RoundTrip(r *http.Request) (*http.Response, error) {
	s.calls++
	if r.Body != nil {
		defer r.Body.Close()
	}
	response := &http.Response{StatusCode: 202, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(s.receipt))}
	if s.calls == 1 {
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, s.body) || r.Header.Get("X-Sensor-Token") != "synthetic" || r.Header.Get("X-C2Hunter-Flow-Wire-SHA256") != s.digest {
			s.t.Fatal("wrong upload bytes or headers")
		}
		if s.code != 0 {
			response.StatusCode = s.code
			response.Header.Set("Location", s.location)
		}
	}
	return response, nil
}
