package transport

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"c2hunter/sensor/internal/flowbatch"
)

const captureID = "01234567-89ab-4cde-8123-456789abcdef"
const jobJSON = `{"job_id":"` + captureID + `","capture_id":"` + captureID + `","delivery_version":"flow-batch-custody-v1"}`

func TestAgentConfigNegotiatesOnlyOnGET(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("X-C2Hunter-Delivery")
		if r.Method == http.MethodPost {
			if header != "" {
				t.Error("claim advertised delivery")
			}
			io.WriteString(w, `{"sensor_id":"edge","agent_token":"test"}`)
			return
		}
		if r.Method != "GET" || r.Header.Get("X-Sensor-Token") != "test" || header != "flow-batch-custody-v1" {
			t.Error("missing authenticated delivery negotiation")
		}
		fmt.Fprintf(w, `{"config_version":7,"capture_jobs":[%s]}`, jobJSON)
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	claimed, err := client.Claim(t.Context(), "test", EnrollmentRequest{})
	if err != nil {
		t.Fatal(err)
	}
	client.SetIdentity(claimed.SensorID, claimed.AgentToken)
	desired, err := client.AgentConfig(t.Context(), "edge")
	if err != nil || len(desired.CaptureJobs) != 1 {
		t.Fatal(desired, err)
	}
	b, _ := json.Marshal(desired.CaptureJobs[0])
	if !strings.Contains(string(b), `"capture_id":"`+captureID+`"`) || !strings.Contains(string(b), `"delivery_version":"flow-batch-custody-v1"`) {
		t.Fatalf("lost delivery identity: %s", b)
	}
}

func TestAgentConfigRejectsMalformedAndDowngrade(t *testing.T) {
	const legacy = `{"job_id":"` + captureID + `"}`
	replies := []string{
		legacy, `{"job_id":"a","capture_id":null,"delivery_version":null}`, `{"job_id":"b","delivery_version":""}`,
		strings.Replace(jobJSON, "custody-v1", "custody-v2", 1), strings.Replace(jobJSON, captureID, "bad", 1),
		strings.ReplaceAll(jobJSON, captureID, "bad"), jobJSON + "," + jobJSON, jobJSON + `,{"job_id":"legacy"}`, jobJSON, "", legacy,
	}
	requests := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"config_version":7,"capture_jobs":[%s]}`, <-requests)
	}))
	defer server.Close()
	c, _ := NewHTTP(server.URL, server.Client())
	c.SetIdentity("edge", "test")
	for i, reply := range replies {
		requests <- reply
		_, err := c.AgentConfig(t.Context(), "edge")
		if (err == nil) != (i == 0 || i == 8 || i == 9) {
			t.Errorf("reply %d (%s) err=%v", i, reply, err)
		}
	}
}

const epochID = "23456789-abcd-4ef0-a345-6789abcdef01"
const bootID = "12345678-9abc-4def-9234-56789abcdef0"
const okOpen = `{"accepted":true,"stream_epoch":"` + epochID + `","control":"open"}`

func controlOrigin() flowbatch.Stream {
	return flowbatch.Stream{Version: flowbatch.DeliveryVersion, CaptureID: captureID, BootID: bootID, StreamEpoch: epochID}
}

func TestFlowControlWire(t *testing.T) {
	when := time.Date(2026, 12, 18, 12, 23, 56, 123456789, time.FixedZone("offset", 3600))
	const prefix = `{"version":"flow-batch-custody-v1","capture_id":"` + captureID + `","boot_id":"` + bootID + `","stream_epoch":"` + epochID + `",`
	expected := map[string]string{
		"open": prefix + `"interface":"eth0","config_version":9,"started_at":"2026-12-18T11:23:56.123456789Z"}`,
		"end":  prefix + `"final_sequence":0,"ended_at":"2026-12-18T11:23:56.123456789Z","stop_reason":"CANCELLED","kernel_drops":null,"pcap_drops":null,"queue_losses":0,"spool_losses":null}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := r.Header.Get("X-C2Hunter-Flow-Control")
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/api/v1/sensors/edge/flow-batches" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Sensor-Token") != "test" || r.Header.Get("X-C2Hunter-Flow-Wire-SHA256") != "" || len(body) > 4096 || string(body) != expected[kind] {
			t.Errorf("wrong control request %s %s", kind, body)
		}
		w.WriteHeader(202)
		io.WriteString(w, strings.Replace(okOpen, "open", kind, 1))
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	open := flowbatch.StreamOpen{Stream: controlOrigin(), Interface: "eth0", ConfigVersion: 9, StartedAt: when}
	if client.OpenFlowStream(t.Context(), "edge", open) == nil {
		t.Fatal("missing authentication")
	}
	client.SetIdentity("edge", "test")
	if err := client.OpenFlowStream(t.Context(), "edge", open); err != nil {
		t.Fatal(err)
	}
	if err := client.EndFlowStream(t.Context(), "edge", flowbatch.StreamEnd{Stream: controlOrigin(), EndedAt: when, StopReason: "CANCELLED", QueueLosses: new(uint64)}); err != nil {
		t.Fatal(err)
	}
	open.Interface = strings.Repeat("a", 4096)
	if client.OpenFlowStream(t.Context(), "edge", open) == nil {
		t.Error("oversize open")
	}
}

func TestControlRetransmitAndStrictReceipt(t *testing.T) {
	var attempts atomic.Int32
	bodies := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
		if attempts.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(202)
		io.WriteString(w, okOpen)
	}))
	defer server.Close()
	c, _ := NewHTTP(server.URL, server.Client())
	c.SetIdentity("edge", "test")
	open := flowbatch.StreamOpen{Stream: controlOrigin(), Interface: "eth0", StartedAt: time.Now(), ConfigVersion: 1}
	if err := c.OpenFlowStream(t.Context(), "edge", open); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 || <-bodies != <-bodies {
		t.Error("retry changed declaration")
	}
	for _, bad := range []string{strings.Replace(okOpen, "open", "end", 1), strings.Replace(okOpen, epochID, bootID, 1), strings.Replace(okOpen, "true", "false", 1), okOpen + "{}", strings.Replace(okOpen, "{", `{"accepted":false,`, 1), okOpen + strings.Repeat(" ", 4096)} {
		if controlOrigin().CheckControlACK([]byte(bad), "open") == nil {
			t.Error("invalid receipt accepted")
		}
	}
}

func TestControlRefusesUnsafeDeclarations(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(202)
		io.WriteString(w, strings.Replace(okOpen, "open", r.Header.Get("X-C2Hunter-Flow-Control"), 1))
	}))
	defer server.Close()
	c, _ := NewHTTP(server.URL, server.Client())
	c.SetIdentity("edge", "test")
	open := flowbatch.StreamOpen{Stream: controlOrigin(), Interface: "eth0", StartedAt: time.Now(), ConfigVersion: -1}
	if err := c.OpenFlowStream(t.Context(), "edge", open); err == nil {
		t.Error("negative config version")
	}
	open.ConfigVersion = 0
	if err := c.OpenFlowStream(t.Context(), "edge", open); err == nil {
		t.Error("zero config version cannot be registered")
	}
	open.ConfigVersion = 1
	open.BootID = "x"
	if err := c.OpenFlowStream(t.Context(), "edge", open); err == nil {
		t.Error("malformed boot")
	}
	end := flowbatch.StreamEnd{Stream: controlOrigin(), EndedAt: time.Now(), StopReason: "END_OF_INPUT"}
	if err := c.EndFlowStream(t.Context(), "edge", end); err == nil {
		t.Error("invalid stop reason")
	}
	end.StopReason = "END_TIME"
	tooMany := uint64(1 << 53)
	end.PCAPDrops = &tooMany
	if err := c.EndFlowStream(t.Context(), "edge", end); err == nil {
		t.Error("unsafe count")
	}
	end.PCAPDrops = nil
	end.FinalSequence = tooMany
	if err := c.EndFlowStream(t.Context(), "edge", end); err == nil || calls.Load() != 0 {
		t.Error("invalid declaration reached transport")
	}
}

func TestAgentConfigCannotInventNegotiatedRevision(t *testing.T) {
	for _, prefix := range []string{"", `"config_version":null,`, `"config_version":-1,`, `"config_version":0,`, `"config_version":9007199254740992,`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{%s"capture_jobs":[%s]}`, prefix, jobJSON)
		}))
		c, _ := NewHTTP(server.URL, server.Client())
		c.SetIdentity("edge", "test")
		_, err := c.AgentConfig(t.Context(), "edge")
		server.Close()
		if err == nil {
			t.Errorf("admitted negotiated job without a valid revision: %q", prefix)
		}
	}
}
