package transport

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

const validOffer = `{"version":"c2-observation-v1","rows":4096,"bytes":1048576}`
const offered = `{"` + captureID + `":` + validOffer + `}`

func TestObservationLegacyRequestDenied(t *testing.T) {
	batch := flowbatch.Batch{BatchID: "legacy", Flows: []flowbatch.FlowRecord{{SensorID: "edge", C2Observation: "CANARY"}}}
	if _, _, _, err := flowBatchRequest(batch); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatal("legacy request allowed sidecar or leaked contents")
	}
}

func TestObservationUploadRejectionRedacted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "CANARY", 422)
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	client.SetIdentity("edge", "test")
	a := flow.NewAggregator("edge", captureID, 0)
	a.EnableObservations(flow.NewObservationBudget(2, 512))
	a.Add(packet.Packet{Protocol: packet.TCP, WireLength: 60, CapturedLength: 60, ObservationComplete: true})
	b, err := flowbatch.NewWithDelivery(a.Flush(), flowbatch.Delivery{Version: flowbatch.DeliveryVersion, CaptureID: captureID, BootID: bootID, StreamEpoch: epochID, Sequence: 1})
	if err != nil || b.Flows[0].C2Observation == "" {
		t.Fatal("missing observation", err)
	}
	if _, err := client.UploadFlowBatch(t.Context(), b); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatal("observation rejection echoed raw data")
	}
}

func TestObservationConfigAuthority(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Sensor-Token") == "" && r.Header.Get("X-C2Hunter-Observation") != "" {
			t.Error("unauthenticated negotiation")
		}
		fmt.Fprintf(w, `{"config_version":1,"capture_jobs":[%s],"observation_grants":%s}`, jobJSON, offered)
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	if _, err := client.AgentConfig(t.Context(), "edge"); err == nil {
		t.Fatal("unauthenticated grant accepted")
	}
	client.SetIdentity("other", "test")
	if _, err := client.AgentConfig(t.Context(), "edge"); err == nil {
		t.Fatal("cross-sensor grant accepted")
	}
}

func TestObservationConfigRejectionRedacted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "CANARY", 400) }))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	client.SetIdentity("edge", "test")
	if _, err := client.AgentConfig(t.Context(), "edge"); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatal("config response contents exposed")
	}
}

func TestObservationNoRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			t.Error("agent config negotiation redirected")
			return
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	client.SetIdentity("edge", "test")
	if _, err := client.AgentConfig(t.Context(), "edge"); err == nil {
		t.Fatal("redirected config accepted")
	}
}

func TestObservationAmbiguousJobIdentity(t *testing.T) {
	reply := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"config_version":1,"capture_jobs":[%s],"observation_grants":%s}`, <-reply, offered)
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	client.SetIdentity("edge", "test")
	for _, field := range []string{"capture_id", "job_id", "Capture_ID", "delivery_version"} {
		reply <- `{"` + field + `":"other",` + jobJSON[1:]
		if _, err := client.AgentConfig(t.Context(), "edge"); err == nil {
			t.Error("ambiguous assignment identity accepted")
		}
	}
}

func TestObservationAuthenticatedConfigOnly(t *testing.T) {
	boots := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version := r.Header.Get("X-C2Hunter-Observation")
		boot := r.Header.Get("X-C2Hunter-Observation-Boot")
		if r.Method == http.MethodPost {
			if version != "" || boot != "" {
				t.Error("observation headers on claim")
			}
			io.WriteString(w, `{"sensor_id":"edge","agent_token":"test"}`)
			return
		}
		if version != "c2-observation-v1" || r.Header.Get("X-C2Hunter-Delivery") != flowbatch.DeliveryVersion || !flowbatch.ValidCaptureID(boot) {
			t.Error("missing config observation capability or boot")
		}
		boots <- boot
		fmt.Fprintf(w, `{"config_version":1,"capture_jobs":[%s],"observation_grants":%s}`, jobJSON, offered)
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	claim, err := client.Claim(t.Context(), "test", EnrollmentRequest{})
	if err != nil {
		t.Fatal(err)
	}
	client.SetIdentity(claim.SensorID, claim.AgentToken)
	for range 2 {
		cfg, err := client.AgentConfig(t.Context(), "edge")
		if err != nil || len(cfg.CaptureJobs) != 1 {
			t.Fatal("valid grant rejected", err)
		}
		b, _ := json.Marshal(cfg)
		if strings.Contains(string(b), "observation") {
			t.Error("grant leaked into legacy config")
		}
	}
	if <-boots != <-boots {
		t.Error("boot changed between polls")
	}
}

func TestObservationRejectsMalformedGrants(t *testing.T) {
	reply := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"config_version":1,"capture_jobs":[%s],"observation_grants":%s}`, jobJSON, <-reply)
	}))
	defer server.Close()
	client, _ := NewHTTP(server.URL, server.Client())
	client.SetIdentity("edge", "test")
	invalid := []string{"null", `[]`, `{}`, `false`, strings.Replace(offered, captureID, bootID, 1),
		strings.Replace(offered, captureID, "", 1), strings.Replace(offered, captureID, strings.ToUpper(captureID), 1),
		offered + `,"observation_grants":` + offered, offered + `,"Observation_Grants":null`,
		offered[:len(offered)-1] + `,` + offered[1:], strings.Replace(offered, validOffer, "null", 1),
		strings.Replace(offered, "v1", "v2", 1), strings.Replace(offered, `"rows"`, `"Rows"`, 1),
		strings.Replace(offered, `"bytes"`, `"rows":2,"bytes"`, 1), strings.Replace(offered, `"bytes"`, `"other":"CANARY","bytes"`, 1),
		strings.Replace(offered, `,"bytes":1048576`, "", 1), strings.Replace(offered, `"version"`, `"version":"bad","version"`, 1),
	}
	for _, bad := range []string{"1", "4097", "2.0", "2e0", `"2"`, "true", "null"} {
		invalid = append(invalid, strings.Replace(offered, "4096", bad, 1))
	}
	for _, bad := range []string{"511", "1048577", "-1", "null"} {
		invalid = append(invalid, strings.Replace(offered, "1048576", bad, 1))
	}
	for i, body := range invalid {
		reply <- body
		cfg, err := client.AgentConfig(t.Context(), "edge")
		if err == nil || len(cfg.CaptureJobs) != 0 || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("malformed grant %d admitted or exposed", i)
		}
	}
	reply <- strings.Replace(strings.Replace(offered, "4096", "2", 1), "1048576", "512", 1)
	if _, err := client.AgentConfig(t.Context(), "edge"); err != nil {
		t.Fatal(err)
	}
}
