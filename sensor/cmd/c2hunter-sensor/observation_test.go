package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/runtime"
	"c2hunter/sensor/internal/transport"
)

const observationGrant = `,"observation_grants":{"` + analysisID + `":{"version":"c2-observation-v1","rows":4096,"bytes":1048576}}`
const opaqueObservation = `{"v":1,"kind":"AGGREGATE","state":"COMPLETE","payload_packets":1,"bursts":[[0,0,1,4]],"parser":"UNSUPPORTED","meta":[]}`

func TestObservationThroughConfigCaptureAndDelivery(t *testing.T) {
	for _, test := range []struct{ name, grant, want string }{
		{"negotiated", observationGrant, opaqueObservation}, {"disabled", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) { checkObservationWire(t, test.grant, test.want) })
	}
}

func TestObservationAssignmentIsolation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		job := func(id string) string {
			return fmt.Sprintf(`{"job_id":%q,"capture_id":%q,"delivery_version":%q}`, id, id, flowbatch.DeliveryVersion)
		}
		fmt.Fprintf(w, `{"sensor_id":"sensor-a","config_version":1,"capture_jobs":[%s,%s]%s}`, job(peerCapture), job(analysisID), observationGrant)
	}))
	defer server.Close()
	client, _ := transport.NewHTTP(server.URL, server.Client())
	client.SetIdentity("sensor-a", "test")
	cfg := negotiatedConfig(t)
	desired, err := client.AgentConfig(t.Context(), "sensor-a")
	if err != nil {
		t.Fatal(err)
	}
	applyDesired(&cfg, desired)
	sources := negotiatedConfig(t).CaptureSources
	second := sources[0]
	second.Interface = "second"
	jobs, err := deliveryStreams(cfg, append(sources, second), nil)
	if err != nil {
		t.Fatal(err)
	}
	if jobs["lo"][0].Observations != nil || jobs["second"][0].Observations != nil {
		t.Fatal("ungranted sibling gained authority")
	}
	if jobs["lo"][1].Observations == nil || jobs["lo"][1].Observations != jobs["second"][1].Observations {
		t.Fatal("grant not shared between interfaces")
	}
	if !captureJobsEqual(cfg.CaptureJobs, desired.CaptureJobs) {
		t.Fatal("poll reset steady assignment")
	}
	cfg.CaptureJobs[1].Observations.Rows = 0
	if captureJobsEqual(cfg.CaptureJobs, desired.CaptureJobs) {
		t.Fatal("missed grant change")
	}
}

func checkObservationWire(t *testing.T, grant, want string) {
	cfg := negotiatedConfig(t)
	source := makeSource(t)
	source.end = time.Now().UTC().Truncate(time.Second).Add(-time.Second + 123456789*time.Nanosecond)
	h := &wireController{}
	boot := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			boot <- r.Header.Get("X-C2Hunter-Observation-Boot")
			fmt.Fprintf(w, `{"sensor_id":"sensor-a","config_version":7,"capture_sources":[{"interface":"lo","direction":"OUTBOUND","enabled":true}],"capture_jobs":[{"job_id":%q,"capture_id":%q,"delivery_version":%q,"end_time":%q}]%s}`, analysisID, analysisID, flowbatch.DeliveryVersion, source.end.Format(time.RFC3339Nano), grant)
			return
		}
		if r.Header.Get("X-C2Hunter-Observation") != "" || r.Header.Get("X-C2Hunter-Observation-Boot") != "" {
			t.Error("observation headers escaped config poll")
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	client, _ := transport.NewHTTP(server.URL, server.Client())
	client.SetIdentity(cfg.Sensor.ID, "test")
	desired, err := client.AgentConfig(t.Context(), cfg.Sensor.ID)
	if err != nil {
		t.Fatal(err)
	}
	applyDesired(&cfg, desired)
	members, err := buildWithOpener(cfg, client, source)
	if err != nil {
		t.Fatal(err)
	}
	group, err := runtime.NewCaptureGroup(members)
	if err != nil {
		t.Fatal(err)
	}
	if err := group.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	body, _ := h.requireProduction(t, source, group)
	var wire struct {
		Delivery flowbatch.Delivery `json:"delivery"`
		Records  []map[string]any   `json:"records"`
	}
	if json.Unmarshal([]byte(body), &wire) != nil || len(wire.Records) != 1 || wire.Delivery.BootID != <-boot {
		t.Fatal("wrong negotiated stream/boot")
	}
	r := wire.Records[0]
	if r["timestamp"] != source.end.Add(-time.Minute).Format(time.RFC3339Nano) {
		t.Error("nanosecond timestamp changed")
	}
	got, present := r["c2_observation"]
	if present != (want != "") || (present && got != want) {
		t.Errorf("unexpected observation field, present=%v", present)
	}
}
