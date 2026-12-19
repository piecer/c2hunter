package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
	"c2hunter/sensor/internal/runtime"
	"c2hunter/sensor/internal/transport"
)

const analysisID = "01234567-89ab-4cde-8123-456789abcdef"

func negotiatedConfig(t *testing.T) config.Config {
	t.Helper()
	var desired transport.DesiredConfig
	raw := `{"sensor_id":"sensor-a","config_version":7,"capture_sources":[{"interface":"lo","direction":"OUTBOUND","enabled":true}],"capture_jobs":[{"job_id":"` + analysisID + `","capture_id":"` + analysisID + `","delivery_version":"flow-batch-custody-v1"}]}`
	if err := json.Unmarshal([]byte(raw), &desired); err != nil {
		t.Fatal(err)
	}
	var c config.Config
	c.Capture.JobID = "continuous"
	c.Capture.PacketQueueSize = 8
	c.FlowIdleTimeout = time.Minute
	c.Spool = config.SpoolConfig{Directory: t.TempDir(), MaxBytes: 1 << 20}
	c.PCAP.Directory = t.TempDir()
	c.Batch = config.BatchConfig{MaxItems: 8, MaxBytes: 1 << 16}
	applyDesired(&c, desired)
	return c
}

func TestDesiredDeliveryCannotCompareEqualToLegacy(t *testing.T) {
	c := negotiatedConfig(t)
	if captureJobsEqual(c.CaptureJobs, []transport.DesiredCaptureJob{{JobID: analysisID}}) {
		t.Fatal("downgraded job treated as identical")
	}
}

type noControl struct{}

func (noControl) UploadFlowBatch(context.Context, flowbatch.Batch) (flowbatch.ACK, error) {
	return flowbatch.ACK{}, nil
}

func TestBuildRefusesNegotiatedLegacyUploader(t *testing.T) {
	c := negotiatedConfig(t)
	if _, err := buildPipelines(c, noControl{}); err == nil {
		t.Error("built legacy pipeline for negotiated job")
	}
	c.CaptureJobs = []config.CaptureJob{{JobID: analysisID}}
	if _, err := buildPipelines(c, noControl{}); err != nil {
		t.Fatal(err)
	}
}

type rawFixture struct {
	frame                 []byte
	acquisitions, packets int
	end                   time.Time
}

func (r *rawFixture) Open(string, int) (capture.RawSource, error) { r.acquisitions++; return r, nil }

func (r *rawFixture) Close() error { return nil }

func (r *rawFixture) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	r.packets++
	if r.packets == 3 {
		return nil, gopacket.CaptureInfo{}, capture.ErrPollTimeout
	}
	if r.packets > 3 {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	// Replay an elapsed minute: the poll after the end-exclusive frame
	// must itself start at or after the window edge.
	at := r.end.Add(-time.Minute)
	if r.packets == 2 {
		at = r.end
	}
	return r.frame, gopacket.CaptureInfo{Timestamp: at, Length: len(r.frame), CaptureLength: len(r.frame)}, nil
}

func makeSource(t *testing.T) *rawFixture {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{10, 0, 0, 2}, DstIP: []byte{192, 0, 2, 1}}
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, eth, ip, &layers.UDP{SrcPort: 40000, DstPort: 8080}, gopacket.Payload("data")); err != nil {
		t.Fatal(err)
	}
	return &rawFixture{frame: buf.Bytes(), end: time.Now()}
}

type wireController struct {
	mu      sync.Mutex
	opens   []flowbatch.StreamOpen
	ends    []flowbatch.StreamEnd
	bodies  []string
	invalid bool
	online  bool
}

func (h *wireController) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.URL.Path != "/api/v1/sensors/sensor-a/flow-batches" || r.Header.Get("X-Sensor-Token") != "test" {
		h.invalid = true
		w.WriteHeader(400)
		return
	}
	kind := r.Header.Get("X-C2Hunter-Flow-Control")
	var stream string
	switch kind {
	case "open":
		var v flowbatch.StreamOpen
		json.NewDecoder(r.Body).Decode(&v)
		h.opens = append(h.opens, v)
		stream = v.StreamEpoch
	case "end":
		var v flowbatch.StreamEnd
		json.NewDecoder(r.Body).Decode(&v)
		h.ends = append(h.ends, v)
		stream = v.StreamEpoch
	default:
		h.batch(w, r)
		return
	}
	w.WriteHeader(202)
	fmt.Fprintf(w, `{"accepted":true,"stream_epoch":%q,"control":%q}`, stream, kind)
}

func (h *wireController) batch(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.bodies = append(h.bodies, string(b))
	digest := fmt.Sprintf("%x", sha256.Sum256(b))
	var v struct {
		ID      string                 `json:"batch_id"`
		Origin  flowbatch.Delivery     `json:"delivery"`
		Records []flowbatch.FlowRecord `json:"records"`
	}
	if json.Unmarshal(b, &v) != nil || v.Origin.CaptureID != analysisID || v.Origin.Sequence != 1 || len(v.Records) != 1 || v.Records[0].PacketCount != 1 || r.Header.Get("X-C2Hunter-Flow-Wire-SHA256") != digest {
		h.invalid = true
	}
	if !h.online {
		fmt.Fprintf(w, `{"batch_id":%q,"accepted":true,"duplicate":false}`, v.ID)
		return
	}
	fmt.Fprintf(w, `{"batch_id":%q,"accepted":false,"duplicate":true,"record_count":1,"custody":{"version":"flow-batch-custody-v1","wire_sha256":%q}}`, v.ID, digest)
}

func TestNegotiatedProductionPipelineReplaysAfterReopen(t *testing.T) {
	c := negotiatedConfig(t)
	source := makeSource(t)
	c.CaptureJobs[0].EndTime = source.end
	h := &wireController{}
	server := httptest.NewServer(h)
	defer server.Close()
	client, _ := transport.NewHTTP(server.URL, server.Client())
	client.SetIdentity(c.Sensor.ID, "test")
	members, err := buildWithOpener(c, client, source)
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
	body, attempts := h.requireProduction(t, source, group)
	c.CaptureJobs = nil
	c.Agent.CaptureMode = config.CaptureModeOnDemand
	members, err = buildPipelines(c, client)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := members[0].Run(ctx); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.invalid || len(h.bodies) <= attempts || h.bodies[len(h.bodies)-1] != body || members[0].Snapshot().PendingBytes != 0 {
		t.Fatal("incorrect post-restart retry or ACK")
	}
}

func TestJobOnlyPollPreservesActiveCaptureDefinition(t *testing.T) {
	old := negotiatedConfig(t)
	next := old
	next.DesiredVersion++
	other := old.CaptureJobs[0]
	other.JobID = "12345678-9abc-4def-9234-56789abcdef0"
	other.CaptureID = other.JobID
	other.BPFFilter = "tcp"
	next.CaptureJobs = append([]config.CaptureJob{other}, old.CaptureJobs...)
	if !jobOnlyPoll(old, next) || !jobOnlyPoll(next, old) {
		t.Fatal("job-only poll restarts shared source")
	}
	byInterface, err := deliveryStreams(next, next.CaptureSources, nil)
	if err != nil {
		t.Fatal(err)
	}
	jobs := byInterface["lo"]
	if len(jobs) != 2 || jobs[0].Filter.Match(packet.Packet{Protocol: packet.UDP}) || !jobs[1].Filter.Match(packet.Packet{Protocol: packet.UDP}) {
		t.Fatal("wrong per-job filter")
	}
	next.CaptureJobs[1].MaxBytes = 4
	if jobOnlyPoll(old, next) {
		t.Error("changed limits ignored")
	}
	next.CaptureJobs[1] = old.CaptureJobs[0]
	next.InternalNetworks = []string{"10.0.0.0/8"}
	if jobOnlyPoll(old, next) {
		t.Error("changed source classification ignored")
	}
}

func (h *wireController) requireProduction(t *testing.T, source *rawFixture, group *runtime.CaptureGroup) (string, int) {
	h.mu.Lock()
	if source.acquisitions != 1 || len(h.opens) != 1 || len(h.ends) != 1 || len(h.bodies) == 0 || h.invalid {
		h.mu.Unlock()
		t.Fatal("missing or invalid authenticated production stream")
	}
	open, end, body := h.opens[0], h.ends[0], h.bodies[0]
	attempts := len(h.bodies)
	h.online = true
	h.mu.Unlock()
	if open.Interface != "lo" || open.ConfigVersion != 7 || end.Stream != open.Stream || end.StopReason != "END_TIME" || end.FinalSequence != 1 || group.Snapshot().PendingBytes == 0 {
		t.Fatalf("unexpected result: %+v %+v", open, end)
	}
	return body, attempts
}
