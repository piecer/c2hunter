package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/direction"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
	"c2hunter/sensor/internal/runtime"
	"c2hunter/sensor/internal/spool"
	"c2hunter/sensor/internal/transport"
)

type scopeReply string

func (r scopeReply) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(r)))}, nil
}

const outboundTCP = `{"directions":["OUTBOUND"],"protocols":["TCP"]}`
const inboundUDP = `{"directions":["INBOUND"],"protocols":["UDP"]}`
const peerCapture = "12345678-9abc-4def-9234-56789abcdef0"

func scopePoll(t *testing.T, scopes string) (transport.DesiredConfig, error) {
	t.Helper()
	job := func(id string) string {
		return fmt.Sprintf(`{"job_id":%q,"capture_id":%q,"delivery_version":"flow-batch-custody-v1","bpf_filter":"dst port 443","max_packets":1}`, id, id)
	}
	data := fmt.Sprintf(`{"config_version":7,"capture_sources":[{"interface":"fixture","direction":"BIDIRECTIONAL","enabled":true}],"capture_jobs":[%s,%s],"capture_scopes":%s}`, job(analysisID), job(peerCapture), scopes)
	client, err := transport.NewHTTP("https://fixture.invalid", &http.Client{Transport: scopeReply(data)})
	if err != nil {
		t.Fatal(err)
	}
	return client.AgentConfig(t.Context(), "sensor-a")
}

func scopeDesired(t *testing.T, first string) transport.DesiredConfig {
	t.Helper()
	v, err := scopePoll(t, fmt.Sprintf(`{%q:%s,%q:%s}`, peerCapture, inboundUDP, analysisID, first))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func scopePackets() []packet.Packet {
	p := packet.Packet{Timestamp: time.Now(), WireLength: 60, IPVersion: 4, SourcePort: 50000, DestinationPort: 443,
		SourceIP: netip.MustParseAddr("10.0.0.1"), DestinationIP: netip.MustParseAddr("203.0.113.1"), Direction: direction.Outbound, Protocol: packet.TCP}
	rows := []packet.Packet{p, p, p, p, p, p}
	rows[0].Direction, rows[0].Protocol = direction.Inbound, packet.UDP
	rows[1].Direction = direction.Inbound
	rows[2].Protocol = packet.UDP
	rows[3].DestinationPort = 80
	rows[4].SourcePort = 42
	for i := range rows {
		rows[i].RawFrame = []byte{byte(i)}
	}
	return rows
}

func TestDeliveryScopePeerIsolationAndPoll(t *testing.T) {
	var cfg config.Config
	applyDesired(&cfg, scopeDesired(t, outboundTCP))
	cfg.Capture.SourcePorts = []uint16{50000}
	cfg.Capture.Protocols = []string{"TCP", "UDP"}
	streams, err := deliveryStreams(cfg, cfg.CaptureSources, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range scopePackets() {
		jobs := streams["fixture"]
		if jobs[0].Filter.Match(p) != (i == 5) || jobs[1].Filter.Match(p) != (i == 0) {
			t.Errorf("wrong scope for packet %d", i)
		}
	}
	for _, first := range []string{outboundTCP, inboundUDP, `{"directions":["OUTBOUND"],"protocols":["UDP"]}`, `{"directions":["INBOUND"],"protocols":["TCP"]}`} {
		next := cfg
		desired := scopeDesired(t, first)
		applyDesired(&next, desired)
		same := first == outboundTCP
		if captureJobsEqual(cfg.CaptureJobs, desired.CaptureJobs) != same || jobOnlyPoll(cfg, next) != same {
			t.Errorf("wrong poll comparison for %s", first)
		}
	}
}

func TestDeliveryScopeCannotOverrideLocalFilters(t *testing.T) {
	var cfg config.Config
	applyDesired(&cfg, scopeDesired(t, outboundTCP))
	cfg.Capture.Directions = []string{"INBOUND"}
	cfg.Capture.Protocols = []string{"UDP"}
	cfg.CaptureSources[0].BPFFilter = "src port 50000"
	cfg.Capture.BPF = "ip"
	streams, err := deliveryStreams(cfg, cfg.CaptureSources, nil)
	if err != nil {
		t.Fatal(err)
	}
	packets := scopePackets()
	jobs := streams["fixture"]
	for _, p := range packets {
		if jobs[0].Filter.Match(p) {
			t.Fatal("empty intersection widened the job")
		}
	}
	p := packets[0]
	if !jobs[1].Filter.Match(p) {
		t.Fatal("lost eligible peer")
	}
	p.SourcePort = 1
	if jobs[1].Filter.Match(p) {
		t.Fatal("ignored interface filter")
	}
}

func TestDeliveryScopeRejectsIncompleteOrMalformedMap(t *testing.T) {
	for _, scope := range []string{"null", "{}", `{"protocols":["TCP"]}`, `{"directions":[],"protocols":["BOGUS"]}`, `{"directions":["OUTBOUND"],"protocols":null}`, `{"directions":["INBOUND"],"protocols":["TCP","TCP","TCP","TCP","TCP"]}`} {
		if _, err := scopePoll(t, fmt.Sprintf(`{%q:%s,%q:%s}`, analysisID, scope, peerCapture, inboundUDP)); err == nil {
			t.Errorf("malformed scope accepted: %s", scope)
		}
	}
	for _, scopes := range []string{"null", "{}", fmt.Sprintf(`{%q:%s}`, analysisID, outboundTCP)} {
		if _, err := scopePoll(t, scopes); err == nil {
			t.Errorf("missing scope accepted: %s", scopes)
		}
	}
}

type scopePollSequence []string

func (s *scopePollSequence) RoundTrip(r *http.Request) (*http.Response, error) {
	data := (*s)[0]
	*s = (*s)[1:]
	return scopeReply(data).RoundTrip(r)
}

func TestDeliveryScopeNoSilentDowngradeAfterEmptyPoll(t *testing.T) {
	job := fmt.Sprintf(`{"job_id":%q,"capture_id":%q,"delivery_version":"flow-batch-custody-v1"}`, analysisID, analysisID)
	old := fmt.Sprintf(`{"config_version":7,"capture_jobs":[%s]}`, job)
	scoped := fmt.Sprintf(`{"config_version":7,"capture_jobs":[%s],"capture_scopes":{%q:%s}}`, job, analysisID, outboundTCP)
	replies := scopePollSequence{old, scoped, `{"config_version":7,"capture_jobs":[]}`, old}
	client, err := transport.NewHTTP("https://fixture.invalid", &http.Client{Transport: &replies})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := client.AgentConfig(t.Context(), "sensor-a"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.AgentConfig(t.Context(), "sensor-a"); err == nil {
		t.Fatal("lost established scope on a later poll")
	}
}

func TestDeliveryScopeExplicitLabelsAndNoSupportedProtocol(t *testing.T) {
	for _, protocols := range []string{`[]`, `["ICMP","UNKNOWN"]`} {
		var cfg config.Config
		applyDesired(&cfg, scopeDesired(t, `{"directions":["BIDIRECTIONAL","UNKNOWN"],"protocols":`+protocols+`}`))
		cfg.CaptureJobs[0].BPFFilter = ""
		streams, err := deliveryStreams(cfg, cfg.CaptureSources, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range []direction.Direction{direction.Inbound, direction.Outbound, direction.Bidirectional, direction.Unknown} {
			for _, p := range []packet.Protocol{packet.TCP, packet.UDP, packet.ICMP, packet.UnknownProtocol} {
				want := protocols != `[]` && (d == direction.Bidirectional || d == direction.Unknown) && (p == packet.ICMP || p == packet.UnknownProtocol)
				if streams["fixture"][0].Filter.Match(packet.Packet{Direction: d, Protocol: p}) != want {
					t.Fatalf("scope %s: %s/%d wanted %v", protocols, d, p, want)
				}
			}
		}
	}
}

type scopeReader []packet.Packet

func (r *scopeReader) Next(context.Context) (packet.Packet, error) {
	if len(*r) == 0 {
		return packet.Packet{}, io.EOF
	}
	p := (*r)[0]
	*r = (*r)[1:]
	return p, nil
}

func (*scopeReader) Close() error { return nil }

type scopeReceiver struct{ records []flowbatch.FlowRecord }

func (*scopeReceiver) OpenFlowStream(context.Context, string, flowbatch.StreamOpen) error { return nil }
func (*scopeReceiver) EndFlowStream(context.Context, string, flowbatch.StreamEnd) error   { return nil }
func (s *scopeReceiver) UploadFlowBatch(_ context.Context, batch flowbatch.Batch) (flowbatch.ACK, error) {
	_, _, hash, err := batch.DeliveryRequest()
	s.records = append(s.records, batch.Flows...)
	return flowbatch.ACK{BatchID: batch.BatchID, Accepted: true, RecordCount: len(batch.Flows), Custody: &flowbatch.Custody{Version: flowbatch.DeliveryVersion, WireSHA256: hash}}, err
}

func TestDeliveryScopeBeforeBudgetPCAPAndAggregation(t *testing.T) {
	cfg := negotiatedConfig(t)
	applyDesired(&cfg, scopeDesired(t, outboundTCP))
	cfg.CaptureJobs = cfg.CaptureJobs[:1]
	cfg.CaptureJobs[0].StorePCAP = true
	cfg.CaptureJobs[0].BPFFilter = ""
	cfg.PCAP.QueueSize, cfg.PCAP.MaxSegmentBytes = 8, 1<<16
	streams, err := deliveryStreams(cfg, cfg.CaptureSources, nil)
	if err != nil {
		t.Fatal(err)
	}
	store, err := spool.Open(cfg.Spool.Directory, spool.Limits{MaxBytes: cfg.Spool.MaxBytes}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	packets := scopePackets()
	reader := scopeReader{packets[0], packets[1], packets[2], packets[5]}
	receiver := &scopeReceiver{}
	pipeline, err := runtime.NewPipeline(runtime.PipelineConfig{
		SensorID: cfg.Sensor.ID, JobID: "scope", Interface: "fixture", Direction: "BIDIRECTIONAL",
		Source: func() (capture.Reader, error) { return &reader, nil }, Streams: streams["fixture"],
		BatchMaxItems: 8, BatchMaxBytes: 1 << 16, PacketQueueSize: 8, IdleTimeout: time.Minute,
		Uploader: receiver, Spool: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pipeline.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(receiver.records) != 1 || receiver.records[0].Direction != "OUTBOUND" || receiver.records[0].Protocol != "TCP" || receiver.records[0].PacketCount != 1 {
		t.Errorf("wrong packet consumed the only slot: %+v", receiver.records)
	}
	requireScopePCAP(t, cfg.PCAP.Directory, packets[5].RawFrame)
}

func requireScopePCAP(t *testing.T, dir string, expected []byte) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.pcap"))
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _, err := r.ReadPacketData(); err != nil || string(raw) != string(expected) {
		t.Fatal("wrong PCAP frame", raw, err)
	}
	if _, _, err := r.ReadPacketData(); err != io.EOF {
		t.Fatal("expected exactly one frame", err)
	}
}
