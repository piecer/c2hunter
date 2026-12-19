package main

import (
	"fmt"
	"testing"
	"time"

	"c2hunter/sensor/internal/direction"
	"c2hunter/sensor/internal/runtime"
	"c2hunter/sensor/internal/spool"
)

func TestDeliveryScopeClassifiedDirections(t *testing.T) {
	// Use the same raw Ethernet/IPv4/UDP frame for every job. Its source is
	// internal, but an explicit interface label takes precedence over CIDR.
	labels := []string{"INBOUND", "OUTBOUND", "BIDIRECTIONAL", "UNKNOWN"}
	for _, label := range labels {
		t.Run(label, func(t *testing.T) {
			checkClassifiedScope(t, label, `["BIDIRECTIONAL","INBOUND","OUTBOUND","UNKNOWN"]`, true)
			checkClassifiedScope(t, label, `["INBOUND","OUTBOUND"]`, label == "INBOUND" || label == "OUTBOUND")
			for _, only := range labels {
				checkClassifiedScope(t, label, fmt.Sprintf(`[%q]`, only), label == only)
			}
		})
	}
}

func checkClassifiedScope(t *testing.T, label, selected string, want bool) {
	t.Helper()
	cfg := negotiatedConfig(t)
	desired := scopeDesired(t, `{"directions":`+selected+`,"protocols":["ICMP","TCP","UDP","UNKNOWN"]}`)
	desired.CaptureSources[0].Direction = label
	desired.InternalNetworks = []string{"10.0.0.0/8"}
	if label == "UNKNOWN" {
		// Neither an interface override nor a unique internal endpoint.
		desired.InternalNetworks = append(desired.InternalNetworks, "192.0.2.0/24")
	}
	applyDesired(&cfg, desired)
	cfg.CaptureJobs = cfg.CaptureJobs[:1]
	cfg.CaptureJobs[0].BPFFilter = "ip"
	source := makeSource(t)
	cfg.CaptureJobs[0].EndTime = source.end
	iface := cfg.CaptureSources[0]
	d, err := direction.Parse(iface.Direction)
	if err != nil {
		t.Fatal(err)
	}
	classifier, err := direction.NewClassifier(map[string]direction.Direction{iface.Interface: d}, nil, cfg.InternalNetworks)
	if err != nil {
		t.Fatal(err)
	}
	store, err := spool.Open(cfg.Spool.Directory, spool.Limits{MaxBytes: cfg.Spool.MaxBytes}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	receiver := &scopeReceiver{}
	manager, err := runtime.NewBatchManager(runtime.BatchManagerConfig{Store: store, Uploader: receiver, QueueSize: cfg.Capture.PacketQueueSize})
	if err != nil {
		t.Fatal(err)
	}
	// Inject only the raw source; deliveryPipelines opens the real LiveReader.
	members, err := deliveryPipelines(cfg, cfg.CaptureSources, classifier, manager, source, nil, []runtime.CaptureRuntime{manager})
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
	snap := group.Snapshot()
	if source.acquisitions != 1 || source.packets == 0 || snap.DecodeErrors != 0 || snap.LostBatches != 0 {
		t.Fatalf("%s: invalid capture: %+v", selected, snap)
	}
	rows := receiver.records
	if !want {
		if snap.ReceivedPackets != 0 || len(rows) != 0 {
			t.Fatalf("%s widened to %s: %+v", selected, label, rows)
		}
		return
	}
	if snap.ReceivedPackets != 1 || len(rows) != 1 || rows[0].Direction != label || rows[0].Protocol != "UDP" || rows[0].PacketCount != 1 {
		t.Fatalf("%s did not deliver one %s packet: %+v", selected, label, rows)
	}
}
