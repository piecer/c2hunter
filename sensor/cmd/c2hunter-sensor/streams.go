package main

import (
	"fmt"
	"reflect"
	"time"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/direction"
	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
	sensorruntime "c2hunter/sensor/internal/runtime"
)

func usesDelivery(jobs []config.CaptureJob) bool {
	for _, job := range jobs {
		if job.CaptureID != "" || job.DeliveryVersion != "" {
			return true
		}
	}
	return false
}

func deliveryPipelines(cfg config.Config, sources []config.CaptureSource, classifier *direction.Classifier, manager *sensorruntime.BatchManager, opener capture.LiveOpener, startup *sensorruntime.PCAPStartup, members []sensorruntime.CaptureRuntime) ([]sensorruntime.CaptureRuntime, error) {
	byInterface, err := deliveryStreams(cfg, sources, startup)
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		p, err := sensorruntime.NewPipeline(sensorruntime.PipelineConfig{
			SensorID: cfg.Sensor.ID, JobID: cfg.Capture.JobID + ":" + source.Interface + ":" + source.Direction,
			Interface: source.Interface, Direction: source.Direction, IdleTimeout: cfg.FlowIdleTimeout,
			PayloadPreviewBytes: cfg.Capture.PayloadPreviewBytes, PacketQueueSize: cfg.Capture.PacketQueueSize,
			BatchMaxItems: cfg.Batch.MaxItems, BatchMaxBytes: cfg.Batch.MaxBytes, BatchManager: manager,
			Limits:  capture.Limits{Duration: cfg.Capture.Duration},
			Source:  func() (capture.Reader, error) { return capture.NewLiveReader(source.Interface, opener, classifier) },
			Streams: byInterface[source.Interface],
		})
		if err != nil {
			return nil, err
		}
		members = append(members, p)
	}
	return members, nil
}

func deliveryStreams(cfg config.Config, sources []config.CaptureSource, startup *sensorruntime.PCAPStartup) (map[string][]sensorruntime.CaptureStream, error) {
	byInterface := make(map[string][]sensorruntime.CaptureStream, len(sources))
	for _, src := range sources {
		if _, exists := byInterface[src.Interface]; exists {
			return nil, fmt.Errorf("duplicate delivery interface %s", src.Interface)
		}
		byInterface[src.Interface] = nil
	}
	for _, job := range cfg.CaptureJobs {
		if job.CaptureID != job.JobID || job.DeliveryVersion != flowbatch.DeliveryVersion {
			return nil, fmt.Errorf("invalid delivery job")
		}
		packets, nbytes := positiveUint64(job.MaxPackets), positiveUint64(job.MaxBytes)
		var budget *sensorruntime.CaptureBudget
		if packets > 0 || nbytes > 0 {
			budget = sensorruntime.NewCaptureBudget(packets, nbytes)
		}
		pcapBudget := sensorruntime.NewPCAPBudget(packets, nbytes)
		observations := flow.NewObservationBudget(job.Observations.Rows, job.Observations.Bytes)
		for _, src := range sources {
			v, err := deliveryStream(cfg, job, src, startup, pcapBudget)
			if err != nil {
				return nil, err
			}
			v.Budget = budget
			v.Observations = observations
			byInterface[src.Interface] = append(byInterface[src.Interface], v)
		}
	}
	return byInterface, nil
}

func deliveryStream(cfg config.Config, job config.CaptureJob, source config.CaptureSource, startup *sensorruntime.PCAPStartup, budget *sensorruntime.PCAPBudget) (sensorruntime.CaptureStream, error) {
	v := sensorruntime.CaptureStream{CaptureID: job.CaptureID, ConfigVersion: cfg.DesiredVersion, StartTime: job.StartTime, EndTime: job.EndTime}
	expr := combineBPFExpressions(source.BPFFilter, cfg.Capture.BPF, job.BPFFilter)
	matcher, err := packet.CompileBPFMatcher(expr)
	if err != nil {
		return v, fmt.Errorf("capture source %s BPF: %w", source.Interface, err)
	}
	if job.Scope.Present {
		expr, matcher = scopedMatcher(job, expr, matcher)
	}
	v.Filter, err = buildFilter(cfg, expr, matcher)
	if err != nil {
		return v, err
	}
	if job.StorePCAP {
		v.PCAP, err = captureWriter(cfg, job, source, startup, budget)
	}
	return v, err
}

func scopedMatcher(job config.CaptureJob, expr string, bpf packet.BPFMatcher) (string, packet.BPFMatcher) {
	// A Filter only invokes its matcher for a nonempty expression. Give the
	// combined predicate its own label even when no BPF was configured; the
	// compiled BPF always receives the original validated expression.
	scope := job.Scope
	return "capture-scope:" + job.CaptureID, func(_ string, p packet.Packet) bool {
		return int(p.Direction) < len(scope.Directions) && scope.Directions[p.Direction] &&
			int(p.Protocol) < len(scope.Protocols) && scope.Protocols[p.Protocol] && bpf(expr, p)
	}
}

// Job admission/removal does not replace the shared AF_PACKET source. A real
// source change, changed policy for an existing job, or SIGHUP still does.
func jobOnlyPoll(old, next config.Config) bool {
	if !usesDelivery(old.CaptureJobs) || !usesDelivery(next.CaptureJobs) || old.Sensor.ID != next.Sensor.ID {
		return false
	}
	if !reflect.DeepEqual(old.CaptureSources, next.CaptureSources) || !reflect.DeepEqual(old.InternalNetworks, next.InternalNetworks) {
		return false
	}
	previous := make(map[string]config.CaptureJob, len(old.CaptureJobs))
	for _, job := range old.CaptureJobs {
		previous[job.JobID] = job
	}
	for _, job := range next.CaptureJobs {
		if existing, ok := previous[job.JobID]; ok && existing != job {
			return false
		}
	}
	return true
}

func applyPoll(supervisor *sensorruntime.Supervisor, old, next config.Config, client sensorruntime.FlowUploader, force bool) error {
	now := time.Now().UTC()
	next.CaptureJobs = activeCaptureJobs(next.CaptureJobs, now)
	if !force && len(next.CaptureJobs) == 0 && usesDelivery(old.CaptureJobs) {
		// One empty poll can mean both cancellation and natural expiry.
		supervisor.WaitForStreamDrain(now)
	}
	if !force && jobOnlyPoll(old, next) {
		sources, err := validateCaptureSources(next.CaptureSources)
		if err != nil {
			return err
		}
		// The existing archive owner already holds this directory. Never repeat
		// startup recovery over another job's open PCAP segment.
		jobs, err := deliveryStreams(next, sources, nil)
		if err != nil {
			return err
		}
		applied, err := supervisor.UpdateStreams(next.DesiredVersion, jobs)
		if applied || err != nil {
			return err
		}
	}
	return applyPipelines(supervisor, next, client, next.DesiredVersion)
}
