package runtime

import (
	"context"
	"fmt"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

var processBootID = flowbatch.ProcessBootID()

func streamUUID() string { return flowbatch.NewStreamUUID() }

func streamIDs(jobs []CaptureStream, uploader FlowUploader) ([]string, error) {
	if _, ok := uploader.(StreamController); !ok {
		return nil, fmt.Errorf("delivery controller required")
	}
	seen := make(map[string]bool, len(jobs))
	ids := make([]string, 0, len(jobs))
	for _, j := range jobs {
		if !flowbatch.ValidCaptureID(j.CaptureID) || seen[j.CaptureID] || j.ConfigVersion < 1 || j.ConfigVersion > flowbatch.MaxDeliveryInteger {
			return nil, fmt.Errorf("invalid or duplicate stream configuration")
		}
		seen[j.CaptureID] = true
		ids = append(ids, j.CaptureID)
	}
	return ids, nil
}

type StreamController interface {
	OpenFlowStream(context.Context, string, flowbatch.StreamOpen) error
	EndFlowStream(context.Context, string, flowbatch.StreamEnd) error
}

// Each interface has an independent aggregate. Only the capture budget is
// shared with other interfaces, and only for the same analysis job.
type CaptureStream struct {
	CaptureID          string
	ConfigVersion      int64
	StartTime, EndTime time.Time
	Budget             *CaptureBudget
	Observations       *flow.ObservationBudget
	Filter             *packet.Filter
	PCAP               *PCAPWriter
}

func hasStreamPCAP(jobs []CaptureStream) bool {
	for _, j := range jobs {
		if j.PCAP != nil {
			return true
		}
	}
	return false
}
