package flowbatch

import (
	"crypto/rand"
	"fmt"
	"time"
)

var bootID = NewStreamUUID()

// ProcessBootID is shared by config negotiation and every stream in this process.
func ProcessBootID() string { return bootID }

func NewStreamUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("cannot allocate capture identity")
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// CheckControlACK confirms declaration only, never batch durability.
func (s Stream) CheckControlACK(data []byte, kind string) error {
	var ack struct {
		Accepted    bool   `json:"accepted"`
		StreamEpoch string `json:"stream_epoch"`
		Control     string `json:"control"`
	}
	if len(data) > maxDeliveryMetadata || decodeClosed(data, &ack) != nil || !ack.Accepted || ack.StreamEpoch != s.StreamEpoch || ack.Control != kind {
		return fmt.Errorf("invalid %s declaration ACK", kind)
	}
	return nil
}

type Stream struct {
	Version     string `json:"version"`
	CaptureID   string `json:"capture_id"`
	BootID      string `json:"boot_id"`
	StreamEpoch string `json:"stream_epoch"`
}

type StreamOpen struct {
	Stream
	Interface     string    `json:"interface"`
	ConfigVersion int64     `json:"config_version"`
	StartedAt     time.Time `json:"started_at"`
}

type StreamEnd struct {
	Stream
	FinalSequence uint64    `json:"final_sequence"`
	EndedAt       time.Time `json:"ended_at"`
	StopReason    string    `json:"stop_reason"`
	KernelDrops   *uint64   `json:"kernel_drops"`
	PCAPDrops     *uint64   `json:"pcap_drops"`
	QueueLosses   *uint64   `json:"queue_losses"`
	SpoolLosses   *uint64   `json:"spool_losses"`
}

// ValidCaptureID uses the same canonical UUID grammar as batch admission.
func ValidCaptureID(id string) bool { return deliveryUUID.MatchString(id) }

const MaxDeliveryInteger = 1<<53 - 1

func (s Stream) Valid() bool {
	return s.Version == DeliveryVersion && deliveryUUID.MatchString(s.CaptureID) && deliveryUUID.MatchString(s.BootID) && deliveryUUID.MatchString(s.StreamEpoch)
}

func (v StreamOpen) Validate() error {
	if !v.Valid() || v.StartedAt.IsZero() || v.Interface == "" || v.ConfigVersion < 1 || v.ConfigVersion > MaxDeliveryInteger {
		return fmt.Errorf("invalid stream open declaration")
	}
	return nil
}

func (v StreamEnd) Validate() error {
	if !v.Valid() || v.EndedAt.IsZero() || v.FinalSequence > MaxDeliveryInteger {
		return fmt.Errorf("invalid stream end declaration")
	}
	switch v.StopReason {
	case "END_TIME", "MAX_PACKETS", "MAX_BYTES", "CANCELLED", "ERROR":
	default:
		return fmt.Errorf("invalid stream stop reason")
	}
	for _, n := range []*uint64{v.KernelDrops, v.PCAPDrops, v.QueueLosses, v.SpoolLosses} {
		if n != nil && *n > MaxDeliveryInteger {
			return fmt.Errorf("invalid stream loss count")
		}
	}
	return nil
}
