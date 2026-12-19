package runtime

import (
	"fmt"
	"time"

	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/metadata"
	"c2hunter/sensor/internal/packet"
	"c2hunter/sensor/internal/spool"
)

func (s *streamSession) expireWindows(at time.Time) {
	for _, v := range s.active {
		if end := v.job.EndTime; !end.IsZero() && !at.Before(end) {
			s.finish(v, "END_TIME")
		}
	}
}

// Timestamps select individual packets; only FIFO reader progress can retire
// a window. A later read may still carry an earlier timestamp.
func (job CaptureStream) inWindow(at time.Time) bool {
	return !at.Before(job.StartTime) && (job.EndTime.IsZero() || at.Before(job.EndTime))
}

func (v *flowStream) limitDuration(start time.Time, duration time.Duration) {
	if duration <= 0 || start.IsZero() {
		return
	}
	end := start.Add(duration)
	if v.job.EndTime.IsZero() || end.Before(v.job.EndTime) {
		v.job.EndTime = end
		v.durationLimited = true
	}
}

// Match the legacy reader's local duration, not a fresh interval per poll.
// Shorten packet selection immediately; retire via the normal FIFO fence.
func (s *streamSession) armDuration(at time.Time) {
	p := s.pipeline
	if p.cfg.Limits.Duration <= 0 || !p.localStart.IsZero() {
		return
	}
	for _, v := range s.active {
		if v.job.inWindow(at) {
			p.localStart = at
			break
		}
	}
	if p.localStart.IsZero() {
		return
	}
	for _, v := range s.active {
		v.limitDuration(at, p.cfg.Limits.Duration)
	}
	select {
	case s.budgetWake <- struct{}{}:
	default:
	}
}

func (s *streamSession) dispatch(pkt packet.Packet) {
	p := s.pipeline
	s.armDuration(pkt.Timestamp)
	if p.cfg.Filter != nil && !p.cfg.Filter.Match(pkt) {
		return
	}
	if pkt.WireLength < 0 {
		p.update(func(snap *CaptureSnapshot) {
			snap.DecodeErrors++
			snap.LastError = "packet wire length cannot be negative"
		})
		return
	}
	var parsed metadata.Metadata
	counted := false
	for _, v := range s.active {
		if !v.job.inWindow(pkt.Timestamp) || (v.job.Filter != nil && !v.job.Filter.Match(pkt)) {
			continue
		}
		// #nosec G115 -- negative packet sizes were rejected above.
		accepted, stop := v.job.Budget.Reserve(uint64(pkt.WireLength))
		if !accepted {
			s.finish(v, string(stop))
			continue
		}
		if !counted {
			parsed, _ = metadata.Parse(servicePort(pkt), pkt.Payload)
			counted = true
		}
		if v.job.PCAP != nil {
			v.job.PCAP.Enqueue(pkt)
		}
		if err := v.add(p, v.aggregate.AddWithMetadata(pkt, parsed)); err != nil {
			s.recordFailure(err)
			s.finish(v, "ERROR")
		} else if stop != "" {
			s.finish(v, string(stop))
		}
	}
	if counted {
		p.update(func(snap *CaptureSnapshot) { snap.ReceivedPackets++; snap.Interfaces[0].ReceivedPackets++ })
	}
}

func (s *streamSession) recordFailure(err error) {
	s.failure = err
	s.pipeline.update(func(snap *CaptureSnapshot) { snap.LastError = err.Error() })
}

func (s *streamSession) flushIdle(at time.Time) {
	for _, v := range s.active {
		if err := v.flush(s.pipeline, v.aggregate.Expire(at)); err != nil {
			s.recordFailure(err)
			s.finish(v, "ERROR")
		}
	}
}

func (v *flowStream) flush(p *Pipeline, records []flow.Record) error {
	if err := v.add(p, records); err != nil {
		return err
	}
	return v.persist(p, v.queue.Flush())
}

func (v *flowStream) add(p *Pipeline, records []flow.Record) error {
	for _, record := range records {
		ready, err := v.queue.Add(record)
		if err != nil {
			return err
		}
		if err := v.persist(p, ready); err != nil {
			return err
		}
	}
	return nil
}

func (v *flowStream) persist(p *Pipeline, records []flow.Record) error {
	if len(records) == 0 {
		return nil
	}
	if v.sequence >= flowbatch.MaxDeliveryInteger {
		return fmt.Errorf("delivery sequence exhausted")
	}
	// Allocate before any fallible handoff. Neither an encoding error nor a full
	// queue can erase a slot from the declared range or allow it to be reused.
	v.sequence++
	origin := flowbatch.Delivery{Version: v.origin.Version, CaptureID: v.origin.CaptureID, BootID: v.origin.BootID, StreamEpoch: v.origin.StreamEpoch, Sequence: v.sequence}
	prepared, err := flowbatch.NewWithDelivery(records, origin)
	if err != nil {
		return err
	}
	data, err := p.encodeBatch(prepared)
	if err != nil {
		return err
	}
	v.enqueue(p.manager, spool.Batch{ID: prepared.BatchID, Data: data, CreatedAt: p.cfg.Now()})
	return nil
}
