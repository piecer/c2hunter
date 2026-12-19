package runtime

import (
	"strings"

	"c2hunter/sensor/internal/flow"
)

// Never evict and then mistake a returning capture for a new offer. At
// capacity, unknown assignments still capture and deliver ordinary rows.
const (
	maxObservationAssignments = 4096
	maxObservationSensorBytes = 128 // controller sensor ID bound
)

// Only the observation debit outlives membership. A nil entry prevents
// retroactive grants. The budget owns its own lock; the ledger holds no
// readers, aggregates, packet allowances, writers or completion notices.
type observationLedger map[assignment]*flow.ObservationBudget

// Called under lifecycle, before opening any stream. Stage only this request,
// not a copy of the boot history. All interfaces must agree on one offer.
func (s *Supervisor) stageObservations(group *CaptureGroup, poll map[string][]CaptureStream) observationLedger {
	next := make(observationLedger)
	remaining := maxObservationAssignments - len(s.grants)
	for _, member := range group.members {
		p, ok := member.(*Pipeline)
		if !ok || len(p.cfg.SensorID) > maxObservationSensorBytes {
			continue
		}
		jobs := p.cfg.Streams
		if poll != nil {
			jobs = poll[p.cfg.Interface]
		}
		for _, job := range jobs {
			key := assignment{p.cfg.SensorID, job.CaptureID}
			budget, known := next[key]
			if !known {
				budget, known = s.grants[key]
			}
			if !known {
				if remaining == 0 {
					continue
				}
				remaining--
				budget = job.Observations
			} else if !budget.SameGrant(job.Observations) {
				budget = nil
			}
			next[key] = budget
		}
	}
	return next
}

func (s *Supervisor) commitObservations(next observationLedger) {
	if s.grants == nil {
		s.grants = make(observationLedger)
	}
	for key, budget := range next {
		if old, known := s.grants[key]; known && old == budget {
			continue
		}
		// Do not pin a whole input buffer via a substring. Capture IDs have
		// already passed streamIDs' canonical UUID check.
		s.grants[assignment{strings.Clone(key.sensor), strings.Clone(key.capture)}] = budget
	}
}

// A live aggregator cannot switch grants in place. Require the normal Apply
// path for a policy change, just as jobOnlyPoll does for a changed job.
func (next observationLedger) canUpdate(pipelines []*Pipeline, poll map[string][]CaptureStream) bool {
	for _, p := range pipelines {
		p.mu.RLock()
		for _, job := range poll[p.cfg.Interface] {
			a, retained := p.allowances[job.CaptureID]
			if retained && a.observations != next[assignment{p.cfg.SensorID, job.CaptureID}] {
				p.mu.RUnlock()
				return false
			}
		}
		p.mu.RUnlock()
	}
	return true
}
