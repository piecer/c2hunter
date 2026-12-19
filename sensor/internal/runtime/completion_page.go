package runtime

import (
	"cmp"
	"slices"
	"sort"
)

const maxHeartbeatCompletions = 128

func compareCompletion(a, b CaptureCompletion) int {
	return cmp.Or(cmp.Compare(a.JobID, b.JobID), cmp.Compare(a.StopReason, b.StopReason))
}

// Page after cross-interface deduplication. The cursor belongs to successful
// heartbeats, not to health reads. Never consume the underlying pending set.
func completionPage(snapshot CaptureSnapshot, after CaptureCompletion) CaptureSnapshot {
	if len(snapshot.CompletedJobs) <= maxHeartbeatCompletions {
		return snapshot
	}
	jobs := slices.Clone(snapshot.CompletedJobs)
	slices.SortFunc(jobs, compareCompletion)
	start := sort.Search(len(jobs), func(i int) bool { return compareCompletion(jobs[i], after) > 0 })
	if start == len(jobs) {
		start = 0
	}
	end := min(start+maxHeartbeatCompletions, len(jobs))
	snapshot.CompletedJobs = jobs[start:end:end]
	return snapshot
}

func (r *Runner) heartbeatSnapshot() CaptureSnapshot {
	switch c := r.cfg.Capture.(type) {
	case nil:
		return CaptureSnapshot{}
	case interface {
		snapshotAfter(CaptureCompletion) CaptureSnapshot
	}:
		return c.snapshotAfter(r.completionAfter)
	default:
		return completionPage(c.Snapshot(), r.completionAfter)
	}
}
