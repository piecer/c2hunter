package spool

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestSpoolPersistsACKAndRetry(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(100, 0)
	s, err := Open(dir, Limits{MaxBytes: 1000, MaxAge: time.Hour}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Batch{ID: "batch-1", Data: []byte("payload")}); err != nil {
		t.Fatal(err)
	}
	pending, err := s.Pending()
	if err != nil || len(pending) != 1 || pending[0].ID != "batch-1" {
		t.Fatalf("pending: %+v %v", pending, err)
	}
	if err := s.Retry("batch-1"); err != nil {
		t.Fatal(err)
	}
	pending, _ = s.Pending()
	if pending[0].Attempts != 1 || !pending[0].NextAttempt.Equal(now.Add(time.Second)) {
		t.Fatalf("retry not persisted: %+v", pending[0])
	}
	if err := s.ACK("batch-1"); err != nil {
		t.Fatal(err)
	}
	pending, _ = s.Pending()
	if len(pending) != 0 {
		t.Fatal("ACK did not remove batch")
	}
}
func TestSpoolEvictsOldestBySizeAndAgeAndReportsLoss(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(100, 0)
	s, _ := Open(dir, Limits{MaxBytes: 8, MaxAge: time.Second}, func() time.Time { return now })
	if err := s.Put(Batch{ID: "old", Data: []byte("12345")}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if err := s.Put(Batch{ID: "new", Data: []byte("67890")}); err != nil {
		t.Fatal(err)
	}
	pending, _ := s.Pending()
	if len(pending) != 1 || pending[0].ID != "new" {
		t.Fatalf("eviction failed: %+v", pending)
	}
	loss := s.Loss()
	if loss.Batches != 1 || loss.Bytes != 5 {
		t.Fatalf("loss not recorded: %+v", loss)
	}
	if _, err := os.Stat(dir + "/old.json"); !os.IsNotExist(err) {
		t.Fatalf("old file remains: %v", err)
	}
}
func TestSpoolRejectsUnsafeOrDuplicateID(t *testing.T) {
	s, _ := Open(t.TempDir(), Limits{MaxBytes: 100}, time.Now)
	if err := s.Put(Batch{ID: "../bad", Data: []byte("x")}); err == nil {
		t.Fatal("unsafe ID accepted")
	}
	if err := s.Put(Batch{ID: "same", Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Batch{ID: "same", Data: []byte("different")}); err == nil {
		t.Fatal("duplicate ID accepted")
	}
}

func TestSpoolLossReportAtomicSurvivesTruncation(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(100, 0)
	s, err := Open(dir, Limits{MaxBytes: 8, MaxAge: time.Second}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Put(Batch{ID: "old", Data: []byte("12345")}); err != nil {
		t.Fatal(err)
	}
	n := now.Add(2 * time.Second)
	if err := s.Put(Batch{ID: "new", Data: []byte("67890")}); err != nil {
		t.Fatal(err)
	}
	loss := s.Loss()
	if loss.Batches != 1 || loss.Bytes != 5 {
		t.Fatalf("expected loss after eviction, got %+v", loss)
	}

	// Simulate truncation of .loss.json (crash during write).
	lossPath := filepath.Join(dir, ".loss.json")
	if err := os.WriteFile(lossPath, []byte("{\"batches\":1\""), 0600); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(dir, Limits{MaxBytes: 1000, MaxAge: time.Hour}, func() time.Time { return n })
	if err != nil {
		t.Fatalf("re-open after truncated loss report failed: %v", err)
	}
	if s2.Loss().Batches > 0 || s2.Loss().Bytes > 0 {
		t.Fatal("expected loss counter to be cleared on truncation")
	}
}

func TestSpoolLoadQuarantinesCorruptBatch(t *testing.T) {
	dir := t.TempDir()
	fixedNow := time.Date(2025, 1, 1, 0, 0, 1, 0, time.UTC)
	s, err := Open(dir, Limits{MaxBytes: 1000, MaxAge: time.Hour}, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatal(err)
	}

	goodData := base64.StdEncoding.EncodeToString([]byte("test"))
	goodJSON := `{"id":"good","data":"` + goodData + `","created_at":"2025-01-01T00:00:00Z"}`
	os.WriteFile(filepath.Join(dir, "good.json"), []byte(goodJSON), 0600)           // nolint:errcheck
	os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"id":"bad,"data"`), 0600) // nolint:errcheck

	pending, err := s.Pending()
	if err != nil {
		t.Fatalf("Pending with corrupt batch failed: %v", err)
	}
	if len(pending) != 1 || pending[0].ID != "good" {
		t.Fatalf("expected only good batch, got %+v", pending)
	}
	loss := s.Loss()
	if loss.Batches == 0 {
		t.Fatal("expected loss counter to increase after quarantining corrupt batch")
	}
}

func TestLossReportOnlyWrittenOnChangeAndRetriedAfterFailure(t *testing.T) {
	dir := t.TempDir()
	open := func() *Spool {
		s, err := Open(dir, Limits{MaxBytes: 4}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	path := filepath.Join(dir, ".loss.json")
	if _, err := s.Pending(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("idle spool wrote loss: %v", err)
	}
	if err := s.Put(Batch{ID: "old", Data: []byte("1234"), CreatedAt: time.Unix(1, 0)}); err != nil {
		t.Fatal(err)
	}
	// Block rename of the report, not the batch itself.
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Batch{ID: "new", Data: []byte("xy")}); err == nil {
		t.Fatal("loss write failure was hidden")
	}
	if _, err := s.Pending(); err == nil {
		t.Fatal("failed report was not retried")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if batches, err := s.Pending(); err != nil || len(batches) != 1 || batches[0].ID != "new" {
		t.Fatalf("pending after retry: %v %v", batches, err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	s = open()
	if s.Loss() != (LossReport{Batches: 1, Bytes: 4}) {
		t.Fatal(s.Loss())
	}
	if err := s.Retry("new"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pending(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("unchanged report replaced: %v", err)
	}
	// A damaged report is not an unchanged report. Repair it while this
	// handle still owns a valid copy, before the next restart.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pending(); err != nil {
		t.Fatal(err)
	}
	if got := open().Loss(); got != s.Loss() {
		t.Fatalf("lost counters after truncation: %+v", got)
	}
}

func TestChangedBatchCannotEvictAnotherID(t *testing.T) {
	s, err := Open(t.TempDir(), Limits{MaxBytes: 8}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"good", "bad"} {
		if err := s.Put(Batch{ID: id, Data: []byte("1234")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.path("bad"), []byte(`{"id":"good","data":"MTIzNDU="}`), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := s.Pending()
		if err != nil || len(got) != 1 || got[0].ID != "good" || string(got[0].Data) != "1234" || s.Loss() != (LossReport{Batches: 1}) {
			t.Fatalf("pending: %v loss: %+v error: %v", got, s.Loss(), err)
		}
	}
}

func TestDueReconcilesChangesAndSkipsReplacedSnapshotEntries(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(500, 0)
	clock := func() time.Time { return now }
	open := func() *Spool {
		s, err := Open(dir, Limits{MaxBytes: 12, MaxAge: time.Hour}, clock)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	for _, id := range []string{"c", "b", "a"} {
		if err := s.Put(Batch{ID: id, Data: []byte("1234")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Retry("b"); err != nil {
		t.Fatal(err)
	}
	s = open()
	ids := func(force bool) []string {
		var got []string
		for b, err := range s.Due(now, force) {
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, b.ID)
		}
		return got
	}
	if got := ids(false); !slices.Equal(got, []string{"a", "c"}) {
		t.Fatalf("ready: %v", got)
	}
	if got := ids(true); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("forced: %v", got)
	}
	if size, loss := s.Stats(); size != 12 || loss != (LossReport{}) {
		t.Fatal(size, loss)
	}
	for b, err := range s.Due(now, false) {
		if err != nil || b.ID != "a" {
			t.Fatalf("stale batch: %v %v", b, err)
		}
		if err := s.Retry("c"); err != nil {
			t.Fatal(err)
		}
		if err := s.ACK(b.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ACK("a"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.path("c")); err != nil {
		t.Fatal(err)
	}
	if got := ids(false); len(got) != 0 {
		t.Fatal(got)
	}
	if size, _ := s.Stats(); size != 4 {
		t.Fatal(size)
	}
	now = now.Add(time.Second)
	if got := ids(false); !slices.Equal(got, []string{"b"}) {
		t.Fatal(got)
	}
	for b, err := range s.Due(now, false) {
		if err != nil || b.ID != "b" || b.Attempts != 1 {
			t.Fatal(b, err)
		}
		break
	}
	now = now.Add(time.Hour - time.Second)
	if got := ids(true); len(got) != 0 || s.Loss() != (LossReport{Batches: 1, Bytes: 4}) {
		t.Fatal(got, s.Loss())
	}
}

func TestQuarantineFailureDoesNotHideHealthyBatchesOrInventLoss(t *testing.T) {
	now := time.Unix(0, 123)
	dir := t.TempDir()
	s, err := Open(dir, Limits{MaxBytes: 10}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Batch{ID: "good", Data: []byte("data")}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.path("bad"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(dir, "bad.corrupt.123")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	var readError, healthy bool
	for b, err := range s.Due(now, false) {
		if err != nil {
			readError = true
		} else if b.ID == "good" {
			healthy = true
		}
	}
	if !readError || !healthy || s.Loss() != (LossReport{}) {
		t.Fatal(readError, healthy, s.Loss())
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pending(); err != nil || s.Loss() != (LossReport{Batches: 1}) {
		t.Fatal(err, s.Loss())
	}
}

func TestDueDoesNotReadSleepingOrUnvisitedBodies(t *testing.T) {
	now := time.Unix(200, 0)
	s, err := Open(t.TempDir(), Limits{MaxBytes: 100}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var reads []string
	s.readFile = func(path string) ([]byte, error) {
		reads = append(reads, filepath.Base(path))
		return os.ReadFile(path)
	}
	for _, id := range []string{"a", "b", "c"} {
		if err := s.Put(Batch{ID: id, Data: []byte(id), NextAttempt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		for b, err := range s.Due(now, false) {
			t.Fatal(b, err)
		}
		if size, _ := s.Stats(); size != 3 {
			t.Fatal(size)
		}
	}
	if len(reads) != 0 {
		t.Fatalf("unexpected reads while waiting: %v", reads)
	}
	for b, err := range s.Due(now, true) {
		if err != nil || b.ID != "a" {
			t.Fatal(b, err)
		}
		break
	}
	if !slices.Equal(reads, []string{"a.json"}) {
		t.Fatalf("read ahead after early stop: %v", reads)
	}
}

func TestCorruptReadCannotDisplaceSleepingBatch(t *testing.T) {
	t.Run("pressure", func(t *testing.T) { checkCorruptBatch(t, false) })
	t.Run("read", func(t *testing.T) { checkCorruptBatch(t, true) })
}

func checkCorruptBatch(t *testing.T, drain bool) {
	now := time.Unix(500, 0)
	s, err := Open(t.TempDir(), Limits{MaxBytes: 2}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Batch{ID: "a", Data: []byte("a"), NextAttempt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Batch{ID: "b", Data: []byte("b")}); err != nil {
		t.Fatal(err)
	}
	corruptPreservingTimestamp(t, s.path("b"))
	if drain {
		for b, err := range s.Due(now, false) {
			t.Fatalf("unexpected batch or error: %v %v", b, err)
		}
	}
	if err := s.Put(Batch{ID: "c", Data: []byte("c")}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Pending()
	if err != nil || len(got) != 2 || got[0].ID != "a" || got[1].ID != "c" || s.Loss() != (LossReport{Batches: 1}) {
		t.Fatal(got, err, s.Loss())
	}
}

func corruptPreservingTimestamp(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[0] = '!'
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
}

func TestLossRepairDoesNotTrustFileMetadata(t *testing.T) {
	for _, zero := range []bool{true, false} {
		dir := t.TempDir()
		path := filepath.Join(dir, ".loss.json")
		const empty = `{"batches":0,"bytes":0}`
		const nonempty = `{"batches":1,"bytes":4}`
		report := nonempty
		if zero {
			report = empty
		}
		if err := os.WriteFile(path, []byte(report), 0600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir, Limits{MaxBytes: 10}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if zero {
			if err := os.WriteFile(path, []byte(nonempty), 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			corruptPreservingTimestamp(t, path)
		}
		if _, err := s.Pending(); err != nil {
			t.Fatal(err)
		}
		reopened, err := Open(dir, Limits{MaxBytes: 10}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if reopened.Loss() != s.Loss() {
			t.Errorf("loss changed on restart: %v -> %v", s.Loss(), reopened.Loss())
		}
	}
}
