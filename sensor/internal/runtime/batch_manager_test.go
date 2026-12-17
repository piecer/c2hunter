package runtime

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/spool"
)

type batchStoreStub struct {
	mu       sync.Mutex
	batches  []spool.Batch
	putGate  <-chan struct{}
	putStart chan struct{}
	putErr   error
}

func (s *batchStoreStub) Put(batch spool.Batch) error {
	if s.putStart != nil {
		select {
		case s.putStart <- struct{}{}:
		default:
		}
	}
	if s.putGate != nil {
		<-s.putGate
	}
	if s.putErr != nil {
		return s.putErr
	}
	s.mu.Lock()
	s.batches = append(s.batches, batch)
	s.mu.Unlock()
	return nil
}

func (s *batchStoreStub) Pending() ([]spool.Batch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]spool.Batch(nil), s.batches...), nil
}

func (s *batchStoreStub) ACK(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.batches {
		if s.batches[i].ID == id {
			s.batches = append(s.batches[:i], s.batches[i+1:]...)
			break
		}
	}
	return nil
}

func (*batchStoreStub) Retry(string) error { return nil }

func (s *batchStoreStub) Due(now time.Time, force bool) iter.Seq2[spool.Batch, error] {
	return func(yield func(spool.Batch, error) bool) {
		batches, _ := s.Pending()
		for _, b := range batches {
			if (force || !b.NextAttempt.After(now)) && !yield(b, nil) {
				return
			}
		}
	}
}

func (s *batchStoreStub) Stats() (uint64, spool.LossReport) {
	batches, _ := s.Pending()
	var total uint64
	for _, b := range batches {
		total += uint64(len(b.Data))
	}
	return total, spool.LossReport{}
}

type countingFlowUploader struct {
	mu      sync.Mutex
	batches map[string]int
}

type finalAttemptUploader struct {
	mu    sync.Mutex
	calls []string
}

func (u *finalAttemptUploader) UploadFlowBatch(_ context.Context, batch flowbatch.Batch) (flowbatch.ACK, error) {
	u.mu.Lock()
	u.calls = append(u.calls, batch.BatchID)
	u.mu.Unlock()
	if batch.BatchID == "batch-fails" {
		return flowbatch.ACK{}, errors.New("controller unavailable")
	}
	return flowbatch.ACK{BatchID: batch.BatchID, Accepted: true}, nil
}

func (u *finalAttemptUploader) called(id string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, called := range u.calls {
		if called == id {
			return true
		}
	}
	return false
}

func (u *countingFlowUploader) UploadFlowBatch(_ context.Context, batch flowbatch.Batch) (flowbatch.ACK, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.batches == nil {
		u.batches = make(map[string]int)
	}
	u.batches[batch.BatchID]++
	return flowbatch.ACK{BatchID: batch.BatchID, Accepted: true}, nil
}

func (u *countingFlowUploader) count(id string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.batches[id]
}

func encodedTestBatch(t *testing.T, id string) spool.Batch {
	t.Helper()
	batch := flowbatch.Batch{BatchID: id, Flows: []flowbatch.FlowRecord{{SensorID: "sensor-a"}}}
	data, err := flowbatch.Encode(batch)
	if err != nil {
		t.Fatal(err)
	}
	return spool.Batch{ID: id, Data: data, CreatedAt: time.Now()}
}

func TestBatchManagerEnqueueNeverWaitsForDisk(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	store := &batchStoreStub{putGate: gate, putStart: started}
	manager, err := NewBatchManager(BatchManagerConfig{Store: store, Uploader: &countingFlowUploader{}, QueueSize: 1, UploadInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	manager.Start(ctx)

	if !manager.Enqueue(encodedTestBatch(t, "batch-a")) {
		t.Fatal("first batch rejected")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("writer did not receive first batch")
	}
	if !manager.Enqueue(encodedTestBatch(t, "batch-b")) {
		t.Fatal("second batch rejected while queue had capacity")
	}
	startedAt := time.Now()
	if manager.Enqueue(encodedTestBatch(t, "batch-c")) {
		t.Fatal("full bounded queue accepted another batch")
	}
	if elapsed := time.Since(startedAt); elapsed > 50*time.Millisecond {
		t.Fatalf("enqueue blocked behind disk writer for %s", elapsed)
	}
	if manager.Snapshot().LostBatches != 1 {
		t.Fatalf("lost batches = %d", manager.Snapshot().LostBatches)
	}
	close(gate)
	cancel()
	<-manager.Done()
}

func TestBatchManagerStartIsIdempotentAndUploadsOnce(t *testing.T) {
	store := &batchStoreStub{}
	uploader := &countingFlowUploader{}
	manager, err := NewBatchManager(BatchManagerConfig{Store: store, Uploader: uploader, QueueSize: 4, UploadInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)
	manager.Start(ctx)
	batch := encodedTestBatch(t, "batch-shared")
	if !manager.Enqueue(batch) {
		t.Fatal("batch rejected")
	}
	deadline := time.Now().Add(time.Second)
	for uploader.count(batch.ID) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := uploader.count(batch.ID); got != 1 {
		t.Fatalf("upload count = %d", got)
	}
	cancel()
	<-manager.Done()
}

func TestBatchManagerCountsSpoolWriteFailureAsLoss(t *testing.T) {
	store := &batchStoreStub{putErr: errors.New("disk full")}
	manager, err := NewBatchManager(BatchManagerConfig{Store: store, Uploader: &countingFlowUploader{}, QueueSize: 1, UploadInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	manager.Start(ctx)
	batch := encodedTestBatch(t, "batch-failed")
	if !manager.Enqueue(batch) {
		t.Fatal("batch was rejected before spool write")
	}
	deadline := time.Now().Add(time.Second)
	for manager.Snapshot().LostBatches == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-manager.Done()
	got := manager.Snapshot()
	if got.LostBatches != 1 || got.LostBytes != uint64(len(batch.Data)) || got.LastError == "" {
		t.Fatalf("snapshot = %+v", got)
	}
}

func TestBatchManagerFinalDrainIgnoresBackoffAndAttemptsRemainingBatches(t *testing.T) {
	failed := encodedTestBatch(t, "batch-fails")
	failed.NextAttempt = time.Now().Add(time.Hour)
	succeeds := encodedTestBatch(t, "batch-succeeds")
	succeeds.NextAttempt = time.Now().Add(time.Hour)
	store := &batchStoreStub{batches: []spool.Batch{failed, succeeds}}
	uploader := &finalAttemptUploader{}
	manager, err := NewBatchManager(BatchManagerConfig{Store: store, Uploader: uploader, QueueSize: 1, UploadInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	manager.Start(ctx)
	cancel()
	<-manager.Done()
	if !uploader.called(failed.ID) || !uploader.called(succeeds.ID) {
		t.Fatalf("final attempts = %+v", uploader.calls)
	}
	pending, err := store.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].ID != failed.ID {
		t.Fatalf("pending after final drain = %+v", pending)
	}
	if manager.Snapshot().LastError == "" {
		t.Fatal("final drain failure telemetry was cleared by a later success")
	}
}

func TestBatchManagerShutdownWaitsForDurableWriteBeforeFinalUpload(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	store := &batchStoreStub{putGate: gate, putStart: started}
	uploader := &countingFlowUploader{}
	manager, err := NewBatchManager(BatchManagerConfig{Store: store, Uploader: uploader, QueueSize: 1, UploadInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	manager.Start(ctx)
	batch := encodedTestBatch(t, "batch-shutdown")
	if !manager.Enqueue(batch) {
		t.Fatal("batch rejected")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}
	cancel()
	select {
	case <-manager.Done():
		t.Fatal("manager stopped before durable write completed")
	case <-time.After(20 * time.Millisecond):
	}
	close(gate)
	select {
	case <-manager.Done():
	case <-time.After(time.Second):
		t.Fatal("manager did not finish shutdown")
	}
	if got := uploader.count(batch.ID); got != 1 {
		t.Fatalf("final upload count = %d", got)
	}
}

func TestBatchManagerCombinesEvictionAndLocalLossWithoutDoubleCounting(t *testing.T) {
	now := time.Unix(500, 0)
	clock := func() time.Time { return now }
	dir := t.TempDir()
	store := openTestSpool(t, dir, clock)
	old := encodedTestBatch(t, "old")
	old.CreatedAt = now
	if err := store.Put(old); err != nil {
		t.Fatal(err)
	}
	m, err := NewBatchManager(BatchManagerConfig{Store: store, Uploader: &countingFlowUploader{}, QueueSize: 1, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	path := filepath.Join(dir, ".loss.json")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	kept := encodedTestBatch(t, "kept-longer")
	kept.CreatedAt = now
	m.write(kept)
	if got := m.Snapshot(); got.LastError == "" || got.PendingBytes != uint64(len(kept.Data)) || got.LostBytes != uint64(len(old.Data)) || got.LostBatches != 1 {
		t.Fatalf("committed batch counted as lost: %+v", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m.drain(context.Background(), false)
	if !m.Enqueue(kept) || m.Enqueue(old) {
		t.Fatal("unexpected queue admission")
	}
	if got := m.Snapshot(); got.LostBatches != 2 || got.LostBytes != 2*uint64(len(old.Data)) || got.PendingBytes != 0 {
		t.Fatalf("queue loss masked eviction: %+v", got)
	}
	if loss := openTestSpool(t, dir, clock).Loss(); loss.Batches != 1 || loss.Bytes != uint64(len(old.Data)) {
		t.Fatal(loss)
	}
}

func TestBatchManagerOutageRestartAndRecovery(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(500, 0)
	clock := func() time.Time { return now }
	up := &uploadStub{err: errors.New("offline")}
	start := func() *BatchManager {
		m, err := NewBatchManager(BatchManagerConfig{Store: openTestSpool(t, dir, clock), Uploader: up, QueueSize: 1, Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := start()
	var size uint64
	const count = 128
	for i := range count {
		b := encodedTestBatch(t, fmt.Sprintf("batch-%03d", i))
		b.CreatedAt = now.Add(time.Duration(i-count) * time.Second)
		size += uint64(len(b.Data))
		m.write(b)
	}
	ctx := context.Background()
	for range count {
		m.drain(ctx, false)
	}
	if got := m.Snapshot(); got.PendingBytes != size || got.LostBatches != 0 || got.LastError == "" || len(up.snapshot()) != count {
		t.Fatalf("outage: %+v calls: %d", got, len(up.snapshot()))
	}
	m = start()
	up.err = nil
	now = now.Add(time.Second - time.Nanosecond)
	m.drain(ctx, false)
	if got := m.Snapshot(); got.PendingBytes != size || len(up.snapshot()) != count {
		t.Fatalf("premature retry: %+v", got)
	}
	now = now.Add(time.Nanosecond)
	m.drain(ctx, false)
	calls := up.snapshot()
	if got := m.Snapshot(); got.PendingBytes != 0 || got.LostBatches != 0 || got.LastError != "" || len(calls) != 2*count {
		t.Fatalf("recovery: %+v calls: %d", got, len(calls))
	}
	for i := range count {
		if calls[i].BatchID != fmt.Sprintf("batch-%03d", i) || calls[i+count].BatchID != calls[i].BatchID {
			t.Fatalf("unexpected order or changed ID at %d", i)
		}
	}
	if pending, err := openTestSpool(t, dir, clock).Pending(); err != nil || len(pending) != 0 {
		t.Fatalf("after ACK: %d remain, %v", len(pending), err)
	}
}

type ackUploader struct{ ack flowbatch.ACK }

func (u *ackUploader) UploadFlowBatch(context.Context, flowbatch.Batch) (flowbatch.ACK, error) {
	return u.ack, nil
}

func TestBatchManagerForceRetriesWrongACKAndAcceptsDuplicate(t *testing.T) {
	now := time.Unix(500, 0)
	clock := func() time.Time { return now }
	store := openTestSpool(t, t.TempDir(), clock)
	up := &ackUploader{ack: flowbatch.ACK{BatchID: "wrong", Accepted: true}}
	m, err := NewBatchManager(BatchManagerConfig{Store: store, Uploader: up, QueueSize: 1, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	b := encodedTestBatch(t, "expected")
	b.CreatedAt, b.NextAttempt = now, now.Add(time.Minute)
	m.write(b)
	m.drain(context.Background(), true)
	got, err := store.Pending()
	if err != nil || len(got) != 1 || got[0].Attempts != 1 || m.Snapshot().LastError == "" {
		t.Fatal(got, err, m.Snapshot())
	}
	up.ack = flowbatch.ACK{BatchID: b.ID, Duplicate: true}
	m.drain(context.Background(), true)
	if got, err := store.Pending(); err != nil || len(got) != 0 || m.Snapshot().PendingBytes != 0 || m.Snapshot().LastError != "" {
		t.Fatal(got, err, m.Snapshot())
	}
}
