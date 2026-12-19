package runtime

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"sync"
	"time"

	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/spool"
)

// BatchStore is the durable storage contract used by BatchManager.
type BatchStore interface {
	Put(spool.Batch) error
	Due(time.Time, bool) iter.Seq2[spool.Batch, error]
	ACK(string) error
	Retry(string) error
	Stats() (uint64, spool.LossReport)
}

type BatchManagerConfig struct {
	Store          BatchStore
	Uploader       FlowUploader
	QueueSize      int
	UploadInterval time.Duration
	Now            func() time.Time
}

// BatchManager decouples capture from disk and network waits. Enqueue is always
// non-blocking; a full bounded queue is accounted as local loss.
type BatchManager struct {
	cfg              BatchManagerConfig
	queue            chan queuedWrite
	uploadNow        chan struct{}
	startOnce        sync.Once
	done             chan struct{}
	metricsMu        sync.Mutex
	mu               sync.RWMutex
	snapshot         CaptureSnapshot
	queueLostBatches uint64
	queueLostBytes   uint64
}

func NewBatchManager(cfg BatchManagerConfig) (*BatchManager, error) {
	if cfg.Store == nil || cfg.Uploader == nil {
		return nil, fmt.Errorf("batch store and uploader are required")
	}
	if cfg.QueueSize <= 0 {
		return nil, fmt.Errorf("batch manager queue size must be positive")
	}
	if cfg.UploadInterval <= 0 {
		cfg.UploadInterval = time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &BatchManager{
		cfg:       cfg,
		queue:     make(chan queuedWrite, cfg.QueueSize),
		uploadNow: make(chan struct{}, 1),
		done:      make(chan struct{}),
	}, nil
}

func (m *BatchManager) Start(ctx context.Context) {
	m.startOnce.Do(func() {
		go func() {
			var workers sync.WaitGroup
			writerDone := make(chan struct{})
			workers.Add(2)
			go func() {
				defer workers.Done()
				defer close(writerDone)
				m.writeLoop(ctx)
			}()
			go func() { defer workers.Done(); m.uploadLoop(ctx, writerDone) }()
			workers.Wait()
			close(m.done)
		}()
	})
}

func (m *BatchManager) Done() <-chan struct{} { return m.done }

func (m *BatchManager) Run(ctx context.Context) error {
	m.Start(ctx)
	<-m.Done()
	return nil
}

func (m *BatchManager) Snapshot() CaptureSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshot
}

func (*BatchManager) backgroundRuntime() {}

func (m *BatchManager) Enqueue(batch spool.Batch) bool {
	return m.enqueue(queuedWrite{batch: batch})
}

func (m *BatchManager) writeLoop(ctx context.Context) {
	for {
		select {
		case batch := <-m.queue:
			m.writeQueued(batch)
		case <-ctx.Done():
			for {
				select {
				case batch := <-m.queue:
					m.writeQueued(batch)
				default:
					return
				}
			}
		}
	}
}

func (m *BatchManager) write(batch spool.Batch) {
	m.writeQueued(queuedWrite{batch: batch})
}

func (m *BatchManager) writeQueued(item queuedWrite) {
	batch := item.batch
	err := item.put(m.cfg.Store)
	if errors.Is(err, spool.ErrMaintenance) {
		m.fail(err.Error())
	} else if err != nil && !isDuplicate(err) {
		m.recordLocalLoss(batch, "spool write failed: "+err.Error())
		return
	}
	m.refreshMetrics()
	select {
	case m.uploadNow <- struct{}{}:
	default:
	}
}

func (m *BatchManager) uploadLoop(ctx context.Context, writerDone <-chan struct{}) {
	ticker := time.NewTicker(m.cfg.UploadInterval)
	defer ticker.Stop()
	m.drain(ctx, false)
	for {
		select {
		case <-ctx.Done():
			<-writerDone
			finalCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			m.drain(finalCtx, true)
			cancel()
			return
		case <-m.uploadNow:
			m.drain(ctx, false)
		case <-ticker.C:
			m.drain(ctx, false)
		}
	}
}

func (m *BatchManager) drain(ctx context.Context, force bool) {
	if ctx.Err() != nil {
		return
	}
	now := m.cfg.Now()
	hadError := false
	for stored, err := range m.cfg.Store.Due(now, force) {
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			hadError = true
			m.fail("spool read failed: " + err.Error())
			continue
		}
		if !force && !stored.NextAttempt.IsZero() && stored.NextAttempt.After(now) {
			continue
		}
		completed, err := flowbatch.Decode(stored.Data)
		if err != nil {
			hadError = true
			m.fail("spooled batch decode failed: " + err.Error())
			continue
		}
		ack, err := m.cfg.Uploader.UploadFlowBatch(ctx, completed)
		if err != nil || ack.BatchID != completed.BatchID || (!ack.Accepted && !ack.Duplicate) {
			hadError = true
			if err == nil {
				err = fmt.Errorf("batch %s was not acknowledged", completed.BatchID)
			}
			if retryErr := m.cfg.Store.Retry(stored.ID); retryErr != nil {
				err = fmt.Errorf("%w; spool retry failed: %w", err, retryErr)
			}
			m.fail("flow batch upload failed: " + err.Error())
			if force {
				continue
			}
			break
		}
		if err := m.cfg.Store.ACK(stored.ID); err != nil {
			hadError = true
			m.fail("spool ACK failed: " + err.Error())
			if force {
				continue
			}
			break
		}
		m.mu.Lock()
		if !hadError {
			m.snapshot.LastError = ""
		}
		m.mu.Unlock()
	}
	m.refreshMetrics()
}

func (m *BatchManager) refreshMetrics() {
	// Serialize writer and uploader snapshots without blocking Enqueue on disk.
	m.metricsMu.Lock()
	defer m.metricsMu.Unlock()
	bytes, loss := m.cfg.Store.Stats()
	m.mu.Lock()
	m.snapshot.PendingBytes = bytes
	m.snapshot.LostBatches = loss.Batches + m.queueLostBatches
	m.snapshot.LostBytes = loss.Bytes + m.queueLostBytes
	m.mu.Unlock()
}

func (m *BatchManager) fail(message string) {
	m.mu.Lock()
	m.snapshot.LastError = message
	m.mu.Unlock()
}

func (m *BatchManager) recordLocalLoss(batch spool.Batch, message string) {
	m.mu.Lock()
	m.queueLostBatches++
	m.queueLostBytes += uint64(len(batch.Data))
	m.snapshot.LostBatches++
	m.snapshot.LostBytes += uint64(len(batch.Data))
	m.snapshot.LastError = message
	m.mu.Unlock()
}
