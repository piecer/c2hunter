package spool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Limits struct {
	MaxBytes int64
	MaxAge   time.Duration
}
type Batch struct {
	ID          string    `json:"id"`
	Data        []byte    `json:"data"`
	CreatedAt   time.Time `json:"created_at"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt"`
}
type LossReport struct {
	Batches uint64 `json:"batches"`
	Bytes   uint64 `json:"bytes"`
}

// Immutable snapshots, never payloads. The JSON files remain authoritative.
type batchMeta struct {
	id       string
	created  time.Time
	next     time.Time
	bytes    uint64
	file     os.FileInfo
	observer *atomic.Uint64
}

func metadata(b Batch, file os.FileInfo) *batchMeta {
	return &batchMeta{b.ID, b.CreatedAt.Round(0), b.NextAttempt.Round(0), uint64(len(b.Data)), file, nil}
}

func unchanged(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

type Spool struct {
	mu       sync.Mutex
	dir      string
	maxBytes uint64
	maxAge   time.Duration
	now      func() time.Time
	readFile func(string) ([]byte, error)
	loss     LossReport
	index    map[string]*batchMeta
}

// ErrMaintenance means Put published the batch before housekeeping failed.
// Any eviction is already accounted for by the spool, not a failed enqueue.
var ErrMaintenance = errors.New("spool maintenance after write")

var errCorrupt = errors.New("invalid spool batch")

var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func Open(dir string, limits Limits, now func() time.Time) (*Spool, error) {
	maxBytes := limits.MaxBytes
	if maxBytes <= 0 {
		return nil, fmt.Errorf("max bytes must be positive")
	}
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	s := &Spool{
		dir: dir, maxBytes: uint64(maxBytes), maxAge: limits.MaxAge, now: now,
		readFile: os.ReadFile, index: make(map[string]*batchMeta),
	}
	// #nosec G304 -- dir is a local administrator-configured spool root; filename is fixed.
	data, err := os.ReadFile(filepath.Join(dir, ".loss.json"))
	if err == nil {
		if err := json.Unmarshal(data, &s.loss); err != nil {
			// Loss report corrupted (e.g. crash during write). Quarantine and reset instead of bailing out.
			corruptName := fmt.Sprintf(".loss.json.corrupt.%d", now().UnixNano())
			_ = os.Rename(filepath.Join(dir, ".loss.json"), filepath.Join(dir, corruptName)) // nolint:errcheck
			s.loss = LossReport{}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}
func (s *Spool) Put(batch Batch) error { return s.PutObserved(batch, nil) }

// PutObserved attaches a process-local counter to this exact pending batch.
// It is never serialized, and retries preserve the observer until removal.
func (s *Spool) PutObserved(batch Batch, observer *atomic.Uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !safeID.MatchString(batch.ID) {
		return fmt.Errorf("invalid batch ID")
	}
	if batch.Attempts < 0 {
		return fmt.Errorf("negative attempt count")
	}
	path := s.path(batch.ID)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("batch %s already exists", batch.ID)
	} else if !os.IsNotExist(err) {
		return err
	}
	if batch.CreatedAt.IsZero() {
		batch.CreatedAt = s.now()
	}
	if uint64(len(batch.Data)) > s.maxBytes {
		return fmt.Errorf("batch exceeds spool size")
	}
	if err := s.write(batch); err != nil {
		return err
	}
	s.index[batch.ID].observer = observer
	if _, err := s.enforce(); err != nil {
		return fmt.Errorf("%w: %w", ErrMaintenance, err)
	}
	return nil
}
func (s *Spool) ACK(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !safeID.MatchString(id) {
		return fmt.Errorf("invalid batch ID")
	}
	err := os.Remove(s.path(id))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(s.index, id)
	return nil
}
func (s *Spool) Retry(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.readCurrent(id)
	if err != nil {
		return err
	}
	delay := time.Second * time.Duration(1<<min(b.Attempts, 6))
	if b.Attempts < math.MaxInt {
		b.Attempts++
	}
	b.NextAttempt = s.now().Add(delay)
	return s.write(b)
}
func (s *Spool) Pending() ([]Batch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.enforce()
	if err != nil {
		return nil, err
	}
	var out []Batch
	for _, entry := range entries {
		b, err := s.readCurrent(entry.id)
		if err == errCorrupt {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// Due reads one eligible body at a time. Never hold the spool lock across
// yield: the uploader can block, ACK, retry, or race a capacity eviction.
func (s *Spool) Due(now time.Time, force bool) iter.Seq2[Batch, error] {
	return func(yield func(Batch, error) bool) {
		s.mu.Lock()
		entries, err := s.enforce()
		s.mu.Unlock()
		if err != nil && !yield(Batch{}, err) {
			return
		}
		for _, entry := range entries {
			if !force && !entry.next.IsZero() && entry.next.After(now) {
				continue
			}
			s.mu.Lock()
			if s.index[entry.id] != entry {
				s.mu.Unlock()
				continue
			}
			b, err := s.readCurrent(entry.id)
			s.mu.Unlock()
			if err == errCorrupt {
				continue
			}
			if !yield(b, err) {
				return
			}
		}
	}
}

// Stats reports the last reconciled state plus subsequent local mutations.
func (s *Spool) Stats() (uint64, LossReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var bytes uint64
	for _, entry := range s.index {
		bytes += entry.bytes
	}
	return bytes, s.loss
}

func (s *Spool) Loss() LossReport      { s.mu.Lock(); defer s.mu.Unlock(); return s.loss }
func (s *Spool) path(id string) string { return filepath.Join(s.dir, id+".json") }
func (s *Spool) read(id string) (Batch, error) {
	if !safeID.MatchString(id) {
		return Batch{}, fmt.Errorf("invalid batch ID")
	}
	data, err := s.readFile(s.path(id))
	if err != nil {
		return Batch{}, err
	}
	var b Batch
	if decodeBatchFile(data, &b) != nil || b.ID != id || b.Attempts < 0 {
		return Batch{}, errCorrupt
	}
	return b, nil
}

// A rewrite can retain the same inode, size and timestamp. A failed decode
// overrides any cached metadata, including during a retry or a lazy drain.
func (s *Spool) readCurrent(id string) (Batch, error) {
	b, err := s.read(id)
	if err != errCorrupt {
		return b, err
	}
	err = s.quarantineCorrupt(id)
	delete(s.index, id)
	if err != nil {
		return Batch{}, err
	}
	if err := s.persistLoss(); err != nil {
		return Batch{}, err
	}
	return Batch{}, errCorrupt
}

// Rebuild lazily after restart. Stat changes also pick up files added,
// replaced, truncated or removed outside this handle without caching data.
func (s *Spool) reconcile(verify bool) ([]*batchMeta, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	index := make(map[string]*batchMeta, len(s.index))
	out := make([]*batchMeta, 0, len(s.index))
	var firstErr error
	for _, entry := range entries {
		if entry.IsDir() || entry.Name()[0] == '.' || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := entry.Name()[:len(entry.Name())-5]
		meta, err := s.inspect(id, entry, verify)
		if err != nil && !os.IsNotExist(err) && firstErr == nil {
			// One unreadable file must not starve the rest of the queue.
			firstErr = err
		}
		if meta == nil {
			continue
		}
		index[id] = meta
		out = append(out, meta)
	}
	s.index = index
	sort.Slice(out, func(i, j int) bool { return out[i].created.Before(out[j].created) })
	return out, firstErr
}

func (s *Spool) inspect(id string, entry os.DirEntry, verify bool) (*batchMeta, error) {
	info, err := entry.Info()
	if err != nil {
		return nil, err
	}
	old := s.index[id]
	same := old != nil && unchanged(old.file, info)
	if same && !verify {
		return old, nil
	}
	if !info.Mode().IsRegular() || !safeID.MatchString(id) {
		return nil, s.quarantineCorrupt(id)
	}
	b, err := s.read(id)
	if err == errCorrupt {
		return nil, s.quarantineCorrupt(id)
	}
	if err != nil {
		return nil, err
	}
	if same && old.created.Equal(b.CreatedAt) && old.next.Equal(b.NextAttempt) && old.bytes == uint64(len(b.Data)) {
		return old, nil
	}
	meta := metadata(b, info)
	if old != nil {
		meta.observer = old.observer
	}
	return meta, nil
}
func (s *Spool) quarantineCorrupt(id string) error {
	corruptName := fmt.Sprintf("%s.corrupt.%d", id, s.now().UnixNano())
	if err := os.Rename(s.path(id), filepath.Join(s.dir, corruptName)); err != nil {
		return err
	}
	s.observeLoss(id)
	s.loss.Batches++
	return nil
}

func (s *Spool) enforce() ([]*batchMeta, error) {
	cached := len(s.index) > 0
	batches, scanErr := s.reconcile(false)
	now := s.now()
	// Before a destructive decision, verify even unchanged-looking envelopes.
	// A corrupt newer file must not displace a healthy older retry.
	if cached && len(batches) > 0 && (pendingBytes(batches) > s.maxBytes || s.expired(batches[0], now)) {
		var verifyErr error
		batches, verifyErr = s.reconcile(true)
		scanErr = errors.Join(scanErr, verifyErr)
	}
	remaining, err := s.evict(batches, now)
	// Flush successful removals even if a later eviction or quarantine failed.
	return remaining, errors.Join(scanErr, err, s.persistLoss())
}

func pendingBytes(batches []*batchMeta) uint64 {
	var total uint64
	for _, b := range batches {
		total += b.bytes
	}
	return total
}

func (s *Spool) expired(b *batchMeta, now time.Time) bool {
	return s.maxAge > 0 && !now.Before(b.created.Add(s.maxAge))
}

func (s *Spool) evict(batches []*batchMeta, now time.Time) ([]*batchMeta, error) {
	total := pendingBytes(batches)
	for i, b := range batches {
		if total <= s.maxBytes && !s.expired(b, now) {
			return batches[i:], nil
		}
		if err := os.Remove(s.path(b.id)); err != nil {
			return nil, err
		}
		s.observeLoss(b.id)
		delete(s.index, b.id)
		total -= b.bytes
		s.loss.Batches++
		s.loss.Bytes += b.bytes
	}
	return nil, nil
}
func (s *Spool) observeLoss(id string) {
	if old := s.index[id]; old != nil && old.observer != nil {
		old.observer.Add(1)
	}
}
func closeWithError(file *os.File, operationErr error) error {
	return errors.Join(operationErr, file.Close())
}
func (s *Spool) write(b Batch) error {
	data, err := encodeBatchFile(b)
	if err != nil {
		return err
	}
	info, err := s.writeAtomic(".batch-", s.path(b.ID), data)
	if err != nil {
		return err
	}
	meta := metadata(b, info)
	if old := s.index[b.ID]; old != nil {
		meta.observer = old.observer
	}
	s.index[b.ID] = meta
	return nil
}

func (s *Spool) persistLoss() error {
	path := filepath.Join(s.dir, ".loss.json")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && s.loss == (LossReport{}) {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := json.Marshal(s.loss)
	if err != nil {
		return err
	}
	// Verify this tiny checkpoint by content, including legacy zero reports.
	// Comparing only file metadata misses same-tick writes and restored mtimes.
	if info != nil && info.Mode() == 0600 && info.Size() == int64(len(data)) {
		// #nosec G304 -- fixed checkpoint name under the configured spool root.
		current, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Equal(current, data) {
			return nil
		}
	}
	_, err = s.writeAtomic(".loss-", path, data)
	return err
}

func (s *Spool) writeAtomic(prefix, path string, data []byte) (os.FileInfo, error) {
	tmp, err := os.CreateTemp(s.dir, prefix)
	if err != nil {
		return nil, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		return nil, closeWithError(tmp, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return nil, closeWithError(tmp, err)
	}
	if err := tmp.Sync(); err != nil {
		return nil, closeWithError(tmp, err)
	}
	info, err := tmp.Stat()
	if err != nil {
		return nil, closeWithError(tmp, err)
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	return info, os.Rename(name, path)
}
