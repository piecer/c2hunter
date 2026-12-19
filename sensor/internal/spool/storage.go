package spool

import (
	"bytes"
	"encoding/json"
	"time"

	"c2hunter/sensor/internal/flowbatch"
)

// [metadata, observed frame] is disjoint from the legacy object even for an
// old reader. Stripping the frame cannot leave a valid legacy batch ID.
type observedMetadata struct {
	ID          string    `json:"spool_id"`
	CreatedAt   time.Time `json:"created_at"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt"`
}

func encodeBatchFile(b Batch) ([]byte, error) {
	id := flowbatch.ObservedStorageID(b.Data)
	if id == "" {
		return json.Marshal(b)
	}
	if id != b.ID {
		return nil, errCorrupt
	}
	header, err := json.Marshal(observedMetadata{b.ID, b.CreatedAt, b.Attempts, b.NextAttempt})
	if err != nil {
		return nil, err
	}
	// Append verbatim: even json.RawMessage may be compacted or HTML-escaped.
	data := make([]byte, 0, len(header)+len(b.Data)+3)
	data = append(data, '[')
	data = append(data, header...)
	data = append(data, ',')
	data = append(data, b.Data...)
	return append(data, ']'), nil
}

func decodeBatchFile(data []byte, b *Batch) error {
	if len(data) == 0 || data[0] != '[' {
		if json.Unmarshal(data, b) != nil || flowbatch.ObservedStorageID(b.Data) != "" {
			return errCorrupt
		}
		return nil
	}
	// A flat header contains only a safe ID, two RFC3339 times and an int.
	// Bound its parse and compare exact bytes to close all optional aliases.
	end := bytes.IndexByte(data[:min(len(data), 512)], '}')
	if end < 1 || end+2 >= len(data) || data[end+1] != ',' || data[len(data)-1] != ']' {
		return errCorrupt
	}
	header := data[1 : end+1]
	var meta observedMetadata
	if json.Unmarshal(header, &meta) != nil {
		return errCorrupt
	}
	canonical, err := json.Marshal(meta)
	frame := data[end+2 : len(data)-1]
	if err != nil || !bytes.Equal(canonical, header) || meta.ID == "" || flowbatch.ObservedStorageID(frame) != meta.ID {
		return errCorrupt
	}
	*b = Batch{ID: meta.ID, CreatedAt: meta.CreatedAt, Attempts: meta.Attempts, NextAttempt: meta.NextAttempt, Data: frame}
	return nil
}
