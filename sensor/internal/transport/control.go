package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"c2hunter/sensor/internal/flowbatch"
)

func (h *HTTP) OpenFlowStream(ctx context.Context, sensorID string, body flowbatch.StreamOpen) error {
	if err := body.Validate(); err != nil {
		return err
	}
	body.StartedAt = body.StartedAt.UTC()
	return h.control(ctx, sensorID, "open", body.Stream, body)
}

func (h *HTTP) EndFlowStream(ctx context.Context, sensorID string, body flowbatch.StreamEnd) error {
	if err := body.Validate(); err != nil {
		return err
	}
	body.EndedAt = body.EndedAt.UTC()
	return h.control(ctx, sensorID, "end", body.Stream, body)
}

func (h *HTTP) control(ctx context.Context, sensorID, kind string, origin flowbatch.Stream, value any) error {
	h.mu.RLock()
	id, token := h.sensorID, h.token
	h.mu.RUnlock()
	if token == "" || sensorID == "" || sensorID != id {
		return fmt.Errorf("authenticated stream identity required")
	}
	data, err := json.Marshal(value)
	if err != nil || len(data) > 4096 {
		return fmt.Errorf("invalid or oversized %s declaration", kind)
	}
	endpoint := h.baseURL + "/api/v1/sensors/" + url.PathEscape(sensorID) + "/flow-batches"
	// Retry transient or ambiguous transport failures once, byte for byte.
	for range 2 {
		var retry bool
		retry, err = h.sendControl(ctx, endpoint, kind, token, origin, data)
		if !retry || ctx.Err() != nil {
			break
		}
	}
	return err
}

func (h *HTTP) sendControl(ctx context.Context, endpoint, kind, token string, origin flowbatch.Stream, data []byte) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sensor-Token", token)
	req.Header.Set("X-C2Hunter-Flow-Control", kind)
	client := *h.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return resp.StatusCode >= 500 || resp.StatusCode == 429, fmt.Errorf("%s declaration status %d", kind, resp.StatusCode)
	}
	ack, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return true, err
	}
	return false, origin.CheckControlACK(ack, kind)
}

func (j *DesiredCaptureJob) UnmarshalJSON(data []byte) error {
	type plain DesiredCaptureJob
	var value plain
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	// Null and empty negotiation fields are not legacy omission.
	var markers struct {
		Capture json.RawMessage `json:"capture_id"`
		Version json.RawMessage `json:"delivery_version"`
	}
	if err := json.Unmarshal(data, &markers); err != nil {
		return err
	}
	if markers.Capture != nil || markers.Version != nil {
		if value.DeliveryVersion != flowbatch.DeliveryVersion || value.CaptureID != value.JobID || !flowbatch.ValidCaptureID(value.CaptureID) {
			return fmt.Errorf("invalid capture job delivery identity")
		}
	}
	*j = DesiredCaptureJob(value)
	return nil
}

// A client belongs to one agent. Empty polls never clear an established contract.
func (h *HTTP) admitDelivery(cfg DesiredConfig, hasRevision, hasScopes bool) error {
	if len(cfg.CaptureJobs) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	for _, job := range cfg.CaptureJobs {
		if job.DeliveryVersion == "" {
			continue
		}
		if seen[job.CaptureID] {
			return fmt.Errorf("duplicate capture ID")
		}
		seen[job.CaptureID] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(seen) == 0 && !h.deliveryRequired {
		return nil
	}
	if !hasRevision || len(seen) != len(cfg.CaptureJobs) || cfg.ConfigVersion < 1 || cfg.ConfigVersion > flowbatch.MaxDeliveryInteger {
		return fmt.Errorf("invalid or downgraded capture delivery configuration")
	}
	if h.scopeRequired && !hasScopes {
		return fmt.Errorf("missing negotiated capture scopes")
	}
	h.deliveryRequired = true
	h.scopeRequired = hasScopes
	return nil
}
