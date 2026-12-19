package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/flowbatch"
)

const observationVersion = "c2-observation-v1"

var errGrant = errors.New("invalid observation grant assignment")

func (h *HTTP) configToken(sensorID string) string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if sensorID == "" || h.sensorID != sensorID {
		return ""
	}
	return h.token
}

func (h *HTTP) configClient(r *http.Request, token string) *http.Client {
	r.Header.Set("X-C2Hunter-Delivery", flowbatch.DeliveryVersion)
	if token != "" {
		r.Header.Set("X-C2Hunter-Observation", observationVersion)
		r.Header.Set("X-C2Hunter-Observation-Boot", flowbatch.ProcessBootID())
	}
	client := *h.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func controllerJSONFailure(response *http.Response, output any) error {
	if _, ok := output.(*agentConfigResponse); ok {
		return fmt.Errorf("agent config returned status %d", response.StatusCode)
	}
	message, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
	return fmt.Errorf("controller returned %s: %s", response.Status, strings.TrimSpace(string(message)))
}

type agentConfigResponse struct {
	DesiredConfig
	Revision *int64          `json:"config_version"`
	Scopes   json.RawMessage `json:"capture_scopes"`
	Grants   json.RawMessage `json:"observation_grants"`
}

func decodeControllerJSON(r io.Reader, out any) error {
	const limit = 1 << 20
	cfg, ok := out.(*agentConfigResponse)
	if !ok {
		return json.NewDecoder(io.LimitReader(r, limit)).Decode(out)
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, cfg) != nil {
		return errors.New("invalid agent configuration")
	}
	if cfg.Grants != nil {
		// encoding/json accepts duplicate and case-folded keys by default.
		return visitObject(data, checkOfferMember)
	}
	return nil
}

func checkOfferMember(name string, value json.RawMessage) error {
	if err := exactOfferKey(name, "observation_grants", "capture_jobs", "config_version", "sensor_id"); err != nil || name != "capture_jobs" {
		return err
	}
	// Job identity is part of grant binding. Validate keys before trusting
	// the typed assignment, even if the final duplicate would match the map.
	var jobs []json.RawMessage
	if json.Unmarshal(value, &jobs) != nil {
		return errGrant
	}
	for _, job := range jobs {
		if err := visitObject(job, func(key string, _ json.RawMessage) error {
			return exactOfferKey(key, "job_id", "capture_id", "delivery_version")
		}); err != nil {
			return err
		}
	}
	return nil
}

func exactOfferKey(key string, bound ...string) error {
	for _, expected := range bound {
		if strings.EqualFold(key, expected) && key != expected {
			return errGrant
		}
	}
	return nil
}

func (r *agentConfigResponse) bind(sensorID string, authenticated bool) error {
	if r.Revision != nil {
		r.ConfigVersion = *r.Revision
	}
	if err := bindCaptureScopes(r.CaptureJobs, r.Scopes); err != nil || r.Grants == nil {
		return err
	}
	if !authenticated || (r.SensorID != "" && r.SensorID != sensorID) {
		return errGrant
	}
	assigned := make(map[string]*DesiredCaptureJob, len(r.CaptureJobs))
	for i := range r.CaptureJobs {
		job := &r.CaptureJobs[i]
		if job.DeliveryVersion == flowbatch.DeliveryVersion {
			assigned[job.CaptureID] = job
		}
	}
	return visitObject(r.Grants, func(id string, value json.RawMessage) error {
		job := assigned[id]
		if job == nil || !flowbatch.ValidCaptureID(id) || len(value) > 256 {
			return errGrant
		}
		return decodeGrant(value, &job.Observations)
	})
}

func decodeGrant(data []byte, g *config.ObservationGrant) error {
	var version string
	err := visitObject(data, func(name string, raw json.RawMessage) error {
		switch name {
		case "version":
			return json.Unmarshal(raw, &version)
		case "rows":
			return json.Unmarshal(raw, &g.Rows)
		case "bytes":
			return json.Unmarshal(raw, &g.Bytes)
		default:
			return errGrant
		}
	})
	if err != nil || version != observationVersion || g.Rows < 2 || g.Rows > 4096 || g.Bytes < 512 || g.Bytes > 1<<20 {
		return errGrant
	}
	return nil
}

// Only called on already syntax-checked JSON. Never echo field names or values.
func visitObject(data []byte, visit func(string, json.RawMessage) error) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('{') || !d.More() {
		return errGrant
	}
	seen := make(map[string]bool)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return errGrant
		}
		seen[name] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || visit(name, value) != nil {
			return errGrant
		}
	}
	return nil
}
