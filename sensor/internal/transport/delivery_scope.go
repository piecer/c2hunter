package transport

import (
	"bytes"
	"encoding/json"
	"fmt"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/direction"
	"c2hunter/sensor/internal/packet"
)

// A present sidecar must cover every negotiated job, even an unrestricted one.
// Never turn a missing assignment or malformed list into a wildcard.
func bindCaptureScopes(jobs []DesiredCaptureJob, raw json.RawMessage) error {
	if raw == nil {
		return nil
	}
	var scopes map[string]json.RawMessage
	if err := json.Unmarshal(raw, &scopes); err != nil || scopes == nil || len(scopes) != len(jobs) {
		return fmt.Errorf("invalid capture scope assignments")
	}
	for i := range jobs {
		job := &jobs[i]
		data, ok := scopes[job.CaptureID]
		if !ok || job.CaptureID == "" {
			return fmt.Errorf("unassigned capture scope")
		}
		scope, err := decodeCaptureScope(data)
		if err != nil {
			return err
		}
		job.Scope = scope
	}
	return nil
}

func decodeCaptureScope(data []byte) (config.CaptureScope, error) {
	var scope config.CaptureScope
	// Bound the temporary JSON arrays before decoding, not just the retained
	// filters. The controller emits at most four canonical labels per dimension.
	if len(data) > 256 {
		return scope, fmt.Errorf("oversized capture scope")
	}
	var labels struct {
		Directions []string `json:"directions"`
		Protocols  []string `json:"protocols"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&labels); err != nil || labels.Directions == nil || labels.Protocols == nil {
		return scope, fmt.Errorf("invalid capture scope")
	}
	for _, name := range labels.Directions {
		d, err := direction.Parse(name)
		if err != nil || scope.Directions[d] {
			return scope, fmt.Errorf("invalid capture scope direction")
		}
		scope.Directions[d] = true
	}
	protocols := map[string]packet.Protocol{"UNKNOWN": packet.UnknownProtocol, "TCP": packet.TCP, "UDP": packet.UDP, "ICMP": packet.ICMP}
	for _, name := range labels.Protocols {
		p, ok := protocols[name]
		if !ok || scope.Protocols[p] {
			return scope, fmt.Errorf("invalid capture scope protocol")
		}
		scope.Protocols[p] = true
	}
	scope.Present = true
	return scope, nil
}
