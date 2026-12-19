package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/telemetry"
)

const maxControllerInterfaces = 128
const minimumPCAPUploadTimeout = 2 * time.Minute

func limitControllerInterfaces[T any](interfaces []T) []T {
	if len(interfaces) > maxControllerInterfaces {
		return interfaces[:maxControllerInterfaces]
	}
	return interfaces
}

type HTTP struct {
	baseURL          string
	client           *http.Client
	pcapClient       *http.Client
	mu               sync.RWMutex
	sensorID         string
	token            string
	deliveryRequired bool
	scopeRequired    bool
}

type DiscoveredInterface struct {
	Name       string `json:"name"`
	MACAddress string `json:"mac_address,omitempty"`
}
type EnrollmentRequest struct {
	Hostname             string                `json:"hostname"`
	AgentVersion         string                `json:"agent_version"`
	OSVersion            string                `json:"os_version"`
	KernelVersion        string                `json:"kernel_version"`
	Capabilities         []string              `json:"capabilities"`
	DiscoveredInterfaces []DiscoveredInterface `json:"discovered_interfaces"`
}
type DesiredCaptureSource struct {
	Interface string `json:"interface"`
	Direction string `json:"direction"`
	BPFFilter string `json:"bpf_filter"`
	Enabled   bool   `json:"enabled"`
	StorePCAP bool   `json:"store_pcap"`
}
type DesiredCaptureJob struct {
	CaptureID       string    `json:"capture_id,omitempty"`
	DeliveryVersion string    `json:"delivery_version,omitempty"`
	JobID           string    `json:"job_id"`
	StartTime       time.Time `json:"start_time"`
	EndTime         time.Time `json:"end_time"`
	StorePCAP       bool      `json:"store_pcap"`
	MaxPackets      *int64    `json:"max_packets"`
	MaxBytes        *int64    `json:"max_bytes"`
	BPFFilter       string    `json:"bpf_filter"`

	// Bound by capture ID from the negotiated response, not the legacy job.
	Scope        config.CaptureScope     `json:"-"`
	Observations config.ObservationGrant `json:"-"`
}

type controllerResponseError struct {
	statusCode int
	rawBody    string
}

func (e controllerResponseError) Error() string {
	return fmt.Sprintf("controller returned %d: %s", e.statusCode, strings.TrimSpace(e.rawBody))
}

func (e controllerResponseError) code() string {
	var envelope struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(e.rawBody), &envelope) != nil {
		return ""
	}
	return envelope.Error.Code
}

// Permanent returns true when the controller rejects a PCAP segment with a status that indicates
// the exact upload will not succeed on retry. Unknown 409 responses remain retryable so a future
// controller conflict cannot silently discard capture data.
func (e controllerResponseError) Permanent() bool {
	if e.statusCode == 409 {
		switch e.code() {
		case "PCAP_JOB_CLOSED", "PCAP_JOB_COLSED", "PCAP_SEGMENT_CONFLICT":
			return true
		default:
			return false
		}
	}
	return e.statusCode == 413 || e.statusCode == 422
}

// BlocksJob distinguishes job-terminal rejections from errors scoped to one immutable segment.
func (e controllerResponseError) BlocksJob() bool {
	switch e.code() {
	case "PCAP_JOB_CLOSED", "PCAP_JOB_COLSED", "PCAP_ANALYSIS_LIMIT_REACHED", "INVALID_PCAP_ANALYSIS_JOB":
		return true
	default:
		return false
	}
}

type DesiredConfig struct {
	SensorID                  string                 `json:"sensor_id,omitempty"`
	AgentToken                string                 `json:"agent_token,omitempty"`
	ConfigVersion             int64                  `json:"config_version"`
	CaptureSources            []DesiredCaptureSource `json:"capture_sources"`
	CaptureJobs               []DesiredCaptureJob    `json:"capture_jobs"`
	InternalNetworks          []string               `json:"internal_networks"`
	HeartbeatIntervalSeconds  int                    `json:"heartbeat_interval_seconds"`
	ConfigPollIntervalSeconds int                    `json:"config_poll_interval_seconds"`
}

func NewHTTP(baseURL string, client *http.Client) (*HTTP, error) {
	parsed, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("controller URL must use http or https scheme")
	}
	if client == nil {
		client = http.DefaultClient
	}
	pcapClient := *client
	if pcapClient.Timeout < minimumPCAPUploadTimeout {
		pcapClient.Timeout = minimumPCAPUploadTimeout
	}
	return &HTTP{baseURL: parsed.String(), client: client, pcapClient: &pcapClient}, nil
}

func (h *HTTP) SetIdentity(sensorID, token string) {
	h.mu.Lock()
	h.sensorID, h.token = sensorID, token
	h.mu.Unlock()
}
func (h *HTTP) authToken() string { h.mu.RLock(); defer h.mu.RUnlock(); return h.token }

func (h *HTTP) Claim(ctx context.Context, token string, request EnrollmentRequest) (DesiredConfig, error) {
	request.DiscoveredInterfaces = limitControllerInterfaces(request.DiscoveredInterfaces)
	var response DesiredConfig
	err := h.doJSON(ctx, http.MethodPost, "/api/v1/sensor-enrollments/"+url.PathEscape(token)+"/claim", request, &response, "")
	if err == nil && (response.SensorID == "" || response.AgentToken == "") {
		err = fmt.Errorf("enrollment response omitted sensor_id or agent_token")
	}
	return response, err
}

func (h *HTTP) AgentConfig(ctx context.Context, sensorID string) (DesiredConfig, error) {
	var response agentConfigResponse
	token := h.configToken(sensorID)
	err := h.doJSON(ctx, http.MethodGet, "/api/v1/sensors/"+url.PathEscape(sensorID)+"/agent-config", nil, &response, token)
	if err != nil {
		return DesiredConfig{}, err
	}
	if err := response.bind(sensorID, token != ""); err != nil {
		return DesiredConfig{}, err
	}
	if err := h.admitDelivery(response.DesiredConfig, response.Revision != nil, response.Scopes != nil); err != nil {
		return DesiredConfig{}, err
	}
	return response.DesiredConfig, nil
}

func (h *HTTP) Register(ctx context.Context, registration telemetry.Registration) error {
	discoveredInterfaces := limitControllerInterfaces(registration.Interfaces)
	interfaces := make([]map[string]any, 0, len(discoveredInterfaces))
	for _, iface := range discoveredInterfaces {
		var macAddress any
		if iface.MAC != "" {
			macAddress = iface.MAC
		}
		interfaces = append(interfaces, map[string]any{"name": iface.Name, "mac_address": macAddress, "direction": iface.Direction})
	}
	payload := map[string]any{
		"sensor_id": registration.SensorID, "name": registration.Name, "hostname": registration.Hostname,
		"agent_version": registration.AgentVersion, "os_version": registration.OS, "kernel_version": registration.KernelVersion,
		"interfaces": interfaces, "capabilities": registration.Capabilities, "current_time": registration.CurrentTime,
		"available_disk_bytes": registration.AvailableDiskBytes, "received_packets": registration.ReceivedPackets, "dropped_packets": registration.DroppedPackets,
	}
	return h.post(ctx, "/api/v1/sensors/register", payload)
}

func nullableMACAddress(mac string) any {
	if mac == "" {
		return nil
	}
	return mac
}

func (h *HTTP) Heartbeat(ctx context.Context, heartbeat telemetry.Heartbeat) error {
	interfaces := heartbeat.Interfaces
	if interfaces == nil {
		interfaces = []telemetry.InterfaceStatus{}
	}
	activeJobs := heartbeat.ActiveJobs
	if activeJobs == nil {
		activeJobs = []string{}
	}
	completedJobs := heartbeat.CompletedCaptureJobs
	if completedJobs == nil {
		completedJobs = []telemetry.CaptureCompletion{}
	}
	heartbeatInterfaces := limitControllerInterfaces(heartbeat.DiscoveredInterfaces)
	discoveredInterfaces := make([]map[string]any, 0, len(heartbeatInterfaces))
	for _, iface := range heartbeatInterfaces {
		discoveredInterfaces = append(discoveredInterfaces, map[string]any{
			"name": iface.Name, "mac_address": nullableMACAddress(iface.MAC),
		})
	}
	payload := map[string]any{
		"reported_at": heartbeat.CurrentTime, "status": heartbeat.Status.String(), "cpu_percent": heartbeat.CPUPercent,
		"memory_percent": float64(0), "disk_percent": float64(0), "active_job_ids": activeJobs,
		"received_packets": heartbeat.ReceivedPackets, "dropped_packets": heartbeat.DroppedPackets,
		"pending_bytes": heartbeat.PendingBytes, "pcap_dropped_packets": heartbeat.PCAPDroppedPackets, "last_error": nil, "interfaces": interfaces,
		"completed_capture_jobs": completedJobs,
	}
	if len(discoveredInterfaces) > 0 {
		payload["discovered_interfaces"] = discoveredInterfaces
	}
	if heartbeat.LastError != "" {
		payload["last_error"] = heartbeat.LastError
	}
	return h.post(ctx, "/api/v1/sensors/"+url.PathEscape(heartbeat.SensorID)+"/heartbeat", payload)
}

func validateLegacyFlows(flows []flowbatch.FlowRecord) error {
	if len(flows) == 0 || flows[0].SensorID == "" {
		return fmt.Errorf("flow batch sensor ID is required")
	}
	for i := range flows {
		if flows[i].C2Observation != "" {
			return fmt.Errorf("observation requires negotiated delivery")
		}
	}
	return nil
}

func flowBatchRequest(batch flowbatch.Batch) ([]byte, string, string, error) {
	if batch.HasDelivery() {
		return batch.DeliveryRequest()
	}
	if err := validateLegacyFlows(batch.Flows); err != nil {
		return nil, "", "", err
	}
	payload := struct {
		BatchID string                 `json:"batch_id"`
		Records []flowbatch.FlowRecord `json:"records"`
	}{BatchID: batch.BatchID, Records: batch.Flows}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "", "", fmt.Errorf("encode flow batch: %w", err)
	}
	return body, batch.Flows[0].SensorID, "", nil
}

func (h *HTTP) UploadFlowBatch(ctx context.Context, batch flowbatch.Batch) (flowbatch.ACK, error) {
	body, sensorID, digest, err := flowBatchRequest(batch)
	if err != nil {
		return flowbatch.ACK{}, err
	}
	path := "/api/v1/sensors/" + url.PathEscape(sensorID) + "/flow-batches"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, h.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return flowbatch.ACK{}, fmt.Errorf("create flow batch request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if digest != "" {
		request.Header.Set("X-C2Hunter-Flow-Wire-SHA256", digest)
	}
	if token := h.authToken(); token != "" {
		request.Header.Set("X-Sensor-Token", token)
	}
	// Never forward a sensor token or committed batch, even on a 307/308.
	client := *h.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		return flowbatch.ACK{}, flowRequestError{err}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return flowbatch.ACK{}, flowBatchFailure(response, batch)
	}
	return readFlowBatchACK(response.Body, batch)
}

// net/http may include an untrusted malformed Location in the error before
// CheckRedirect runs. Keep cancellation detectable without logging that value.
type flowRequestError struct{ cause error }

func (e flowRequestError) Error() string { return "controller flow request failed" }
func (e flowRequestError) Unwrap() error { return e.cause }

func flowBatchFailure(response *http.Response, batch flowbatch.Batch) error {
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return fmt.Errorf("flow upload returned status %d", response.StatusCode)
	}
	for i := range batch.Flows {
		if batch.Flows[i].C2Observation != "" {
			return fmt.Errorf("observation delivery returned status %d", response.StatusCode)
		}
	}
	return controllerJSONFailure(response, nil)
}

func readFlowBatchACK(body io.Reader, batch flowbatch.Batch) (flowbatch.ACK, error) {
	if batch.HasDelivery() {
		data, err := io.ReadAll(io.LimitReader(body, (64<<10)+1))
		if err != nil {
			return flowbatch.ACK{}, fmt.Errorf("read flow batch ACK: %w", err)
		}
		return batch.DecodeDeliveryACK(data)
	}
	// Keep legacy admission unchanged: newly modeled fields remain ignored.
	var ack struct {
		BatchID   string `json:"batch_id"`
		Accepted  bool   `json:"accepted"`
		Duplicate bool   `json:"duplicate"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(&ack); err != nil {
		return flowbatch.ACK{}, fmt.Errorf("decode flow batch ACK: %w", err)
	}
	if ack.BatchID != batch.BatchID {
		return flowbatch.ACK{}, fmt.Errorf("flow batch ACK ID %q does not match %q", ack.BatchID, batch.BatchID)
	}
	return flowbatch.ACK{BatchID: ack.BatchID, Accepted: ack.Accepted, Duplicate: ack.Duplicate}, nil
}

func (h *HTTP) UploadPCAPSegment(
	ctx context.Context,
	sensorID string,
	segmentID string,
	analysisJobID string,
	filename string,
	content io.Reader,
	size int64,
) error {
	if sensorID == "" || segmentID == "" || filename == "" || content == nil || size < 0 {
		return fmt.Errorf("valid PCAP segment upload arguments are required")
	}
	path := "/api/v1/sensors/" + url.PathEscape(sensorID) + "/pcap-segments/" + url.PathEscape(segmentID)
	query := url.Values{"filename": []string{filename}}
	if analysisJobID != "" {
		query.Set("analysis_job_id", analysisJobID)
	}
	hasher := sha256.New()
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, h.baseURL+path+"?"+query.Encode(), io.TeeReader(content, hasher))
	if err != nil {
		return fmt.Errorf("create PCAP segment request: %w", err)
	}
	request.ContentLength = size
	request.Header.Set("Content-Type", "application/vnd.tcpdump.pcap")
	if token := h.authToken(); token != "" {
		request.Header.Set("X-Sensor-Token", token)
	}
	response, err := h.pcapClient.Do(request)
	if err != nil {
		return fmt.Errorf("upload PCAP segment: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		return controllerResponseError{statusCode: response.StatusCode, rawBody: string(message)}
	}
	var ack struct {
		SegmentID string `json:"segment_id"`
		SizeBytes int64  `json:"size_bytes"`
		SHA256    string `json:"sha256"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&ack); err != nil {
		return fmt.Errorf("decode PCAP segment ACK: %w", err)
	}
	expectedChecksum := hex.EncodeToString(hasher.Sum(nil))
	if ack.SegmentID != segmentID || ack.SizeBytes != size || !strings.EqualFold(ack.SHA256, expectedChecksum) {
		return fmt.Errorf("PCAP segment ACK does not match uploaded segment")
	}
	return nil
}

func (h *HTTP) post(ctx context.Context, path string, payload any) error {
	return h.doJSON(ctx, http.MethodPost, path, payload, nil, h.authToken())
}

func (h *HTTP) doJSON(ctx context.Context, method, path string, input, output any, token string) error {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, h.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	client := h.client
	if method == http.MethodGet && strings.HasSuffix(path, "/agent-config") {
		client = h.configClient(request, token)
	}
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("X-Sensor-Token", token)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("controller request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return controllerJSONFailure(response, output)
	}
	if output == nil {
		_, _ = io.Copy(io.Discard, response.Body)
		return nil
	}
	if err := decodeControllerJSON(response.Body, output); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func (h *HTTP) Close() error {
	h.client.CloseIdleConnections()
	h.pcapClient.CloseIdleConnections()
	return nil
}
