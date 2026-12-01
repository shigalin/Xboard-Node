package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/go-viper/mapstructure/v2"
)

var (
	trafficMapPool = sync.Pool{New: func() interface{} { return make(map[string][2]int64) }}
	aliveMapPool   = sync.Pool{New: func() interface{} { return make(map[string][]string) }}
	onlineMapPool  = sync.Pool{New: func() interface{} { return make(map[string]int) }}
)

// Client communicates with the Xboard panel API.
// When machineID > 0 the client uses machine-level authentication
// (machine_id + token) instead of the legacy (token + node_type) scheme.
type Client struct {
	baseURL    string
	token      string
	nodeID     int
	nodeType   string
	machineID  int
	httpClient *http.Client

	// configETag and configBody always describe the same response, so a 304
	// can be resolved to the config the panel is still serving.
	configETag string
	configBody []byte
	userETag   string

	apiSuccess atomic.Uint64
	apiFailure atomic.Uint64
	// The first successful handshake reserves a panel-issued sequence block.
	// Later discovery handshakes must not reserve a new block for the same process.
	sequenceHandshakeDone atomic.Bool
	legacyDeviceBans      atomic.Bool
}

// NewClient creates a new panel API client.
func NewClient(cfg config.PanelConfig) *Client {
	return &Client{
		baseURL:   strings.TrimRight(cfg.URL, "/"),
		token:     cfg.Token,
		nodeID:    cfg.NodeID,
		nodeType:  cfg.NodeType,
		machineID: cfg.MachineID,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// ForNode returns a new client bound to a specific node_id, sharing the
// same base URL, auth and HTTP transport. ETags and metric counters start fresh.
func (c *Client) ForNode(nodeID int) *Client {
	return &Client{
		baseURL:    c.baseURL,
		token:      c.token,
		nodeID:     nodeID,
		nodeType:   c.nodeType,
		machineID:  c.machineID,
		httpClient: c.httpClient,
	}
}

// Handshake calls the new v2 API to get WS config + initial data in one shot.
func (c *Client) Handshake() (*HandshakeResponse, error) {
	return c.handshake(context.Background(), false)
}

// HandshakeWithDeviceSequence reserves one process-specific sequence block.
// It is only valid for node-scoped handshakes; machine handshakes have no node_info.
func (c *Client) HandshakeWithDeviceSequence() (*HandshakeResponse, error) {
	return c.HandshakeWithDeviceSequenceContext(context.Background())
}

// HandshakeWithDeviceSequenceContext reserves one process-specific sequence
// block using the caller's context for cancellation.
func (c *Client) HandshakeWithDeviceSequenceContext(ctx context.Context) (*HandshakeResponse, error) {
	return c.handshake(ctx, true)
}

func (c *Client) handshake(ctx context.Context, requestSequence bool) (*HandshakeResponse, error) {
	reserveSequence := requestSequence && c.sequenceHandshakeDone.CompareAndSwap(false, true)
	payload := map[string]interface{}{"device_sequence_v1": reserveSequence, "device_handoff_v1": c.nodeID > 0}
	c.injectAuth(payload)
	body, _ := json.Marshal(payload)
	resp, err := c.doRequestContext(ctx, "POST", "/api/v2/server/handshake", body, "")
	if err != nil {
		if reserveSequence {
			c.sequenceHandshakeDone.Store(false)
		}
		return nil, fmt.Errorf("handshake: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if reserveSequence {
			c.sequenceHandshakeDone.Store(false)
		}
		return nil, fmt.Errorf("handshake status %d", resp.StatusCode)
	}

	var hs HandshakeResponse
	if err := json.NewDecoder(resp.Body).Decode(&hs); err != nil {
		if reserveSequence {
			c.sequenceHandshakeDone.Store(false)
		}
		return nil, fmt.Errorf("decode handshake: %w", err)
	}
	c.legacyDeviceBans.Store(!hs.DeviceHandoff)
	return &hs, nil
}

// Report sends consolidated traffic + alive + status data to the panel.
// The optional metrics map allows the node to submit richer telemetry
// (active connections, per-core CPU, GC stats, limiter hits, etc.)
// without changing the core schema of status.
func (c *Client) Report(traffic map[int][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64,
	metrics map[string]interface{},
) error {
	payload := make(map[string]interface{})

	if len(traffic) > 0 {
		t := trafficMapPool.Get().(map[string][2]int64)
		for uid, d := range traffic {
			t[strconv.Itoa(uid)] = d
		}
		payload["traffic"] = t
		defer func() {
			for k := range t {
				delete(t, k)
			}
			trafficMapPool.Put(t)
		}()
	}

	if len(alive) > 0 {
		a := aliveMapPool.Get().(map[string][]string)
		for uid, ips := range alive {
			a[strconv.Itoa(uid)] = ips
		}
		payload["alive"] = a
		defer func() {
			for k := range a {
				delete(a, k)
			}
			aliveMapPool.Put(a)
		}()
	}

	if len(online) > 0 {
		o := onlineMapPool.Get().(map[string]int)
		for uid, count := range online {
			o[strconv.Itoa(uid)] = count
		}
		payload["online"] = o
		defer func() {
			for k := range o {
				delete(o, k)
			}
			onlineMapPool.Put(o)
		}()
	}

	status := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	payload["status"] = status

	if len(metrics) > 0 {
		payload["metrics"] = metrics
	}

	return c.postJSON("/api/v2/server/report", payload)
}

// decodeWeakRaw decodes an interface (from JSON map) into a struct using weak type conversion.
func decodeWeakRaw(input map[string]interface{}, output interface{}) error {
	config := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           output,
		WeaklyTypedInput: true,
		TagName:          "json",
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			func(f, t reflect.Type, v interface{}) (interface{}, error) {
				// Handle []interface{} -> StringOrArray
				if t == reflect.TypeOf(StringOrArray("")) && f.Kind() == reflect.Slice {
					arr, _ := v.([]interface{})
					var strs []string
					for _, x := range arr {
						if s, ok := x.(string); ok {
							strs = append(strs, s)
						}
					}
					return StringOrArray(strings.Join(strs, "\n")), nil
				}
				return v, nil
			},
			mapstructure.StringToSliceHookFunc(","),
		),
	}
	decoder, _ := mapstructure.NewDecoder(config)
	return decoder.Decode(input)
}

// configPath returns the API path for config fetching.
// Machine mode uses the v2 endpoint; legacy mode uses the v1 UniProxy endpoint.
func (c *Client) configPath() string {
	if c.machineID > 0 {
		return "/api/v2/server/config"
	}
	return "/api/v1/server/UniProxy/config"
}

// userPath returns the API path for user fetching.
func (c *Client) userPath() string {
	if c.machineID > 0 {
		return "/api/v2/server/user"
	}
	return "/api/v1/server/UniProxy/user"
}

// InvalidConfigError means the panel returned a config body that could not be
// decoded. A request failure does not establish what config the panel serves.
type InvalidConfigError struct{ cause error }

func (e *InvalidConfigError) Error() string { return e.cause.Error() }
func (e *InvalidConfigError) Unwrap() error { return e.cause }

// GetConfig fetches node configuration. Returns nil if not modified (304).
func (c *Client) GetConfig() (*NodeConfig, error) {
	resp, err := c.doRequest("GET", c.configPath(), nil, c.configETag)
	if err != nil {
		return nil, fmt.Errorf("get config: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	// Keep the actual response, including an invalid body, behind its ETag.
	c.configETag, c.configBody = resp.Header.Get("ETag"), body
	cfg, err := decodeNodeConfig(body)
	if err != nil {
		return nil, &InvalidConfigError{cause: err}
	}
	return cfg, nil
}

// CachedConfig decodes the config behind the cached ETag: what the panel is
// still serving when GetConfig reports HTTP 304. It returns nil when unknown.
func (c *Client) CachedConfig() (*NodeConfig, error) {
	if c.configETag == "" || c.configBody == nil {
		return nil, nil
	}
	return decodeNodeConfig(c.configBody)
}

func decodeNodeConfig(body []byte) (*NodeConfig, error) {
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode raw config: %w", err)
	}

	var cfg NodeConfig
	// Use mapstructure for weak type conversion (string -> int, bool -> string, etc.)
	if err := decodeWeakRaw(raw, &cfg); err != nil {
		return nil, fmt.Errorf("weak decode config: %w", err)
	}

	// Basic validation
	if cfg.Protocol == "" {
		return nil, fmt.Errorf("invalid config: missing protocol")
	}
	return &cfg, nil
}

// GetUsers fetches available users. Returns nil if not modified (304).
func (c *Client) GetUsers() ([]User, error) {
	resp, err := c.doRequest("GET", c.userPath(), nil, c.userETag)
	if err != nil {
		return nil, fmt.Errorf("get users: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var usersResp UsersResponse
	if err := json.NewDecoder(resp.Body).Decode(&usersResp); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}

	if etag := resp.Header.Get("ETag"); etag != "" {
		c.userETag = etag
	}
	return usersResp.Users, nil
}

// GetDevices fetches the global device IP sets for users available on this node.
func (c *Client) GetDevices(ctx context.Context) (DevicesResponse, error) {
	resp, err := c.doRequestContext(ctx, "GET", "/api/v2/server/devices?device_sources_v1=1", nil, "")
	if err != nil {
		return DevicesResponse{}, fmt.Errorf("get devices: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotFound {
		return DevicesResponse{}, nil // panel version predates the REST global-device endpoint
	}
	if resp.StatusCode != http.StatusOK {
		return DevicesResponse{}, fmt.Errorf("status %d", resp.StatusCode)
	}

	var devices DevicesResponse
	if err := json.NewDecoder(resp.Body).Decode(&devices); err != nil {
		return DevicesResponse{}, fmt.Errorf("decode devices: %w", err)
	}
	if devices.Users == nil {
		devices.Users = map[int][]string{}
	}
	return devices, nil
}

// legacyDeviceBanDuration is what a legacy panel assumes nodes' bans last.
const legacyDeviceBanDuration = 3 * time.Minute

// The longest duration the panel can set.
const maxDeviceBanDuration = 24 * time.Hour

// DeviceBans holds the active bans by user ID, as Unix milliseconds, and how
// long new bans last. The duration is zero if the panel does not set one.
type DeviceBans struct {
	Bans     map[int]int64
	Duration time.Duration
}

// SyncDeviceBans reads active bans and, when present, submits local violations,
// which last for the given duration. A nil result indicates a panel that does
// not implement the endpoint.
func (c *Client) SyncDeviceBans(ctx context.Context, reports map[int]int64, duration time.Duration) (*DeviceBans, error) {
	method := http.MethodGet
	var body []byte
	if len(reports) != 0 {
		method = http.MethodPost
		wireReports := reports
		if c.legacyDeviceBans.Load() {
			// A legacy panel assumes reports started three minutes before
			// their deadline. Translate the deadline while preserving that
			// start time for retry suppression.
			wireReports = make(map[int]int64, len(reports))
			for id, deadline := range reports {
				wireReports[id] = deadline - (duration - legacyDeviceBanDuration).Milliseconds()
			}
			duration = legacyDeviceBanDuration
		}
		payload := map[string]interface{}{"device_bans": wireReports, "device_ban_duration_ms": duration.Milliseconds()}
		c.injectAuth(payload)
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	resp, err := c.doRequestContext(ctx, method, "/api/v2/server/device-bans", body, "")
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sync device bans: status %d", resp.StatusCode)
	}
	var result struct {
		Bans     map[int]int64 `json:"device_bans"`
		Duration int64         `json:"device_ban_duration_ms"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode device bans: %w", err)
	}
	if result.Bans == nil {
		return nil, fmt.Errorf("sync device bans: missing device_bans")
	}
	if result.Duration < 0 || result.Duration > maxDeviceBanDuration.Milliseconds() {
		result.Duration = 0
	}
	return &DeviceBans{Bans: result.Bans, Duration: time.Duration(result.Duration) * time.Millisecond}, nil
}

// PushTraffic submits per-user traffic data
func (c *Client) PushTraffic(data map[int][2]int64) error {
	if len(data) == 0 {
		return nil
	}
	payload := make(map[string]interface{}, len(data))
	for uid, traffic := range data {
		payload[strconv.Itoa(uid)] = traffic
	}
	return c.postJSON("/api/v1/server/UniProxy/push", payload)
}

// ReportAlive sends only the nested alive-device map to POST /api/v2/server/report.
// Auth stays at the top level (server.v2). Delta callers include empty-array
// tombstones; a full snapshot also removes users omitted from `alive`.
// Status/traffic/metrics are omitted so the independent status schedule is unchanged.
func (c *Client) ReportAlive(data map[int][]string, sequence int64, fullSnapshot bool) error {
	alive := make(map[string][]string, len(data))
	for uid, ips := range data {
		if ips == nil {
			ips = []string{}
		}
		alive[strconv.Itoa(uid)] = ips
	}
	return c.postJSON("/api/v2/server/report", map[string]interface{}{
		"alive":                alive,
		"device_sequence":      sequence,
		"device_full_snapshot": fullSnapshot,
		"device_handoff_v1":    true,
	})
}

// PushAlive preserves the legacy v1 client API for external callers. Runtime
// device reporting uses ReportAlive so auth and tombstones follow server.v2.
func (c *Client) PushAlive(data map[int][]string) error {
	if len(data) == 0 {
		return nil
	}
	payload := make(map[string]interface{}, len(data))
	for uid, ips := range data {
		payload[strconv.Itoa(uid)] = ips
	}
	return c.postJSON("/api/v1/server/UniProxy/alive", payload)
}

// PushStatus submits system status to the panel
func (c *Client) PushStatus(cpu float64, mem, swap, disk [2]uint64) error {
	payload := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	return c.postJSON("/api/v1/server/UniProxy/status", payload)
}

// ForgetUserETag makes the next user request unconditional, so the panel
// sends its full current list even if it has not changed since the last one.
// Not safe to call while a poll is using the client.
func (c *Client) ForgetUserETag() {
	c.userETag = ""
}

// ResetETags clears cached ETags, forcing full responses
func (c *Client) ResetETags() {
	c.configETag = ""
	c.configBody = nil
	c.userETag = ""
}

// GetMachineNodes fetches the list of active nodes bound to this machine.
func (c *Client) GetMachineNodes() (*MachineNodesResponse, error) {
	resp, err := c.doRequest("POST", "/api/v2/server/machine/nodes", nil, "")
	if err != nil {
		return nil, fmt.Errorf("get machine nodes: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("machine nodes status %d", resp.StatusCode)
	}

	var out MachineNodesResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode machine nodes: %w", err)
	}
	return &out, nil
}

// ReportMachineStatus sends machine-level load metrics to the panel.
// netIn/netOut are bytes/sec; negative values mean "unavailable" (first sample).
func (c *Client) ReportMachineStatus(cpu float64, mem, swap, disk [2]uint64, netIn, netOut float64) error {
	payload := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	if netIn >= 0 && netOut >= 0 {
		payload["net"] = map[string]interface{}{"in_speed": netIn, "out_speed": netOut}
	}
	return c.postJSON("/api/v2/server/machine/status", payload)
}

// injectAuth writes authentication fields into a payload map.
func (c *Client) injectAuth(m map[string]interface{}) {
	m["token"] = c.token
	if c.machineID > 0 {
		m["machine_id"] = c.machineID
		if c.nodeID > 0 {
			m["node_id"] = c.nodeID
		}
	} else {
		m["node_id"] = c.nodeID
		if c.nodeType != "" {
			m["node_type"] = c.nodeType
		}
	}
}

// authQuery builds URL query parameters for GET requests.
func (c *Client) authQuery() url.Values {
	q := url.Values{}
	q.Set("token", c.token)
	if c.machineID > 0 {
		q.Set("machine_id", strconv.Itoa(c.machineID))
		if c.nodeID > 0 {
			q.Set("node_id", strconv.Itoa(c.nodeID))
		}
	} else {
		q.Set("node_id", strconv.Itoa(c.nodeID))
		if c.nodeType != "" {
			q.Set("node_type", c.nodeType)
		}
	}
	return q
}

// postJSON marshals a map payload (with auth fields injected) and POSTs it.
func (c *Client) postJSON(path string, payload map[string]interface{}) error {
	c.injectAuth(payload)

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	resp, err := c.doRequest("POST", path, body, "")
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	c.apiSuccess.Add(1)
	return nil
}

func (c *Client) doRequest(method, path string, body []byte, ifNoneMatch string) (*http.Response, error) {
	return c.doRequestContext(context.Background(), method, path, body, ifNoneMatch)
}

// sanitizeTransportError strips net/http's authenticated URL while retaining
// the underlying cause. Some transports also echo the URL in their own error.
func sanitizeTransportError(err error, token string) error {
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		err = requestErr.Err
	}
	if token == "" {
		return err
	}
	message := strings.ReplaceAll(err.Error(), url.QueryEscape(token), "[REDACTED]")
	message = strings.ReplaceAll(message, token, "[REDACTED]")
	if message != err.Error() {
		return errors.New(message)
	}
	return err
}

func (c *Client) doRequestContext(ctx context.Context, method, path string, body []byte, ifNoneMatch string) (*http.Response, error) {
	fullURL := c.baseURL + path

	var bodyReader io.Reader
	if method == "GET" {
		separator := "?"
		if strings.Contains(path, "?") {
			separator = "&"
		}
		fullURL += separator + c.authQuery().Encode()
	} else if body != nil {
		bodyReader = bytes.NewReader(body)
	} else {
		authOnly := make(map[string]interface{})
		c.injectAuth(authOnly)
		merged, _ := json.Marshal(authOnly)
		bodyReader = bytes.NewReader(merged)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, sanitizeTransportError(err, c.token)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	nlog.Core().Debug("panel request", "method", method, "path", path)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.apiFailure.Add(1)
		return nil, sanitizeTransportError(err, c.token)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		c.apiSuccess.Add(1)
	} else {
		c.apiFailure.Add(1)
	}

	nlog.Core().Debug("panel response", "method", method, "path", path, "status", resp.StatusCode)
	return resp, nil
}

// drainAndClose reads any remaining bytes (up to 512B) and closes the body.
// This allows the HTTP transport to reuse the underlying TCP connection.
func drainAndClose(body io.ReadCloser) {
	io.CopyN(io.Discard, body, 512)
	body.Close()
}

// APIMetrics holds aggregated API call statistics.
type APIMetrics struct {
	Success uint64
	Failure uint64
}

// SnapshotMetrics returns a snapshot of API metrics.
func (c *Client) SnapshotMetrics() APIMetrics {
	return APIMetrics{
		Success: c.apiSuccess.Load(),
		Failure: c.apiFailure.Load(),
	}
}
