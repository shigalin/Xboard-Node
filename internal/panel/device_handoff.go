package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

var errDeviceHandoffBusy = errors.New("device handoff status 503")

type DeviceHandoffCheck struct {
	ID     string `json:"id"`
	UserID int    `json:"user_id"`
	// Every node checks the user at the same instants. NextMS is the time left
	// until the next one. Check is the number of the one taking place, if any.
	// Asked means that the panel has just asked the nodes about the user.
	NextMS int64 `json:"next_ms"`
	Check  *int  `json:"check"`
	Asked  bool  `json:"asked"`
}

// DeviceHandoffChecks are the users to answer about. NowMS is the panel's time.
type DeviceHandoffChecks struct {
	Checks []DeviceHandoffCheck `json:"checks"`
	NowMS  int64                `json:"now_ms"`
}

// DeviceUplink is how long ago an open IP last sent client data.
type DeviceUplink struct {
	IP     string `json:"ip"`
	IdleMS int64  `json:"idle_ms"`
}

type DeviceHandoffAnswer struct {
	ID       string         `json:"id"`
	UserID   int            `json:"user_id"`
	Sequence int64          `json:"sequence"`
	IPs      []string       `json:"ips"`
	Active   []DeviceUplink `json:"active"`
	// Open IPs whose clients are known to be connected, sending or not.
	Live []string `json:"live"`
	// Live IPs from listeners that handle PROXY headers.
	ProxyLive []string `json:"proxy_live,omitempty"`
}

type DeviceHandoffDecision struct {
	Decision    string `json:"decision"`
	RemainingMS int64  `json:"remaining_ms"`
	BanUntil    int64  `json:"ban_until"`
	CompanionIP string `json:"companion_ip"`
	Order       int64  `json:"order"`
	Busy        bool   `json:"busy"`
}

func (c *Client) AdmitDevice(ctx context.Context, userID int, ip string, local []string, ordered bool) (DeviceHandoffDecision, error) {
	if local == nil {
		local = []string{}
	}
	var decision DeviceHandoffDecision
	err := c.deviceHandoff(ctx, map[string]interface{}{
		"user_id": userID, "ip": ip, "local_ips": local, "ordered": ordered,
	}, &decision)
	return decision, err
}

func (c *Client) CheckDevices(ctx context.Context) (DeviceHandoffChecks, error) {
	var checks DeviceHandoffChecks
	err := c.deviceHandoff(ctx, nil, &checks)
	return checks, err
}

// DeviceSampleTime is when the node read its connections, in the panel's time:
// at AtMS at the earliest, and up to ErrorMS later.
type DeviceSampleTime struct{ AtMS, ErrorMS int64 }

func (c *Client) AnswerDeviceChecks(ctx context.Context, answers []DeviceHandoffAnswer, sampled DeviceSampleTime) error {
	var response struct{}
	payload := map[string]interface{}{
		"answers": answers, "sampled_ms": sampled.AtMS, "sampled_error_ms": sampled.ErrorMS,
	}
	err := c.deviceHandoff(ctx, payload, &response)
	// Some answers may already have been applied. Replay the same sequence
	// and observation time once, within the caller's original time budget.
	if ctx.Err() == nil && (errors.Is(err, errDeviceHandoffBusy) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return c.deviceHandoff(ctx, payload, &response)
	}
	return err
}

func (c *Client) deviceHandoff(ctx context.Context, payload map[string]interface{}, out interface{}) error {
	method := http.MethodGet
	var body []byte
	if payload != nil {
		method = http.MethodPost
		c.injectAuth(payload)
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return err
		}
	}
	response, err := c.doRequestContext(ctx, method, "/api/v2/server/device-handoff", body, "")
	if err != nil {
		return err
	}
	defer drainAndClose(response.Body)
	if response.StatusCode == http.StatusServiceUnavailable {
		return errDeviceHandoffBusy
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("device handoff status %d", response.StatusCode)
	}
	return json.NewDecoder(response.Body).Decode(out)
}
