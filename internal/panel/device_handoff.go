package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type DeviceHandoffCheck struct {
	ID       string `json:"id"`
	UserID   int    `json:"user_id"`
	AgeMS    int64  `json:"age_ms"`
	ReviewMS int64  `json:"review_ms"`
}

type DeviceHandoffAnswer struct {
	ID       string   `json:"id"`
	UserID   int      `json:"user_id"`
	Sequence int64    `json:"sequence"`
	IPs      []string `json:"ips"`
	Active   []string `json:"active"`
}

type DeviceHandoffDecision struct {
	Decision    string `json:"decision"`
	RemainingMS int64  `json:"remaining_ms"`
	BanUntil    int64  `json:"ban_until"`
}

func (c *Client) AdmitDevice(ctx context.Context, userID int, ip string, local []string) (DeviceHandoffDecision, error) {
	if local == nil {
		local = []string{}
	}
	var decision DeviceHandoffDecision
	err := c.deviceHandoff(ctx, map[string]interface{}{
		"user_id": userID, "ip": ip, "local_ips": local,
	}, &decision)
	return decision, err
}

func (c *Client) CheckDevices(ctx context.Context, answers []DeviceHandoffAnswer) ([]DeviceHandoffCheck, error) {
	var response struct {
		Checks []DeviceHandoffCheck `json:"checks"`
	}
	var payload map[string]interface{}
	if len(answers) > 0 {
		payload = map[string]interface{}{"answers": answers}
	}
	err := c.deviceHandoff(ctx, payload, &response)
	return response.Checks, err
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
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("device handoff status %d", response.StatusCode)
	}
	return json.NewDecoder(response.Body).Decode(out)
}
