package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestDeviceHandoffContinuesAfterPanelWait(t *testing.T) {
	const userID = 42
	var start atomic.Int64
	var probes atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/device-handoff" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var request struct {
			UserID int                         `json:"user_id"`
			IP     string                      `json:"ip"`
			Answer []panel.DeviceHandoffAnswer `json:"answers"`
		}
		var response interface{}
		if r.Method == http.MethodGet {
			response = map[string]interface{}{"checks": []panel.DeviceHandoffCheck{{ID: "check", UserID: userID, NextMS: 4500}, {ID: "later", UserID: 7, NextMS: 9000}}}
		} else {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(request.Answer) > 0 {
				answer := request.Answer[0]
				if len(answer.IPs) != 1 || answer.IPs[0] != "198.51.100.2" || answer.Live == nil || len(answer.Live) != 0 || len(answer.Active) != 1 || answer.Active[0].IP != answer.IPs[0] || answer.Active[0].IdleMS > 1000 || answer.Sequence <= 0 {
					t.Errorf("wrong live confirmation: %+v", answer)
				}
				probes.Add(1)
				response = map[string]interface{}{"checks": []panel.DeviceHandoffCheck{}}
			} else {
				if request.UserID != userID || request.IP != "198.51.100.2" {
					t.Errorf("wrong candidate: %+v", request)
				}
				now := time.Now().UnixMilli()
				start.CompareAndSwap(0, now)
				remaining := int64(2000) - (now - start.Load())
				if remaining > 0 {
					response = panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: remaining}
				} else {
					response = panel.DeviceHandoffDecision{Decision: "allow"}
				}
			}
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	cp := controlplane.NewPanelControlPlane(config.PanelConfig{URL: server.URL, NodeID: 1}, config.WSConfig{}, config.KernelConfig{})
	s := &Service{devices: limiter.NewDeviceManager(0)}
	s.devices.UpdateGlobalDevices(map[int][]string{userID: {"192.0.2.1"}})
	s.setDeviceHandoff(cp)
	before := time.Now()
	lease, err := s.devices.AcquireContext(context.Background(), userID, "", "198.51.100.2", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if delay := time.Since(before); delay < 1950*time.Millisecond || delay >= 3*time.Second {
		t.Fatalf("unexpected admission delay: %v", delay)
	}
	lease.MarkActivity()
	if next := s.probeDeviceHandoffs(context.Background()); next != 4500*time.Millisecond || probes.Load() != 1 {
		t.Fatalf("probes=%d, next=%v", probes.Load(), next)
	}
	if pending, _ := s.devices.PendingDeviceBans(); len(pending) != 0 {
		t.Fatal("temporary admission produced a ban")
	}
}

func TestDevicePeersAreOnlyReadForDirectTCP(t *testing.T) {
	s := &Service{}
	if s.devicePeers() != nil {
		t.Fatal("peers were read without a config")
	}
	for network, direct := range map[string]bool{"": true, "tcp": true, "raw": true, "ws": false, "grpc": false, "xhttp": false, "httpupgrade": false, "h2": false} {
		s.lastConfig = &model.NodeSpec{Network: network, ServerPort: -1}
		if s.lastConfig.DirectTCP() != direct {
			t.Fatalf("DirectTCP of %q = %v", network, !direct)
		}
		// An unusable port is a failed read, which leaves nothing known.
		if s.devicePeers() != nil {
			t.Fatalf("%q: peers without a port", network)
		}
	}
}
