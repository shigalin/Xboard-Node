package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func (s *Service) setDeviceHandoff(cp controlplane.DeviceHandoff) {
	s.deviceHandoff = cp
	s.devices.SetDeviceHandoff(func(ctx context.Context, userID int, ip string, local []string) error {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		wokeReviewer := false
		for {
			result, err := cp.AdmitDevice(ctx, userID, ip, local)
			if err != nil {
				return err
			}
			switch result.Decision {
			case "allow":
				s.wakeDeviceHandoff()
				return ctx.Err()
			case "deny":
				if result.BanUntil > 0 {
					s.devices.ApplyDeviceBans(map[int]int64{userID: result.BanUntil})
				}
				return errors.New("panel denied device admission")
			case "wait":
				if !wokeReviewer {
					s.wakeDeviceHandoff()
					wokeReviewer = true
				}
				delay := time.Duration(result.RemainingMS) * time.Millisecond
				timer := time.NewTimer(max(time.Millisecond, min(200*time.Millisecond, delay)))
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			default:
				return fmt.Errorf("unknown device admission decision %q", result.Decision)
			}
		}
	})
}

func (s *Service) wakeDeviceHandoff() {
	if s.deviceHandoff != nil {
		select {
		case s.deviceHandoffWake <- struct{}{}:
		default:
		}
	}
}

func (s *Service) reviewDeviceHandoffs(ctx context.Context) {
	// WebSocket wakes the worker immediately. The regular poll also serves
	// REST-only nodes and repairs missed pushes.
	regular := time.NewTicker(min(30*time.Second, time.Duration(s.cfg.Node.DeviceReportInterval)*time.Second))
	defer regular.Stop()
	active := time.NewTimer(time.Hour)
	active.Stop()
	defer active.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-regular.C:
		case <-s.deviceHandoffWake:
		case <-active.C:
		}
		if next := s.probeDeviceHandoffs(ctx); next > 0 {
			active.Reset(next)
		} else {
			active.Stop()
		}
	}
}

func (s *Service) probeDeviceHandoffs(ctx context.Context) time.Duration {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	peers := s.devicePeers()
	s.devices.CloseGone(peers)
	checks, err := s.deviceHandoff.CheckDevices(ctx, nil)
	if err != nil {
		nlog.Core().Debug("device handoff: fetch checks failed", "error", err)
		return 0
	}
	if len(checks) == 0 {
		return 0
	}
	answers := make([]panel.DeviceHandoffAnswer, 0, len(checks))
	var next time.Duration
	for _, check := range checks {
		sequence := s.nextDeviceSequence()
		ips, idle, live := s.devices.ObserveUser(check.UserID, peers)
		active := make([]panel.DeviceUplink, 0, len(idle))
		for ip, since := range idle {
			active = append(active, panel.DeviceUplink{IP: ip, IdleMS: since.Milliseconds()})
		}
		answers = append(answers, panel.DeviceHandoffAnswer{
			ID: check.ID, UserID: check.UserID, Sequence: sequence, IPs: ips, Active: active, Live: live,
		})
		// The panel schedules the next check, so that nodes answer together
		// without an RPC loop per connection or per user.
		if delay := time.Duration(check.NextMS) * time.Millisecond; delay > 0 && (next == 0 || delay < next) {
			next = delay
		}
	}
	if _, err := s.deviceHandoff.CheckDevices(ctx, answers); err != nil {
		nlog.Core().Debug("device handoff: submit checks failed", "error", err)
	}
	return next
}

// devicePeers returns nil when nothing can be known about the clients, which
// leaves their uplink as the only evidence.
func (s *Service) devicePeers() limiter.TCPPeers {
	s.metricsMu.RLock()
	spec := s.lastConfig
	s.metricsMu.RUnlock()
	if spec == nil || !spec.DirectTCP() {
		return nil
	}
	peers, err := limiter.ReadTCPPeers(spec.ServerPort)
	if err != nil {
		nlog.Core().Debug("device handoff: read TCP peers failed", "error", err)
		return nil
	}
	return peers
}
