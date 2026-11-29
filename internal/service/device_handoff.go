package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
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
		age := time.Duration(check.AgeMS) * time.Millisecond
		sequence := s.nextDeviceSequence()
		ips, active := s.devices.ObserveUser(check.UserID, min(age, 5*time.Second))
		answers = append(answers, panel.DeviceHandoffAnswer{
			ID: check.ID, UserID: check.UserID, Sequence: sequence, IPs: ips, Active: active,
		})
		// Recheck at five and fifteen seconds after the two-second admission
		// wait. This avoids an RPC loop per connection or per user.
		for _, offset := range []time.Duration{7 * time.Second, 17 * time.Second} {
			if delay := offset - age; delay > 0 && check.ReviewMS > 0 && (next == 0 || delay < next) {
				next = delay
			}
		}
	}
	if _, err := s.deviceHandoff.CheckDevices(ctx, answers); err != nil {
		nlog.Core().Debug("device handoff: submit checks failed", "error", err)
	}
	return next
}
