package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
)

var handshakeRetryDelay = 5 * time.Second // doubles up to a minute

// retryHandshake repeats a handshake that failed at startup. Without it, the
// panel and the node treat each other as not supporting device handoff.
func retryHandshake(ctx context.Context, handshake func() (controlplane.Bootstrap, error), done chan<- controlplane.Bootstrap) {
	for delay := handshakeRetryDelay; ; delay = min(2*delay, time.Minute) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		bootstrap, err := handshake()
		if err != nil {
			nlog.Core().Debug("handshake retry failed", "error", err)
			continue
		}
		select {
		case <-ctx.Done():
		case done <- bootstrap:
		}
		return
	}
}

// applyHandshake runs on the main loop, or before it.
func (s *Service) applyHandshake(bootstrap controlplane.Bootstrap) {
	// Reports sent before a late handshake must stay older than later ones.
	for base := bootstrap.DeviceSequenceBase; ; {
		current := s.deviceSequence.Load()
		if base <= current || s.deviceSequence.CompareAndSwap(current, base) {
			break
		}
	}
	if cp, ok := s.source.(controlplane.DeviceHandoff); ok && bootstrap.DeviceHandoff {
		s.setDeviceHandoff(cp)
	}
}

func (s *Service) startDeviceHandoff(ctx context.Context) {
	if s.deviceHandoff != nil {
		go s.reviewDeviceHandoffs(ctx)
		s.wakeDeviceHandoff()
	}
}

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

// The panel accepts this many answers in a request.
const deviceAnswerBatch = 128

// probeDeviceHandoffs returns the time left until the next check.
func (s *Service) probeDeviceHandoffs(ctx context.Context) time.Duration {
	peers := s.devicePeers()
	s.devices.CloseGone(peers)
	checks, err := s.checkDevices(ctx, nil)
	if err != nil {
		nlog.Core().Debug("device handoff: fetch checks failed", "error", err)
		return 0
	}
	received := time.Now()
	var next time.Duration
	// Nodes answer about the same user at the same time: the panel sends the
	// checks in the same order to all of them.
	for batch := range slices.Chunk(checks, deviceAnswerBatch) {
		if s.answerDeviceChecks(ctx, batch, peers) {
			// Once is enough: reports are sent every 30 seconds.
			s.answerDeviceChecks(ctx, batch, peers)
		}
		for _, check := range batch {
			// The panel schedules the next check, so that nodes answer together
			// without an RPC loop per connection or per user.
			if delay := time.Duration(check.NextMS) * time.Millisecond; delay > 0 && (next == 0 || delay < next) {
				next = delay
			}
		}
	}
	if next > 0 {
		// The delay counts from the response, not from the last answer.
		next = max(time.Millisecond, next-time.Since(received))
	}
	return next
}

// answerDeviceChecks reports whether a device report took a sequence meanwhile.
// The panel drops answers that a later report overtook, so that they cannot
// restore IPs it removed. Nothing else tells the node that they were dropped.
func (s *Service) answerDeviceChecks(ctx context.Context, checks []panel.DeviceHandoffCheck, peers limiter.TCPPeers) bool {
	answers := make([]panel.DeviceHandoffAnswer, 0, len(checks))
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
	}
	if _, err := s.checkDevices(ctx, answers); err != nil {
		nlog.Core().Debug("device handoff: submit checks failed", "error", err)
		return false
	}
	return s.deviceSequence.Load() != answers[0].Sequence+int64(len(answers))-1
}

func (s *Service) checkDevices(ctx context.Context, answers []panel.DeviceHandoffAnswer) ([]panel.DeviceHandoffCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.deviceHandoff.CheckDevices(ctx, answers)
}

// devicePeers returns nil when nothing can be known about the clients, which
// leaves their uplink as the only evidence.
func (s *Service) devicePeers() limiter.TCPPeers {
	ports := s.devices.SourcePorts()
	if len(ports) == 0 {
		return nil
	}
	peers, err := limiter.ReadTCPPeers(ports...)
	if err != nil {
		nlog.Core().Debug("device handoff: read TCP peers failed", "error", err)
		return nil
	}
	return peers
}
