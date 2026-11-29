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

const deviceCheckTimeout = 3 * time.Second // per request

// probeDeviceHandoffs returns the time left until the next check.
func (s *Service) probeDeviceHandoffs(ctx context.Context) time.Duration {
	s.devices.CloseGone(s.devicePeers())
	requestCtx, cancel := context.WithTimeout(ctx, deviceCheckTimeout)
	response, err := s.deviceHandoff.CheckDevices(requestCtx)
	cancel()
	if err != nil {
		nlog.Core().Debug("device handoff: fetch checks failed", "error", err)
		return 0
	}
	received := time.Now()
	checks := response.Checks
	if len(checks) == 0 {
		return 0
	}
	var next time.Duration
	for _, check := range checks {
		// The panel schedules the next check, so that nodes answer together
		// without an RPC loop per connection or per user.
		if delay := time.Duration(check.NextMS) * time.Millisecond; delay > 0 && (next == 0 || delay < next) {
			next = delay
		}
	}

	// Nodes answer about the same user at the same time, however many others
	// come first: all answers are from one sample, which carries its time. The
	// panel drops those that a later device report overtook, so that they cannot
	// restore IPs it removed. Nothing else tells the node that they were dropped.
	sample := s.sampleDevices(checks, response.NowMS, received)
	for rest := checks; len(rest) > 0; {
		size := min(len(rest), deviceAnswerBatch)
		if sample.overtaken(s) {
			sample = s.sampleDevices(rest, response.NowMS, received)
		}
		// Once is enough: reports are sent every 30 seconds.
		if s.answerDeviceChecks(ctx, sample, size) && sample.overtaken(s) {
			sample = s.sampleDevices(rest, response.NowMS, received)
			s.answerDeviceChecks(ctx, sample, size)
		}
		sample.answers, rest = sample.answers[size:], rest[size:]
	}
	if next > 0 {
		// The delay counts from the response, not from the last answer.
		next = max(time.Millisecond, next-time.Since(received))
	}
	return next
}

type deviceSample struct {
	answers   []panel.DeviceHandoffAnswer
	sampledMS int64 // in the panel's time
	// The sequences are consecutive up to the last one, unless a report took one.
	consecutive bool
	last        int64
}

func (d *deviceSample) overtaken(s *Service) bool {
	return !d.consecutive || s.deviceSequence.Load() != d.last
}

func (s *Service) sampleDevices(checks []panel.DeviceHandoffCheck, panelMS int64, received time.Time) *deviceSample {
	// Taken before reading, so that nothing looks newer than it is.
	sample := &deviceSample{sampledMS: panelMS + time.Since(received).Milliseconds(), answers: make([]panel.DeviceHandoffAnswer, 0, len(checks))}
	peers := s.devicePeers()
	for _, check := range checks {
		sequence := s.nextDeviceSequence()
		ips, idle, live := s.devices.ObserveUser(check.UserID, peers)
		active := make([]panel.DeviceUplink, 0, len(idle))
		for ip, since := range idle {
			active = append(active, panel.DeviceUplink{IP: ip, IdleMS: since.Milliseconds()})
		}
		sample.answers = append(sample.answers, panel.DeviceHandoffAnswer{
			ID: check.ID, UserID: check.UserID, Sequence: sequence, IPs: ips, Active: active, Live: live,
		})
		sample.last = sequence
	}
	sample.consecutive = sample.last == sample.answers[0].Sequence+int64(len(checks))-1
	return sample
}

// answerDeviceChecks reports whether the panel accepted the request.
func (s *Service) answerDeviceChecks(ctx context.Context, sample *deviceSample, size int) bool {
	ctx, cancel := context.WithTimeout(ctx, deviceCheckTimeout)
	defer cancel()
	if err := s.deviceHandoff.AnswerDeviceChecks(ctx, sample.answers[:size], sample.sampledMS); err != nil {
		nlog.Core().Debug("device handoff: submit checks failed", "error", err)
		return false
	}
	return true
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
