package service

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
)

var handshakeRetryDelay = 5 * time.Second // doubles up to a minute

// retryHandshake repeats a handshake that failed at startup. Without it, the
// panel and the node treat each other as not supporting device handoff.
func retryHandshake(ctx context.Context, handshake func(context.Context) (controlplane.Bootstrap, error), done chan<- controlplane.Bootstrap) {
	for delay := handshakeRetryDelay; ; delay = min(2*delay, time.Minute) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		bootstrap, err := handshake(ctx)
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
		return
	}
	s.devices.SetDeviceHandoffPending(bootstrap.RetryHandshake != nil)
}

func (s *Service) startDeviceHandoff(ctx context.Context) {
	if s.deviceHandoff != nil {
		go s.reviewDeviceHandoffs(ctx)
		s.wakeDeviceHandoff()
	}
}

func (s *Service) setDeviceHandoff(cp controlplane.DeviceHandoff) {
	s.deviceHandoff = cp
	s.devices.SetDeviceHandoff(func(ctx context.Context, userID int, ip string, local []string) (string, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		deadline, _ := ctx.Deadline()
		var backupClaimed atomic.Bool // exactly one of starting or cancelling it wins
		replies := make(chan admissionReply, 2)
		ask := func(backup bool, delay time.Duration, ordered bool, claimed *atomic.Bool) {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			if !claimed.CompareAndSwap(false, true) {
				return
			}
			started := time.Now()
			decision, err := cp.AdmitDevice(ctx, userID, ip, local, ordered)
			arrived := time.Now()
			replies <- admissionReply{decision, err, started, arrived, backup}
		}

		askedBackup, wokeReviewer := false, false
		primaryOutstanding, backupOutstanding := false, false
		var primaryClaimed *atomic.Bool
		startPrimary := func(delay time.Duration, ordered bool) {
			primaryOutstanding = true
			primaryClaimed = new(atomic.Bool)
			go ask(false, delay, ordered, primaryClaimed)
		}
		var longestRoundTrip time.Duration
		var latest admissionReply
		var primaryError, backupError error
		evaluatedWait := false
		var busyWait int64
		recordReply := func(r admissionReply) {
			if r.backup {
				backupOutstanding = false
				backupError = r.err
			} else {
				primaryOutstanding = false
				primaryError = r.err
			}
			if r.err == nil && r.decision.Busy {
				busyWait = r.decision.RemainingMS
			}
			if newerAdmissionReply(latest, r) {
				latest = r
				if !r.decision.Busy {
					evaluatedWait = true
				}
			}
		}
		pairSettled := false
		startPrimary(0, false)
		for {
			var reply admissionReply
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case reply = <-replies:
			}
			recordReply(reply)
			// If both replies arrived, consider their observation order before
			// acting on either of them.
			select {
			case other := <-replies:
				recordReply(other)
			default:
			}
			if primaryError != nil && (latest.decision.Decision == "" || latest.decision.Decision == "wait") {
				if backupOutstanding {
					continue
				}
				if !askedBackup || pairSettled || backupError != nil || latest.decision.Decision == "" {
					return "", primaryError
				}
			}
			if primaryOutstanding {
				if latest.decision.Decision == "wait" || !primaryClaimed.CompareAndSwap(false, true) {
					continue
				}
				primaryOutstanding = false
			}
			if backupOutstanding && latest.decision.Decision != "wait" {
				// Cancel only a backup that has not started. Otherwise
				// both replies are needed to know the order.
				if !backupClaimed.CompareAndSwap(false, true) {
					continue
				}
				backupOutstanding = false
			}
			if askedBackup && !backupOutstanding && !pairSettled {
				pairSettled = true
				if (latest.decision.Decision == "allow" || latest.decision.Decision == "deny") && (primaryError != nil || backupError != nil) {
					// A lost reply may have been sampled after the one
					// we have. Ask again without an overlapping request.
					latest = admissionReply{}
					startPrimary(0, true)
					continue
				}
			}
			switch latest.decision.Decision {
			case "allow":
				s.wakeDeviceHandoff(userID)
				return latest.decision.CompanionIP, ctx.Err()
			case "deny":
				if result := latest.decision; result.BanUntil > 0 {
					s.devices.ApplyDeviceBans(map[int]int64{userID: result.BanUntil})
				}
				return "", errors.New("panel denied device admission")
			case "wait":
				if !wokeReviewer {
					s.wakeDeviceHandoff(userID)
					wokeReviewer = true
				}
				busyOnly := !evaluatedWait && busyWait > 0
				remaining := time.Duration(latest.decision.RemainingMS) * time.Millisecond
				rtt := latest.arrived.Sub(latest.started)
				if !busyOnly {
					longestRoundTrip = max(longestRoundTrip, rtt)
				}
				poll := admissionPollInterval
				if remaining <= poll+rtt {
					poll = max(time.Millisecond, remaining-rtt/2)
				}
				elapsed := time.Since(latest.arrived)
				delay := max(0, poll-elapsed)
				if busyOnly {
					// A busy panel didn't evaluate this poll. Keep the
					// latest decision, but respect the new retry delay.
					busy := time.Duration(busyWait) * time.Millisecond
					delay = max(time.Millisecond, min(admissionPollInterval, busy))
				}
				evaluatedWait, busyWait = false, 0
				if backupOutstanding && delay+longestRoundTrip >= time.Until(deadline) {
					// Keep the already issued request. A further round
					// trip is unlikely to answer before the deadline.
					continue
				}
				backup := max(0, min(admissionPollInterval, remaining)-elapsed)
				if !askedBackup && !busyOnly && backup > delay && backup+longestRoundTrip < time.Until(deadline) {
					askedBackup = true
					backupOutstanding = true
					go ask(true, backup, true, &backupClaimed)
				}
				startPrimary(delay, askedBackup)
			default:
				return "", fmt.Errorf("unknown device admission decision %q", latest.decision.Decision)
			}
		}
	})
}

const admissionPollInterval = 200 * time.Millisecond

type admissionReply struct {
	decision         panel.DeviceHandoffDecision
	err              error
	started, arrived time.Time
	backup           bool
}

// The extra request can overtake the original. The panel only provides an
// order when it acquired the account lock and evaluated the admission.
func newerAdmissionReply(latest, next admissionReply) bool {
	return next.err == nil && (!next.backup || next.decision.Order > 0) &&
		(latest.decision.Order == 0 || next.decision.Order > latest.decision.Order)
}

// wakeDeviceHandoff has the reviewer answer about these users, and about those
// the panel just asked for.
func (s *Service) wakeDeviceHandoff(users ...int) {
	if s.deviceHandoff != nil {
		s.addDeviceWakeUsers(slices.Values(users))
		select {
		case s.deviceHandoffWake <- struct{}{}:
		default:
		}
	}
}

func (s *Service) addDeviceWakeUsers(users iter.Seq[int]) {
	s.deviceWakeMu.Lock()
	defer s.deviceWakeMu.Unlock()
	for user := range users {
		if s.deviceWakeUsers == nil {
			s.deviceWakeUsers = make(map[int]bool)
		}
		s.deviceWakeUsers[user] = true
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

	answered := make(map[deviceAnswer]time.Time)
	var woken time.Time
	failures, failed := 0, deviceProbeDue
	for {
		probe := deviceProbeAll
		select {
		case <-ctx.Done():
			return
		case <-regular.C:
		case <-s.deviceHandoffWake:
			// Each admission wakes the reviewer.
			probe = deviceProbeWoken
			if wait := deviceWakeInterval - time.Since(woken); wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
			woken = time.Now()
		case <-active.C:
			// Make up for what failed.
			probe = failed
		}
		next, err := s.probeDeviceHandoffs(ctx, probe, answered)
		if err != nil {
			// A check lasts long enough to try again.
			nlog.Core().Debug("device handoff: fetch checks failed", "error", err)
			next = deviceCheckInterval << min(failures, 5)
			failures, failed = failures+1, min(failed, probe)
		} else {
			failures = 0
			if probe <= failed {
				failed = deviceProbeDue
			} else {
				next = deviceCheckInterval
			}
		}
		if next > 0 {
			active.Reset(next)
		} else {
			active.Stop()
		}
	}
}

// The panel accepts this many answers in a request.
const deviceAnswerBatch = 128

const deviceCheckTimeout = 3 * time.Second // per request

// Keep later batches moving when one request stalls. Workers share a sample,
// and each one submits at most one request at a time.
const deviceAnswerWorkers = 4

// Users are checked at different instants. Those that fall together are
// answered together: a check lasts five seconds.
const (
	deviceCheckInterval = time.Second
	deviceCheckLength   = 5 * time.Second
	deviceWakeInterval  = 200 * time.Millisecond
	deviceWakeRepeat    = 2 * time.Second
)

// deviceAnswer is what a node answered to: a check of a user, by its number, or
// the panel asking about the user.
type deviceAnswer struct {
	id    string
	check int
	asked bool
}

type deviceProbe int

// Each covers the ones after it.
const (
	deviceProbeAll   deviceProbe = iota // the regular poll: all users
	deviceProbeWoken                    // users just admitted or asked about
	deviceProbeDue                      // users whose check takes place
)

// Requests for all outstanding samples share this limit. Waiting for a free
// slot in the reviewer would miss the checks that take place meanwhile.
const maxDeviceAnswers = 32

// probeDeviceHandoffs answers about the users the probe is for and returns the
// time left until the next check. Answering about all of them each time would
// cost the panel the square of their number. It does not wait until the answers
// have been sent.
func (s *Service) probeDeviceHandoffs(ctx context.Context, probe deviceProbe, answered map[deviceAnswer]time.Time) (time.Duration, error) {
	s.deviceWakeMu.Lock()
	wokenUsers := s.deviceWakeUsers
	s.deviceWakeUsers = nil
	s.deviceWakeMu.Unlock()
	requested := time.Now()
	requestCtx, cancel := context.WithTimeout(ctx, deviceCheckTimeout)
	response, err := s.deviceHandoff.CheckDevices(requestCtx)
	cancel()
	if err != nil {
		s.addDeviceWakeUsers(maps.Keys(wokenUsers))
		if probe == deviceProbeAll {
			s.devices.UpdatePeers(s.devicePeers())
		}
		return 0, err
	}
	received := time.Now()
	// Longer than a check lasts, so that none is answered twice.
	maps.DeleteFunc(answered, func(_ deviceAnswer, at time.Time) bool { return received.Sub(at) >= 2*deviceCheckLength })
	var next time.Duration
	checks := make([]panel.DeviceHandoffCheck, 0, len(response.Checks))
	for _, check := range response.Checks {
		// The panel schedules the next check, so that nodes answer together
		// without an RPC loop per connection or per user.
		if delay := time.Duration(check.NextMS) * time.Millisecond; delay > 0 && (next == 0 || delay < next) {
			next = delay
		}
		// A check is answered once, and a question of the panel, when woken for
		// it, every two seconds. One does not stand in for the other.
		question := deviceAnswer{id: check.ID, asked: true}
		last, done := answered[question]
		due := probe == deviceProbeWoken && check.Asked && (!done || received.Sub(last) >= deviceWakeRepeat)
		if check.Check != nil {
			_, done := answered[deviceAnswer{id: check.ID, check: *check.Check}]
			due = due || !done
		}
		if probe != deviceProbeAll && !wokenUsers[check.UserID] && !due {
			continue
		}
		checks = append(checks, check)
		if check.Check != nil {
			answered[deviceAnswer{id: check.ID, check: *check.Check}] = received
		}
		if check.Asked {
			answered[question] = received
		}
	}
	if probe == deviceProbeAll || len(checks) > 0 {
		peers := s.devicePeers()
		s.devices.UpdatePeers(peers)
		if len(checks) > 0 {
			s.answerDeviceChecks(ctx, checks, peers, response.NowMS, requested, received)
		}
	}
	if next > 0 {
		// The delay counts from the response, not from the last answer.
		next = max(deviceCheckInterval, next-time.Since(received))
	}
	return next, nil
}

// answerDeviceChecks answers from one sample, which carries its time, so that
// nodes answer about the same user at the same time however many others come
// first. The panel read its clock at some point during the request.
func (s *Service) answerDeviceChecks(ctx context.Context, checks []panel.DeviceHandoffCheck, peers limiter.TCPPeers, panelMS int64, requested, received time.Time) {
	sampled := panel.DeviceSampleTime{AtMS: panelMS, ErrorMS: received.Sub(requested).Milliseconds() + 1}
	answers := make([]panel.DeviceHandoffAnswer, 0, len(checks))
	for _, check := range checks {
		sequence := s.nextDeviceSequence()
		ips, idle, live, proxyLive := s.devices.ObserveUser(check.UserID, peers)
		active := make([]panel.DeviceUplink, 0, len(idle))
		for ip, since := range idle {
			active = append(active, panel.DeviceUplink{IP: ip, IdleMS: since.Milliseconds()})
		}
		answers = append(answers, panel.DeviceHandoffAnswer{
			ID: check.ID, UserID: check.UserID, Sequence: sequence, IPs: ips, Active: active, Live: live, ProxyLive: proxyLive,
		})
	}
	// Reading takes time as well.
	sampled.ErrorMS += time.Since(received).Milliseconds() + 1
	desired := int64(min(deviceAnswerWorkers, (len(answers)+deviceAnswerBatch-1)/deviceAnswerBatch))
	var count int64
	for {
		inUse := s.deviceAnswersUnderWay.Load()
		count = min(desired, maxDeviceAnswers-inUse)
		if count <= 0 {
			nlog.Core().Warn("device handoff: earlier answers are still under way, dropping these", "users", len(answers))
			return
		}
		if s.deviceAnswersUnderWay.CompareAndSwap(inUse, inUse+count) {
			break
		}
	}
	s.deviceAnswers.Add(1)
	go func() {
		defer s.deviceAnswers.Done()
		defer s.deviceAnswersUnderWay.Add(-count)

		batches := make(chan []panel.DeviceHandoffAnswer)
		var workers sync.WaitGroup
		defer workers.Wait()
		defer close(batches)
		for range count {
			workers.Go(func() {
				for batch := range batches {
					requestCtx, cancel := context.WithTimeout(ctx, deviceCheckTimeout)
					err := s.deviceHandoff.AnswerDeviceChecks(requestCtx, batch, sampled)
					cancel()
					if err != nil {
						nlog.Core().Debug("device handoff: submit checks failed", "error", err)
					}
				}
			})
		}
		for batch := range slices.Chunk(answers, deviceAnswerBatch) {
			select {
			case <-ctx.Done():
				return
			case batches <- batch:
			}
		}
	}()
}

var readTCPPeers = limiter.ReadTCPPeers

// devicePeers returns nil when nothing can be known about the clients, which
// leaves their uplink as the only evidence.
func (s *Service) devicePeers() limiter.TCPPeers {
	ports := s.devices.SourcePorts()
	if len(ports) == 0 {
		return nil
	}
	peers, err := readTCPPeers(ports...)
	if err != nil {
		nlog.Core().Debug("device handoff: read TCP peers failed", "error", err)
		return nil
	}
	return peers
}
