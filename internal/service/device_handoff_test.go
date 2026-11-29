package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/limiter"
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
			UserID    int                         `json:"user_id"`
			IP        string                      `json:"ip"`
			Answer    []panel.DeviceHandoffAnswer `json:"answers"`
			SampledMS int64                       `json:"sampled_ms"`
			ErrorMS   int64                       `json:"sampled_error_ms"`
		}
		var response interface{}
		if r.Method == http.MethodGet {
			response = map[string]interface{}{"checks": []panel.DeviceHandoffCheck{{ID: "check", UserID: userID, NextMS: 4500}, {ID: "later", UserID: 7, NextMS: 9000}}, "now_ms": 1700000000000}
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
				if request.SampledMS != 1700000000000 || request.ErrorMS < 1 || request.ErrorMS > 1000 {
					t.Errorf("sampled at %d, up to %d later", request.SampledMS, request.ErrorMS)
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
	if next := probeAll(s); next > 4500*time.Millisecond || next < 4400*time.Millisecond || probes.Load() != 1 {
		t.Fatalf("probes=%d, next=%v", probes.Load(), next)
	}
	if pending, _ := s.devices.PendingDeviceBans(); len(pending) != 0 {
		t.Fatal("temporary admission produced a ban")
	}
}

// probeAll waits until the answers have been sent.
func probeAll(s *Service) time.Duration {
	next := s.probeDeviceHandoffs(context.Background(), deviceProbeAll, make(map[string]time.Time))
	s.deviceAnswers.Wait()
	return next
}

type checkSource struct {
	controlplane.ControlPlane
	mu        sync.Mutex
	checks    []panel.DeviceHandoffCheck
	delay     time.Duration
	fail      int // the POST that fails, from 1
	posts     [][]panel.DeviceHandoffAnswer
	sampled   []panel.DeviceSampleTime
	fetch     time.Duration // how long the panel's response takes to arrive
	failFetch bool
	cut       int // POSTs that ran out of time
	onPost    func()
}

func (c *checkSource) AdmitDevice(context.Context, int, string, []string) (panel.DeviceHandoffDecision, error) {
	return panel.DeviceHandoffDecision{}, errors.New("not used")
}

func (c *checkSource) CheckDevices(context.Context) (panel.DeviceHandoffChecks, error) {
	time.Sleep(c.fetch)
	if c.failFetch {
		return panel.DeviceHandoffChecks{}, errors.New("unavailable")
	}
	return panel.DeviceHandoffChecks{Checks: c.checks, NowMS: 1000000}, nil
}

func (c *checkSource) AnswerDeviceChecks(ctx context.Context, answers []panel.DeviceHandoffAnswer, sampled panel.DeviceSampleTime) error {
	c.mu.Lock()
	c.posts = append(c.posts, answers)
	c.sampled = append(c.sampled, sampled)
	n := len(c.posts)
	if c.onPost != nil {
		c.onPost()
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		c.mu.Lock()
		c.cut++
		c.mu.Unlock()
		return ctx.Err()
	case <-time.After(c.delay):
	}
	if n == c.fail {
		return errors.New("busy")
	}
	return nil
}

// sent returns the answers by the user they start with.
func (c *checkSource) sent() [][]panel.DeviceHandoffAnswer {
	c.mu.Lock()
	defer c.mu.Unlock()
	posts := slices.Clone(c.posts)
	slices.SortFunc(posts, func(a, b []panel.DeviceHandoffAnswer) int { return a[0].UserID - b[0].UserID })
	return posts
}

func TestDeviceChecksAnswerAllUsersInBatches(t *testing.T) {
	for count, batches := range map[int]int{0: 0, 1: 1, 128: 1, 129: 2, 300: 3} {
		source := &checkSource{fail: 1}
		for id := 1; id <= count; id++ {
			source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id, NextMS: 30000})
		}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
		probeAll(s)
		if len(source.posts) != batches {
			t.Fatalf("%d users: %d requests, want %d", count, len(source.posts), batches)
		}
		want := 1
		sequence := int64(0)
		for _, post := range source.sent() {
			if len(post) > 128 {
				t.Fatalf("%d users: %d answers in one request", count, len(post))
			}
			for _, answer := range post {
				if answer.UserID != want || answer.Sequence <= sequence {
					t.Fatalf("%d users: answer %+v, want user %d in order", count, answer, want)
				}
				want, sequence = want+1, answer.Sequence
			}
		}
		if want != count+1 {
			t.Fatalf("%d users: answered %d", count, want-1)
		}
	}
}

// The panel compares samples of several nodes, so all users are sampled at
// once. A report in between changes nothing: the panel keeps its IPs, and what
// the sample shows stays true.
func TestDeviceChecksAreOneSample(t *testing.T) {
	for _, report := range []bool{false, true} {
		source := &checkSource{delay: 30 * time.Millisecond}
		for id := 1; id <= 300; id++ {
			source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id})
		}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
		lease, err := s.devices.AcquireContext(context.Background(), 300, "", "192.0.2.1", 1)
		if err != nil {
			t.Fatal(err)
		}
		source.onPost = func() {
			if len(source.posts) == 1 {
				lease.Release()
				if report {
					s.nextDeviceSequence()
				}
			}
		}
		probeAll(s)
		if len(source.posts) != 3 {
			t.Fatalf("report=%v: %d requests", report, len(source.posts))
		}
		if answer := source.sent()[2][43]; answer.UserID != 300 || len(answer.IPs) != 1 {
			t.Errorf("report=%v: user 300 was not sampled with the others: %+v", report, answer)
		}
		for _, sampled := range source.sampled {
			if sampled != source.sampled[0] || sampled.AtMS != 1000000 || sampled.ErrorMS > 25 {
				t.Errorf("report=%v: sampled at %v", report, source.sampled)
			}
		}
	}
}

// The panel's clock can be read anywhere between the request and the response.
func TestDeviceSampleTimeIncludesTheRequest(t *testing.T) {
	for _, fetch := range []time.Duration{0, 300 * time.Millisecond} {
		source := &checkSource{fetch: fetch, checks: []panel.DeviceHandoffCheck{{ID: "check", UserID: 1}}}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
		start := time.Now()
		probeAll(s)
		total := time.Since(start).Milliseconds() + 2
		if sampled := source.sampled[0]; sampled.AtMS != 1000000 || sampled.ErrorMS <= fetch.Milliseconds() || sampled.ErrorMS > total {
			t.Errorf("request of %v: sampled at %+v, all of it took %dms", fetch, sampled, total)
		}
	}
}

// Reading the connections of many users takes time, which counts as well.
func TestDeviceSampleTimeIncludesTheReading(t *testing.T) {
	source := &checkSource{checks: make([]panel.DeviceHandoffCheck, 500000)}
	for i := range source.checks {
		source.checks[i] = panel.DeviceHandoffCheck{ID: "check", UserID: i + 1, NextMS: 30000}
	}
	s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
	start := time.Now()
	var reading time.Duration
	source.onPost = func() {
		if len(source.posts) == 1 {
			reading = time.Since(start)
		}
	}
	next := probeAll(s)
	if reading < 5*time.Millisecond {
		t.Fatalf("reading took only %v, which shows nothing", reading)
	}
	if got := source.sampled[0].ErrorMS; got < reading.Milliseconds()-1 {
		t.Fatalf("error of %dms, but reading took %v", got, reading)
	}
	// The next check counts from the response, however long the reading takes.
	if next > 30*time.Second-reading/2 {
		t.Fatalf("next check after %v, although reading took %v", next, reading)
	}
}

// Waiting for slow answers would miss the checks of other users.
func TestDeviceCheckDoesNotWaitForItsAnswers(t *testing.T) {
	source := &checkSource{delay: 1500 * time.Millisecond}
	for id := 1; id <= 256; id++ {
		source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id, NextMS: 30000})
	}
	s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
	start := time.Now()
	next := s.probeDeviceHandoffs(context.Background(), deviceProbeAll, make(map[string]time.Time))
	if took := time.Since(start); took > 500*time.Millisecond || (next+took-30*time.Second).Abs() > 100*time.Millisecond {
		t.Fatalf("the probe took %v, next check after %v", took, next)
	}
	s.deviceAnswers.Wait()
	// Each request has a time of its own.
	if len(source.posts) != 2 || source.cut != 0 || time.Since(start) < 1400*time.Millisecond {
		t.Fatalf("%d requests, %d cut, after %v", len(source.posts), source.cut, time.Since(start))
	}
	source.delay = 4 * time.Second
	if probeAll(s); source.cut != 2 {
		t.Fatalf("%d requests were cut off after the timeout", source.cut)
	}
}

func TestDeviceAnswersUnderWayAreLimited(t *testing.T) {
	source := &checkSource{delay: 300 * time.Millisecond, checks: []panel.DeviceHandoffCheck{{ID: "check", UserID: 1}}}
	s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
	for range 2 * maxDeviceAnswers {
		s.probeDeviceHandoffs(context.Background(), deviceProbeAll, make(map[string]time.Time))
	}
	s.deviceAnswers.Wait()
	if len(source.posts) != maxDeviceAnswers {
		t.Fatalf("%d requests were sent at once", len(source.posts))
	}
	// The users of one sample are all answered, however many requests that takes.
	many := &checkSource{checks: make([]panel.DeviceHandoffCheck, 128*(maxDeviceAnswers+8))}
	for i := range many.checks {
		many.checks[i] = panel.DeviceHandoffCheck{ID: "check", UserID: i + 1}
	}
	if probeAll(&Service{devices: limiter.NewDeviceManager(0), deviceHandoff: many}); len(many.posts) != maxDeviceAnswers+8 {
		t.Fatalf("%d of %d requests were sent", len(many.posts), maxDeviceAnswers+8)
	}
	// They count only while they are under way.
	if probeAll(s); len(source.posts) != maxDeviceAnswers+1 {
		t.Fatalf("%d requests after the earlier ones ended", len(source.posts))
	}
}

// Each probe answers only about the users it is for.
func TestDeviceProbesAnswerAboutTheUsersTheyAreFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &checkSource{}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
		answered := make(map[string]time.Time)
		run := func(probe deviceProbe, due ...bool) (users []int) {
			source.mu.Lock()
			source.posts, source.checks = nil, nil
			for i, d := range due {
				source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: fmt.Sprint(i + 1), UserID: i + 1, Due: d, NextMS: 30000})
			}
			source.mu.Unlock()
			s.probeDeviceHandoffs(context.Background(), probe, answered)
			s.deviceAnswers.Wait()
			for _, post := range source.sent() {
				for _, answer := range post {
					users = append(users, answer.UserID)
				}
			}
			return users
		}
		check := func(what string, got []int, want ...int) {
			if !slices.Equal(got, want) {
				t.Errorf("%s: answered about %v, want %v", what, got, want)
			}
		}
		check("only those due", run(deviceProbeDue, true, false, true), 1, 3)
		check("another becomes due", run(deviceProbeDue, true, true, true), 2)
		check("none again", run(deviceProbeDue, true, true, true))
		check("all at the regular poll", run(deviceProbeAll, true, true, false, false), 1, 2, 3, 4)
		check("not due does not count as answered", run(deviceProbeDue, true, true, true, true), 4)
		time.Sleep(deviceCheckLength - time.Millisecond)
		check("still the same check", run(deviceProbeDue, true, true, true, true))
		time.Sleep(time.Millisecond)
		check("the next check", run(deviceProbeDue, true, true, true, true), 1, 2, 3, 4)
		time.Sleep(deviceCheckLength)
		check("the regular poll counts", append(run(deviceProbeAll, true, true), run(deviceProbeDue, true, true)...), 1, 2)

		// The panel asks again every two seconds at most.
		check("just answered", run(deviceProbeWoken, true, true, false))
		time.Sleep(deviceWakeRepeat)
		check("asked again", run(deviceProbeWoken, true, false, false), 1)
		check("but not by the timer", run(deviceProbeDue, true, true))
		check("nobody was asked for", run(deviceProbeWoken, false, false, false))

		// An admission here concerns that user only, at once.
		s.wakeDeviceHandoff(3)
		s.wakeDeviceHandoff(2, 7)
		check("admitted here", run(deviceProbeWoken, true, false, false), 2, 3)
		check("once", run(deviceProbeWoken, true, false, false))
		s.wakeDeviceHandoff(1)
		check("although just answered", run(deviceProbeWoken, true, false), 1)
		s.wakeDeviceHandoff(2)
		source.failFetch = true
		check("the request failed", run(deviceProbeWoken, false, false))
		source.failFetch = false
		check("it is made up for", run(deviceProbeDue, false, false), 2)

		time.Sleep(deviceCheckLength)
		if run(deviceProbeDue); len(answered) != 0 {
			t.Errorf("kept %v", answered)
		}
	})
}

// A busy node admits many devices per second, each of which wakes the reviewer.
func TestDeviceReviewerDoesNotFollowEveryWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &checkSource{checks: []panel.DeviceHandoffCheck{{ID: "a", UserID: 1}, {ID: "b", UserID: 2}}}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source, deviceHandoffWake: make(chan struct{}, 1), cfg: &config.Config{Node: config.NodeConfig{DeviceReportInterval: 30}}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { s.reviewDeviceHandoffs(ctx); close(done) }()
		for range 1000 {
			s.wakeDeviceHandoff(1)
			time.Sleep(time.Millisecond)
		}
		synctest.Wait()
		cancel()
		<-done
		s.deviceAnswers.Wait()
		if n := len(source.sent()); n < 4 || n > 6 {
			t.Fatalf("%d probes in a second of wakes", n)
		}
		for _, post := range source.sent() {
			if len(post) != 1 || post[0].UserID != 1 {
				t.Fatalf("answered about %+v", post)
			}
		}
	})
}

func TestDeviceReviewerProbesByTimerAndRegularly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &checkSource{checks: []panel.DeviceHandoffCheck{{ID: "a", UserID: 1, Due: true, NextMS: 4000}, {ID: "b", UserID: 2, NextMS: 9000}}}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source, deviceHandoffWake: make(chan struct{}, 1), cfg: &config.Config{Node: config.NodeConfig{DeviceReportInterval: 30}}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { s.reviewDeviceHandoffs(ctx); close(done) }()
		s.wakeDeviceHandoff()
		answers := func() (users []int) {
			synctest.Wait()
			for _, post := range source.sent() {
				for _, answer := range post {
					users = append(users, answer.UserID)
				}
			}
			return users
		}
		// Woken at once, then by the timer every four seconds, about the same check
		// every eight; the regular poll after thirty.
		time.Sleep(29 * time.Second)
		if got := answers(); len(got) < 3 || slices.Contains(got, 2) {
			t.Errorf("before the regular poll: answered about %v", got)
		}
		time.Sleep(1500 * time.Millisecond)
		if got := answers(); !slices.Contains(got, 2) {
			t.Errorf("after the regular poll: answered about %v", got)
		}
		cancel()
		<-done
	})
}

type admitSource struct {
	checkSource
	decisions []string
}

func (a *admitSource) AdmitDevice(context.Context, int, string, []string) (panel.DeviceHandoffDecision, error) {
	decision := a.decisions[0]
	a.decisions = a.decisions[1:]
	return panel.DeviceHandoffDecision{Decision: decision, RemainingMS: 1}, nil
}

func TestDeviceAdmissionWakesTheReviewerForThatUser(t *testing.T) {
	for name, test := range map[string]struct {
		decisions []string
		want      bool
	}{
		"allowed": {[]string{"allow"}, true}, "has to wait": {[]string{"wait", "wait", "deny"}, true}, "denied": {[]string{"deny"}, false},
	} {
		source := &admitSource{decisions: test.decisions}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoffWake: make(chan struct{}, 1)}
		s.setDeviceHandoff(source)
		s.devices.UpdateGlobalDevices(map[int][]string{42: {"192.0.2.1"}})
		s.devices.AcquireContext(context.Background(), 42, "", "198.51.100.2", 1)
		if got := s.deviceWakeUsers[42]; got != test.want || len(source.decisions) != 0 || (len(s.deviceHandoffWake) == 1) != test.want {
			t.Errorf("%s: woken for the user = %v, wake = %d", name, got, len(s.deviceHandoffWake))
		}
	}
}

func TestDeviceCheckInstantDoesNotDriftWithASlowResponse(t *testing.T) {
	source := &checkSource{checks: []panel.DeviceHandoffCheck{{ID: "check", UserID: 1, NextMS: 30000}}}
	s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
	source.onPost = func() {}
	start := time.Now()
	next := probeAll(s)
	if (next + time.Since(start) - 30*time.Second).Abs() > 100*time.Millisecond {
		t.Fatalf("next check after %v", next+time.Since(start))
	}
	// Instants that are close together are answered together.
	for _, ms := range []int64{1, 400, 999} {
		source.checks[0].NextMS = ms
		if next := probeAll(s); next != deviceCheckInterval {
			t.Fatalf("a check in %dms is due after %v", ms, next)
		}
	}
}

func TestDevicePeersNeedAKnownConnection(t *testing.T) {
	s := &Service{devices: limiter.NewDeviceManager(0)}
	if s.devicePeers() != nil {
		t.Fatal("peers were read without any connection to look up")
	}
	lease, err := s.devices.AcquireContext(context.Background(), 1, "", "192.0.2.1", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	lease.SetSource(limiter.TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:1000")})
	if known := s.devicePeers() != nil; known != (runtime.GOOS == "linux") {
		t.Fatalf("peers read = %v on %s", known, runtime.GOOS)
	}
}

// A machine node starts over REST if its handshake fails. Handoff must not
// stay off until the next restart.
func TestMachineNodeRetriesAFailedHandshake(t *testing.T) {
	defer func(delay time.Duration) { handshakeRetryDelay = delay }(handshakeRetryDelay)
	handshakeRetryDelay = 20 * time.Millisecond
	for _, test := range []struct {
		fail int32
		base int64
	}{{0, 5000}, {2, 1 << 61}, {2, 5000}} {
		var handshakes, checks atomic.Int32
		var live, lowest, highest atomic.Int64
		lowest.Store(math.MaxInt64)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var response interface{} = map[string]interface{}{}
			switch r.URL.Path {
			case "/api/v2/server/handshake":
				if handshakes.Add(1) <= test.fail {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				response = map[string]interface{}{"device_sequence_base": test.base, "device_handoff_v1": true}
			case "/api/v1/server/UniProxy/config":
				response = map[string]interface{}{"protocol": "vless", "server_port": 443, "network": "tcp"}
			case "/api/v1/server/UniProxy/user":
				response = map[string]interface{}{"users": []interface{}{}}
			case "/api/v1/server/UniProxy/alivelist":
				response = map[string]interface{}{"alive": map[string]interface{}{}}
			case "/api/v2/server/device-bans":
				response = map[string]interface{}{"device_bans": map[string]int64{}}
			case "/api/v2/server/device-handoff":
				checks.Add(1)
				response = map[string]interface{}{"checks": []panel.DeviceHandoffCheck{{ID: "check", UserID: 1, Due: true}}}
				if r.Method == http.MethodPost {
					var request struct{ Answers []panel.DeviceHandoffAnswer }
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Error(err)
					}
					for _, answer := range request.Answers {
						lowest.Store(min(lowest.Load(), answer.Sequence))
						highest.Store(max(highest.Load(), answer.Sequence))
					}
				}
			case "/api/v2/server/report":
				live.Add(1)
			}
			_ = json.NewEncoder(w).Encode(response)
		}))
		cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}, Cert: config.CertConfig{CertMode: "none"},
			Node: config.NodeConfig{TrackInterval: 60, DeviceReportInterval: 60, PushInterval: 60, PullInterval: 60}, WS: config.WSConfig{DiscoveryInterval: 60}}
		cp := controlplane.NewMachinePanelControlPlane(panel.NewClient(config.PanelConfig{URL: server.URL, NodeID: 1, Token: "t"}), cfg.Kernel, nil, nil)
		s := NewWithControlPlane(cfg, cp)
		s.kernel = &fakeKernel{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		before := time.Now().UnixNano()
		go func() { done <- s.Run(ctx) }()
		for deadline := time.Now().Add(5 * time.Second); checks.Load() < 2 && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		server.Close()
		if !s.devices.HandoffEnabled() || checks.Load() < 2 || handshakes.Load() != test.fail+1 {
			t.Fatalf("%+v: handoff=%v, handshakes=%d, checks=%d", test, s.devices.HandoffEnabled(), handshakes.Load(), checks.Load())
		}
		// Reports sent before a late handshake stay older than later answers.
		if floor := max(test.base, map[bool]int64{true: before}[test.fail > 0]); lowest.Load() <= floor {
			t.Fatalf("%+v: sequence %d is not above %d", test, lowest.Load(), floor)
		}
	}
}
