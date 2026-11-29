package service

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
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
				if request.SampledMS < 1700000000000 || request.SampledMS > 1700000001000 {
					t.Errorf("sampled at %d, not shortly after the panel answered", request.SampledMS)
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
	if next := s.probeDeviceHandoffs(context.Background()); next > 4500*time.Millisecond || next < 4400*time.Millisecond || probes.Load() != 1 {
		t.Fatalf("probes=%d, next=%v", probes.Load(), next)
	}
	if pending, _ := s.devices.PendingDeviceBans(); len(pending) != 0 {
		t.Fatal("temporary admission produced a ban")
	}
}

type checkSource struct {
	controlplane.ControlPlane
	checks  []panel.DeviceHandoffCheck
	delay   time.Duration
	fail    int // the POST that fails, from 1
	posts   [][]panel.DeviceHandoffAnswer
	sampled []int64
	cut     int // POSTs that ran out of time
	onPost  func()
}

func (c *checkSource) AdmitDevice(context.Context, int, string, []string) (panel.DeviceHandoffDecision, error) {
	return panel.DeviceHandoffDecision{}, errors.New("not used")
}

func (c *checkSource) CheckDevices(context.Context) (panel.DeviceHandoffChecks, error) {
	return panel.DeviceHandoffChecks{Checks: c.checks, NowMS: 1000000}, nil
}

func (c *checkSource) AnswerDeviceChecks(ctx context.Context, answers []panel.DeviceHandoffAnswer, sampledMS int64) error {
	c.posts = append(c.posts, answers)
	c.sampled = append(c.sampled, sampledMS)
	if c.onPost != nil {
		c.onPost()
	}
	select {
	case <-ctx.Done():
		c.cut++
		return ctx.Err()
	case <-time.After(c.delay):
	}
	if len(c.posts) == c.fail {
		return errors.New("busy")
	}
	return nil
}

func TestDeviceChecksAnswerAllUsersInBatches(t *testing.T) {
	for count, batches := range map[int]int{0: 0, 1: 1, 128: 1, 129: 2, 300: 3} {
		source := &checkSource{fail: 1}
		for id := 1; id <= count; id++ {
			source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id, NextMS: 30000})
		}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
		s.probeDeviceHandoffs(context.Background())
		if len(source.posts) != batches {
			t.Fatalf("%d users: %d requests, want %d", count, len(source.posts), batches)
		}
		want := 1
		sequence := int64(0)
		for _, post := range source.posts {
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

// A report that takes a later sequence can reach the panel first, which then
// drops the answers.
func TestDeviceAnswersOvertakenByAReportAreSentAgain(t *testing.T) {
	users := func(posts [][]panel.DeviceHandoffAnswer) (first []int) {
		for _, post := range posts {
			first = append(first, post[0].UserID)
		}
		return
	}
	for name, test := range map[string]struct {
		reports map[int]bool // during these POSTs, from 1
		fail    int
		want    []int // the first user of each POST
	}{
		"no report":       {nil, 0, []int{1, 129, 257}},
		"first batch":     {map[int]bool{1: true}, 0, []int{1, 1, 129, 257}},
		"last batch":      {map[int]bool{3: true}, 0, []int{1, 129, 257, 257}},
		"again":           {map[int]bool{1: true, 2: true}, 0, []int{1, 1, 129, 257}},
		"failed requests": {map[int]bool{1: true}, 1, []int{1, 129, 257}},
	} {
		source := &checkSource{fail: test.fail}
		for id := 1; id <= 300; id++ {
			source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id})
		}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
		var report int64
		source.onPost = func() {
			if test.reports[len(source.posts)] {
				report = s.nextDeviceSequence()
			}
		}
		s.probeDeviceHandoffs(context.Background())
		if got := users(source.posts); !slices.Equal(got, test.want) {
			t.Errorf("%s: requests start with users %v, want %v", name, got, test.want)
		}
		if last := source.posts[len(source.posts)-1]; name == "last batch" && (last[0].Sequence <= report || len(last) != 44) {
			t.Errorf("%s: %d answers were repeated from sequence %d, the report has %d", name, len(last), last[0].Sequence, report)
		}
	}

	// After a failed request, a report still overtakes the batches that follow.
	source := &checkSource{fail: 1}
	for id := 1; id <= 129; id++ {
		source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id})
	}
	s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
	var report int64
	source.onPost = func() {
		if len(source.posts) == 1 {
			report = s.nextDeviceSequence()
		}
	}
	s.probeDeviceHandoffs(context.Background())
	if len(source.posts) != 2 || source.posts[1][0].Sequence <= report {
		t.Fatalf("the second batch has sequence %d, the report %d", source.posts[1][0].Sequence, report)
	}

	// The report can also take its sequence between those of the answers.
	for attempt := 0; ; attempt++ {
		source := &checkSource{}
		for id := 1; id <= 128; id++ {
			source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id})
		}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
		s.deviceSequence.Store(1000)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for s.deviceSequence.Load() == 1000 {
			}
			s.nextDeviceSequence()
		}()
		source.onPost = func() { <-done }
		s.probeDeviceHandoffs(context.Background())
		answers := source.posts[0]
		if answers[127].Sequence-answers[0].Sequence == 127 {
			if attempt == 100 {
				t.Skip("no report came between the answers")
			}
			continue
		}
		if len(source.posts) != 2 {
			t.Fatalf("%d requests after a report between the answers", len(source.posts))
		}
		return
	}
}

// The panel compares samples of several nodes, so the users at the end are
// sampled together with those at the start, and the time goes with the sample.
func TestDeviceChecksAreOneSample(t *testing.T) {
	for _, overtaken := range []bool{false, true} {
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
				time.Sleep(20 * time.Millisecond)
				lease.Release()
				if overtaken {
					s.nextDeviceSequence()
				}
			}
		}
		s.probeDeviceHandoffs(context.Background())
		first, last := source.sampled[0], source.sampled[len(source.sampled)-1]
		answer := source.posts[len(source.posts)-1][43]
		if answer.UserID != 300 || first < 1000000 || first > 1000015 {
			t.Fatalf("overtaken=%v: answer %+v sampled at %v", overtaken, answer, source.sampled)
		}
		if !overtaken && (len(answer.IPs) != 1 || last != first) {
			t.Errorf("user 300 was sampled later: %+v at %v", answer, source.sampled)
		}
		// What the report showed is newer, so the rest is read again.
		if overtaken && (len(answer.IPs) != 0 || last < first+20 || last > first+300) {
			t.Errorf("user 300 was not sampled again: %+v at %v", answer, source.sampled)
		}
	}
}

func TestDeviceCheckInstantDoesNotDriftWithSlowAnswers(t *testing.T) {
	source := &checkSource{delay: 1600 * time.Millisecond}
	for id := 1; id <= 256; id++ {
		source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id, NextMS: 30000})
	}
	s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source}
	start := time.Now()
	next := s.probeDeviceHandoffs(context.Background())
	// Both requests fit in their own three seconds, and the next check stays
	// 30 seconds after the panel named it.
	if len(source.posts) != 2 || source.cut != 0 || (next+time.Since(start)-30*time.Second).Abs() > 300*time.Millisecond {
		t.Fatalf("requests=%d, %d cut, next check after %v", len(source.posts), source.cut, next+time.Since(start))
	}
	source.checks = []panel.DeviceHandoffCheck{{ID: "check", UserID: 1, NextMS: 10}}
	source.delay = 50 * time.Millisecond
	if next := s.probeDeviceHandoffs(context.Background()); next != time.Millisecond {
		t.Fatalf("an instant that passed meanwhile is due after %v", next)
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
				response = map[string]interface{}{"checks": []panel.DeviceHandoffCheck{{ID: "check", UserID: 1}}}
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
