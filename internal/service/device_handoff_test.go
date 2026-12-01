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
	"strconv"
	"strings"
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
	next, _ := s.probeDeviceHandoffs(context.Background(), deviceProbeAll, make(map[deviceAnswer]time.Time))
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
	postDelay func([]panel.DeviceHandoffAnswer) time.Duration
}

func (c *checkSource) AdmitDevice(context.Context, int, string, []string, bool) (panel.DeviceHandoffDecision, error) {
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
	delay := c.delay
	if c.postDelay != nil {
		delay = c.postDelay(answers)
	}
	select {
	case <-ctx.Done():
		c.mu.Lock()
		c.cut++
		c.mu.Unlock()
		return ctx.Err()
	case <-time.After(delay):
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

func TestDeviceCheckSendsLaterBatchesWhileEarlierOnesTimeOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slowBatches = 17 // sequential timeouts would outlast the panel's 45s grace
		lastUser := slowBatches*deviceAnswerBatch + 1
		arrived := make(chan time.Duration, 1)
		started := time.Now()
		source := &checkSource{
			postDelay: func(answers []panel.DeviceHandoffAnswer) time.Duration {
				if answers[0].UserID != lastUser {
					return time.Hour
				}
				arrived <- time.Since(started)
				return 0
			},
		}
		for id := 1; id <= lastUser; id++ {
			source.checks = append(source.checks, panel.DeviceHandoffCheck{ID: "check", UserID: id})
		}
		probeAll(&Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source})
		if delay := <-arrived; delay >= 45*time.Second {
			t.Fatalf("earlier requests delayed the last user for %v", delay)
		}
		if len(source.posts) != slowBatches+1 || source.cut != slowBatches {
			t.Fatalf("submitted %d batches, with %d earlier timeouts", len(source.posts), source.cut)
		}
	})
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
	next, _ := s.probeDeviceHandoffs(context.Background(), deviceProbeAll, make(map[deviceAnswer]time.Time))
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
		s.probeDeviceHandoffs(context.Background(), deviceProbeAll, make(map[deviceAnswer]time.Time))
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
		answered := make(map[deviceAnswer]time.Time)
		// A user's state: "" nothing, "1" check 1 takes place, "?" asked, "1?" both.
		run := func(probe deviceProbe, states ...string) (users []int) {
			source.mu.Lock()
			source.posts, source.checks = nil, nil
			for i, state := range states {
				check := panel.DeviceHandoffCheck{ID: fmt.Sprint(i + 1), UserID: i + 1, NextMS: 30000}
				number, asked := strings.CutSuffix(state, "?")
				if check.Asked = asked; number != "" {
					n, _ := strconv.Atoi(number)
					check.Check = &n
				}
				source.checks = append(source.checks, check)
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
			t.Helper()
			if !slices.Equal(got, want) {
				t.Errorf("%s: answered about %v, want %v", what, got, want)
			}
		}
		check("only those in a check", run(deviceProbeDue, "1", "", "0"), 1, 3)
		check("another check begins", run(deviceProbeDue, "1", "-2", "0"), 2)
		check("none again", run(deviceProbeDue, "1", "-2", "0"))
		check("the next check of one", run(deviceProbeDue, "2", "-1", "0"), 1, 2)
		check("all at the regular poll", run(deviceProbeAll, "2", "-1", "", ""), 1, 2, 3, 4)
		check("outside a check does not count", run(deviceProbeDue, "2", "-1", "0", "0"), 4)
		time.Sleep(2*deviceCheckLength - time.Millisecond)
		check("remembered as long as the check lasts", run(deviceProbeDue, "2", "-1", "", "0"))
		time.Sleep(2 * deviceCheckLength)
		check("the regular poll counts", append(run(deviceProbeAll, "3", "3"), run(deviceProbeDue, "3", "3")...), 1, 2)

		// Questions are for the wake, every two seconds at most.
		time.Sleep(2 * deviceCheckLength)
		check("not by the timer", run(deviceProbeDue, "?", "?"))
		check("asked", run(deviceProbeWoken, "?", "", "?"), 1, 3)
		time.Sleep(deviceWakeRepeat - time.Millisecond)
		check("just answered", run(deviceProbeWoken, "?", "?", ""), 2)
		time.Sleep(time.Millisecond)
		check("asked again", run(deviceProbeWoken, "?", "?", ""), 1)
		check("nobody was asked for", run(deviceProbeWoken, "", "", ""))

		// An answer to a question is not one to the check that follows it, nor the
		// other way round.
		check("the check that follows", run(deviceProbeDue, "5?", "5?"), 1, 2)
		check("once", run(deviceProbeDue, "5?", "5?"))
		time.Sleep(2 * deviceCheckLength)
		check("a check", run(deviceProbeDue, "6", ""), 1)
		check("then asked about it", run(deviceProbeWoken, "6?", ""), 1)
		check("a check begins with the wake", run(deviceProbeWoken, "", "6"), 2)
		check("and is answered", run(deviceProbeDue, "", "6"))

		// An admission here concerns that user only, at once.
		s.wakeDeviceHandoff(3)
		s.wakeDeviceHandoff(2, 7)
		check("admitted here", run(deviceProbeWoken, "6?", "", ""), 2, 3)
		check("once", run(deviceProbeWoken, "6?", "", ""))
		s.wakeDeviceHandoff(1)
		check("although just answered", run(deviceProbeWoken, "6?", ""), 1)
		s.wakeDeviceHandoff(2)
		source.failFetch = true
		check("the request failed", run(deviceProbeWoken, "", ""))
		source.failFetch = false
		check("it is made up for", run(deviceProbeDue, "", ""), 2)

		time.Sleep(2 * deviceCheckLength)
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

// panelChecks answers like the panel for one user, whose request was at start.
type panelChecks struct {
	checkSource
	start   time.Time
	woken   time.Time
	failed  func(elapsed float64) bool
	fetches int
}

func (p *panelChecks) CheckDevices(context.Context) (panel.DeviceHandoffChecks, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fetches++
	elapsed := time.Since(p.start).Seconds()
	if p.failed != nil && p.failed(elapsed) {
		return panel.DeviceHandoffChecks{}, errors.New("unavailable")
	}
	check := panel.DeviceHandoffCheck{ID: "a", UserID: 1, Asked: time.Since(p.woken) <= 5*time.Second}
	for number, at := range []float64{7, 17, 65, 95, 125, 155, 185, 215, 245} {
		if elapsed+0.5 >= at && elapsed+0.5 <= at+5 {
			check.Check = &[]int{number - 2}[0]
		}
		if check.NextMS == 0 && at > elapsed+0.5 {
			check.NextMS = int64((at - elapsed) * 1000)
		}
	}
	return panel.DeviceHandoffChecks{NowMS: time.Now().UnixMilli(), Checks: []panel.DeviceHandoffCheck{check, {ID: "b", UserID: 2, NextMS: 60000}}}, nil
}

// Every check of a user is sampled, whatever happens around it.
func TestDeviceReviewerSamplesEveryCheck(t *testing.T) {
	for name, test := range map[string]struct {
		wakes  []float64
		failed func(float64) bool
		missed []int
		answer float64 // an answer that is made up for, between checks
	}{
		"undisturbed":            {},
		"asked just before":      {wakes: []float64{64, 94, 124.6}},
		"asked in the beginning": {wakes: []float64{3, 5}},
		"asked all the time":     {wakes: []float64{60, 62, 64, 66, 90, 92, 94, 96}},
		"one request fails":      {failed: func(e float64) bool { return e > 94.9 && e < 95.5 }},
		"two requests fail":      {failed: func(e float64) bool { return e > 94.9 && e < 96.5 }},
		"none succeeds":          {failed: func(e float64) bool { return e > 90 && e < 101 }, missed: []int{95}},
		"the regular poll fails": {failed: func(e float64) bool { return e > 31 && e < 33 }},
		"then a question fails":  {wakes: []float64{32.5}, failed: func(e float64) bool { return e > 31 && e < 32.9 }},
		"then one succeeds":      {wakes: []float64{32.6}, failed: func(e float64) bool { return e > 31 && e < 32.5 }},
		"the question gets lost": {wakes: []float64{40}, failed: func(e float64) bool { return e > 39.9 && e < 40.5 }, answer: 41},
	} {
		synctest.Test(t, func(t *testing.T) {
			source := &panelChecks{start: time.Now(), failed: test.failed}
			s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source, deviceHandoffWake: make(chan struct{}, 1), cfg: &config.Config{Node: config.NodeConfig{DeviceReportInterval: 30}}}
			ctx, cancel := context.WithCancel(context.Background())
			time.Sleep(2 * time.Second)
			done := make(chan struct{})
			go func() { s.reviewDeviceHandoffs(ctx); close(done) }()
			s.wakeDeviceHandoff()
			for _, at := range test.wakes {
				time.Sleep(time.Until(source.start.Add(time.Duration(at * float64(time.Second)))))
				source.mu.Lock()
				source.woken = time.Now()
				source.mu.Unlock()
				s.wakeDeviceHandoff()
			}
			time.Sleep(time.Until(source.start.Add(150 * time.Second)))
			cancel()
			<-done
			s.deviceAnswers.Wait()
			if test.answer > 0 && !slices.ContainsFunc(source.sampled, func(at panel.DeviceSampleTime) bool {
				return math.Abs(time.UnixMilli(at.AtMS).Sub(source.start).Seconds()-test.answer) < 0.5
			}) {
				t.Errorf("%s: no answer at %v", name, test.answer)
			}
			others := 0
			for _, at := range []int{7, 17, 65, 95, 125} {
				sampled := 0
				for i, post := range source.posts {
					elapsed := time.UnixMilli(source.sampled[i].AtMS).Sub(source.start).Seconds()
					if elapsed >= float64(at)-0.5 && elapsed <= float64(at)+4.5 && post[0].UserID == 1 {
						sampled++
					}
					if slices.ContainsFunc(post, func(a panel.DeviceHandoffAnswer) bool { return a.UserID == 2 }) {
						others++
					}
				}
				if (sampled == 0) != slices.Contains(test.missed, at) {
					t.Errorf("%s: %d samples in the check at %d", name, sampled, at)
				}
			}
			// The other user is answered about at the regular poll only.
			if others = others / 5; others < 4 || others > 5 {
				t.Errorf("%s: %d answers about a user without a check", name, others)
			}
		})
	}
}

// A panel that is down is not asked every second.
func TestDeviceReviewerBacksOffWhileThePanelFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var down atomic.Bool
		down.Store(true)
		source := &panelChecks{start: time.Now(), failed: func(float64) bool { return down.Load() }}
		fetches := func() int {
			synctest.Wait()
			source.mu.Lock()
			defer source.mu.Unlock()
			return source.fetches
		}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: source, deviceHandoffWake: make(chan struct{}, 1), cfg: &config.Config{Node: config.NodeConfig{DeviceReportInterval: 30}}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { s.reviewDeviceHandoffs(ctx); close(done) }()
		s.wakeDeviceHandoff()
		time.Sleep(3500 * time.Millisecond)
		if n := fetches(); n != 3 {
			t.Errorf("%d requests in the first 3.5 seconds, want 3 (after 0, 1 and 3)", n)
		}
		time.Sleep(10 * time.Minute)
		if n := fetches(); n > 60 {
			t.Errorf("%d requests in ten minutes", n)
		}
		// Once it answers, the next failure is followed up at once again.
		down.Store(false)
		time.Sleep(time.Minute)
		down.Store(true)
		before := fetches()
		s.wakeDeviceHandoff()
		time.Sleep(1500 * time.Millisecond)
		if n := fetches() - before; n != 2 {
			t.Errorf("%d requests after a new failure, want 2", n)
		}
		cancel()
		<-done
	})
}

type admitSource struct {
	checkSource
	decisions []string
}

func (a *admitSource) AdmitDevice(context.Context, int, string, []string, bool) (panel.DeviceHandoffDecision, error) {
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

// A panel at some distance that lets a newcomer in two seconds after its first
// request, or when the earlier IP is gone.
type distantPanel struct {
	checkSource
	roundTrip, free time.Duration
	first           time.Time
	asked           int
	legs            [][2]time.Duration // optional request and response delays
	mu              sync.Mutex
	order           int64
}

func (p *distantPanel) AdmitDevice(ctx context.Context, _ int, _ string, _ []string, ordered bool) (panel.DeviceHandoffDecision, error) {
	p.mu.Lock()
	outbound, inbound := p.roundTrip/2, p.roundTrip/2
	if p.asked < len(p.legs) {
		outbound, inbound = p.legs[p.asked][0], p.legs[p.asked][1]
	}
	p.asked++
	p.mu.Unlock()
	travel := func(delay time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
			return nil
		}
	}
	if err := travel(outbound); err != nil {
		return panel.DeviceHandoffDecision{}, err
	}
	p.mu.Lock()
	if p.first.IsZero() {
		p.first = time.Now()
	}
	decision := panel.DeviceHandoffDecision{Decision: "allow"}
	if remaining := p.free - time.Since(p.first); remaining > 0 {
		decision = panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: (2*time.Second - time.Since(p.first)).Milliseconds()}
	}
	if ordered {
		p.order++
		decision.Order = p.order
	}
	p.mu.Unlock()
	return decision, travel(inbound)
}

// The answer must arrive within the three seconds a connection waits, also if
// the panel is far away, and soon if a place gets free before the two seconds.
func TestDeviceAdmissionAsksWhenThePanelWillAnswer(t *testing.T) {
	for _, roundTrip := range []time.Duration{2 * time.Millisecond, 50 * time.Millisecond, 200 * time.Millisecond, 300 * time.Millisecond, 400 * time.Millisecond, 500 * time.Millisecond, 600 * time.Millisecond} {
		for _, free := range []time.Duration{2 * time.Second, time.Second, 300 * time.Millisecond} {
			synctest.Test(t, func(t *testing.T) {
				p := &distantPanel{roundTrip: roundTrip, free: free}
				s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoffWake: make(chan struct{}, 1)}
				s.setDeviceHandoff(p)
				s.devices.UpdateGlobalDevices(map[int][]string{42: {"192.0.2.1"}})
				start := time.Now()
				_, err := s.devices.AcquireContext(context.Background(), 42, "", "198.51.100.2", 1)
				took := time.Since(start)
				synctest.Wait()
				latest := free + 2*roundTrip + admissionPollInterval
				if free == 2*time.Second {
					latest = free + 3*roundTrip/2 + admissionPollInterval
				} else if free == time.Second {
					latest = free + 5*roundTrip/2 + admissionPollInterval
				}
				if err != nil || took > latest || took >= 3*time.Second {
					t.Errorf("round trip %v, free after %v: %v after %v (latest %v), %d requests", roundTrip, free, err, took, latest, p.asked)
				}
				if most := 3 + int(free/admissionPollInterval); p.asked > most {
					t.Errorf("round trip %v, free after %v: %d requests", roundTrip, free, p.asked)
				}
			})
		}
	}
}

func TestDeviceAdmissionAllowsTimeForAnUnevenRoundTrip(t *testing.T) {
	for _, test := range []struct {
		rtMillis int
		legs     [][2]int
	}{
		// Half an RTT by itself is too early for the 400 ms sequence.
		{400, [][2]int{{350, 50}, {200, 200}, {200, 200}, {300, 100}, {50, 350}}},
		// At 500 ms, polling at the normal interval is too early instead.
		{500, [][2]int{{300, 200}, {400, 100}, {300, 200}, {100, 400}, {50, 450}}},
		// Stretch the RTT for the last request after the measured 600 ms.
		{600, [][2]int{{250, 350}, {200, 400}, {300, 200}, {500, 250}}},
		{640, [][2]int{{70, 570}, {60, 360}, {300, 50}, {30, 380}, {50, 540}}},
		// A valid reply arrives while a new poll is still on its timer.
		{600, [][2]int{{250, 250}, {300, 200}, {500, 0}, {10, 340}, {150, 105}, {200, 400}}},
	} {
		t.Run(fmt.Sprint(test.rtMillis), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				panel := &distantPanel{roundTrip: time.Duration(test.rtMillis) * time.Millisecond, free: 2 * time.Second}
				for _, legs := range test.legs {
					panel.legs = append(panel.legs, [2]time.Duration{time.Duration(legs[0]) * time.Millisecond, time.Duration(legs[1]) * time.Millisecond})
				}
				s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoffWake: make(chan struct{}, 1)}
				s.setDeviceHandoff(panel)
				s.devices.UpdateGlobalDevices(map[int][]string{42: {"192.0.2.1"}})
				start := time.Now()
				_, err := s.devices.AcquireContext(t.Context(), 42, "", "198.51.100.2", 1)
				synctest.Wait()
				if err != nil || time.Since(start) >= 3*time.Second {
					t.Fatalf("after %v and %d requests: %v", time.Since(start), panel.asked, err)
				}
			})
		})
	}
}

func TestAdmissionRepliesFollowThePanelsObservationOrder(t *testing.T) {
	older := admissionReply{decision: panel.DeviceHandoffDecision{Decision: "allow", Order: 10}, backup: true}
	for _, decision := range []string{"deny", "wait"} {
		newer := admissionReply{decision: panel.DeviceHandoffDecision{Decision: decision, Order: 11}}
		if newerAdmissionReply(newer, older) || !newerAdmissionReply(older, newer) {
			t.Fatalf("older approval survived newer %s", decision)
		}
		unchecked := admissionReply{decision: panel.DeviceHandoffDecision{Decision: "allow"}, backup: true}
		if newerAdmissionReply(newer, unchecked) {
			t.Fatalf("unchecked approval survived newer %s", decision)
		}
	}
}

type scriptedAdmission struct {
	checkSource
	mu      sync.Mutex
	replies []admissionReply
	asked   []bool
	started []time.Time
}

func (p *scriptedAdmission) AdmitDevice(ctx context.Context, _ int, _ string, _ []string, ordered bool) (panel.DeviceHandoffDecision, error) {
	p.mu.Lock()
	index := len(p.asked)
	p.asked = append(p.asked, ordered)
	p.started = append(p.started, time.Now())
	p.mu.Unlock()
	if index >= len(p.replies) {
		return panel.DeviceHandoffDecision{}, errors.New("unexpected request")
	}
	reply := p.replies[index]
	select {
	case <-ctx.Done():
		return panel.DeviceHandoffDecision{}, ctx.Err()
	case <-time.After(reply.arrived.Sub(reply.started)):
		return reply.decision, reply.err
	}
}

func TestAdmissionBackupPreservesOnlyTheCurrentDecision(t *testing.T) {
	after := func(delay time.Duration, decision panel.DeviceHandoffDecision, err error) admissionReply {
		return admissionReply{decision: decision, err: err, arrived: time.Time{}.Add(delay)}
	}
	wait := panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: 120}
	busy := panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: 100, Busy: true}
	allow := panel.DeviceHandoffDecision{Decision: "allow", Order: 1}
	denied := panel.DeviceHandoffDecision{Decision: "deny", Order: 2}
	for _, test := range []struct {
		name    string
		primary admissionReply
		backup  admissionReply
		refresh []admissionReply
		allowed bool
	}{
		{"primary transport error", after(90*time.Millisecond, panel.DeviceHandoffDecision{}, errors.New("reset")), after(100*time.Millisecond, allow, nil), []admissionReply{after(time.Millisecond, panel.DeviceHandoffDecision{Decision: "allow", Order: 3}, nil)}, true},
		{"primary error before a wait", after(90*time.Millisecond, panel.DeviceHandoffDecision{}, errors.New("reset")), after(100*time.Millisecond, panel.DeviceHandoffDecision{Decision: "wait", Order: 2, RemainingMS: 20}, nil), []admissionReply{after(time.Millisecond, panel.DeviceHandoffDecision{Decision: "allow", Order: 3}, nil)}, true},
		{"both transport errors", after(90*time.Millisecond, panel.DeviceHandoffDecision{}, errors.New("reset")), after(100*time.Millisecond, panel.DeviceHandoffDecision{}, errors.New("reset")), nil, false},
		{"backup transport error", after(90*time.Millisecond, allow, nil), after(100*time.Millisecond, panel.DeviceHandoffDecision{}, errors.New("reset")), []admissionReply{after(time.Millisecond, denied, nil)}, false},
		{"later refusal", after(90*time.Millisecond, allow, nil), after(100*time.Millisecond, denied, nil), nil, false},
		{"earlier refusal", after(90*time.Millisecond, denied, nil), after(100*time.Millisecond, panel.DeviceHandoffDecision{Decision: "allow", Order: 3}, nil), nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := &scriptedAdmission{replies: []admissionReply{after(20*time.Millisecond, busy, nil), after(80*time.Millisecond, wait, nil), test.primary, test.backup}}
				p.replies = append(p.replies, test.refresh...)
				s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoffWake: make(chan struct{}, 1)}
				s.setDeviceHandoff(p)
				s.devices.UpdateGlobalDevices(map[int][]string{42: {"192.0.2.1"}})
				_, err := s.devices.AcquireContext(t.Context(), 42, "", "198.51.100.2", 1)
				synctest.Wait()
				want := []bool{false, false, true, true}
				for range test.refresh {
					want = append(want, true)
				}
				if (err == nil) != test.allowed || !slices.Equal(p.asked, want) {
					t.Fatalf("error=%v, ordered queries=%v", err, p.asked)
				}
			})
		})
	}
}

func TestAdmissionEvaluatedBackupWaitIsNotDelayedByBusyPrimary(t *testing.T) {
	after := func(delay time.Duration, decision panel.DeviceHandoffDecision, err error) admissionReply {
		return admissionReply{decision: decision, err: err, arrived: time.Time{}.Add(delay)}
	}
	synctest.Test(t, func(t *testing.T) {
		p := &scriptedAdmission{replies: []admissionReply{
			after(80*time.Millisecond, panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: 120}, nil),
			// Primary returns an unevaluated busy reply after the backup already returned an evaluated 10ms wait.
			after(90*time.Millisecond, panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: 100, Busy: true}, nil),
			after(10*time.Millisecond, panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: 10, Order: 2}, nil),
			after(10*time.Millisecond, panel.DeviceHandoffDecision{Decision: "allow", Order: 3}, nil),
		}}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoffWake: make(chan struct{}, 1)}
		s.setDeviceHandoff(p)
		s.devices.UpdateGlobalDevices(map[int][]string{42: {"192.0.2.1"}})
		// Tight deadline: 80ms (poll1) + 80ms (wait) + 90ms (poll2) + 10ms (evaluated wait) + 10ms (poll3) = 270ms,
		// whereas sleeping 100ms for the busy primary would exceed 310ms and time out.
		ctx, cancel := context.WithTimeout(t.Context(), 310*time.Millisecond)
		defer cancel()
		if _, err := s.devices.AcquireContext(ctx, 42, "", "198.51.100.2", 1); err != nil {
			t.Fatalf("evaluated backup wait was delayed by busy primary: %v", err)
		}
		synctest.Wait()
	})
}

func TestStaleBackupDoesNotCancelBusyBackoff(t *testing.T) {
	wait := func(rtt, remaining, order int64, busy bool) admissionReply {
		return admissionReply{
			decision: panel.DeviceHandoffDecision{Decision: "wait", RemainingMS: remaining, Order: order, Busy: busy},
			arrived:  time.Time{}.Add(time.Duration(rtt) * time.Millisecond),
		}
	}
	synctest.Test(t, func(t *testing.T) {
		p := &scriptedAdmission{replies: []admissionReply{
			wait(80, 120, 0, false), wait(70, 10, 3, false), wait(35, 20, 2, false), wait(10, 100, 0, true),
			{decision: panel.DeviceHandoffDecision{Decision: "allow", Order: 4}},
		}}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoffWake: make(chan struct{}, 1)}
		s.setDeviceHandoff(p)
		s.devices.UpdateGlobalDevices(map[int][]string{42: {"192.0.2.1"}})
		if _, err := s.devices.AcquireContext(t.Context(), 42, "", "198.51.100.2", 1); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(p.started) != 5 {
			t.Fatalf("polls = %d", len(p.started))
		}
		if backoff := p.started[4].Sub(p.started[3]) - 10*time.Millisecond; backoff != 100*time.Millisecond {
			t.Fatalf("polled %v after busy reply", backoff)
		}
	})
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

// Dead connections are closed at least at every regular poll, also when the
// panel cannot be reached, and one read of the connections serves an answer.
func TestDeviceProbeReadsConnectionsOnce(t *testing.T) {
	defer func(read func(...uint16) (limiter.TCPPeers, error)) { readTCPPeers = read }(readTCPPeers)
	source := limiter.TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:1000")}
	for name, test := range map[string]struct {
		probe  deviceProbe
		fail   bool
		checks int
		reads  int
	}{
		"regular poll": {deviceProbeAll, false, 0, 1}, "regular poll with answers": {deviceProbeAll, false, 1, 1}, "regular poll that fails": {deviceProbeAll, true, 1, 1},
		"timer": {deviceProbeDue, false, 0, 0}, "timer with answers": {deviceProbeDue, false, 1, 1}, "timer that fails": {deviceProbeDue, true, 1, 0},
		"wake": {deviceProbeWoken, false, 0, 0},
	} {
		reads := 0
		readTCPPeers = func(...uint16) (limiter.TCPPeers, error) {
			reads++
			return limiter.TCPPeers{source: {Silent: time.Hour, Unanswered: 5}}, nil
		}
		number := 1
		checks := &checkSource{failFetch: test.fail, checks: make([]panel.DeviceHandoffCheck, test.checks)}
		for i := range checks.checks {
			checks.checks[i] = panel.DeviceHandoffCheck{ID: "check", UserID: 1, Check: &number}
		}
		s := &Service{devices: limiter.NewDeviceManager(0), deviceHandoff: checks}
		lease, err := s.devices.AcquireContext(context.Background(), 1, "", "192.0.2.1", 1)
		if err != nil {
			t.Fatal(err)
		}
		lease.SetSource(source)
		s.probeDeviceHandoffs(context.Background(), test.probe, make(map[deviceAnswer]time.Time))
		s.deviceAnswers.Wait()
		if ips, _, _, _ := s.devices.ObserveUser(1, nil); reads != test.reads || (len(ips) == 0) != (test.reads > 0) {
			t.Errorf("%s: %d reads, open IPs %v", name, reads, ips)
		}
		// The answer says what is left after that.
		if len(checks.posts) > 0 && len(checks.posts[0][0].IPs) != 0 {
			t.Errorf("%s: answered %+v", name, checks.posts[0][0])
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
func TestMachineNodePendingHandshakeDoesNotPunishCrossNodeSnapshot(t *testing.T) {
	const uuid = "11111111-1111-4111-8111-111111111111"
	var handshakes, reports atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var response interface{} = map[string]interface{}{}
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			if handshakes.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			response = map[string]any{"device_handoff_v1": true, "device_sequence_base": 5000}
		case "/api/v1/server/UniProxy/config":
			response = map[string]any{"protocol": "vless", "server_port": 443, "network": "tcp"}
		case "/api/v1/server/UniProxy/user":
			response = map[string]any{"users": []map[string]any{{"id": 1, "uuid": uuid, "device_limit": 1}}}
		case "/api/v2/server/devices":
			response = panel.DevicesResponse{Users: map[int][]string{1: {"192.0.2.1"}}}
		case "/api/v2/server/device-bans":
			response = map[string]any{"device_bans": map[string]int64{}}
		case "/api/v2/server/report":
			reports.Add(1)
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "xray"}, Cert: config.CertConfig{CertMode: "none"}}
	cp := controlplane.NewMachinePanelControlPlane(panel.NewClient(config.PanelConfig{URL: server.URL, NodeID: 1, Token: "t"}), cfg.Kernel, nil, nil)
	s := NewWithControlPlane(cfg, cp)
	s.kernel = &fakeKernel{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.initialSetup(ctx); err != nil || s.retryHandshake == nil {
		t.Fatalf("expected running node awaiting handshake retry: %v", err)
	}
	lease, err := s.devices.AcquireContext(ctx, 1, uuid, "198.51.100.2", 1)
	if err != nil {
		t.Fatalf("cross-node snapshot must not turn a pending handshake into a ban: %v", err)
	}
	s.reportDevices(ctx)
	if s.devicePushActive.Load() || reports.Load() != 0 {
		t.Fatal("node published legacy-looking online IPs before its handshake")
	}
	// The local limit applies as ever: another IP takes the only place.
	next, err := s.devices.AcquireContext(ctx, 1, uuid, "198.51.100.3", 1)
	if err != nil {
		t.Fatal(err)
	}
	if alive, count := s.devices.Snapshot(); count != 1 || len(alive[1]) != 1 || !alive[1]["198.51.100.3"] {
		t.Fatalf("local limit before the handshake: online %v, %d connections", alive, count)
	}
	lease.Release()
	next.Release()
}

func TestMachineNodeRetriesAFailedHandshake(t *testing.T) {
	defer func(delay time.Duration) { handshakeRetryDelay = delay }(handshakeRetryDelay)
	handshakeRetryDelay = 20 * time.Millisecond
	for _, test := range []struct {
		fail int32
		base int64
	}{{0, 5000}, {2, 1 << 61}, {2, 5000}} {
		var handshakes, checks atomic.Int32
		var live, premature, lowest atomic.Int64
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
				response = map[string]interface{}{"checks": []panel.DeviceHandoffCheck{{ID: "check", UserID: 1, Asked: true}}}
				if r.Method == http.MethodPost {
					var request struct{ Answers []panel.DeviceHandoffAnswer }
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Error(err)
					}
					for _, answer := range request.Answers {
						lowest.Store(min(lowest.Load(), answer.Sequence))
					}
				}
			case "/api/v2/server/report":
				var request struct {
					Sequence int64 `json:"device_sequence"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				if request.Sequence > 0 {
					live.Add(1)
					if handshakes.Load() <= test.fail {
						premature.Add(1)
					}
				}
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
		go func() { done <- s.Run(ctx) }()
		for deadline := time.Now().Add(5 * time.Second); (checks.Load() < 2 || live.Load() == 0) && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		server.Close()
		if !s.devices.HandoffEnabled() || checks.Load() < 2 || handshakes.Load() != test.fail+1 || live.Load() == 0 || premature.Load() != 0 {
			t.Fatalf("%+v: handoff=%v, handshakes=%d, checks=%d, device reports=%d, premature=%d", test, s.devices.HandoffEnabled(), handshakes.Load(), checks.Load(), live.Load(), premature.Load())
		}
		if lowest.Load() <= test.base {
			t.Fatalf("%+v: sequence %d is not above %d", test, lowest.Load(), test.base)
		}
	}
}

func TestLateDeviceHandshakeKeepsHigherSequence(t *testing.T) {
	s := &Service{}
	s.deviceSequence.Store(6000)
	s.devices = limiter.NewDeviceManager(0)
	s.applyHandshake(controlplane.Bootstrap{DeviceSequenceBase: 5000})
	if got := s.nextDeviceSequence(); got != 6001 {
		t.Fatalf("late handshake rewound device sequence to %d", got)
	}
}
