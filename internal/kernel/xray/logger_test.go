package xray

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	applog "github.com/xtls/xray-core/app/log"
	xlog "github.com/xtls/xray-core/common/log"
)

type lifecycleLogSink struct{ records atomic.Int64 }

func (s *lifecycleLogSink) Handle(message xlog.Message) {
	if message.String() == "from test-peer accepted test-destination" {
		s.records.Add(1)
	}
}

func TestXrayRestoresRunningLoggerAfterStop(t *testing.T) {
	var sinks []*lifecycleLogSink
	if err := applog.RegisterHandlerCreator(applog.LogType_Console, func(applog.LogType, applog.HandlerCreatorOptions) (xlog.Handler, error) {
		sink := new(lifecycleLogSink)
		sinks = append(sinks, sink)
		return sink, nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = applog.RegisterHandlerCreator(applog.LogType_Console, func(applog.LogType, applog.HandlerCreatorOptions) (xlog.Handler, error) {
			return xlog.NewLogger(xlog.CreateStdoutLogWriter()), nil
		})
	})

	start := func() (*Xray, *lifecycleLogSink) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		node := New(config.KernelConfig{Type: "xray", LogLevel: "warn"})
		t.Cleanup(node.Stop)
		spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port}
		accessIndex := len(sinks)
		if err := node.Start(spec, testUsers, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		if len(sinks) <= accessIndex {
			t.Fatal("Xray did not create an access logger")
		}
		return node, sinks[accessIndex]
	}
	record := func() {
		xlog.Record(&xlog.AccessMessage{From: "test-peer", To: "test-destination", Status: xlog.AccessAccepted})
	}

	first, firstSink := start()
	record()
	second, secondSink := start()
	record()
	if firstSink.records.Load() != 1 || secondSink.records.Load() != 1 {
		t.Fatal("the newest instance did not take over logging")
	}
	// Another node can hold the creation lock throughout a slow core.New.
	xrayCreationMu.Lock()
	stopped := make(chan struct{})
	go func() {
		second.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Error("stopping an existing instance waited for another core's creation lock")
	}
	xrayCreationMu.Unlock()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("second instance did not stop after releasing the creation lock")
	}
	if !first.IsRunning() {
		t.Fatal("stopping the second instance stopped the first")
	}
	record()
	if got := firstSink.records.Load(); got != 2 {
		t.Errorf("the remaining instance emitted %d total records, want 2", got)
	}

	_, latestSink := start()
	first.Stop()
	record()
	if got := latestSink.records.Load(); got != 1 {
		t.Errorf("stopping an older instance changed the active logger, got %d records", got)
	}

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	failed := New(config.KernelConfig{Type: "xray", LogLevel: "warn",
		CustomConfigData: M{"metrics": M{"listen": busy.Addr().String()}}})
	t.Cleanup(failed.Stop)
	if err := failed.Start(second.nodeConfig, testUsers, kernel.TLSCert{}); err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("start with occupied metrics port = %v, want a bind error", err)
	}
	record()
	if got := latestSink.records.Load(); got != 2 {
		t.Errorf("failed startup left the remaining instance with %d total records, want 2", got)
	}
}
