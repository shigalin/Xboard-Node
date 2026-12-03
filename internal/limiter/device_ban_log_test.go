package limiter

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

func TestDeviceBanLogIncludesHeldIPs(t *testing.T) {
	for _, scenario := range []struct {
		name string
		ips  string
	}{
		{"local", "192.0.2.1,192.0.2.3,2001:db8::1"},
		{"handoff", "192.0.2.1,192.0.2.3,2001:db8::1"},
		{"snapshot", "192.0.2.1,192.0.2.3,198.51.100.2,2001:db8::1"},
	} {
		for _, method := range []string{"acquire", "rebind"} {
			t.Run(scenario.name+"/"+method, func(t *testing.T) {
				var logs bytes.Buffer
				nlog.Init(&logs, slog.LevelInfo, false)
				t.Cleanup(func() { nlog.Init(os.Stdout, slog.LevelInfo, true) })

				m, _ := testDeviceManager()
				if scenario.name != "snapshot" {
					spendReplacements(t, m, 1)
				}
				held := mustAcquire(t, m, 1, "192.0.2.1", 1)
				carrier := mustAcquire(t, m, 1, "2001:db8::1", 1)
				switch scenario.name {
				case "snapshot":
					m.UpdateDeviceSnapshot(
						map[int][]string{1: {"192.0.2.1", "198.51.100.2", "::ffff:198.51.100.2"}},
						map[int][]string{1: {"192.0.2.1"}},
					)
				case "handoff":
					m.UpdateGlobalDevices(map[int][]string{1: {"198.51.100.2"}})
					m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { return "", nil })
				}

				const incoming = "192.0.2.3"
				var err error
				if method == "rebind" {
					err = carrier.Rebind("", incoming, 1)
				} else {
					_, err = m.Acquire(1, "", incoming, 1)
				}
				if !errors.Is(err, ErrDeviceLimit) || !held.closed || !carrier.closed {
					t.Fatalf("ban error = %v, held lease closed = %v, carrier closed = %v", err, held.closed, carrier.closed)
				}
				if _, err := m.Acquire(1, "", incoming, 1); !errors.Is(err, ErrDeviceLimit) {
					t.Fatalf("cooldown error = %v", err)
				}

				const message = "device limit exceeded, kicking user and rejecting connection"
				var bans []string
				for line := range strings.SplitSeq(logs.String(), "\n") {
					if _, fields, ok := strings.Cut(line, message); ok {
						bans = append(bans, fields)
					}
				}
				want := " userID=1 ip=" + incoming + " limit=1 ips=" + scenario.ips
				if len(bans) != 1 || bans[0] != want {
					t.Fatalf("ban log fields = %q, want one entry %q", bans, want)
				}
			})
		}
	}
}
