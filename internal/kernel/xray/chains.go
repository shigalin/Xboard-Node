package xray

import (
	"fmt"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/proxyman"
	xrayCore "github.com/xtls/xray-core/core"

	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

var warnedBrokenChains sync.Map

// checkDialerProxies refuses a config in which a panel outbound's
// dialerProxy chain loops or reaches an outbound that does not exist. Xray
// starts such a config, and every connection through the chain then fails
// or, for a loop, hangs; sing-box refuses it at start. It reads the parsed
// config, so the chain is the one Xray dials, whatever outbounds it passes
// through (panel, static or custom config).
//
// A broken chain among static and custom config outbounds alone only logs a
// warning: such configs started before, and every other outbound still
// works.
func checkDialerProxies(config *xrayCore.Config, panelOutbounds []model.OutboundConfig) error {
	exists := make(map[string]bool, len(config.Outbound))
	next := make(map[string]string)
	for _, ob := range config.Outbound {
		exists[ob.Tag] = true
		if ob.SenderSettings == nil {
			continue
		}
		instance, err := ob.SenderSettings.GetInstance()
		if err != nil {
			continue
		}
		sender, ok := instance.(*proxyman.SenderConfig)
		if !ok || sender.StreamSettings == nil || sender.StreamSettings.SocketSettings == nil {
			continue
		}
		if proxy := sender.StreamSettings.SocketSettings.DialerProxy; proxy != "" {
			next[ob.Tag] = proxy
		}
	}
	walk := func(start string) error {
		path := []string{start}
		seen := map[string]bool{start: true}
		for tag := start; ; {
			to, ok := next[tag]
			if !ok {
				return nil
			}
			path = append(path, to)
			if !exists[to] {
				return fmt.Errorf("outbound chain %s reaches an outbound that does not exist", strings.Join(path, " -> "))
			}
			if seen[to] {
				return fmt.Errorf("outbound chain %s loops", strings.Join(path, " -> "))
			}
			seen[to] = true
			tag = to
		}
	}
	panel := make(map[string]bool, len(panelOutbounds))
	for _, oc := range panelOutbounds {
		panel[oc.Tag] = true
		if err := walk(oc.Tag); err != nil {
			return err
		}
	}
	for _, ob := range config.Outbound {
		if panel[ob.Tag] {
			continue
		}
		if err := walk(ob.Tag); err != nil {
			if _, warned := warnedBrokenChains.LoadOrStore(err.Error(), struct{}{}); !warned {
				nlog.Core().Warn("xray: connections through this outbound chain fail; fix its dialerProxy", "error", err)
			}
		}
	}
	return nil
}
