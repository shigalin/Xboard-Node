package xray

import (
	"slices"

	applog "github.com/xtls/xray-core/app/log"
	xlog "github.com/xtls/xray-core/common/log"
	xrayCore "github.com/xtls/xray-core/core"
)

// The core registers its logger process-wide when constructed. Keep the
// active loggers in that order so closing the newest can restore its predecessor.
// Requires xrayCreationMu.
var xrayLoggers []*applog.Instance

func restoreXrayLoggerLocked() {
	if len(xrayLoggers) > 0 {
		xlog.RegisterHandler(xrayLoggers[len(xrayLoggers)-1])
	}
}

func closeXrayInstance(instance *xrayCore.Instance) {
	if logger, ok := instance.GetFeature((*applog.Instance)(nil)).(*applog.Instance); ok {
		xrayCreationMu.Lock()
		if index := slices.Index(xrayLoggers, logger); index >= 0 {
			current := index == len(xrayLoggers)-1
			xrayLoggers = slices.Delete(xrayLoggers, index, index+1)
			if current {
				restoreXrayLoggerLocked()
			}
		}
		xrayCreationMu.Unlock()
	}
	_ = instance.Close()
}
