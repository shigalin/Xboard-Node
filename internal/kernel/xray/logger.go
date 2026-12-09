package xray

import (
	"slices"
	"sync"

	applog "github.com/xtls/xray-core/app/log"
	xlog "github.com/xtls/xray-core/common/log"
	xrayCore "github.com/xtls/xray-core/core"
)

// The core registers its logger process-wide when constructed. Keep the
// active loggers in that order so closing the newest can restore its predecessor.
var (
	xrayLoggerMu sync.Mutex
	xrayLoggers  []*applog.Instance
)

// finishXrayLoggerConstruction is called with xrayCreationMu held, so
// completed constructions stay in order. Closing an existing instance
// only takes xrayLoggerMu and can proceed during core.New.
func finishXrayLoggerConstruction(instance *xrayCore.Instance) {
	xrayLoggerMu.Lock()
	defer xrayLoggerMu.Unlock()
	if instance != nil {
		if logger, ok := instance.GetFeature((*applog.Instance)(nil)).(*applog.Instance); ok {
			xrayLoggers = append(xrayLoggers, logger)
		}
	}
	// core.New may have registered the logger before a concurrent close
	// restored a survivor. Reassert the latest completed logger.
	restoreXrayLoggerLocked()
}

func restoreXrayLoggerLocked() {
	if len(xrayLoggers) > 0 {
		xlog.RegisterHandler(xrayLoggers[len(xrayLoggers)-1])
	}
}

func closeXrayInstance(instance *xrayCore.Instance) {
	if logger, ok := instance.GetFeature((*applog.Instance)(nil)).(*applog.Instance); ok {
		xrayLoggerMu.Lock()
		if index := slices.Index(xrayLoggers, logger); index >= 0 {
			xrayLoggers = slices.Delete(xrayLoggers, index, index+1)
			restoreXrayLoggerLocked()
		}
		xrayLoggerMu.Unlock()
	}
	_ = instance.Close()
}
