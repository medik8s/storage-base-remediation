//go:build linux

package watchdog

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-logr/logr"
)

type softdogQualifyDeps struct {
	qualify    func(string, logr.Logger) (*Qualification, error)
	loadModule func(bool, logr.Logger) error
	sleep      func(time.Duration)
}

// QualifyWithSoftdogFallback qualifies the configured device first. It loads
// softdog only when no watchdog character device exists in the same directory.
// The returned qualification owns its descriptor, as with QualifyWithLogger.
func QualifyWithSoftdogFallback(path string, log logr.Logger) (*Qualification, error) {
	return qualifyWithSoftdogFallback(softdogQualifyDeps{
		qualify: QualifyWithLogger, loadModule: loadSoftdogModule, sleep: time.Sleep,
	}, path, log)
}

func qualifyWithSoftdogFallback(deps softdogQualifyDeps, path string, log logr.Logger) (*Qualification, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: watchdog device path cannot be empty", ErrWatchdogDeviceInvalid)
	}
	qualification, err := deps.qualify(path, log)
	if err == nil {
		return qualification, nil
	}

	// A configured character device can have a nonstandard name. Never replace
	// it after failed qualification, even if the directory scan cannot find it.
	if info, statErr := os.Stat(path); statErr == nil && info.Mode()&os.ModeCharDevice != 0 {
		return nil, err
	}
	devDir := filepath.Dir(path)
	if devices := findWatchdogDevices(devDir); len(devices) > 0 {
		log.Info("Existing watchdog devices prevent softdog fallback", "devices", devices)
		return nil, err
	}

	log.Info("No watchdog devices found, loading softdog module", "deviceDirectory", devDir)
	if err := deps.loadModule(false, log); err != nil {
		return nil, fmt.Errorf("%w: load softdog: %w", ErrWatchdogDeviceInvalid, err)
	}
	deps.sleep(100 * time.Millisecond)
	softdogPath := filepath.Join(devDir, "watchdog")
	qualification, err = deps.qualify(softdogPath, log)
	if err != nil {
		return nil, fmt.Errorf("qualify softdog at %s: %w", softdogPath, err)
	}
	return qualification, nil
}
