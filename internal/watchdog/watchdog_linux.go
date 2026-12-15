//go:build linux

package watchdog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// petWatchdogIoctl performs the unix.WDIOC_KEEPALIVE ioctl syscall (Linux-specific)
func (w *Watchdog) petWatchdogIoctl() error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(w.fd), unix.WDIOC_KEEPALIVE, 0) //nolint:unconvert
	if errno == 0 {
		w.logger.V(3).Info("Watchdog pet successful using unix.WDIOC_KEEPALIVE ioctl")
		return nil
	}

	if errno == unix.ENOTTY {
		return ErrIoctlNotSupported // Signal to use write fallback
	}

	return fmt.Errorf("ioctl unix.WDIOC_KEEPALIVE failed: %w", errno)
}

// readTimeoutFromSysfsFile reads and parses timeout from a sysfs file.
// Path is built by the caller to keep this function testable with arbitrary paths.
func (w *Watchdog) readTimeoutFromSysfsFile(path, deviceName string) (time.Duration, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			w.logger.V(1).Info("Failed to read sysfs timeout file", "path", path, "error", err)
		}
		return 0, err
	}

	timeoutStr := strings.TrimSpace(string(data))
	timeoutSeconds, err := strconv.Atoi(timeoutStr)
	if err != nil {
		return 0, fmt.Errorf("failed to parse timeout value '%s' from %s: %w", timeoutStr, path, err)
	}

	if timeoutSeconds <= 0 {
		return 0, fmt.Errorf("invalid timeout value %d from %s", timeoutSeconds, path)
	}

	timeoutDuration := time.Duration(timeoutSeconds) * time.Second
	w.logger.V(2).Info("Read watchdog timeout from sysfs", "device", deviceName, "timeout", timeoutDuration)
	return timeoutDuration, nil
}

// getTimeoutSysfs reads the sysfs timeout for the opened watchdog device.
func (w *Watchdog) getTimeoutSysfs() (time.Duration, error) {
	return w.readTimeoutSysfs(unix.Fstat, SysfsWatchdogClass)
}

func (w *Watchdog) readTimeoutSysfs(statDevice func(int, *unix.Stat_t) error, root string) (time.Duration, error) {
	var stat unix.Stat_t
	if err := statDevice(w.fd, &stat); err != nil {
		return 0, fmt.Errorf("failed to stat opened watchdog device: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFCHR {
		return 0, fmt.Errorf("opened watchdog is not a character device")
	}

	major, minor := unix.Major(uint64(stat.Rdev)), unix.Minor(uint64(stat.Rdev))
	want := fmt.Sprintf("%d:%d", major, minor)
	paths, err := filepath.Glob(filepath.Join(root, "watchdog*", "dev"))
	if err != nil {
		return 0, fmt.Errorf("failed to scan watchdog devices in %s: %w", root, err)
	}

	// The legacy misc device (10:130) aliases watchdog0, never another watchdog.
	legacy := major == 10 && minor == 130
	for _, path := range paths {
		devicePath := filepath.Dir(path)
		deviceName := filepath.Base(devicePath)
		if legacy && deviceName != SysfsWatchdog0 {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if legacy || strings.TrimSpace(string(data)) == want {
			return w.readTimeoutFromSysfsFile(filepath.Join(devicePath, SysfsTimeoutFile), deviceName)
		}
	}

	return 0, fmt.Errorf("no sysfs watchdog entry in %s matches opened device %s", root, want)
}

// getTimeoutIoctl reads the actual hardware timeout from the watchdog device using ioctl
func (w *Watchdog) getTimeoutIoctl() (time.Duration, error) {
	// A 4-byte kernel write into an 8-byte Go int misplaces the value on big-endian s390x.
	return w.readTimeoutIoctl(unix.IoctlGetUint32)
}

func (w *Watchdog) readTimeoutIoctl(ioctlGetUint32 func(int, uint) (uint32, error)) (time.Duration, error) {
	value, err := ioctlGetUint32(w.fd, unix.WDIOC_GETTIMEOUT)
	if err != nil {
		if errors.Is(err, unix.ENOTTY) {
			return 0, ErrIoctlNotSupported
		}
		return 0, fmt.Errorf("ioctl unix.WDIOC_GETTIMEOUT failed: %w", err)
	}
	timeoutSeconds := int32(value)
	if timeoutSeconds <= 0 {
		return 0, fmt.Errorf("%w: %d", errInvalidTimeout, timeoutSeconds)
	}

	timeoutDuration := time.Duration(timeoutSeconds) * time.Second
	w.logger.V(2).Info("Read watchdog timeout from hardware via ioctl", "timeout", timeoutDuration)
	return timeoutDuration, nil
}
