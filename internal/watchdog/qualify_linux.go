//go:build linux

package watchdog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sys/unix"
)

var (
	// ErrWatchdogDeviceInvalid means the path is not a qualified watchdog.
	ErrWatchdogDeviceInvalid = errors.New("watchdog device is invalid")
	// ErrWatchdogNotDisarmable means the device could not be stopped and
	// verified; it may still be armed.
	ErrWatchdogNotDisarmable = errors.New("watchdog cannot be disarmed")
)

const sysfsWatchdogRoot = "/sys/class/watchdog"

// The legacy /dev/watchdog misc device (10:130) aliases the first watchdog
// class device. Accept it only when watchdog0 exists; the numbered device
// still carries the authoritative identity.
const (
	legacyWatchdogMajor = 10
	legacyWatchdogMinor = 130
)

// Qualification is the evidence collected from a watchdog before the agent
// is allowed to arm it.
//
// The recorded behaviour reflects what the kernel actually exposes: nowayout
// comes from sysfs, magic-close from the WDIOF_MAGICCLOSE bit reported by
// WDIOC_GETSUPPORT. There is no mainline sysfs attribute for disable-card or
// process-exit behaviour; whether the card can be stopped is proven by the
// verified disarm itself, not recorded in advance.
type Qualification struct {
	Path       string
	Major      uint32
	Minor      uint32
	SysfsPath  string
	Identity   string
	Timeout    time.Duration
	Options    uint32
	Nowayout   bool
	MagicClose bool

	// fd is the open descriptor used for qualification and handed to the
	// feeder. Opening a watchdog starts its timer, so qualification must not
	// close it and leave the timer unmanaged.
	fd int
}

type qualifyDeps struct {
	statDevice func(path string) (major, minor uint32, char bool, err error)
	readFile   func(path string) ([]byte, error)
	glob       func(pattern string) ([]string, error)
	open       func(path string) (int, error)
	close      func(fd int) error
	info       func(fd int) (*unix.WatchdogInfo, error)
	timeout    func(fd int) (int, error)
	setOptions func(fd int, option int) error
	keepalive  func(fd int) error
	write      func(fd int, data []byte) (int, error)
}

func productionQualifyDeps() qualifyDeps {
	return qualifyDeps{
		statDevice: func(path string) (uint32, uint32, bool, error) {
			var st unix.Stat_t
			if err := unix.Stat(path, &st); err != nil {
				return 0, 0, false, err
			}
			char := st.Mode&unix.S_IFMT == unix.S_IFCHR
			return unix.Major(st.Rdev), unix.Minor(st.Rdev), char, nil
		},
		readFile: os.ReadFile,
		glob:     filepath.Glob,
		open:     func(path string) (int, error) { return unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0) },
		close:    unix.Close,
		info:     unix.IoctlGetWatchdogInfo,
		timeout:  func(fd int) (int, error) { return unix.IoctlGetInt(fd, unix.WDIOC_GETTIMEOUT) },
		setOptions: func(fd, option int) error {
			return unix.IoctlSetPointerInt(fd, unix.WDIOC_SETOPTIONS, option)
		},
		keepalive: func(fd int) error {
			return unix.IoctlSetInt(fd, unix.WDIOC_KEEPALIVE, 0)
		},
		write: func(fd int, data []byte) (int, error) {
			return unix.Write(fd, data)
		},
	}
}

// Qualify validates a watchdog before arming it. The returned Qualification
// owns the open descriptor; the caller must pass it to NewFromQualification
// or Discard. It never substitutes a different device and never accepts an
// unrelated sysfs timeout.
func Qualify(path string) (*Qualification, error) {
	return QualifyWithLogger(path, logr.Discard())
}

// QualifyWithLogger is Qualify with a reporter for emergency-feed failures.
func QualifyWithLogger(path string, log logr.Logger) (*Qualification, error) {
	return qualifyWith(productionQualifyDeps(), path, sysfsWatchdogRoot, log)
}

func qualifyWith(deps qualifyDeps, path, sysfsRoot string, log logr.Logger) (*Qualification, error) {
	major, minor, char, err := deps.statDevice(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat %s: %v", ErrWatchdogDeviceInvalid, path, err)
	}
	if !char {
		return nil, fmt.Errorf("%w: %s is not a character device", ErrWatchdogDeviceInvalid, path)
	}
	sysfsPath, err := matchSysfsWatchdog(deps, sysfsRoot, major, minor)
	if err != nil {
		return nil, err
	}
	fd, err := deps.open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrWatchdogDeviceInvalid, path, err)
	}
	// Opening a watchdog can start its timer, and the qualification ioctls
	// can be slow on managed buses (for example IPMI). Feed the device
	// immediately so a short-timeout card cannot expire before the feeder
	// starts. A failed ping is not fatal: the regular qualification checks
	// still gate the device, and the feeder reports persistent failures.
	if err := emergencyPing(deps, fd); err != nil {
		log.Info("Immediate watchdog ping after open failed; continuing qualification", "path", path, "error", err)
	}
	// Any failure after open must stop the timer explicitly. Closing the
	// descriptor is not a disarm when magic-close is supported or nowayout is
	// set.
	fail := func(err error, timeout time.Duration) (*Qualification, error) {
		if stopErr := verifiedStopAndClose(deps, fd, sysfsPath); stopErr != nil {
			// The device cannot be disarmed. Keep feeding the open descriptor
			// for the life of the process rather than leave an armed watchdog
			// without a feeder.
			report := func(feedErr error) {
				log.Error(feedErr, "Watchdog emergency feed failed")
			}
			go emergencyFeed(deps, fd, timeout, report, nil)
			return nil, fmt.Errorf("%w: %v; cannot disarm (%v), emergency feed started", ErrWatchdogDeviceInvalid, err, stopErr)
		}
		return nil, err
	}
	info, err := deps.info(fd)
	if err != nil {
		return fail(fmt.Errorf("%w: WDIOC_GETSUPPORT on %s: %v", ErrWatchdogDeviceInvalid, path, err), 0)
	}
	seconds, err := deps.timeout(fd)
	if err != nil || seconds <= 0 {
		return fail(fmt.Errorf("%w: %s has no positive watchdog timeout", ErrWatchdogDeviceInvalid, path), 0)
	}
	timeout := time.Duration(seconds) * time.Second
	if info.Options&unix.WDIOF_KEEPALIVEPING == 0 {
		// The WDIOF_KEEPALIVEPING bit only reports whether ping status is
		// available through WDIOC_GETSTATUS. Write-based keepalive is part of
		// the watchdog-core contract for every device that reaches this
		// point, so a missing bit is not a reason to refuse coverage.
		log.Info("Watchdog does not report WDIOF_KEEPALIVEPING; relying on the write-based keepalive contract",
			"path", path, "options", fmt.Sprintf("%#x", info.Options))
	}
	q := &Qualification{
		Path: path, Major: major, Minor: minor, SysfsPath: sysfsPath,
		Identity: strings.TrimSpace(unix.ByteSliceToString(info.Identity[:])),
		Timeout:  timeout,
		Options:  info.Options,
		fd:       fd,
	}
	// nowayout is a real sysfs attribute; magic-close is the WDIOF bit from
	// WDIOC_GETSUPPORT. Mainline kernels expose no magic_close,
	// disable_card or process_exit sysfs attribute, so those are not read.
	q.Nowayout = readBoolFile(deps, filepath.Join(sysfsPath, "nowayout"))
	q.MagicClose = info.Options&unix.WDIOF_MAGICCLOSE != 0
	return q, nil
}

// disableAndVerify stops the timer and confirms the matched device is no
// longer active. A successful ioctl alone is not treated as disarm evidence.
func disableAndVerify(deps qualifyDeps, fd int, sysfsPath string) error {
	if err := deps.setOptions(fd, unix.WDIOS_DISABLECARD); err != nil {
		return err
	}
	state, err := deps.readFile(filepath.Join(sysfsPath, "state"))
	if err != nil {
		return fmt.Errorf("verify watchdog disarm: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(string(state)), "active") {
		return fmt.Errorf("watchdog still active after disarm")
	}
	return nil
}

// verifiedStopAndClose disables the card, verifies the state through sysfs,
// writes the magic-close character and closes the descriptor. On error the
// descriptor remains open, so the caller can keep feeding the device.
//
// Unlike DisarmVerified this deliberately has NO magic-close fallback: the
// fail() and Discard callers keep running and must be able to hand the
// descriptor to the emergency feeder when the card cannot be stopped. A
// 'V'+close attempt commits the descriptor and would leave an unstoppable
// device armed with no feeder — strictly worse than feeding it. (For
// watchdog-core drivers the ioctl stop and the release-time stop use the
// same driver op anyway, so the fallback would rarely rescue anything.)
func verifiedStopAndClose(deps qualifyDeps, fd int, sysfsPath string) error {
	if err := disableAndVerify(deps, fd, sysfsPath); err != nil {
		return err
	}
	// The card is verified stopped. The magic-close character makes the
	// close an intentional stop for magic-close drivers.
	_, _ = deps.write(fd, []byte{magicCloseChar})
	if err := deps.close(fd); err != nil {
		return fmt.Errorf("close after verified stop: %w", err)
	}
	return nil
}

// DisarmVerified stops the watchdog and verifies through sysfs that the
// device is no longer active. A bare close() never counts as disarm
// (AGT-02): the card is stopped through WDIOS_DISABLECARD while the
// descriptor is open, and the magic-close character is written before the
// final close. The descriptor is closed on success. On failure the device
// may still be armed and the descriptor may already be closed; the error
// says so.
//
// Callers must stop and join the feeder goroutine before disarming: the
// fields this method mutates are unsynchronized. The BlockPerNode shutdown
// path relies on its defer order (cancel feeder and wait on the done
// channel, then disarm, then release the host lock).
func (w *Watchdog) DisarmVerified() error {
	return disarmWatchdogWith(productionQualifyDeps(), w)
}

func disarmWatchdogWith(deps qualifyDeps, w *Watchdog) error {
	if w == nil || !w.isOpen || w.fd < 0 {
		return fmt.Errorf("%w: watchdog is not open", ErrWatchdogDeviceInvalid)
	}
	if w.nowayout {
		return fmt.Errorf("%w: %s is configured nowayout and cannot be disarmed", ErrWatchdogNotDisarmable, w.path)
	}
	// Attempt 1: stop the card through the ioctl while the descriptor is
	// still open, so every recovery option remains available on failure.
	disableErr := disableAndVerify(deps, w.fd, w.sysfsPath)
	if disableErr == nil {
		// The card is verified stopped. The magic-close character makes the
		// close an intentional stop for magic-close drivers.
		_, _ = deps.write(w.fd, []byte{magicCloseChar})
		if closeErr := w.closeFD(deps); closeErr != nil {
			return fmt.Errorf("%w: close %s after verified disarm: %v", ErrWatchdogDeviceInvalid, w.path, closeErr)
		}
		return nil
	}
	// Attempt 2: magic-close commit. For a magic-close driver the close
	// after 'V' commits the stop, so the state is verified after the close.
	if _, err := deps.write(w.fd, []byte{magicCloseChar}); err != nil {
		_ = w.closeFD(deps)
		return fmt.Errorf("%w: %s cannot be disarmed (disable: %v); write magic close: %v",
			ErrWatchdogNotDisarmable, w.path, disableErr, err)
	}
	if err := w.closeFD(deps); err != nil {
		return fmt.Errorf("%w: %s cannot be disarmed (disable: %v); close: %v",
			ErrWatchdogNotDisarmable, w.path, disableErr, err)
	}
	state, err := deps.readFile(filepath.Join(w.sysfsPath, "state"))
	if err != nil {
		return fmt.Errorf("%w: verify %s after magic close (disable: %v): %v",
			ErrWatchdogNotDisarmable, w.path, disableErr, err)
	}
	if strings.EqualFold(strings.TrimSpace(string(state)), "active") {
		return fmt.Errorf("%w: %s is still active after card disable and magic close",
			ErrWatchdogNotDisarmable, w.path)
	}
	return nil
}

// closeFD closes the disarm-time descriptor and marks the Watchdog closed.
func (w *Watchdog) closeFD(deps qualifyDeps) error {
	err := deps.close(w.fd)
	w.fd = -1
	w.isOpen = false
	return err
}

// emergencyPing tries the keepalive ioctl and falls back to the write-based
// ping documented by the watchdog API. The write uses a printable non-'V'
// character: the watchdog core scans written data for the magic-close
// character, and any other byte is a plain keepalive.
func emergencyPing(deps qualifyDeps, fd int) error {
	if err := deps.keepalive(fd); err == nil {
		return nil
	}
	_, err := deps.write(fd, []byte{keepaliveChar})
	return err
}

// emergencyInterval returns a feed interval that keeps a short watchdog
// timeout alive. The first ping is always immediate.
func emergencyInterval(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 250 * time.Millisecond
	}
	interval := timeout / 2
	if interval < 100*time.Millisecond {
		return 100 * time.Millisecond
	}
	if interval > time.Second {
		return time.Second
	}
	return interval
}

// emergencyFeed keeps an opened descriptor alive when it cannot be disarmed.
// It pings immediately, never exits, and reports repeated ping failures.
func emergencyFeed(deps qualifyDeps, fd int, timeout time.Duration, report func(error), stop <-chan struct{}) {
	emergencyFeeding.Store(true)
	interval := emergencyInterval(timeout)
	failures := 0
	ping := func() {
		err := emergencyPing(deps, fd)
		if err == nil {
			failures = 0
			return
		}
		failures++
		if report != nil && (failures == 1 || failures%30 == 0) {
			report(err)
		}
	}
	ping()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ping()
		}
	}
}

func matchSysfsWatchdog(deps qualifyDeps, root string, major, minor uint32) (string, error) {
	paths, err := deps.glob(filepath.Join(root, "*", "dev"))
	if err != nil {
		return "", fmt.Errorf("%w: scan %s: %v", ErrWatchdogDeviceInvalid, root, err)
	}
	want := fmt.Sprintf("%d:%d", major, minor)
	for _, path := range paths {
		raw, err := deps.readFile(path)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(raw)) == want {
			return filepath.Dir(path), nil
		}
	}
	// The legacy /dev/watchdog misc device aliases the first watchdog class
	// device. Accept it only when watchdog0 exists, so an unrelated 10:130
	// device cannot borrow another watchdog's identity.
	if major == legacyWatchdogMajor && minor == legacyWatchdogMinor {
		candidate := filepath.Join(root, "watchdog0")
		if _, err := deps.readFile(filepath.Join(candidate, "dev")); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%w: no sysfs watchdog entry matches %s", ErrWatchdogDeviceInvalid, want)
}

func readBoolFile(deps qualifyDeps, path string) bool {
	raw, err := deps.readFile(path)
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(raw)) {
	case "1", "Y", "y", "yes":
		return true
	default:
		return false
	}
}

// Discard releases a qualification that will not be armed. It disarms and
// closes when possible; a nowayout or disarm-resistant device is kept open
// and fed for the life of the process instead of being left armed and
// unattended.
func (q *Qualification) Discard() {
	q.DiscardWithLogger(logr.Discard())
}

// DiscardWithLogger is Discard with a reporter for emergency-feed failures.
func (q *Qualification) DiscardWithLogger(log logr.Logger) {
	discardWith(productionQualifyDeps(), q, log)
}

func discardWith(deps qualifyDeps, q *Qualification, log logr.Logger) {
	if q == nil || q.fd < 0 {
		return
	}
	if !q.Nowayout {
		if err := verifiedStopAndClose(deps, q.fd, q.SysfsPath); err == nil {
			q.fd = -1
			return
		}
	}
	// The emergency feeder owns the descriptor from here on: clear it on the
	// qualification so a later Disarm or NewFromQualification cannot close or
	// steal the descriptor the feeder keeps pinging.
	fd := q.fd
	q.fd = -1
	report := func(err error) {
		log.Error(err, "Watchdog emergency feed failed")
	}
	go emergencyFeed(deps, fd, q.Timeout, report, nil)
}

// NewFromQualification transfers the qualified descriptor to the feeder,
// together with the evidence the verified disarm needs.
func NewFromQualification(q *Qualification, logger logr.Logger) (*Watchdog, error) {
	if q == nil || q.fd < 0 {
		return nil, fmt.Errorf("%w: qualification does not own an open watchdog", ErrWatchdogDeviceInvalid)
	}
	watchdog := &Watchdog{
		fd:          q.fd,
		path:        q.Path,
		isOpen:      true,
		sysfsPath:   q.SysfsPath,
		nowayout:    q.Nowayout,
		logger:      logger.WithName("watchdog").WithValues("path", q.Path),
		retryConfig: watchdogRetryConfig(logger),
	}
	q.fd = -1
	return watchdog, nil
}
