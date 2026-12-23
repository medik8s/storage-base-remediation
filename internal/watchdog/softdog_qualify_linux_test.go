//go:build linux

package watchdog

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

func TestQualifyWithSoftdogFallbackEmptyPath(t *testing.T) {
	q, err := qualifyWithSoftdogFallback(softdogQualifyDeps{}, "", logr.Discard())
	if q != nil || !errors.Is(err, ErrWatchdogDeviceInvalid) {
		t.Fatalf("qualification=%v error=%v, want invalid path", q, err)
	}
}

func TestQualifyWithSoftdogFallbackConfiguredDevice(t *testing.T) {
	want := &Qualification{Path: testWatchdogPath, Timeout: DefaultSoftdogTimeout, fd: 7}
	deps := softdogQualifyDeps{
		qualify: func(path string, _ logr.Logger) (*Qualification, error) {
			if path != want.Path {
				t.Fatalf("qualified %q, want %q", path, want.Path)
			}
			return want, nil
		},
	}
	got, err := qualifyWithSoftdogFallback(deps, want.Path, logr.Discard())
	if got != want || err != nil {
		t.Fatalf("qualification=%v error=%v, want the configured qualification", got, err)
	}
}

func TestQualifyWithSoftdogFallbackDoesNotReplaceExistingDevice(t *testing.T) {
	for _, device := range []string{"custom-device", "watchdog", "watchdog0", "wdt0"} {
		t.Run(device, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "custom-device")
			if err := os.Symlink("/dev/null", filepath.Join(dir, device)); err != nil {
				t.Fatal(err)
			}
			calls := 0
			deps := softdogQualifyDeps{
				qualify: func(got string, _ logr.Logger) (*Qualification, error) {
					calls++
					if got != path {
						t.Fatalf("qualified %q, want only %q", got, path)
					}
					return nil, ErrWatchdogDeviceInvalid
				},
			}
			q, err := qualifyWithSoftdogFallback(deps, path, logr.Discard())
			if q != nil || err != ErrWatchdogDeviceInvalid || calls != 1 {
				t.Fatalf("qualification=%v error=%v calls=%d, want original error without fallback", q, err, calls)
			}
		})
	}
}

func TestQualifyWithSoftdogFallbackResults(t *testing.T) {
	loadErr := errors.New("module load failed")
	cases := []struct {
		name       string
		loadErr    error
		qualifyErr error
		wantCalls  []string
	}{
		{
			name: "module load failure", loadErr: loadErr,
			wantCalls: []string{"configured", "load"},
		},
		{
			name: "softdog qualification failure", qualifyErr: ErrWatchdogDeviceInvalid,
			wantCalls: []string{"configured", "load", "wait", "softdog"},
		},
		{
			name:      "qualified softdog",
			wantCalls: []string{"configured", "load", "wait", "softdog"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "watchdog1")
			softdogPath := filepath.Join(dir, "watchdog")
			// A regular file is not evidence of an existing watchdog.
			if err := os.WriteFile(filepath.Join(dir, "watchdog0"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			want := &Qualification{Path: softdogPath, Timeout: DefaultSoftdogTimeout, fd: 7}
			var calls []string
			deps := softdogQualifyDeps{
				qualify: func(got string, _ logr.Logger) (*Qualification, error) {
					switch got {
					case path:
						calls = append(calls, "configured")
						return nil, ErrWatchdogDeviceInvalid
					case softdogPath:
						calls = append(calls, "softdog")
						if tc.qualifyErr != nil {
							return nil, tc.qualifyErr
						}
						return want, nil
					default:
						t.Fatalf("qualified unexpected path %q", got)
						return nil, nil
					}
				},
				loadModule: func(testMode bool, _ logr.Logger) error {
					calls = append(calls, "load")
					if testMode {
						t.Fatal("production fallback enabled soft_noboot")
					}
					return tc.loadErr
				},
				sleep: func(delay time.Duration) {
					calls = append(calls, "wait")
					if delay != 100*time.Millisecond {
						t.Fatalf("device wait=%s, want 100ms", delay)
					}
				},
			}
			got, err := qualifyWithSoftdogFallback(deps, path, logr.Discard())
			if !reflect.DeepEqual(calls, tc.wantCalls) {
				t.Fatalf("calls=%v, want %v", calls, tc.wantCalls)
			}
			checkSoftdogQualificationResult(t, got, want, err, tc.loadErr, tc.qualifyErr)
		})
	}
}

func TestQualifyWithSoftdogFallbackUsesDeviceEvidence(t *testing.T) {
	cases := []struct {
		name    string
		dev     string
		timeout int
		wantErr bool
	}{
		{name: "60 second ioctl timeout", dev: "10:130", timeout: 60},
		{name: "no positive ioctl timeout", dev: "10:130", wantErr: true},
		{name: "unrelated sysfs entry", dev: "10:131", timeout: 60, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			sysfsPath := makeSysfs(t, root, tc.dev)
			path := filepath.Join(t.TempDir(), "watchdog1")
			softdogPath := filepath.Join(filepath.Dir(path), "watchdog")
			fake := newFakeQualifyDeps(t)
			fake.timeout = tc.timeout
			fake.statDevice = func(got string) (uint32, uint32, bool, error) {
				if got != softdogPath {
					return 0, 0, false, os.ErrNotExist
				}
				return fake.major, fake.minor, true, nil
			}
			deps := softdogQualifyDeps{
				qualify: func(got string, log logr.Logger) (*Qualification, error) {
					return qualifyWith(fake.qualifyDeps, got, filepath.Join(root, testSysfsRoot), log)
				},
				loadModule: func(bool, logr.Logger) error { return nil },
				sleep:      func(time.Duration) {},
			}
			q, err := qualifyWithSoftdogFallback(deps, path, logr.Discard())
			if tc.wantErr {
				if q != nil || !errors.Is(err, ErrWatchdogDeviceInvalid) {
					t.Fatalf("qualification=%v error=%v, want invalid softdog", q, err)
				}
				return
			}
			if err != nil || q.Path != softdogPath || q.SysfsPath != sysfsPath || q.Timeout != 60*time.Second {
				t.Fatalf("qualification=%+v error=%v, want device-specific softdog evidence", q, err)
			}
			if q.fd != 7 || fake.closed {
				t.Fatalf("fd=%d closed=%t, want qualification to retain its descriptor", q.fd, fake.closed)
			}
		})
	}
}

func checkSoftdogQualificationResult(t *testing.T, got, want *Qualification, err, loadErr, qualifyErr error) {
	t.Helper()
	if loadErr != nil || qualifyErr != nil {
		if got != nil || !errors.Is(err, ErrWatchdogDeviceInvalid) {
			t.Fatalf("qualification=%v error=%v, want qualification failure", got, err)
		}
		if loadErr != nil && !errors.Is(err, loadErr) {
			t.Fatalf("error=%v, want module load error", err)
		}
		return
	}
	if err != nil || got != want {
		t.Fatalf("qualification=%v error=%v, want the softdog qualification", got, err)
	}
	wd, err := NewFromQualification(got, logr.Discard())
	if err != nil || wd.Path() != want.Path || wd.fd != 7 || got.fd != -1 {
		t.Fatalf("watchdog=%+v error=%v, want qualified descriptor transfer", wd, err)
	}
}
