//go:build linux

package watchdog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sys/unix"
)

func TestReadTimeoutIoctl(t *testing.T) {
	tests := []struct {
		name        string
		value       uint32
		ioctlErr    error
		wantTimeout time.Duration
		wantErr     error
	}{
		{name: "softdog timeout", value: 60, wantTimeout: 60 * time.Second},
		{name: "one second", value: 1, wantTimeout: time.Second},
		{name: "maximum C int", value: 1<<31 - 1, wantTimeout: (1<<31 - 1) * time.Second},
		{name: "zero timeout", value: 0, wantErr: errInvalidTimeout},
		{name: "negative C int", value: 1<<32 - 1, wantErr: errInvalidTimeout},
		{name: "minimum C int", value: 1 << 31, wantErr: errInvalidTimeout},
		{name: "unsupported ioctl", ioctlErr: unix.ENOTTY, wantErr: ErrIoctlNotSupported},
		{name: "wrapped unsupported ioctl", ioctlErr: fmt.Errorf("wrapped: %w", unix.ENOTTY), wantErr: ErrIoctlNotSupported},
		{name: "io error", ioctlErr: unix.EIO, wantErr: unix.EIO},
		{name: "permission error", ioctlErr: unix.EPERM, wantErr: unix.EPERM},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wd := &Watchdog{fd: 42, logger: logr.Discard()}
			timeout, err := wd.readTimeoutIoctl(func(fd int, req uint) (uint32, error) {
				if fd != wd.fd || req != unix.WDIOC_GETTIMEOUT {
					t.Fatalf("Unexpected ioctl arguments: fd=%d, req=%#x", fd, req)
				}
				return tt.value, tt.ioctlErr
			})
			if timeout != tt.wantTimeout {
				t.Errorf("Expected timeout %v, got %v", tt.wantTimeout, timeout)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Expected error %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestTimeoutSysfsDeviceSelection(t *testing.T) {
	tests := []struct {
		name              string
		path              string
		major             uint32
		minor             uint32
		files             map[string]string
		symlink           bool
		unreadableTimeout bool
		wantTimeout       time.Duration
		wantErr           string
	}{
		{
			name: "standard legacy watchdog", path: "/dev/watchdog", major: 10, minor: 130,
			files:       map[string]string{"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n"},
			wantTimeout: 60 * time.Second,
		},
		{
			name: "numbered watchdog", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "10\n",
			},
			wantTimeout: 10 * time.Second,
		},
		{
			name: "block mode", path: "/host-dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "10\n",
			},
			wantTimeout: 10 * time.Second,
		},
		{
			name: "missing selected device", path: "/dev/watchdog1", major: 240, minor: 1,
			files:   map[string]string{"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n"},
			wantErr: "no sysfs watchdog entry",
		},
		{
			name: "zero selected timeout regression", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "0\n",
			},
			wantErr: "invalid timeout value 0",
		},
		{
			name: "malformed selected timeout", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "abc\n",
			},
			wantErr: "failed to parse timeout value",
		},
		{
			name: "invalid primary watchdog", path: "/dev/watchdog0", major: 240, minor: 0,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "0\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "60\n",
			},
			wantErr: "invalid timeout value 0",
		},
		{
			name: "symbolic link", path: "watchdog-alias", major: 240, minor: 1, symlink: true,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "10\n",
			},
			wantTimeout: 10 * time.Second,
		},
		{
			name: "unknown device identity", path: "/dev/watchdog1", major: 241, minor: 7,
			files:   map[string]string{"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n"},
			wantErr: "no sysfs watchdog entry",
		},
		{
			name: "custom path", path: "/custom/device", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "10\n",
			},
			wantTimeout: 10 * time.Second,
		},
		{
			name: "configured name differs from opened device", path: "/dev/watchdog0", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "10\n",
			},
			wantTimeout: 10 * time.Second,
		},
		{
			name: "negative selected timeout", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n", "watchdog1/timeout": "-1\n",
			},
			wantErr: "invalid timeout value -1",
		},
		{
			name: "missing selected timeout", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n",
			},
			wantErr: "no such file or directory",
		},
		{
			name: "unreadable selected timeout", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "240:1\n",
			},
			unreadableTimeout: true,
			wantErr:           "is a directory",
		},
		{
			name: "legacy alias without watchdog0", path: "/dev/watchdog", major: 10, minor: 130,
			files:   map[string]string{"watchdog1/dev": "10:130\n", "watchdog1/timeout": "60\n"},
			wantErr: "no sysfs watchdog entry",
		},
		{
			name: "missing selected dev file", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/timeout": "10\n",
			},
			wantErr: "no sysfs watchdog entry",
		},
		{
			name: "malformed selected dev file", path: "/dev/watchdog1", major: 240, minor: 1,
			files: map[string]string{
				"watchdog0/dev": "240:0\n", "watchdog0/timeout": "60\n",
				"watchdog1/dev": "invalid\n", "watchdog1/timeout": "10\n",
			},
			wantErr: "no sysfs watchdog entry",
		},
	}
	ioctls := []struct {
		name  string
		value uint32
		err   error
	}{
		{name: "ENOTTY", err: unix.ENOTTY},
		{name: "zero timeout", value: 0},
		{name: "negative timeout", value: 1<<32 - 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, value := range tt.files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(value), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if tt.unreadableTimeout {
				if err := os.Mkdir(filepath.Join(root, "watchdog1", SysfsTimeoutFile), 0755); err != nil {
					t.Fatal(err)
				}
			}
			wd := &Watchdog{fd: 42, path: tt.path, logger: logr.Discard()}
			if tt.symlink {
				target := filepath.Join(t.TempDir(), "watchdog1")
				if err := os.WriteFile(target, nil, 0600); err != nil {
					t.Fatal(err)
				}
				wd.path = filepath.Join(filepath.Dir(target), tt.path)
				if err := os.Symlink(target, wd.path); err != nil {
					t.Fatal(err)
				}
				file, err := os.Open(wd.path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = file.Close() })
				wd.fd = int(file.Fd())
			}
			for _, ioctl := range ioctls {
				t.Run(ioctl.name, func(t *testing.T) {
					statCalled := false
					timeout, err := wd.discoverTimeout(
						func() (time.Duration, error) {
							return wd.readTimeoutIoctl(func(fd int, req uint) (uint32, error) {
								if fd != wd.fd || req != unix.WDIOC_GETTIMEOUT {
									t.Fatalf("Unexpected ioctl arguments: fd=%d, req=%#x", fd, req)
								}
								return ioctl.value, ioctl.err
							})
						},
						func() (time.Duration, error) {
							return wd.readTimeoutSysfs(func(fd int, stat *unix.Stat_t) error {
								if fd != wd.fd {
									t.Fatalf("Expected stat of fd %d, got %d", wd.fd, fd)
								}
								statCalled = true
								stat.Mode = unix.S_IFCHR
								stat.Rdev = unix.Mkdev(tt.major, tt.minor)
								return nil
							}, root)
						},
					)
					if !statCalled {
						t.Error("Expected sysfs discovery to stat the opened device")
					}
					if timeout != tt.wantTimeout {
						t.Errorf("Expected timeout %v, got %v", tt.wantTimeout, timeout)
					}
					if tt.wantErr != "" {
						if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
							t.Errorf("Expected error containing %q, got %v", tt.wantErr, err)
						}
					} else if err != nil {
						t.Errorf("Unexpected error: %v", err)
					}
				})
			}
		})
	}
}

func TestReadTimeoutSysfsDeviceErrors(t *testing.T) {
	t.Run("fstat failure", func(t *testing.T) {
		wd := &Watchdog{fd: -1, logger: logr.Discard()}
		timeout, err := wd.readTimeoutSysfs(unix.Fstat, t.TempDir())
		if timeout != 0 || !errors.Is(err, unix.EBADF) {
			t.Errorf("Expected zero timeout and EBADF, got %v, %v", timeout, err)
		}
	})
	t.Run("not a character device", func(t *testing.T) {
		wd := &Watchdog{logger: logr.Discard()}
		timeout, err := wd.readTimeoutSysfs(func(_ int, stat *unix.Stat_t) error {
			stat.Mode = unix.S_IFREG
			return nil
		}, t.TempDir())
		if timeout != 0 || err == nil || !strings.Contains(err.Error(), "not a character device") {
			t.Errorf("Expected zero timeout and a device error, got %v, %v", timeout, err)
		}
	})
	t.Run("missing sysfs root", func(t *testing.T) {
		wd := &Watchdog{logger: logr.Discard()}
		timeout, err := wd.readTimeoutSysfs(func(_ int, stat *unix.Stat_t) error {
			stat.Mode = unix.S_IFCHR
			stat.Rdev = unix.Mkdev(240, 1)
			return nil
		}, filepath.Join(t.TempDir(), "missing"))
		if timeout != 0 || err == nil || !strings.Contains(err.Error(), "no sysfs watchdog entry") {
			t.Errorf("Expected zero timeout and an identity error, got %v, %v", timeout, err)
		}
	})
}

// TestReadTimeoutFromSysfsFile tests the sysfs timeout parsing logic, including edge cases.
// This function validates the timeout value read from /sys/class/watchdog/*/timeout,
// ensuring proper error handling for invalid formats, missing files, and edge cases.
func TestReadTimeoutFromSysfsFile(t *testing.T) {
	tests := []struct {
		name        string
		setup       func() (string, func())
		expectError bool
		errorMsg    string
	}{
		// Valid timeout cases
		{
			name: "valid timeout",
			setup: func() (string, func()) {
				tmpDir := t.TempDir()
				testFile := filepath.Join(tmpDir, SysfsTimeoutFile)
				_ = os.WriteFile(testFile, []byte("30"), 0644)
				return testFile, func() {}
			},
			expectError: false,
		},

		// File not found
		{
			name: "file not found",
			setup: func() (string, func()) {
				return "/nonexistent/" + SysfsTimeoutFile, func() {}
			},
			expectError: true,
		},

		// Invalid timeout values (<=0 check at lines 47-49 in watchdog_linux.go)
		{
			name: "zero timeout value",
			setup: func() (string, func()) {
				tmpDir := t.TempDir()
				testFile := filepath.Join(tmpDir, SysfsTimeoutFile)
				_ = os.WriteFile(testFile, []byte("0"), 0644)
				return testFile, func() {}
			},
			expectError: true,
			errorMsg:    "invalid timeout value",
		},
		{
			name: "negative timeout value",
			setup: func() (string, func()) {
				tmpDir := t.TempDir()
				testFile := filepath.Join(tmpDir, SysfsTimeoutFile)
				_ = os.WriteFile(testFile, []byte("-10"), 0644)
				return testFile, func() {}
			},
			expectError: true,
			errorMsg:    "invalid timeout value",
		},

		// Parsing errors (non-numeric values - lines 42-45 in watchdog_linux.go)
		{
			name: "non-numeric timeout value",
			setup: func() (string, func()) {
				tmpDir := t.TempDir()
				testFile := filepath.Join(tmpDir, SysfsTimeoutFile)
				_ = os.WriteFile(testFile, []byte("invalid"), 0644)
				return testFile, func() {}
			},
			expectError: true,
			errorMsg:    "failed to parse timeout value",
		},
		{
			name: "empty timeout file",
			setup: func() (string, func()) {
				tmpDir := t.TempDir()
				testFile := filepath.Join(tmpDir, SysfsTimeoutFile)
				_ = os.WriteFile(testFile, []byte(""), 0644)
				return testFile, func() {}
			},
			expectError: true,
			errorMsg:    "failed to parse timeout value",
		},
		{
			name: "whitespace only timeout file",
			setup: func() (string, func()) {
				tmpDir := t.TempDir()
				testFile := filepath.Join(tmpDir, SysfsTimeoutFile)
				_ = os.WriteFile(testFile, []byte("   \n  "), 0644)
				return testFile, func() {}
			},
			expectError: true,
			errorMsg:    "failed to parse timeout value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testFile, cleanup := tt.setup()
			defer cleanup()

			wd := &Watchdog{
				logger: logr.Discard(),
			}

			_, err := wd.readTimeoutFromSysfsFile(testFile, SysfsWatchdog0)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none")
				} else if tt.errorMsg != "" && !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error message to contain '%s', got: %s", tt.errorMsg, err.Error())
				}
				return
			}

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}
