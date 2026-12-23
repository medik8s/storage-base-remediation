package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/sys/unix"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/hostlock"
	"github.com/medik8s/storage-based-remediation/v5/internal/watchdog"
)

// testReporterNode and testProbeDevice identify the fake probe used by the
// open-reporter tests.
const (
	testReporterNode   = "probe-node"
	testProbeDeviceArg = "/dev/sbr-probe"
)

func TestProbeOpenReporterEmitsOneEventPerReason(t *testing.T) {
	var mu sync.Mutex
	var events []string
	publish := func(eventType, reason, message string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, eventType+" "+reason)
	}
	reporter := &probeOpenReporter{
		publish: publish, nodeName: testReporterNode, devicePath: testProbeDeviceArg,
	}
	reporter.report(blockpernode.ProbeReasonNotAttached, fmt.Errorf("device is missing"))
	reporter.report(blockpernode.ProbeReasonNotAttached, fmt.Errorf("device is still missing"))
	reporter.report(blockpernode.ProbeReasonNotProvisioned, fmt.Errorf("path is empty"))
	reporter.report(blockpernode.ProbeReasonNotProvisioned, fmt.Errorf("path is still empty"))

	want := []string{
		"Warning ProbeNotAttached",
		"Warning ProbeNotProvisioned",
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %v, want %v", events, want)
		}
	}
}

func TestProbeOpenReporterWithoutPublisher(t *testing.T) {
	reporter := &probeOpenReporter{nodeName: testReporterNode}
	reporter.report(blockpernode.ProbeReasonNotAttached, fmt.Errorf("device is missing"))
	if reporter.lastReason != blockpernode.ProbeReasonNotAttached {
		t.Fatalf("last reason = %q", reporter.lastReason)
	}
}

// A reported open failure gets its matching recovery event when the probe
// opens again; the observation writer cannot emit it (a fresh writer has no
// failure state), and an unreported streak emits nothing.
func TestProbeOpenReporterRecoversAfterReportedFailure(t *testing.T) {
	var mu sync.Mutex
	var events []string
	publish := func(eventType, reason, message string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, eventType+" "+reason)
	}
	reporter := &probeOpenReporter{
		publish: publish, nodeName: testReporterNode, devicePath: testProbeDeviceArg,
	}
	reporter.recovered()
	reporter.report(blockpernode.ProbeReasonNotAttached, fmt.Errorf("device is missing"))
	reporter.report(blockpernode.ProbeReasonNotAttached, fmt.Errorf("device is still missing"))
	reporter.recovered()
	reporter.recovered()

	want := []string{
		"Warning ProbeNotAttached",
		"Normal ProbeRecovered",
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %v, want %v", events, want)
		}
	}
}

func TestBlockPerNodePetInterval(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		want    time.Duration
		wantErr bool
	}{
		{name: "below minimum", timeout: time.Second, wantErr: true},
		{name: "just below minimum", timeout: agent.MinWatchdogTimeout - time.Millisecond, wantErr: true},
		{name: "minimum keeps 3:1 margin", timeout: agent.MinWatchdogTimeout, want: agent.MinPetInterval},
		{name: "derived interval", timeout: 8 * time.Second, want: 2 * time.Second},
		{name: "default timeout", timeout: agent.WatchdogTimeoutDefault, want: 15 * time.Second},
		{name: "softdog timeout", timeout: watchdog.DefaultSoftdogTimeout, want: 15 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := blockPerNodePetInterval(tt.timeout)
			if (err != nil) != tt.wantErr {
				t.Fatalf("blockPerNodePetInterval(%s) error = %v, wantErr %v", tt.timeout, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("blockPerNodePetInterval(%s) = %s, want %s", tt.timeout, got, tt.want)
			}
		})
	}
}

func TestAcquireBlockPerNodeHostLockConflictOrUnsupportedKeepsPeerAlive(t *testing.T) {
	for _, acquireErr := range []error{hostlock.ErrConflict, hostlock.ErrUnsupported} {
		t.Run(acquireErr.Error(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			var reported []string
			lock, err := acquireBlockPerNodeHostLock(ctx, func() (*hostlock.Lock, error) {
				return nil, acquireErr
			}, func(eventType, reason, message string) {
				reported = append(reported, eventType+" "+reason)
			}, logr.Discard())
			if lock != nil || err != nil {
				t.Fatalf("lock=%v err=%v, want nil,nil", lock, err)
			}
			// Design §5.11: the conflict must be reported through events,
			// not only through logs.
			if len(reported) != 1 || reported[0] != "Warning LocalAgentConflict" {
				t.Fatalf("reported = %v, want one LocalAgentConflict warning", reported)
			}
		})
	}
}

func TestAcquireBlockPerNodeHostLockOtherErrorFails(t *testing.T) {
	acquireErr := errors.New("open failed")
	lock, err := acquireBlockPerNodeHostLock(context.Background(), func() (*hostlock.Lock, error) {
		return nil, acquireErr
	}, nil, logr.Discard())
	if lock != nil || !errors.Is(err, acquireErr) {
		t.Fatalf("lock=%v err=%v, want the acquire error", lock, err)
	}
}

func TestAcquireBlockPerNodeHostLockSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sbr-executor.lock")
	want, err := hostlock.AcquireAt(path, unix.Flock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = want.Release() }()
	got, err := acquireBlockPerNodeHostLock(context.Background(), func() (*hostlock.Lock, error) {
		return want, nil
	}, nil, logr.Discard())
	if err != nil || got != want {
		t.Fatalf("lock=%v err=%v, want the acquired lock", got, err)
	}
}

func TestStartBlockPerNodeWatchdogMockModes(t *testing.T) {
	tests := []struct {
		name       string
		detectOnly bool
		testOnly   bool
	}{
		{name: "detect only", detectOnly: true},
		{name: "test only", testOnly: true},
		{name: "detect and test", detectOnly: true, testOnly: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wd, wdCancel, done := startBlockPerNodeWatchdog(
				ctx, "/dev/watchdog", tt.detectOnly, tt.testOnly, nil, logr.Discard())
			if wd == nil || wdCancel == nil || done == nil {
				t.Fatalf("watchdog=%v cancel=%v done=%v, want a feeder", wd, wdCancel, done)
			}
			timeout, err := wd.Timeout()
			if err != nil || timeout != 60*time.Second {
				t.Fatalf("timeout=%s err=%v, want the mock 60s timeout", timeout, err)
			}
			wdCancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("watchdog feeder did not stop")
			}
			_ = wd.Close()
		})
	}
}

func TestStartBlockPerNodeWatchdogInvalidDeviceContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog")
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	var reported []string
	wd, wdCancel, done := startBlockPerNodeWatchdog(
		context.Background(), path, false, false,
		func(eventType, reason, message string) {
			reported = append(reported, eventType+" "+reason)
		}, logr.Discard())
	if wd != nil || wdCancel != nil || done != nil {
		t.Fatalf("watchdog=%v cancel=%v done=%v, want no watchdog coverage", wd, wdCancel, done)
	}
	// Design §5.11: losing watchdog coverage must be reported through
	// events, not only through logs.
	if len(reported) != 1 || reported[0] != "Warning WatchdogDeviceInvalid" {
		t.Fatalf("reported = %v, want one WatchdogDeviceInvalid warning", reported)
	}
}

func TestStartBlockPerNodeWatchdogSoftdogFailureContinues(t *testing.T) {
	for _, loadSucceeds := range []bool{false, true} {
		t.Run(fmt.Sprintf("module load succeeds=%t", loadSucceeds), func(t *testing.T) {
			dir := t.TempDir()
			commandLog := filepath.Join(dir, "commands")
			loaded := filepath.Join(dir, "loaded")
			script := `#!/bin/sh
printf '%s\n' "$*" >> "$SBR_TEST_COMMAND_LOG"
case "$*" in
  *modprobe*)
    if [ "$SBR_TEST_LOAD_SUCCEEDS" = true ]; then
      : > "$SBR_TEST_LOADED"
    else
      exit 1
    fi
    ;;
  *cat*)
    if [ -f "$SBR_TEST_LOADED" ]; then
      printf 'softdog 0 0 - Live 0\n'
    else
      exit 1
    fi
    ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "nsenter"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			t.Setenv("SBR_TEST_COMMAND_LOG", commandLog)
			t.Setenv("SBR_TEST_LOADED", loaded)
			t.Setenv("SBR_TEST_LOAD_SUCCEEDS", fmt.Sprint(loadSucceeds))
			var events, messages []string
			wd, cancel, done := startBlockPerNodeWatchdog(
				context.Background(), filepath.Join(dir, "watchdog1"), false, false,
				func(eventType, reason, message string) {
					events = append(events, eventType+" "+reason)
					messages = append(messages, message)
				}, logr.Discard())
			if wd != nil || cancel != nil || done != nil {
				t.Fatalf("watchdog=%v cancel=%v done=%v, want no coverage", wd, cancel, done)
			}
			if len(events) != 1 || events[0] != "Warning WatchdogDeviceInvalid" {
				t.Fatalf("events=%v, want one WatchdogDeviceInvalid warning", events)
			}
			wantMessage := "load softdog"
			if loadSucceeds {
				wantMessage = "qualify softdog at " + filepath.Join(dir, "watchdog")
			}
			if !strings.Contains(messages[0], wantMessage) {
				t.Fatalf("warning=%q, want %q", messages[0], wantMessage)
			}
			commands, err := os.ReadFile(commandLog)
			if err != nil {
				t.Fatal(err)
			}
			wantCommand := "--target 1 --mount --uts --ipc --net --pid -- modprobe softdog soft_margin=60\n"
			if !strings.Contains(string(commands), wantCommand) || strings.Contains(string(commands), "soft_noboot") {
				t.Fatalf("commands=%q, want production softdog load %q", commands, wantCommand)
			}
		})
	}
}

// The lifecycle reporter publishes a Warning Event on the agent's own Node
// (design §5.11). A missing client, Node name or namespace disables it
// silently.
func TestAgentLifecycleEventReporter(t *testing.T) {
	if report := agentLifecycleEventReporter(nil, "node", "ns", logr.Discard()); report == nil {
		t.Fatal("a nil client must still return a usable no-op reporter")
	}

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	report := agentLifecycleEventReporter(c, "agent-node", "sbr-test", logr.Discard())
	report.warning("LocalAgentConflict", "host lock is held by another process")
	report.normal("ProbeRecovered", "probe recovered")

	// Delivery is asynchronous: poll until both events land.
	var items []corev1.Event
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		events := &corev1.EventList{}
		if err := c.List(context.Background(), events, client.InNamespace("sbr-test")); err != nil {
			t.Fatal(err)
		}
		if len(events.Items) == 2 {
			items = events.Items
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(items) != 2 {
		t.Fatalf("events = %d after 5s, want 2 (async delivery)", len(items))
	}
	for _, event := range items {
		if event.InvolvedObject.Kind != "Node" || event.InvolvedObject.Name != "agent-node" {
			t.Fatalf("event = %+v, want it on the agent Node", event)
		}
		// The API server rejects an Event whose involvedObject namespace
		// does not match the Event namespace, even for a cluster-scoped Node
		// reference (verified on a live cluster: an empty namespace is
		// silently dropped).
		if event.InvolvedObject.Namespace != "sbr-test" {
			t.Fatalf("involvedObject namespace = %q, want %q to match the event namespace",
				event.InvolvedObject.Namespace, "sbr-test")
		}
	}
	warning, normal := items[0], items[1]
	if warning.Reason != "LocalAgentConflict" || warning.Type != corev1.EventTypeWarning {
		t.Fatalf("event = %+v, want a LocalAgentConflict warning", warning)
	}
	if normal.Reason != "ProbeRecovered" || normal.Type != corev1.EventTypeNormal {
		t.Fatalf("event = %+v, want a ProbeRecovered normal event", normal)
	}
}
