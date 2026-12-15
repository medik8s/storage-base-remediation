package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	"github.com/medik8s/storage-based-remediation/v5/internal/hostlock"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
	"github.com/medik8s/storage-based-remediation/v5/internal/watchdog"
)

// Bounds for one Node restriction write. The Writer reads the Node, checks
// eligibility, and writes conditionally; a conflict costs another read, so the
// attempts stay few and each API call keeps its own deadline.
const (
	nodeWriteAttempts    = 3
	nodeWriteRetryDelay  = time.Second
	nodeWriteCallTimeout = 2 * time.Second
)

// blockPerNodeScheme registers the types the BlockPerNode peer manager and
// the observation writer use. It is separate from the shared-storage scheme so
// the agent does not need the full operator scheme in this mode.
func blockPerNodeScheme() (*runtime.Scheme, error) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("add SBR types to scheme: %w", err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("add core types to scheme: %w", err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("add apps types to scheme: %w", err)
	}
	if err := storagev1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("add storage types to scheme: %w", err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("add coordination types to scheme: %w", err)
	}
	return scheme, nil
}

// newBlockPerNodeClient returns a direct, uncached client for the observation
// writer. It must not depend on the peer manager cache: the writer has to keep
// working while the peer manager is starting or recovering.
func newBlockPerNodeClient(restConfig *rest.Config) (client.Client, error) {
	scheme, err := blockPerNodeScheme()
	if err != nil {
		return nil, err
	}
	return client.NewWithWatch(restConfig, client.Options{Scheme: scheme})
}

// startBlockPerNodePeerManager starts the API-side peer controller before the
// local probe is opened. Its lifetime is tied to ctx, not to probe I/O. This
// is the AGT-03 separation point. The returned activation connects the
// host-owned requested executor: the reconciler's target path stays inactive
// until the host owner calls it, and a process without the host lock never
// does.
func startBlockPerNodePeerManager(
	ctx context.Context,
	restConfig *rest.Config,
	nodeID uint16,
	nodeName, configName, namespace string,
	log logr.Logger,
) (func(*blockpernode.RequestedExecutor), error) {
	if restConfig == nil {
		var err error
		restConfig, err = ctrl.GetConfig()
		if err != nil {
			return nil, fmt.Errorf("get Kubernetes config: %w", err)
		}
	}
	scheme, err := blockPerNodeScheme()
	if err != nil {
		return nil, err
	}
	ctrl.SetLogger(log)
	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("create peer manager: %w", err)
	}
	reconciler := &controller.SBRRemediationReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
		// The deprecated recorder API matches the rest of the codebase; the
		// replacement returns client-go's internal experimental interface.
		Recorder: mgr.GetEventRecorderFor("sbr-agent-blockpernode-peer"), //nolint:staticcheck // SA1019
	}

	// The shared SBD devices do not exist in BlockPerNode. The reconciler
	// guards fencing on nil devices; probe publication is handled separately.
	reconciler.SetSBRDevices(nil, nil)
	reconciler.SetOwnNodeInfo(nodeID, nodeName)
	reconciler.SetSBRConfigRef(configName, namespace)

	// BlockPerNode reads live objects before every write, so it gets the uncached
	// API reader. Node restrictions change only through the Writer, which needs the
	// typed client-go Node client.
	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes clientset: %w", err)
	}
	reconciler.SetBlockPerNode(mgr.GetAPIReader(), noderestrictions.Writer{
		Nodes: clientset.CoreV1().Nodes(),
		Retry: noderestrictions.Retry{
			Attempts:    nodeWriteAttempts,
			Delay:       nodeWriteRetryDelay,
			CallTimeout: nodeWriteCallTimeout,
		},
	})

	if err := reconciler.SetupWithManager(mgr, namespace); err != nil {
		return nil, fmt.Errorf("setup peer controller: %w", err)
	}
	go func() {
		if err := mgr.Start(ctx); err != nil && ctx.Err() == nil {
			log.Error(err, "BlockPerNode peer manager stopped")
		}
	}()
	return reconciler.SetRequestedExecutor, nil
}

// closeBlockPerNodeWatchdogOnShutdown is the exit path's watchdog decision.
// A committed or resumed reboot decision has already stopped feeding, and the
// armed watchdog is that reset's fallback: disarming - or closing, which on a
// non-nowayout device is a magic-close disarm - would remove the reset
// entirely while a stalled software reboot still waits. Keep the handle open
// and let the hardware timeout or the reboot command finish the reset.
// Without a chosen or resumed decision, a planned stop disarms the watchdog
// through the verified path: a bare close never counts as disarm.
// blockPerNodeShutdownPreserved is the exit path's final watchdog decision.
// It runs AFTER the bounded caller resolution and AFTER the watchdog feeder
// is stopped and joined, so its terms describe decisions that exist when
// the device operations begin:
//
//   - The coordinator's DECIDED protection (F35): the monotonic preservation
//     latch retained atomically with every requested claim, the autonomous
//     standby, and the recovery-in-flight pins that hold strict same-boot
//     proof. The still-registered CALLERS term is deliberately excluded
//     here (F45's callers term covers the pre-drain conservative read):
//     after the seal no caller can retain a new choice or publish a latch
//     and after the bounded drain an unresolved caller only means slow
//     bounded reads - never a decision. An unresolved-but-choiceless caller
//     must not leave an armed, unfed device to reset a host nobody ever
//     decided to reboot (design 5.4: a planned stop disarms).
//   - The autonomous committed flag (the second, monotonic term), read
//     here AFTER the feeder join: an autonomous commit that lands during
//     the seal-drain-join sequence still publishes its fallback protection
//     before any device operation runs. The base shutdown path read the
//     flag after the join; the coordinator re-ordering must not regress
//     that ordering for the autonomous-only case (F-review).
//
// The residual window between this read and the device operations is the
// same microseconds-wide window the base path had; both committed terms are
// monotonic, so a later commit can only be missed by the same margin the
// base path accepted, never the whole join duration.
func blockPerNodeShutdownPreserved(
	rebootCommitted *atomic.Bool, coordinator *blockpernode.InvocationCoordinator,
) bool {
	if coordinator != nil && coordinator.ShutdownProtectionDecided() {
		return true
	}
	return rebootCommitted.Load()
}

func closeBlockPerNodeWatchdogOnShutdown(
	wd mocks.WatchdogInterface, rebootCommitted bool,
	report agentEventReporter, log logr.Logger,
) string {
	if rebootCommitted {
		log.Info("Reboot decision committed for this boot; the watchdog stays armed as the reset fallback")
		return blockpernode.RebootCommittedMarker
	}
	evidence := blockpernode.WatchdogNotArmedMarker
	if real, ok := wd.(*watchdog.Watchdog); ok {
		evidence = blockpernode.WatchdogDisarmedMarker
		if err := real.DisarmVerified(); err != nil {
			log.Error(err, "Disarm BlockPerNode watchdog; the device may still be armed",
				"reason", "WatchdogDisarmFailed")
			report.warning("WatchdogDisarmFailed", err.Error())
			evidence = ""
		}
	}
	if err := wd.Close(); err != nil {
		log.Error(err, "Close BlockPerNode watchdog")
	}
	return evidence
}

// runBlockPerNodeMode starts the peer manager first, then the private probe.
// A probe open or I/O failure is reported but never cancels the peer manager;
// the probe is retried while the process remains alive.
func runBlockPerNodeMode(
	ctx context.Context,
	restConfig *rest.Config,
	devicePath, watchdogPath, nodeName, configName, namespace string,
	nodeID uint16,
	interval, timeout time.Duration,
	maxFailures int,
	detectOnly bool,
	rebootMethod string,
	log logr.Logger,
) error {
	if configName == "" {
		configName = strings.TrimSpace(os.Getenv("SBR_CONFIG_NAME"))
	}
	if restConfig == nil {
		var err error
		restConfig, err = ctrl.GetConfig()
		if err != nil {
			return fmt.Errorf("get Kubernetes config: %w", err)
		}
	}
	activateRequested, err := startBlockPerNodePeerManager(ctx, restConfig, nodeID, nodeName, configName, namespace, log)
	if err != nil {
		return err
	}
	observationClient, err := newBlockPerNodeClient(restConfig)
	if err != nil {
		log.Error(err, "Cannot create BlockPerNode observation client; the storage condition will not be published")
	}
	reportLifecycleEvent := agentLifecycleEventReporter(observationClient, nodeName, namespace, log)
	// One process owns the host watchdog and journal. The peer controller
	// above keeps running when this process loses the host lock.
	lock, err := acquireBlockPerNodeHostLock(ctx, hostlock.Acquire, reportLifecycleEvent, log)
	if err != nil {
		return err
	}
	if lock == nil {
		// This process never controlled the watchdog or the boot unit gate.
		saveStopEvidence(observationClient, nodeName, namespace,
			blockpernode.StopEvidence{Watchdog: blockpernode.WatchdogNotArmedMarker}, log)
		return nil
	}
	defer func() {
		if err := lock.Release(); err != nil {
			log.Error(err, "Release BlockPerNode host lock")
		}
	}()
	// Set when a reboot decision is committed or resumed in this boot
	// (before the watchdog start, so the exit path below can see it): an
	// armed watchdog is the committed reset's fallback, and disarming it
	// after the decision - while a stalled software reboot waits - would
	// cancel the reset the decision charged for.
	var rebootCommitted atomic.Bool
	// The chosen software invocation runs on the host owner's goroutine:
	// its final panic terminates the process, its start gates the exit
	// below, and it is never awaited to RETURN. The variables are
	// declared before the defers so the exit closures see the wired
	// values.
	var requestedExecutor *blockpernode.RequestedExecutor
	// The invocation coordination exists whether or not a journal does
	// (F22): a new requested execution without a journal still owns the
	// host, and its chosen invocation still must outlive the exit.
	invocation := newChosenExecution(func(reason string, started func()) {
		rebootBlockPerNode(rebootMethod, reason, log, started)
	})
	// Deferred calls run in reverse order: this one runs after the watchdog
	// decision and after the owner exit ended every journal write that can
	// reopen the boot unit gate, and before the host lock is released.
	stopEvidence := blockpernode.StopEvidence{Watchdog: blockpernode.WatchdogNotArmedMarker}
	defer func() {
		switch {
		case blockPerNodeShutdownPreserved(&rebootCommitted, invocation.coordinator):
			// A chosen reboot keeps the gate: it protects that reboot's next boot.
			stopEvidence.Watchdog = blockpernode.RebootCommittedMarker
			saveStopEvidence(observationClient, nodeName, namespace, stopEvidence, log)
			return
		case watchdog.EmergencyFeeding():
			stopEvidence.Watchdog = ""
		}
		if assignmentRetiring(observationClient, nodeName, configName, namespace, log) {
			if err := clearArmingFlag(); err != nil {
				log.Error(err, "Cannot disable future boot delays for the retiring assignment")
			} else {
				stopEvidence.BootDelaysDisabled = true
			}
		}
		saveStopEvidence(observationClient, nodeName, namespace, stopEvidence, log)
	}()

	// The journal is opened only after the host lock is held: the lock
	// must precede the first mutable journal load. The variable sits
	// before the exit defer so the defer sees the opened journal.
	var journal *bootunit.Journal
	defer func() {
		// The routine-exit body below is the same function the
		// owner-exit test drives directly against a real lock.
		blockPerNodeOwnerExit(journal, requestedExecutor, invocation)
	}()
	journal = openNodeJournal(log)
	if journal == nil {
		log.Info("BlockPerNode journal is unavailable; reboot and request history stay unknown and unsaved," +
			" and both reboot paths run from memory")
	}
	wd, wdCancel, wdDone := startBlockPerNodeWatchdog(
		ctx, watchdogPath, detectOnly, *watchdogTestOnly, reportLifecycleEvent, log)
	if wd != nil {
		defer func() {
			// Sealing choice registration runs BEFORE the watchdog-close
			// decision (F31): a claim in flight at shutdown either
			// registered before this seal, or it refuses afterwards.
			invocation.coordinator.Seal()
			// The bounded recovery callers resolve the close path's last
			// bounded wait (F42, review round 7): admission closed with
			// the seal above (F44), so no caller can retain a NEW choice
			// or publish a latch after this point. The wait is capped and
			// never waits for detached journal operations. Its expiry no
			// longer needs the callers term to be protective: a caller
			// that is still registered at expiry carries no decision (it
			// could not retain one after the seal), so the DECIDED
			// protection read below - taken after the join - keeps the
			// device armed only for real claims, standbys, and strict
			// proof pins. A choiceless unresolved caller therefore
			// disarms, exactly as design 5.4 requires for a planned
			// stop, instead of leaving an armed, unfed device to reset
			// an undecided host. The feeder stays alive through this
			// whole sequence (F46): the device timer stays fed until
			// the join below ends the feeder.
			invocation.coordinator.ResolveRecoveryCallers(recoveryCallerResolutionLimit)
			// S3a - the feeder stop and JOIN run BEFORE the close
			// decision and the device operations (F47, review round 9):
			// the real DisarmVerified contract requires the feeder
			// goroutine to be stopped and joined before disarm, because
			// the fields it mutates are unsynchronized and its keepalive
			// write can interleave with the disarm magic-close sequence.
			// The join spans only the remainder of the feeder's in-flight
			// pet at the supportable pet interval: for a three-second
			// device with a pet interval at a quarter of the timeout, the
			// margin between the joined feeder's last pet and the
			// verified disarm is bounded by the join plus one pet
			// interval - well inside the device's remaining budget.
			if wdCancel != nil {
				wdCancel()
				<-wdDone
			}
			// The close decision reads the DECIDED protection AFTER the
			// join. Both terms are monotonic from their publish points:
			// the coordinator's preservation latch (F35) - retained
			// atomically with every requested claim, so a chosen or
			// resumed shutdown never reads false across the
			// pending-to-committed transition - and the autonomous
			// committed flag, which an autonomous commit that lands
			// during the seal-drain-join sequence publishes BEFORE the
			// device operations read it here. A preserved choice skips
			// the device operations entirely and keeps its armed device
			// with its watchdog action; an ordinary choiceless shutdown
			// disarms freshly-fed hardware through the verified path.
			preserved := blockPerNodeShutdownPreserved(&rebootCommitted, invocation.coordinator)
			stopEvidence.Watchdog = closeBlockPerNodeWatchdogOnShutdown(wd, preserved, reportLifecycleEvent, log)
			// Save it now: the owner exit can wait past the Pod's grace period.
			saveStopEvidence(observationClient, nodeName, namespace, stopEvidence, log)
		}()
	}

	serveBlockPerNodeMetrics(log)
	configEvent := bpnConfigEventReporter(observationClient, configName, namespace, log)
	rebootManager, requestedExecutor, committed := startBlockPerNodeRebootManager(
		ctx, journal, observationClient, nodeName, configName, namespace,
		detectOnly, rebootMethod, wdCancel, &rebootCommitted, configEvent, invocation, log)
	// The requested connection activates after the host owner exists. The
	// peer manager keeps running with the connection inactive before this
	// point, and a process without the host lock never activates it.
	if activateRequested != nil {
		activateRequested(requestedExecutor)
	}
	// The boot unit gate for the NEXT boot opens after a durable journal
	// write (RecordRunning), under the same host lock and journal this path
	// already owns.
	bootUnitNodeUID := setupBlockPerNodeBootUnit(ctx, observationClient, nodeName, journal, detectOnly, log)

	// The combined-outage provider: the live API reachability classifier. The baseline for the Node identity check is
	// the boot unit's enrollment binding; without it (unit disabled or its
	// setup failed) a bounded startup lookup supplies one, and when that
	// also fails the identity check compares nothing rather than trust an
	// identity it cannot show.
	apiProbe, probeErr := blockpernode.NewHTTPProbe(restConfig, namespace)
	if probeErr != nil {
		log.Error(probeErr, "Cannot build the live API reachability probe; the decision table never selects a reset")
	}
	apiOutage := startBlockPerNodeAPIOutageTracker(ctx, observationClient, apiProbe, nodeName,
		bootUnitNodeUID, *totalOutageGracePeriodFlag, configEvent, log)

	producer := sbdprotocol.Producer{
		BootID:      readBootID(),
		Incarnation: uuid.New(),
	}

	openReporter := &probeOpenReporter{
		publish: reportLifecycleEvent, nodeName: nodeName, devicePath: devicePath,
	}
	retry := time.NewTicker(interval)
	defer retry.Stop()
	for {
		device, reason, err := blockpernode.OpenProbe(devicePath, true)
		if err != nil {
			openReporter.report(reason, err)
			log.Error(err, "BlockPerNode probe is unavailable; peer manager continues",
				"devicePath", devicePath, "reason", reason)
			select {
			case <-ctx.Done():
				return nil
			case <-retry.C:
				continue
			}
		}
		// A successful open ends a reported open-failure streak: emit the
		// matching recovery event so no Warning is left without closure.
		openReporter.recovered()
		probe, err := blockpernode.NewProbe(device, interval, timeout, maxFailures, producer)
		if err != nil {
			_ = device.Close()
			return fmt.Errorf("create BlockPerNode probe: %w", err)
		}
		log.Info("Starting BlockPerNode private probe", "devicePath", devicePath,
			"interval", interval, "timeout", timeout, "maxFailures", maxFailures)
		probeDone := make(chan struct{})
		go func() {
			defer close(probeDone)
			probe.Run(ctx)
		}()
		go func() {
			sentinel := time.NewTicker(interval)
			defer sentinel.Stop()
			for {
				if status := probe.Status(); status.Healthy {
					if err := createPreflightSentinel(); err == nil {
						return
					} else {
						log.Error(err, "Create BlockPerNode readiness sentinel; retrying")
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-sentinel.C:
				}
			}
		}()
		if observationClient != nil {
			go runAgentObservationLoop(ctx, observationClient, nodeName,
				producer, interval, timeout, maxFailures, probe.Status, committed, reportLifecycleEvent, log)
		}
		// The rejoin release and the reset decision start with the probe:
		// without one there is no storage evidence and no reset and no
		// rejoin to evaluate. The recovery window comes from the probe's
		// own streak tracking, so a failure and recovery lying between two
		// evaluations cannot keep a stale health window.
		go runBlockPerNodeRebootLoop(ctx, rebootManager, apiOutage,
			probe.Status, maxFailures, interval, timeout, *autonomousRebootRecoveryPeriodFlag,
			configEvent, log)
		// The rejoin release retries the enrollment when the startup binding
		// is missing (for example the API was unreachable at agent start):
		// a postponed release must not stay postponed forever.
		enroll := func() string {
			return setupBlockPerNodeBootUnit(ctx, observationClient, nodeName, journal, detectOnly, log)
		}
		startBlockPerNodeRejoin(ctx, observationClient, nodeName, journal,
			bootUnitNodeUID, enroll, probe.Status, log)
		<-ctx.Done()
		<-probeDone
		// Do not close the device here. A kernel read/write may still be
		// blocked after Run returns; closing underneath it is unsafe. The
		// process exits after this function, which closes the descriptor.
		status := probe.Status()
		log.Info("BlockPerNode probe stopped", "healthy", status.Healthy,
			"failures", status.Failures, "reason", status.Reason)
		return nil
	}
}

// agentEventReporter reports local-agent degradation (for example
// LocalAgentConflict or WatchdogDeviceInvalid) and probe state transitions so
// it is visible through events, not only through agent logs (design §5.11).
// A nil reporter is a valid no-op.
type agentEventReporter func(eventType, reason, message string)

func (r agentEventReporter) warning(reason, message string) {
	if r != nil {
		r(corev1.EventTypeWarning, reason, message)
	}
}

func (r agentEventReporter) normal(reason, message string) {
	if r != nil {
		r(corev1.EventTypeNormal, reason, message)
	}
}

// lifecycleEventQueueSize bounds the pending agent lifecycle events. Events
// are transition-only, so a small queue is generous; a full queue drops
// events rather than blocking the caller.
const lifecycleEventQueueSize = 16

// agentLifecycleEventReporter returns a best-effort reporter that publishes a
// Warning or Normal Event on the agent's own Node. Publishing is best effort:
// a lost event never blocks the agent.
//
// Events are delivered by a single background worker so a slow Event request
// cannot consume the caller's deadline: the reporter is also used from inside
// the observation writer's publication path, whose deadline bounds the Node
// condition patch.
//
// The Event is created directly instead of through a record.EventRecorder:
// the client-go recorder derives the Event namespace from the involved
// object, and a Node reference produces an empty-namespace Event that the
// API server silently drops. Both namespaces must be set explicitly.
func agentLifecycleEventReporter(
	c client.Client,
	nodeName, namespace string,
	log logr.Logger,
) agentEventReporter {
	if c == nil || nodeName == "" || namespace == "" {
		return func(eventType, reason, message string) {}
	}
	queue := make(chan corev1.Event, lifecycleEventQueueSize)
	go func() {
		for event := range queue {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := c.Create(ctx, &event); err != nil {
				log.Error(err, "Cannot publish agent lifecycle event", "reason", event.Reason)
			}
			cancel()
		}
	}()
	return func(eventType, reason, message string) {
		event := corev1.Event{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: strings.ToLower(reason) + "-",
				Namespace:    namespace,
			},
			InvolvedObject: corev1.ObjectReference{
				Kind:       "Node",
				Name:       nodeName,
				APIVersion: "v1",
				// The API server rejects an Event whose involvedObject
				// namespace does not match the Event namespace, even for a
				// cluster-scoped Node reference.
				Namespace: namespace,
			},
			Reason:         reason,
			Message:        message,
			Type:           eventType,
			Source:         corev1.EventSource{Component: "sbr-agent", Host: nodeName},
			FirstTimestamp: metav1.Now(),
			LastTimestamp:  metav1.Now(),
			Count:          1,
		}
		select {
		case queue <- event:
		default:
			log.Info("Agent lifecycle event dropped: the queue is full", "reason", reason)
		}
	}
}

// acquireBlockPerNodeHostLock returns nil, nil when another process owns the
// lock or the filesystem cannot lock it. The caller then keeps the peer
// controller alive until shutdown without local watchdog or journal writes.
func acquireBlockPerNodeHostLock(
	ctx context.Context,
	acquire func() (*hostlock.Lock, error),
	report agentEventReporter,
	log logr.Logger,
) (*hostlock.Lock, error) {
	lock, err := acquire()
	if err != nil {
		if errors.Is(err, hostlock.ErrConflict) || errors.Is(err, hostlock.ErrUnsupported) {
			log.Error(err, "BlockPerNode host lock is unavailable; peer controller continues without local watchdog or journal",
				"reason", "LocalAgentConflict")
			report.warning("LocalAgentConflict", err.Error())
			<-ctx.Done()
			return nil, nil
		}
		return nil, fmt.Errorf("acquire BlockPerNode host lock: %w", err)
	}
	return lock, nil
}

// startBlockPerNodeWatchdog qualifies and starts the watchdog feeder. An
// invalid or unusable device returns no watchdog: the agent continues local
// probing and condition publication without watchdog coverage.
func startBlockPerNodeWatchdog(
	ctx context.Context,
	path string,
	detectOnly, testOnly bool,
	report agentEventReporter,
	log logr.Logger,
) (mocks.WatchdogInterface, context.CancelFunc, chan struct{}) {
	var wd mocks.WatchdogInterface
	var petInterval time.Duration
	switch {
	case detectOnly || testOnly:
		wd = mocks.NewMockWatchdog(path)
		wdTimeout, err := wd.Timeout()
		if err != nil {
			log.Error(err, "Read BlockPerNode watchdog timeout; continuing without watchdog coverage")
			_ = wd.Close()
			return nil, nil, nil
		}
		petInterval, err = blockPerNodePetInterval(wdTimeout)
		if err != nil {
			log.Error(err, "BlockPerNode watchdog timeout is not usable; continuing without watchdog coverage")
			_ = wd.Close()
			return nil, nil, nil
		}
	default:
		qualification, err := watchdog.QualifyWithLogger(path, log)
		if err != nil {
			log.Error(err, "BlockPerNode watchdog is not qualified; continuing without watchdog coverage",
				"reason", "WatchdogDeviceInvalid")
			report.warning("WatchdogDeviceInvalid", err.Error())
			return nil, nil, nil
		}
		petInterval, err = blockPerNodePetInterval(qualification.Timeout)
		if err != nil {
			qualification.DiscardWithLogger(log)
			log.Error(err, "BlockPerNode watchdog timeout is not usable; continuing without watchdog coverage")
			return nil, nil, nil
		}
		real, err := watchdog.NewFromQualification(qualification, log)
		if err != nil {
			qualification.DiscardWithLogger(log)
			log.Error(err, "Take ownership of the qualified BlockPerNode watchdog; continuing without watchdog coverage",
				"reason", "WatchdogDeviceInvalid", "identity", qualification.Identity)
			return nil, nil, nil
		}
		wd = real
	}
	// The feeder detaches from the caller's cancellation (F46, review
	// round 8): the petting must continue through the shutdown
	// protocol's caller resolution and close decision - an ordinary
	// choiceless exit verified-disarms a freshly fed device, and a
	// preserved exit leaves a fed device armed - so a canceled mode
	// context must never starve the watchdog. Feeding stops through
	// this cancel alone: the chosen path's stopFeeding hook, or the
	// exit sequence after the close decision.
	wdCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(petInterval)
		defer ticker.Stop()
		for {
			select {
			case <-wdCtx.Done():
				return
			case <-ticker.C:
				if err := wd.Pet(); err != nil {
					log.Error(err, "Pet BlockPerNode watchdog")
				}
			}
		}
	}()
	return wd, cancel, done
}

// bpnIdentityLookupTimeout bounds the startup Node and configuration reads
// that bind the journal identity. They run before the probe starts, so a
// stalled API GET must not delay probe startup.
const bpnIdentityLookupTimeout = 10 * time.Second

// blockPerNodeAPIOutage reports the API-loss inputs of the reset decision
// table: whether the API is unreachable and whether the combined
// storage-plus-API outage window has passed its grace period. The provider
// is the API reachability classifier: a bounded, authenticated, live request
// evaluated against the classification table of design §5.5. A nil provider
// means no classification is available, and the decision table never selects
// a reset without API-loss inputs: API loss alone never resets, and storage
// loss alone never resets.
//
// Every evaluation passes the loop's CURRENT storage verdict. The classifier
// owns the API-call contract: a healthy storage verdict performs no
// reachability request at all - the storage failure is what starts the
// API-loss evaluation, so healthy nodes consume no API calls.
type blockPerNodeAPIOutage func(storageUnhealthy bool) (apiUnavailable, combinedOutage bool)

// journalStartupTimeout bounds the startup journal reads (the budget recovery,
// the reboot-decision read, and the state-root initialization on open). A
// stalled disk must not block the agent's startup forever: an expired read
// leaves unknown history, the admission stays occupied until the real read
// returns, and later journal calls are refused while it is.
const journalStartupTimeout = 2 * time.Second

// journalStartupAdmissionWait bounds how long the startup journal reads wait
// for an unfinished admitted operation before falling back to their one-shot
// semantics. The common case pays nothing (the state-root initialization
// finished long before the reads run); the bound only matters when the
// initialization's own caller deadline expired while the underlying work
// still holds the slot, where a short wait lets the one-shot budget and
// marker reads succeed instead of being refused busy exactly once and never
// retried.
// A variable so the deferred-recovery tests can shrink the wait; production
// keeps the constant.
var journalStartupAdmissionWait = 5 * time.Second

// startBlockPerNodeRebootManager wires the host owner's shared ledger, the
// requested executor, and - only when a journal exists - the autonomous
// reboot manager.
//
// The ledger is memory-only and shared by both decision paths, built with
// the selected nil persistence callback: the requested path's charges keep
// the autonomous accounting intact, and the accounting owner marks the
// transitions and mirrors them to the journal in bounded admitted writes -
// never synchronously on a charging path. A nil journal leaves the requested
// executor fully available: history is unknown and saves report failure,
// but choices, feed stops, and software execution do not depend on the
// journal.
//
// A requested decision recorded in the still-running boot resumes through the
// strict retained record: feeding stays withheld so an armed watchdog
// completes the reboot, no software command runs, and the decision is
// reported. A journal recorded in an earlier boot is evidence for the boot
// unit, and a loose Node-only match never resumes a requested record.
//
// When the journal's single admission slot is still busy past the bounded
// startup wait, the budget and the one-shot resume reads run on unknown
// history and a deferred recovery goroutine retries them exactly once after
// the slot clears - the unknown-history fallback never silently becomes
// permanent for a journal that was merely busy at the wrong instant.
// deferredStartupJournalRecovery retries the startup journal reads once the
// unfinished admitted operation that refused them returns. It adopts the
// durable budget into the unknown-history ledger (never downgrading a
// ledger that charged in the meantime), re-runs the strict requested
// same-boot resume (idempotent, zero software callbacks), and re-runs the
// manager's own resume for a same-boot AUTONOMOUS decision through
// manager.Load: the design's restart recovery (§5.7 "Recover after
// restart") resumes a same-boot decision on either source, with feeds
// withheld, the committed flag latched, the strict Node identity and boot
// ID checks intact, and ZERO software callbacks (Load's resume path passes
// triggerReboot=false). Every journal call it makes is bounded and refuses
// cleanly against a sealed admission.
func deferredStartupJournalRecovery(
	journal *bootunit.Journal,
	ledger *budget.Ledger,
	executor *blockpernode.RequestedExecutor,
	manager *blockpernode.RebootManager,
	nodeUID, configUID string,
	ctx context.Context,
	configEvent func(eventType, reason, message string),
	invocation *chosenExecution,
	log logr.Logger,
) {
	// The recovery registers as a shutdown caller for its WHOLE span, so an
	// exit that begins while the recovery is resuming a same-boot decision
	// cannot decide between its marker read and its latch: the bounded
	// caller drain holds the close decision until the resume resolves, and
	// the post-join read then sees the committed flag (F42/F44). A recovery
	// still parked on WaitForAdmittedWork at drain expiry carries no
	// decision - the same choiceless-caller disarm the exit path already
	// implements (design 5.4).
	if invocation != nil {
		if !invocation.coordinator.MarkRecoveryCaller() {
			// The exit already sealed registration: the recovery cannot
			// prove anything the sealed close path could act on.
			return
		}
		defer invocation.coordinator.ClearRecoveryCaller()
	}
	journal.WaitForAdmittedWork()
	if ctx.Err() != nil {
		// The mode is shutting down: the sealed admission refuses the
		// retry reads anyway, and a shutting-down host needs no late
		// history.
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, journalStartupTimeout)
	defer cancel()
	if state, err := journal.ReadBudgetState(readCtx); err != nil {
		log.Error(err, "The startup journal budget read failed again after admission cleared")
	} else if ledger.AdoptUnknownFromRecovered(state) {
		log.Info("Adopted the durable reset budget after the startup journal became readable")
	}
	resumeCtx, cancelResume := context.WithTimeout(ctx, journalStartupTimeout)
	defer cancelResume()
	executor.ResumeJournalChoice(resumeCtx, nodeUID, configUID)
	if manager != nil {
		// The manager's Load is idempotent for a same-boot decision: with
		// the marker now readable, its resume path re-checks the strict
		// Node identity and boot ID, withholds feeds, latches the
		// committed flag, reports through OnResumed, and invokes NO
		// software command. A manager that already resumed (or committed)
		// short-circuits inside Load.
		loadCtx, cancelLoad := context.WithTimeout(ctx, journalStartupTimeout)
		if err := manager.Load(loadCtx); err != nil {
			log.Error(err, "The deferred autonomous recovery could not reload the reboot journal")
		}
		cancelLoad()
		if manager.Committed() {
			log.Info("Recovered an autonomous reboot decision recorded in this boot through the deferred startup recovery")
		}
	}
}

func startBlockPerNodeRebootManager(
	ctx context.Context,
	journal *bootunit.Journal,
	c client.Client,
	nodeName, configName, namespace string,
	detectOnly bool,
	rebootMethod string,
	wdCancel context.CancelFunc,
	rebootCommitted *atomic.Bool,
	configEvent func(eventType, reason, message string),
	invocation *chosenExecution,
	log logr.Logger,
) (*blockpernode.RebootManager, *blockpernode.RequestedExecutor, func() bool) {
	if rebootCommitted == nil {
		rebootCommitted = &atomic.Bool{}
	}
	committed := rebootCommitted

	var recovered *budget.State
	startupReadFailed := false
	if journal != nil {
		// Give an unfinished admitted operation (typically this
		// process's own state-root initialization) a
		// bounded chance to finish before the one-shot startup reads
		// would be refused busy exactly once.
		journal.WaitForAdmittedWorkBounded(journalStartupAdmissionWait)
		loadCtx, cancel := context.WithTimeout(ctx, journalStartupTimeout)
		state, err := journal.ReadBudgetState(loadCtx)
		cancel()
		if err != nil {
			log.Error(err, "Cannot read the reset-budget ledger; running with unknown history")
		}
		recovered = state
		// The deferred recovery exists ONLY for the refused read: a
		// journal that legitimately holds no budget entry (a first boot,
		// no attempts yet) reports (nil, nil), and re-running the
		// recovery reads there would replay resumes the startup already
		// completed.
		startupReadFailed = err != nil
	}
	// startupUnknown marks the journal-backed startup whose budget read was
	// refused: a still-unfinished admitted operation (typically this
	// process's own state-root initialization) held the journal's single
	// admission slot past the bounded wait. The ledger and the one-shot
	// reads run on unknown history for now, and the deferred recovery below
	// retries exactly once when the slot clears.
	startupUnknown := journal != nil && startupReadFailed
	nodeUID, configUID := blockPerNodeIdentity(ctx, c, nodeName, configName, namespace, log)
	// One memory-only ledger for both paths: the selected nil persistence
	// callback keeps the ledger free of synchronous I/O, and the
	// accounting owner owns the mirror of the accounting transitions.
	ledger, accounting := newBlockPerNodeLedger(journal, recovered, nodeUID, log)

	// The shared choice-transition state is CONSTRUCTED and attached to
	// the requested executor BEFORE either recovery path runs (F21): the
	// requested startup resume below installs its recovered choice into
	// this same state, and the manager attaches it afterwards without
	// resetting anything. A state attached only after recovery would lose
	// the recovered claim and let a later autonomous commit proceed
	// despite the established same-boot choice.
	shared := blockpernode.NewChoiceState()
	requestedExecutor := newBlockPerNodeRequestedExecutor(
		journal, ledger, accounting,
		wdCancel, rebootCommitted, configEvent, invocation,
		rebootMethod == RebootMethodNone, log)
	requestedExecutor.UseChoiceState(shared)
	if journal != nil {
		journal.WaitForAdmittedWorkBounded(journalStartupAdmissionWait)
		resumeCtx, cancel := context.WithTimeout(ctx, journalStartupTimeout)
		requestedExecutor.ResumeJournalChoice(resumeCtx, nodeUID, configUID)
		cancel()
	}

	if journal == nil {
		// No autonomous decision machinery without a journal; the
		// requested executor above is the only reboot path.
		return nil, requestedExecutor, committed.Load
	}
	manager := &blockpernode.RebootManager{
		Journal: journal, NodeUID: nodeUID, ConfigUID: configUID,
		BootID:      currentHostBootID,
		Log:         log,
		DetectOnly:  detectOnly || rebootMethod == RebootMethodNone,
		NewIncident: bootunit.NewIncidentID,
		NewEpoch:    budget.NewLocalEpochID,
		StopFeeding: func() {
			if wdCancel != nil {
				wdCancel()
			}
		},
		OnCommitted: func() { committed.Store(true) },
		OnResumed: func(arming *bootunit.ArmingState) {
			rebootDecisionsResumedCounter.Inc()
			if configEvent != nil {
				configEvent(corev1.EventTypeWarning, EventReasonRebootDecisionResumed,
					fmt.Sprintf("Resumed a reboot decision recorded in this boot"+
						" (incident %s, source %s); watchdog petting is withheld",
						arming.IncidentID, arming.Source))
			}
		},
		Reboot:       func(reason string) { rebootBlockPerNode(rebootMethod, reason, log, nil) },
		Ledger:       ledger,
		LedgerChange: accounting.transition,
	}
	// The manager attaches the SAME shared state the requested recovery
	// already installed its claims into: whichever path claims first holds
	// the boot's decision, the other path's commits refuse or abort
	// instead of replacing the marker or invoking a second command. The
	// report branch reads the atomically protected Committed flag, so the
	// decision loop and the reconciliation goroutine share it safely
	// without holding the transition lock during callbacks or execution.
	manager.UseChoiceState(shared)
	// OtherChosen reads the SAME atomic flag the shutdown decision reads
	// (F43, review round 7): the manager's internal latch can precede the
	// shared flag by a few instructions inside commitLatch, and a pin
	// clear that trusted the internal latch could run while the decision
	// still reads false. The shared flag is the one fact both observe.
	requestedExecutor.OtherChosen = committed.Load
	// The autonomous commit settles the requested standby through the
	// host owner's coordinator (F43). A journal-less or invocation-less
	// construction wires no coordination, like every other invocation
	// use in this constructor.
	if invocation != nil {
		manager.Preservation = invocation.coordinator
	}
	// Same bounded admission grace before the manager's one-shot marker
	// reads as above: its ReadForArming swallows a busy refusal as an empty
	// snapshot, which would silently lose an autonomous resume.
	journal.WaitForAdmittedWorkBounded(journalStartupAdmissionWait)
	loadCtx, cancel := context.WithTimeout(ctx, journalStartupTimeout)
	defer cancel()
	if err := manager.Load(loadCtx); err != nil {
		log.Error(err, "Cannot load the BlockPerNode reboot journal")
	}
	// The arming gate belongs to the boot unit: with the unit disabled
	// there is no next-boot protection to demand, and a failed flag write
	// must never veto a reset the decision table permitted. With the unit
	// enabled, Commit refuses a reset whose protection it cannot arm.
	if *bootUnitEnabled {
		manager.CreateFlag = bootunit.CreateArmingFlag
	}
	if manager.Committed() {
		committed.Store(true)
	}
	if startupUnknown {
		// The budget read was refused while admission was busy: retry the
		// durable-history reads exactly once after the slot clears, so a
		// budget, a same-boot requested choice, AND a same-boot autonomous
		// decision the startup windows missed reach the decision paths
		// after all. The wait is unbounded by design - a parked goroutine
		// holds no host lock and threatens no watchdog - and every retry it
		// runs is a bounded, idempotent, one-shot operation.
		go deferredStartupJournalRecovery(
			journal, ledger, requestedExecutor, manager, nodeUID, configUID, ctx,
			configEvent, invocation, log)
	}
	return manager, requestedExecutor, committed.Load
}

// blockPerNodeIdentity binds the journal budget and the reboot decision to
// the Node and configuration that own this agent. Empty values stay unbound
// in the budget, never bound to another identity. The lookups carry their
// own deadline: this runs before the probe starts, and a stalled API GET
// must not delay probe startup. An expired lookup leaves the identity
// unbound, never partially verified.
// startBlockPerNodeAPIOutageTracker builds the reachability classifier
// provider: the live API evaluation and combined-outage grace. The provider
// receives the loop's current storage verdict on every evaluation and
// performs the live request pair only while that verdict is unhealthy - no
// informer path, no background ticker, no request on a healthy node.
func startBlockPerNodeAPIOutageTracker(
	ctx context.Context,
	c client.Client,
	probe blockpernode.APIProbe,
	nodeName, enrolledNodeUID string,
	gracePeriod time.Duration,
	configEvent func(eventType, reason, message string),
	log logr.Logger,
) blockPerNodeAPIOutage {
	if c == nil || probe == nil {
		return nil
	}
	baseline := enrolledNodeUID
	if baseline == "" {
		baseline, _ = blockPerNodeIdentity(ctx, c, nodeName, "", "", log)
	}
	tracker := &blockpernode.APIOutageTracker{
		Check: func(ctx context.Context) blockpernode.APICheckResult {
			return blockpernode.LiveAPICheck(ctx, probe, c, nodeName, baseline, log)
		},
		GracePeriod: gracePeriod,
		Report:      apiOutageReporter(configEvent, log),
		Log:         log,
	}
	return func(storageUnhealthy bool) (bool, bool) {
		return tracker.Outage(ctx, storageUnhealthy)
	}
}

// apiOutageReporter reports classification changes on the configuration
// object (and the log): one event per state change, never one per
// evaluation, so a sustained outage costs a single notification. The
// reached-and-healthy state reports the recovery of a previously reported
// classification.
func apiOutageReporter(
	configEvent func(eventType, reason, message string),
	log logr.Logger,
) func(blockpernode.APICheckResult) {
	return func(res blockpernode.APICheckResult) {
		switch {
		case res.Reachability == blockpernode.APIUnreachable:
			log.Error(nil, "Storage is unhealthy and the live API check cannot reach the API server",
				"detail", res.Detail)
			if configEvent != nil {
				configEvent(corev1.EventTypeWarning, EventReasonAPIOutageUnreachable,
					"The live API check cannot reach the API server while storage is unhealthy: "+res.Detail)
			}
		case res.Reachability == blockpernode.APIDegraded:
			log.Error(nil, "The live API check degraded; a degradation is never combined-outage evidence",
				"detail", res.Detail)
			if configEvent != nil {
				configEvent(corev1.EventTypeWarning, EventReasonAPIOutageDegraded,
					"The live API check degraded (not an outage): "+res.Detail)
			}
		case res.IdentityMismatch:
			log.Error(nil, "The own Node object is absent or was replaced", "detail", res.Detail)
			if configEvent != nil {
				configEvent(corev1.EventTypeWarning, EventReasonAPIIdentityMismatch,
					"Node identity mismatch: "+res.Detail)
			}
		default:
			log.Info("The live API check recovered; the combined-outage window is reset")
			if configEvent != nil {
				configEvent(corev1.EventTypeNormal, EventReasonAPIOutageRecovered,
					"The live API check recovered; the combined-outage window is reset")
			}
		}
	}
}

func blockPerNodeIdentity(
	ctx context.Context,
	c client.Client,
	nodeName, configName, namespace string,
	log logr.Logger,
) (nodeUID, configUID string) {
	if c == nil {
		return "", ""
	}
	lookupCtx, cancel := context.WithTimeout(ctx, bpnIdentityLookupTimeout)
	defer cancel()
	node := &corev1.Node{}
	if err := c.Get(lookupCtx, client.ObjectKey{Name: nodeName}, node); err != nil {
		if lookupCtx.Err() == nil {
			log.V(1).Info("Cannot read own Node UID; the reset budget will be unbound", "error", err.Error())
		} else {
			log.V(1).Info("Reading own Node UID timed out; the reset budget will be unbound")
		}
	} else {
		nodeUID = string(node.UID)
	}
	if configName == "" || namespace == "" {
		return nodeUID, ""
	}
	config := &v1alpha1.StorageBasedRemediationConfig{}
	if err := c.Get(lookupCtx, client.ObjectKey{Namespace: namespace, Name: configName}, config); err != nil {
		if lookupCtx.Err() == nil {
			log.V(1).Info("Cannot read the SBR configuration UID; the reset budget will be unbound", "error", err.Error())
		} else {
			log.V(1).Info("Reading the SBR configuration UID timed out; the reset budget will be unbound")
		}
		return nodeUID, ""
	}
	return nodeUID, string(config.UID)
}

// runBlockPerNodeRebootLoop evaluates the reset decision table on every probe
// interval. It never starts feeding again after a commitment: a committed
// manager reports Noop and the loop stays quiet for the rest of the boot.
func runBlockPerNodeRebootLoop(
	ctx context.Context,
	manager *blockpernode.RebootManager,
	apiOutage blockPerNodeAPIOutage,
	status func() blockpernode.ProbeStatus,
	maxFailures int,
	interval, probeTimeout time.Duration,
	recoveryPeriod time.Duration,
	configEvent func(eventType, reason, message string),
	log logr.Logger,
) {
	if manager == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	reportedRefusal := false
	for {
		probeStatus := status()
		storageUnhealthy := probeStatus.Failures >= maxFailures
		// The budget epoch clears only from the probe's own streak: a
		// recovery interrupts the window at the transition, never between
		// two evaluations. The observation standard applies here as well,
		// not only inside the probe: the window advances on a claimed
		// healthy run only while results stay fresh at the decision point
		// (SAF-04: failed or expired probes and gaps in fresh observations
		// restart the timer), so a status whose healthy run predates an
		// unobserved gap cannot credit time nobody observed. One clock
		// sample covers the freshness bound and the elapsed time, so a
		// pause that begins after the sample stays outside the measured
		// interval.
		loopNow := time.Now()
		if manager != nil && probeStatus.Healthy && !probeStatus.HealthySince.IsZero() &&
			loopNow.Sub(probeStatus.LastAttemptAt) <= probeTimeout+interval {
			manager.ObserveHealthySince(probeStatus.HealthySince, loopNow, recoveryPeriod)
		}
		var apiUnavailable, combinedOutage bool
		if apiOutage != nil {
			// The classifier owns the API-call contract: every evaluation
			// reports the loop's CURRENT storage verdict, and a healthy
			// verdict performs no reachability request at all - the storage
			// failure is what starts the API-loss evaluation, so healthy
			// nodes consume no API calls.
			apiUnavailable, combinedOutage = apiOutage(storageUnhealthy)
			// The live check can run up to its request deadline, and storage
			// can recover while it is in flight. A commitment never rides a
			// stale sample: recheck storage after the evaluation.
			if storageUnhealthy {
				storageUnhealthy = status().Failures >= maxFailures
			}
		}
		switch manager.Decide(storageUnhealthy, apiUnavailable, combinedOutage) {
		case blockpernode.DecisionReset:
			if err := manager.Commit(ctx, "combined storage and API outage"); err != nil {
				log.Error(err, "Cannot commit the BlockPerNode autonomous reset")
			}
		case blockpernode.DecisionReport:
			// The refusal is reported once per outage (design 5.6): the
			// watchdog keeps feeding while the reason is visible. A budget
			// refusal is BudgetExhausted; a reset disabled by configuration
			// (detect-only, or a none reboot method) reports ResetDisabled -
			// the budget never denied that attempt (design 5.6).
			if reason := manager.ReportReason(); reason != "" && !reportedRefusal {
				reportedRefusal = true
				message := reason
				if manager.HistoryUnknown() {
					message = reason + " (history unknown: the journal could not be read)"
				}
				log.Info("BlockPerNode autonomous reset is not permitted; feeding continues", "refusal", message)
				if configEvent != nil {
					if reason == budget.ReasonReportDetectOnly {
						configEvent(corev1.EventTypeWarning, reason,
							"BlockPerNode keeps feeding: the reset is disabled by configuration")
					} else {
						configEvent(corev1.EventTypeWarning, EventReasonBudgetExhausted,
							"BlockPerNode keeps feeding: "+message)
					}
				}
			}
			log.V(1).Info("BlockPerNode autonomous reset is not permitted",
				"reason", manager.ReportReason(),
				"storageUnhealthy", storageUnhealthy, "apiUnavailable", apiUnavailable)
		case blockpernode.DecisionFeed:
			reportedRefusal = false
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runRebootCommand executes one fallback command and reports the actual
// process start through launched: the exit barrier releases only after the
// reboot command's process exists, never while a descheduled goroutine
// still holds the unstarted invocation. A failed start reports the error
// WITHOUT launching - the caller keeps the barrier held and falls through
// to its next fallback - and the completion wait runs after the launch, so
// a stalled command never holds the barrier beyond its start. It is a
// package variable so the retry-semantics tests can replace command
// execution only; every argument and condition stays the production one.
var runRebootCommand = func(name string, args []string, launched func()) error {
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	if launched != nil {
		launched()
	}
	return cmd.Wait()
}

// recoveryCallerResolutionLimit bounds the close-side wait for in-flight
// recovery callers (F42, review round 7). The bound is PRACTICAL, not a
// correctness argument: an expiry with unresolved callers preserves
// through the callers term of the one-snapshot decision (F45, review
// round 8's cap ruling), so safety never depends on callers resolving
// within this figure and no sum of individually bounded caller windows is
// claimed here (round 9 corrected the earlier claim).
const recoveryCallerResolutionLimit = 15 * time.Second

// blockPerNodeOwnerExit is the host owner's routine-exit body before the
// lock release. It seals journal admission, keeps the host lock until
// admitted work actually returns - a replacement process must not acquire
// the lock and start a competing journal operation while this process still
// can - and, when a requested choice is retained, holds the lock until the
// chosen software invocation started independently. Journal idleness can
// become visible before the waiting requested caller received its save
// result, so the exit cannot rely on admitted-work completion alone. A
// stalled command is never awaited; the watchdog and software execution act
// independently of this wait.
func blockPerNodeOwnerExit(
	journal *bootunit.Journal,
	requestedExecutor *blockpernode.RequestedExecutor,
	invocation *chosenExecution,
) {
	// Choice registration seals first and idempotently (F31): after this
	// point no new claim retains a choice or registers an invocation, so
	// the waits below observe a complete registration state.
	if invocation != nil {
		invocation.coordinator.Seal()
	}
	if journal != nil {
		journal.SealAdmission()
		journal.WaitForAdmittedWork()
	}
	// The invocation wait below runs whether or not a journal exists
	// (F22): a new chosen request in a journal-less host still owns the
	// exit window. It waits only for NEW choices' invocations to START -
	// each such choice marked a pending invocation before its journal
	// save. A resumed choice marks nothing: same-boot recovery invokes
	// zero software callbacks and never holds the exit. A stalled
	// command is never awaited, because the mark clears when the
	// invocation goroutine begins.
	if invocation != nil && requestedExecutor != nil {
		invocation.coordinator.Wait()
	}
}

// rebootBlockPerNode executes the configured reset after a permitted choice
// is retained. The command list mirrors the shared-mode executeSelfFencing
// fallbacks. The autonomous Commit retains its choice before it invokes
// this adapter; the requested path retains its choice and stops feeds
// before the best-effort journal save and invokes this adapter even when
// that save failed or was refused - requested persistence is best effort
// and never a precondition of the reboot.
// rebootBlockPerNode executes the configured reset after a permitted choice
// is retained. started, when non-nil, acknowledges the actual handoff to the
// reboot mechanism: the adapter calls it immediately before its first
// command runs (or, for a reset-disabled method, immediately), so the exit
// barrier releases only once the action truly began - never while a
// descheduled goroutine still holds the unstarted invocation, and never
// awaiting a stalled command's completion. A nil started is a no-op for the
// synchronous autonomous call site, whose exit protection is the committed
// flag rather than a pending invocation mark.
func rebootBlockPerNode(method, reason string, log logr.Logger, started func()) {
	switch method {
	case RebootMethodNone:
		log.Error(nil, "BlockPerNode reset disabled by reboot method none", "reason", reason)
		if started != nil {
			started()
		}
		return
	case RebootMethodSystemctlReboot:
		commands := []string{
			"systemctl reboot --force --force",
			"nsenter -m/proc/1/ns/mnt -- systemctl reboot --force --force",
			"reboot -f",
			"nsenter -m/proc/1/ns/mnt -- reboot -f",
			"sh -c 'echo b > /proc/sysrq-trigger'",
		}
		for i, command := range commands {
			log.Error(nil, "Attempting BlockPerNode reboot", "method", i+1, "command", command)
			parts := strings.Fields(command)
			if strings.HasPrefix(command, "sh -c ") {
				parts = []string{"sh", "-c", "echo b > /proc/sysrq-trigger"}
			}
			// started is once-wrapped at the invocation boundary: the
			// FIRST successfully started command releases the barrier, a
			// failed start keeps it held while the chain falls through,
			// and a started-but-failing command falls through with the
			// barrier already released (the next fallback runs or the
			// exhausted chain ends the process).
			if err := runRebootCommand(parts[0], parts[1:], started); err == nil {
				return
			}
		}
		panic(fmt.Sprintf("BlockPerNode self-fencing reboot failed: %s", reason))
	default:
		panic(fmt.Sprintf("BlockPerNode self-fencing: %s", reason))
	}
}

// setupBlockPerNodeBootUnit installs and gates the pre-kubelet unit in
// BlockPerNode mode. It runs after the host lock and journal are
// established; the returned Node UID (empty when disabled or failed) gates
// the rejoin release.
func setupBlockPerNodeBootUnit(
	ctx context.Context,
	c client.Client,
	nodeName string,
	journal *bootunit.Journal,
	detectOnly bool,
	log logr.Logger,
) string {
	if c == nil || !*bootUnitEnabled {
		return ""
	}
	setupCtx, cancel := context.WithTimeout(ctx, bootUnitSetupTimeout)
	defer cancel()
	nodeUID, err := maybeSetupBootUnit(setupCtx, c, nodeName, journal,
		detectOnly, *bootUnitEnabled, *bootUnitTimeoutFlag)
	if err != nil {
		log.Error(err, "BlockPerNode boot unit setup failed; continuing with degraded rejoin protection")
		return ""
	}
	return nodeUID
}

// startBlockPerNodeRejoin starts the release loop that uncordons a keyed
// boot-unit cordon after sustained healthy storage with no remediation CR.
//
// The release identity is the boot unit's enrollment binding - the UID bound
// with a durable journal write when the unit was enrolled - and never a
// name-based Node lookup, which could hand the releaser a replacement Node's
// UID and let it uncordon a cordon that was never placed for that Node. A
// missing binding postpones the release until enroll re-establishes it.
func startBlockPerNodeRejoin(
	ctx context.Context,
	c client.Client,
	nodeName string,
	journal *bootunit.Journal,
	enrolledNodeUID string,
	enroll func() string,
	status func() blockpernode.ProbeStatus,
	log logr.Logger,
) {
	if c == nil || !*bootUnitEnabled {
		return
	}
	var armingClearer blockpernode.ArmingClearer
	if journal != nil {
		armingClearer = journal
	}
	releaser := &blockpernode.RejoinReleaser{
		Client: c, NodeName: nodeName, NodeUID: enrolledNodeUID,
		Journal: armingClearer, RecoveryPeriod: *autonomousRebootRecoveryPeriodFlag,
		BootID: currentHostBootID,
		HealthyFor: func() (time.Duration, bool) {
			st := status()
			if !st.Healthy || st.HealthySince.IsZero() {
				return 0, false
			}
			healthyFor := time.Since(st.HealthySince)
			if healthyFor < 0 {
				return 0, true
			}
			return healthyFor, true
		},
		Log: log,
	}
	go runBlockPerNodeRejoinLoop(ctx, releaser, enroll, rejoinLoopInterval, log)
}

// rejoinLoopInterval is the rejoin release cadence. A cycle that cannot
// release leaves the state for the next tick to redo.
const rejoinLoopInterval = 30 * time.Second

// runBlockPerNodeRejoinLoop releases the boot unit's keyed cordon after
// sustained healthy storage when no remediation CR claimed the Node. A node
// without a verified enrollment binding retries the enrollment instead: the
// release cannot act on identity it cannot show, and the enrollment is what
// re-establishes it.
func runBlockPerNodeRejoinLoop(
	ctx context.Context,
	releaser *blockpernode.RejoinReleaser,
	enroll func() string,
	interval time.Duration,
	log logr.Logger,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if releaser.NodeUID == "" && enroll != nil {
				if uid := enroll(); uid != "" {
					releaser.NodeUID = uid
					log.Info("Re-established the boot unit enrollment binding for the rejoin release")
				}
			}
			released, err := releaser.Release(ctx)
			if err != nil {
				log.Error(err, "Cannot evaluate the BlockPerNode rejoin-cordon release; retrying")
				continue
			}
			if released {
				log.Info("Released the boot unit's cordon after a healthy rejoin with no remediation CR")
				return
			}
		}
	}
}

// serveBlockPerNodeMetrics registers the BlockPerNode-relevant metrics and
// serves the Prometheus endpoint. The shared-mode path starts its server via
// SBRAgent.initMetrics; BlockPerNode returns from main before that agent
// exists, so without this the resumed-decisions counter is
// incremented but cannot be scraped.
func serveBlockPerNodeMetrics(log logr.Logger) {
	metricsOnce.Do(func() {
		prometheus.MustRegister(rebootDecisionsResumedCounter)
	})
	port := *metricsPort
	addr := fmt.Sprintf(":%d", port)
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	server := &http.Server{Addr: addr, Handler: mux}
	go func() {
		log.Info("Starting Prometheus metrics server", "port", port)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error(err, "Metrics server failed", "port", port)
		}
	}()
}

// bpnConfigEventReporter returns a best-effort reporter that publishes an
// Event on the agent's SBR configuration object (a resumed decision
// and a budget refusal must be visible without host access). The Event is
// constructed explicitly with both namespaces set - a plain recorder derives
// an unusable namespace from some objects (see the Node-event transport fix
// in #205).
func bpnConfigEventReporter(
	c client.Client, configName, namespace string, log logr.Logger,
) func(eventType, reason, message string) {
	if c == nil || configName == "" || namespace == "" {
		return func(eventType, reason, message string) {}
	}
	return func(eventType, reason, message string) {
		event := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{
				GenerateName: strings.ToLower(reason) + "-",
				Namespace:    namespace,
			},
			InvolvedObject: corev1.ObjectReference{
				Kind:       "StorageBasedRemediationConfig",
				Name:       configName,
				Namespace:  namespace,
				APIVersion: v1alpha1.GroupVersion.String(),
			},
			Reason:         reason,
			Message:        message,
			Type:           eventType,
			Source:         corev1.EventSource{Component: "sbr-agent"},
			FirstTimestamp: metav1.Now(),
			LastTimestamp:  metav1.Now(),
			Count:          1,
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := c.Create(ctx, event); err != nil {
				log.Error(err, "Cannot publish the agent configuration event", "reason", reason)
			}
		}()
	}
}

// probeOpenReporter emits one event when the probe open failure reason changes.
// It never sets the storage condition: a missing or unattached probe is a
// configuration or CSI problem, and rebooting the node does not fix it.
type probeOpenReporter struct {
	publish    agentEventReporter
	nodeName   string
	devicePath string
	lastReason string
}

func (r *probeOpenReporter) report(reason string, err error) {
	if reason == r.lastReason {
		return
	}
	r.lastReason = reason
	r.publish.warning(reason,
		fmt.Sprintf("BlockPerNode probe for %s at %s is unavailable: %v", r.nodeName, r.devicePath, err))
}

// recovered reports the end of an open-failure streak. The observation
// writer cannot do it: it only emits recovery after observing a failure of
// its own, and a fresh writer starts with empty event state.
func (r *probeOpenReporter) recovered() {
	if r.lastReason == "" {
		return
	}
	r.lastReason = ""
	r.publish.normal("ProbeRecovered",
		fmt.Sprintf("BlockPerNode probe for %s at %s is available again", r.nodeName, r.devicePath))
}

// runAgentObservationLoop publishes the local storage condition independently
// of probe I/O, journal writes and watchdog feeds. It watches its own Node so
// stable probes in agreement with the Node cause no health GETs or PATCHes.
// A failed API call is retried without cancelling the probe or the watchdog,
// and an agent that starts without API access keeps probing until the watch
// can sync.
func runAgentObservationLoop(
	ctx context.Context,
	c client.Client,
	nodeName string,
	producer sbdprotocol.Producer,
	interval, publishTimeout time.Duration,
	maxFailures int,
	status func() blockpernode.ProbeStatus,
	// committed reports whether the reset was committed for this boot. Once
	// it returns true the writer never clears the storage condition: the
	// cluster already holds the evidence that led to the reset.
	committed func() bool,
	events func(eventType, reason, message string),
	log logr.Logger,
) {
	if publishTimeout <= 0 {
		publishTimeout = interval
	}
	// The writer may sleep for up to one interval of failure jitter before it
	// sends the patch, so the API deadline includes that delay.
	publishDeadline := publishTimeout + interval
	writer, err := blockpernode.NewAgentObservationWriter(
		c, nodeName, producer, maxFailures, interval, log)
	if err != nil {
		log.Error(err, "Cannot start BlockPerNode storage condition writer")
		return
	}
	writer.Events = events
	store := &blockpernode.OwnNodeStore{}
	writer.NodeSource = store
	trigger := make(chan struct{}, 1)
	notify := func() {
		select {
		case trigger <- struct{}{}:
		default:
		}
	}
	watchSupported := false
	if _, ok := c.(client.WithWatch); ok {
		watchSupported = true
		go func() {
			for {
				if err := blockpernode.WatchOwnNode(ctx, c, nodeName, store, notify); err == nil {
					return
				} else if ctx.Err() == nil {
					log.Error(err, "Own Node watch unavailable; retrying without blocking the probe")
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(interval):
				}
			}
		}()
	} else {
		// A client without watch support cannot meet the zero-GET contract.
		// Keep the old periodic-read behaviour rather than going silent.
		writer.NodeSource = nil
		log.Info("Client does not support watch; publishing on every interval")
	}
	publish := func() bool {
		if committed != nil && committed() {
			// The reset is committed: the condition stays for the rest of
			// this boot and no observation may clear it.
			return true
		}
		if watchSupported && store.Current() == nil {
			// The watch has not delivered the Node yet, or the Node is gone.
			// Do not fall back to a GET on every tick while the API is down.
			// This also holds back the probe reason events, which are emitted
			// from inside Publish: they describe the probe, but they share the
			// publication path so a not-yet-synced watch delays them too. The
			// watch normally syncs in well under one interval, and while the
			// API is unreachable no event could be delivered anyway.
			return true
		}
		// Bound the Node read and patch so a stalled API request cannot block
		// every later publication. The watch keeps the parent context.
		publishCtx, cancel := context.WithTimeout(ctx, publishDeadline)
		err := writer.Publish(publishCtx, status)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Error(err, "Publish BlockPerNode storage condition")
		}
		return err == nil
	}
	if !watchSupported {
		publish()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastSignature string
	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			if publish() {
				lastSignature = probeStatusSignature(status())
			} else {
				// Retry on the next tick even when the probe result is
				// unchanged. A failed Node update must not wait for a new
				// probe transition or watch event.
				lastSignature = ""
			}
		case <-ticker.C:
			if !watchSupported {
				publish()
				continue
			}
			signature := probeStatusSignature(status())
			if signature != lastSignature {
				if publish() {
					lastSignature = signature
				} else {
					lastSignature = ""
				}
			}
		}
	}
}

// probeStatusSignature covers the fields that can require a publication. It
// deliberately excludes timestamps so a stable probe does not trigger writes.
func probeStatusSignature(status blockpernode.ProbeStatus) string {
	return fmt.Sprintf("%t|%d|%s|%s|%d|%d|%d",
		status.Healthy, status.Failures, status.Reason,
		status.LastError, status.Sequence, status.Submitted, status.Completed)
}

// blockPerNodePetInterval derives the watchdog feed interval from the
// discovered timeout and enforces the shared startup safety margin: the
// timeout must be at least three minimum pet intervals.
func blockPerNodePetInterval(timeout time.Duration) (time.Duration, error) {
	if timeout < agent.MinWatchdogTimeout {
		return 0, fmt.Errorf("watchdog timeout %s is below the minimum %s", timeout, agent.MinWatchdogTimeout)
	}
	petInterval := timeout / agent.PetIntervalMultiple
	if petInterval < agent.MinPetInterval {
		petInterval = agent.MinPetInterval
	}
	return petInterval, nil
}

func readBootID() uuid.UUID {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err == nil {
		if id, err := uuid.Parse(strings.TrimSpace(string(raw))); err == nil {
			return id
		}
	}
	return uuid.New()
}
