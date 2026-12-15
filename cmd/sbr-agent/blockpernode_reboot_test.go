/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// bpnJournal opens a real journal over a temp state dir, like openNodeJournal.
func bpnJournal(t *testing.T) *bootunit.Journal {
	t.Helper()
	j, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func bpnRebootScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

const (
	bpnTestNodeName  = "node"
	bpnTestNodeUID   = "node-uid"
	bpnTestConfigUID = "config-uid"
)

func bpnTestConfig(namespace string) *v1alpha1.StorageBasedRemediationConfig {
	return &v1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cfg", Namespace: namespace, UID: bpnTestConfigUID},
	}
}

// Without a journal (openNodeJournal failed) there is no reset machinery: the
// manager is nil and the committed flag stays false.
func TestStartBlockPerNodeRebootManagerWithoutJournal(t *testing.T) {
	manager, _, committed := startBlockPerNodeRebootManager(
		context.Background(), nil, nil, bpnTestNodeName, "cfg", "ns",
		false, RebootMethodSystemctlReboot, nil, &atomic.Bool{}, nil, nil, logr.Discard())

	if manager != nil {
		t.Fatal("a nil journal must not produce a reboot manager")
	}
	if committed() {
		t.Fatal("committed must start false")
	}
}

// A decision recorded in the still-running boot latches the manager, sets the
// shared committed flag (the condition writer relies on it) and reports the
// incident: the counter increments and a RebootDecisionResumed Warning event
// lands on the SBR configuration object with both namespaces set.
func TestStartBlockPerNodeRebootManagerResumesAndReports(t *testing.T) {
	scheme := bpnRebootScheme(t)
	config := bpnTestConfig("ns")
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: bpnTestNodeName, UID: bpnTestNodeUID}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(config, node).Build()

	journal := bpnJournal(t)
	beforeCounter := testReadCounter(t, rebootDecisionsResumedCounter)
	realReporter := bpnConfigEventReporter(c, "cfg", "ns", logr.Discard())

	if err := journal.WriteArmingState(context.Background(), &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: bpnTestNodeUID,
		IncidentID: "incident-707", BeforeBootID: currentHostBootID(),
		Source: bootunit.SourceAutonomous,
	}); err != nil {
		t.Fatal(err)
	}

	var stopFeed int
	// The shared flag is what the process exit path consults: it must flip
	// with the resume so a committed decision keeps the watchdog armed.
	var rebootCommitted atomic.Bool
	manager, _, committed := startBlockPerNodeRebootManager(
		context.Background(), journal, c, bpnTestNodeName, "cfg", "ns",
		false, RebootMethodSystemctlReboot, func() { stopFeed++ },
		&rebootCommitted, realReporter, nil, logr.Discard())
	if manager == nil {
		t.Fatal("a journal must produce a reboot manager")
	}
	if !manager.Committed() || !committed() || !rebootCommitted.Load() {
		t.Fatal("a same-boot decision must latch the manager and the committed flag")
	}
	if stopFeed != 1 {
		t.Fatalf("stopFeeding called %d times, want exactly one", stopFeed)
	}
	// The counter must actually grow, and the Event must land on
	// the configuration object with both namespaces set (the real reporter,
	// not an injected callback).
	deadline := time.Now().Add(2 * time.Second)
	var event *corev1.Event
	for event == nil && time.Now().Before(deadline) {
		events := &corev1.EventList{}
		if err := c.List(context.Background(), events); err != nil {
			t.Fatal(err)
		}
		for i := range events.Items {
			if events.Items[i].Reason == EventReasonRebootDecisionResumed {
				event = &events.Items[i]
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if event == nil {
		t.Fatal("the resumed event did not reach the configuration object")
	}
	if event.Namespace != "ns" || event.InvolvedObject.Namespace != "ns" ||
		event.InvolvedObject.Kind != "StorageBasedRemediationConfig" ||
		event.InvolvedObject.Name != "cfg" || event.Type != corev1.EventTypeWarning {
		t.Fatalf("event = %+v, want a Warning on the config object with matching namespaces", event)
	}
	if !strings.Contains(event.Message, "incident-707") {
		t.Fatalf("event message = %q, want the incident ID", event.Message)
	}
	if delta := testReadCounter(t, rebootDecisionsResumedCounter) - beforeCounter; delta != 1 {
		t.Fatalf("resumed-decisions counter delta = %g, want 1", delta)
	}
}

// testReadCounter reads a prometheus counter through its Collect path.
func testReadCounter(t *testing.T, counter prometheus.Counter) float64 {
	t.Helper()
	var metric dto.Metric
	if err := counter.Write(&metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetCounter().GetValue()
}

// The API-outage seam stays nil until the reachability classification lands:
// storage loss alone never selects a reset and the manager never commits.
func TestBlockPerNodeRebootLoopNeedsAPIOutageToReset(t *testing.T) {
	journal := bpnJournal(t)
	nodeUID, configUID := bpnTestNodeUID, bpnTestConfigUID
	manager := &blockpernode.RebootManager{
		Journal: journal, NodeUID: nodeUID, ConfigUID: configUID,
		BootID:     func() string { return readBootID().String() },
		Log:        logr.Discard(),
		DetectOnly: false, Now: time.Now,
	}
	commitMu := sync.Mutex{}
	commitCount := 0
	manager.OnCommitted = func() { commitMu.Lock(); commitCount++; commitMu.Unlock() }

	status := func() blockpernode.ProbeStatus {
		// Storage is unhealthy and stays unhealthy.
		return blockpernode.ProbeStatus{Failures: 1 << 20}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go runBlockPerNodeRebootLoop(ctx, manager, nil, status,
		1, 10*time.Millisecond, 10*time.Millisecond, 5*time.Minute, nil, logr.Discard())
	time.Sleep(80 * time.Millisecond)
	cancel()

	if manager.Committed() || commitCount != 0 {
		t.Fatal("storage loss alone must never select a reset while the API seam is absent")
	}
}

// The outage provider performs no reachability request while storage is
// healthy: a healthy probe must never cost an API probe (no continuous
// API checks). Storage loss alone, with the provider reporting API loss, still
// selects no reset from a nil-provider seam; the point here is the provider
// invocation policy.
func TestBlockPerNodeRebootLoopProbesAPIOnlyWhenStorageUnhealthy(t *testing.T) {
	journal := bpnJournal(t)
	manager := &blockpernode.RebootManager{
		Journal: journal, NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID,
		BootID: func() string { return readBootID().String() },
		Log:    logr.Discard(), Now: time.Now,
	}
	var unhealthyEvaluations int
	provider := blockPerNodeAPIOutage(func(storageUnhealthy bool) (bool, bool) {
		if storageUnhealthy {
			unhealthyEvaluations++
		}
		return false, false
	})
	unhealthy := false
	status := func() blockpernode.ProbeStatus {
		if unhealthy {
			return blockpernode.ProbeStatus{Failures: 1 << 20}
		}
		return blockpernode.ProbeStatus{Healthy: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go runBlockPerNodeRebootLoop(ctx, manager, provider, status,
		1, 10*time.Millisecond, 10*time.Millisecond, 5*time.Minute, nil, logr.Discard())
	// Healthy storage: no evaluation with API-loss inputs ever runs.
	time.Sleep(60 * time.Millisecond)
	if unhealthyEvaluations != 0 {
		t.Fatalf("API-loss evaluations with healthy storage = %d, want 0", unhealthyEvaluations)
	}
	// Storage turns unhealthy: the evaluations run.
	unhealthy = true
	time.Sleep(60 * time.Millisecond)
	cancel()
	if unhealthyEvaluations == 0 {
		t.Fatal("the provider never saw an unhealthy storage verdict")
	}
	if manager.Committed() {
		t.Fatal("a provider reporting no API loss must never commit a reset")
	}
}

// A rejoin release without a verified enrollment binding retries the
// enrollment instead of acting on missing identity: once the enrollment
// returns a UID, the release proceeds under that binding.
func TestBlockPerNodeRejoinLoopRetriesEnrollment(t *testing.T) {
	scheme := bpnRebootScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).Build()
	releaser := &blockpernode.RejoinReleaser{
		Trust:  testAgentTrust(),
		Client: c, NodeName: bpnTestNodeName, NodeUID: "",
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}
	enrollCalls := 0
	enroll := func() string {
		enrollCalls++
		return "enrolled-uid"
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runBlockPerNodeRejoinLoop(ctx, releaser, enroll, 10*time.Millisecond, logr.Discard())

	deadline := time.Now().Add(5 * time.Second)
	for releaser.NodeUID == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if releaser.NodeUID != "enrolled-uid" {
		t.Fatalf("release identity = %q; the loop must adopt the enrollment binding", releaser.NodeUID)
	}
	if enrollCalls == 0 {
		t.Fatal("the loop never retried the enrollment")
	}
}

// The decision loop must commit the protected reset once the provider
// reports both API-loss inputs: storage unhealthy, the API unavailable
// through the grace window, and a budget that permits one attempt. The
// commitment lands in the real journal (durable arming record) and latches.
func TestBlockPerNodeRebootLoopCommitsOnCombinedOutage(t *testing.T) {
	journal := bpnJournal(t)
	manager := &blockpernode.RebootManager{
		Journal: journal, NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID,
		BootID: func() string { return readBootID().String() },
		Log:    logr.Discard(), Now: time.Now,
	}
	commitMu := sync.Mutex{}
	commitCount := 0
	manager.OnCommitted = func() { commitMu.Lock(); commitCount++; commitMu.Unlock() }
	// Load supplies the ledger the decision table consults and defaults the
	// incident and epoch providers, exactly as the wiring's startup does.
	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The provider's contract is honored by the loop test above: it runs
	// only while storage is unhealthy. Here it reports the matured inputs.
	provider := blockPerNodeAPIOutage(func(bool) (bool, bool) { return true, true })
	status := func() blockpernode.ProbeStatus {
		return blockpernode.ProbeStatus{Failures: 1 << 20}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runBlockPerNodeRebootLoop(ctx, manager, provider, status,
		1, 10*time.Millisecond, 10*time.Millisecond, 5*time.Minute, nil, logr.Discard())

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		commitMu.Lock()
		committed := manager.Committed() && commitCount == 1
		commitMu.Unlock()
		if committed {
			// The decision must be durable in the journal, with the verified
			// host boot ID the resume path compares.
			arming, err := journal.ReadArmingState(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if arming == nil || arming.Phase != bootunit.PhaseArmed ||
				arming.NodeUID != bpnTestNodeUID || arming.BeforeBootID == "" {
				t.Fatalf("journal arming = %+v; the commitment is not durable", arming)
			}
			if decision := manager.Decide(true, true, true); decision != blockpernode.DecisionNoop {
				t.Fatalf("decision after commitment = %s, want Noop", decision)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the loop never committed the combined-outage reset")
}

// Storage that recovers while the API evaluation is in flight must stop the
// commitment: the loop rechecks storage after the evaluation and never lets
// a decision ride the pre-check sample.
func TestBlockPerNodeRebootLoopRechecksStorageAfterAPIEvaluation(t *testing.T) {
	journal := bpnJournal(t)
	manager := &blockpernode.RebootManager{
		Journal: journal, NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID,
		BootID: func() string { return readBootID().String() },
		Log:    logr.Discard(), Now: time.Now,
	}
	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Storage is unhealthy on the first sample; the provider's invocation is
	// what "happens during" the evaluation, and it flips storage to healthy
	// before the evaluation returns matured inputs.
	var storageUnhealthy atomic.Bool
	storageUnhealthy.Store(true)
	status := func() blockpernode.ProbeStatus {
		if storageUnhealthy.Load() {
			return blockpernode.ProbeStatus{Failures: 1 << 20}
		}
		return blockpernode.ProbeStatus{Healthy: true}
	}
	provider := blockPerNodeAPIOutage(func(bool) (bool, bool) {
		storageUnhealthy.Store(false) // storage recovers during the check
		return true, true             // ... while the API stays unreachable
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runBlockPerNodeRebootLoop(ctx, manager, provider, status,
		1, 10*time.Millisecond, 10*time.Millisecond, 5*time.Minute, nil, logr.Discard())

	time.Sleep(150 * time.Millisecond)
	if manager.Committed() {
		t.Fatal("the loop committed a reset on a storage sample taken before the API evaluation")
	}
}

// The arming gate is wired only when the boot unit is enabled: with the
// unit disabled there is no next-boot protection to demand, and a failed
// flag write must never veto a reset the decision table permitted.
func TestStartBlockPerNodeRebootManagerGateOnlyWithBootUnit(t *testing.T) {
	scheme := bpnRebootScheme(t)
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: bpnTestNodeName, UID: bpnTestNodeUID}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(node).Build()
	oldEnabled := *bootUnitEnabled
	defer func() { *bootUnitEnabled = oldEnabled }()

	*bootUnitEnabled = false
	manager, _, _ := startBlockPerNodeRebootManager(
		context.Background(), bpnJournal(t), c, bpnTestNodeName, "cfg", "ns",
		false, RebootMethodSystemctlReboot, nil, &atomic.Bool{}, nil, nil, logr.Discard())
	if manager == nil || manager.CreateFlag != nil {
		t.Fatal("with the boot unit disabled the arming gate must not be wired")
	}

	*bootUnitEnabled = true
	manager, _, _ = startBlockPerNodeRebootManager(
		context.Background(), bpnJournal(t), c, bpnTestNodeName, "cfg", "ns",
		false, RebootMethodSystemctlReboot, nil, &atomic.Bool{}, nil, nil, logr.Discard())
	if manager == nil || manager.CreateFlag == nil {
		t.Fatal("with the boot unit enabled the arming gate must be wired")
	}
}

// bpnSpentBudgetManager builds a reboot manager whose journal already records
// this outage's autonomous attempt as spent, bound to this Node.
func bpnSpentBudgetManager(t *testing.T) *blockpernode.RebootManager {
	t.Helper()
	journal := bpnJournal(t)
	charged := time.Now().Add(-time.Hour)
	spent := budget.State{
		SchemaVersion: budget.SchemaVersion,
		HistoryKnown:  true,
		CurrentEpoch: &budget.Epoch{
			ID: "local-epoch-1", OpenedAt: charged, LastChargeAt: charged,
			AutonomousCharged: true,
		},
		Attempts: []budget.Attempt{{
			ID: "incident-1", EpochID: "local-epoch-1", Kind: budget.KindAutonomous,
			NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID, Counted: true, TS: charged,
		}},
	}
	ctx := context.Background()
	if err := journal.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) {
		next := spent
		return &next, nil
	}); err != nil {
		t.Fatal(err)
	}
	manager := &blockpernode.RebootManager{
		Journal: journal, NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID,
		BootID: func() string { return readBootID().String() },
		Log:    logr.Discard(), Now: time.Now,
	}
	if err := manager.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if manager.ReportReason() != budget.ReasonBudgetExhausted {
		t.Fatalf("seeded manager reason = %q, want %q",
			manager.ReportReason(), budget.ReasonBudgetExhausted)
	}
	return manager
}

// RHWA-2076: "Failed or expired probes and gaps in fresh observations restart
// it", and "interrupted recovery does not clear an unresolved epoch".
//
// A frozen host is the hard case. Nothing runs during the freeze: no probe
// answers, no failure is recorded, and the start of the healthy run is left
// exactly where it was. When the host comes back, the whole frozen period
// would otherwise be credited as healthy storage and hand the node its
// autonomous attempt back on evidence nobody ever collected.
func TestBlockPerNodeRebootLoopDoesNotCreditTimeTheProbeNeverAnswered(t *testing.T) {
	const period = 5 * time.Minute

	t.Run("a long gap with no probe answer keeps the attempt spent", func(t *testing.T) {
		manager := bpnSpentBudgetManager(t)
		// The probe last started three minutes ago and never came back: the
		// host was frozen. The claimed healthy run is an hour old, which on
		// its own would clear the epoch several times over.
		status := func() blockpernode.ProbeStatus {
			return blockpernode.ProbeStatus{
				Healthy:       true,
				HealthySince:  time.Now().Add(-time.Hour),
				LastAttemptAt: time.Now().Add(-3 * time.Minute),
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		go runBlockPerNodeRebootLoop(ctx, manager, nil, status,
			1, 10*time.Millisecond, 500*time.Millisecond, period, nil, logr.Discard())
		time.Sleep(80 * time.Millisecond)
		cancel()

		if manager.ReportReason() != budget.ReasonBudgetExhausted {
			t.Fatalf("reason = %q, want the attempt to stay spent: a gap nobody "+
				"observed is not healthy storage", manager.ReportReason())
		}
	})

	t.Run("an answering probe does restore the attempt", func(t *testing.T) {
		manager := bpnSpentBudgetManager(t)
		// Same claimed healthy run, but the probe is answering now, so the
		// evidence is real and the recovery period is satisfied.
		status := func() blockpernode.ProbeStatus {
			return blockpernode.ProbeStatus{
				Healthy:       true,
				HealthySince:  time.Now().Add(-time.Hour),
				LastAttemptAt: time.Now(),
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		go runBlockPerNodeRebootLoop(ctx, manager, nil, status,
			1, 10*time.Millisecond, 500*time.Millisecond, period, nil, logr.Discard())
		time.Sleep(80 * time.Millisecond)
		cancel()

		if manager.ReportReason() != "" {
			t.Fatalf("reason = %q, want the attempt restored after observed "+
				"healthy storage", manager.ReportReason())
		}
	})
}

// The startup journal reads that were refused while another admitted
// operation held the single slot do not stay unknown forever: the deferred
// recovery retries them exactly once after the slot clears, adopts the
// durable budget into the unknown-history ledger, and re-runs the strict
// requested same-boot resume.
func TestStartBlockPerNodeRebootManagerRecoversBusyStartupJournal(t *testing.T) {
	if err := initializeLogger("debug"); err != nil {
		t.Fatal(err)
	}
	scheme := bpnRebootScheme(t)
	config := bpnTestConfig("ns")
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: bpnTestNodeName, UID: bpnTestNodeUID}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(config, node).Build()
	journal := bpnJournal(t)

	// Durable history the busy startup windows must eventually find: a
	// counted autonomous charge, an AUTONOMOUS same-boot arming marker
	// (the decision a previous process of this boot chose - exactly what
	// the deferred recovery must resume), and a retained requested record
	// for the CURRENT boot.
	if err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
		charged := budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
		charged.CurrentEpoch = &budget.Epoch{ID: "epoch-startup", AutonomousCharged: true}
		charged.Attempts = []budget.Attempt{{
			ID: "incident-startup", EpochID: "epoch-startup", Kind: budget.KindAutonomous,
			NodeUID: string(bpnTestNodeUID), ConfigUID: bpnTestConfigUID,
			BootID: currentHostBootID(), Counted: true,
		}}
		return &charged, nil
	}); err != nil {
		t.Fatal(err)
	}
	seededAccounting := func() *budget.State {
		charged := budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
		charged.CurrentEpoch = &budget.Epoch{ID: "epoch-startup", AutonomousCharged: true}
		charged.Attempts = []budget.Attempt{{
			ID: "incident-startup", EpochID: "epoch-startup", Kind: budget.KindAutonomous,
			NodeUID: string(bpnTestNodeUID), ConfigUID: bpnTestConfigUID,
			BootID: currentHostBootID(), Counted: true,
		}}
		return &charged
	}
	if err := journal.SaveRequestedDecision(context.Background(), bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
		IncidentID: "cr-startup", NodeUID: string(bpnTestNodeUID), ConfigUID: bpnTestConfigUID,
		BeforeBootID: currentHostBootID(),
	}, bootunit.RequestedSaveHooks{
		Accounting: seededAccounting,
	}); err != nil {
		t.Fatal(err)
	}

	// Hold the journal's single admission slot deterministically while the
	// startup reads run.
	held := make(chan struct{})
	holderDone := make(chan struct{})
	go func() {
		defer close(holderDone)
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
			err := journal.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) {
				// Hold the slot without writing: a nil result commits no
				// mutation, so the release leaves the seeded durable
				// history exactly as the deferred recovery must find it.
				<-held
				return nil, nil
			})
			cancel()
			if !errors.Is(err, bootunit.ErrJournalBusy) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	time.Sleep(100 * time.Millisecond)

	// Shrink the bounded startup wait so the busy startup path completes
	// quickly and the deferred recovery runs after the release below.
	oldWait := journalStartupAdmissionWait
	journalStartupAdmissionWait = 100 * time.Millisecond
	defer func() { journalStartupAdmissionWait = oldWait }()

	var rebootCommitted atomic.Bool
	var stopFeedMu sync.Mutex
	stopFeedCount := 0
	stopFeed := func() {
		stopFeedMu.Lock()
		stopFeedCount++
		stopFeedMu.Unlock()
	}
	var events []string
	var eventsMu sync.Mutex
	manager, requestedExecutor, _ := startBlockPerNodeRebootManager(
		context.Background(), journal, c, bpnTestNodeName, "cfg", "ns",
		false, RebootMethodSystemctlReboot, stopFeed,
		&rebootCommitted,
		func(eventType, reason, message string) {
			eventsMu.Lock()
			events = append(events, reason)
			eventsMu.Unlock()
		},
		nil, logger)
	if manager == nil {
		t.Fatal("a journal must produce a reboot manager")
	}
	if requestedExecutor == nil {
		t.Fatal("the requested executor must exist")
	}
	if !manager.Ledger.HistoryUnknown() {
		t.Fatal("the busy startup must leave the budget unknown until the slot clears")
	}
	if !manager.Ledger.PermitsAutonomous() {
		t.Fatal("an unknown budget must permit while it is unknown")
	}

	// Clear the slot: the deferred recovery adopts the durable budget and
	// resumes the retained same-boot request.
	close(held)
	<-holderDone
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) &&
		(!requestedExecutor.OwnsChoiceOfBoot("cr-startup", currentHostBootID()) ||
			manager.Ledger.HistoryUnknown() ||
			!manager.Committed()) {
		time.Sleep(10 * time.Millisecond)
	}
	if manager.Ledger.HistoryUnknown() {
		t.Fatal("the deferred recovery never adopted the durable budget")
	}
	if manager.Ledger.PermitsAutonomous() {
		t.Fatal("the adopted autonomous charge must block further autonomous attempts")
	}
	if !requestedExecutor.OwnsChoiceOfBoot("cr-startup", currentHostBootID()) {
		t.Fatal("the deferred recovery never resumed the strict same-boot requested choice")
	}
	// The requested decision owns the active marker in this scenario: the
	// autonomous loose-match resume correctly refuses to resume a
	// requested-source marker, because the strict retained-record path
	// already recovered the boot's actual current decision above.
	if manager.Committed() {
		t.Fatal("the autonomous loose-match resume adopted a requested-source marker")
	}
}

// The reviewer's scenario: an AUTONOMOUS same-boot decision (the reset a
// previous process of this boot chose) is invisible to the busy startup
// windows. The deferred recovery must resume it after the slot clears:
// feeds withhold exactly once, the committed flag latches, and NO software
// command runs - the recovery resumes the decision, it never re-executes.
func TestStartBlockPerNodeRebootManagerRecoversBusyStartupAutonomous(t *testing.T) {
	if err := initializeLogger("info"); err != nil {
		t.Fatal(err)
	}
	scheme := bpnRebootScheme(t)
	config := bpnTestConfig("ns")
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: bpnTestNodeName, UID: bpnTestNodeUID}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(config, node).Build()
	journal := bpnJournal(t)

	if err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
		charged := budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
		charged.CurrentEpoch = &budget.Epoch{ID: "epoch-startup", AutonomousCharged: true}
		charged.Attempts = []budget.Attempt{{
			ID: "incident-startup", EpochID: "epoch-startup", Kind: budget.KindAutonomous,
			NodeUID: string(bpnTestNodeUID), ConfigUID: bpnTestConfigUID,
			BootID: currentHostBootID(), Counted: true,
		}}
		return &charged, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := journal.WriteArmingState(context.Background(), &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceAutonomous,
		NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID,
		IncidentID: "incident-startup", BeforeBootID: currentHostBootID(),
	}); err != nil {
		t.Fatal(err)
	}

	held := make(chan struct{})
	holderDone := make(chan struct{})
	go func() {
		defer close(holderDone)
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
			err := journal.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) {
				<-held
				return nil, nil
			})
			cancel()
			if !errors.Is(err, bootunit.ErrJournalBusy) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	time.Sleep(100 * time.Millisecond)

	oldWait := journalStartupAdmissionWait
	journalStartupAdmissionWait = 100 * time.Millisecond
	defer func() { journalStartupAdmissionWait = oldWait }()

	var rebootCommitted atomic.Bool
	stopFeedMu := sync.Mutex{}
	stopFeedCount := 0
	reboots := 0
	manager, _, _ := startBlockPerNodeRebootManager(
		context.Background(), journal, c, bpnTestNodeName, "cfg", "ns",
		false, RebootMethodSystemctlReboot, func() {
			stopFeedMu.Lock()
			stopFeedCount++
			stopFeedMu.Unlock()
		},
		&rebootCommitted,
		nil,
		&chosenExecution{invoke: func(reason string, started func()) { reboots++ }},
		logger)
	if manager == nil {
		t.Fatal("a journal must produce a reboot manager")
	}
	if manager.Committed() {
		t.Fatal("the busy startup must not resume the decision before the slot clears")
	}
	if !manager.Ledger.HistoryUnknown() {
		t.Fatal("the busy startup must run on unknown history until the slot clears")
	}

	close(held)
	<-holderDone
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !manager.Committed() {
		time.Sleep(10 * time.Millisecond)
	}
	if !manager.Committed() || !rebootCommitted.Load() {
		t.Fatal("the deferred recovery never resumed the autonomous same-boot decision")
	}
	if manager.Ledger.HistoryUnknown() {
		t.Fatal("the deferred recovery never adopted the durable autonomous charge")
	}
	if manager.Ledger.PermitsAutonomous() {
		t.Fatal("the adopted autonomous charge must block further autonomous attempts")
	}
	if stopFeedCount != 1 {
		t.Fatalf("the resumed autonomous decision stopped feeds %d times", stopFeedCount)
	}
	if reboots != 0 {
		t.Fatalf("the resumed autonomous decision invoked %d software commands; the resume runs none", reboots)
	}
}

// The reviewer's protection drills for the deferred startup recovery, in
// two interleavings:
//
//  1. The exit seals BEFORE the recovery proves the decision: the sealed
//     coordinator refuses the resume's protection latch, the resume aborts
//     without stopping feeds or publishing the committed flag, the close
//     decision disarms - the safe edge - and the journal keeps the decision
//     for the next boot's startup recovery.
//
//  2. The recovery proves the decision and latches its protection BEFORE
//     the blocking CreateFlag call, which then blocks PAST the exit's
//     bounded caller drain: the latch (not the committed flag, which has
//     not published yet) is what the close decision reads, and it
//     preserves - the resume completes behind its own protection once the
//     flag call returns.
func TestDeferredStartupRecoveryCoordinatesWithShutdown(t *testing.T) {
	if err := initializeLogger("info"); err != nil {
		t.Fatal(err)
	}

	setup := func() (*bootunit.Journal, *blockpernode.RebootManager, *blockpernode.RequestedExecutor,
		*budget.Ledger, *chosenExecution, chan struct{}, chan struct{}, *atomic.Bool, *int) {
		journal := bpnJournal(t)
		if err := journal.WriteArmingState(context.Background(), &bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceAutonomous,
			NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID,
			IncidentID: "incident-shutdown-race", BeforeBootID: currentHostBootID(),
		}); err != nil {
			t.Fatal(err)
		}
		if err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			charged := budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
			charged.CurrentEpoch = &budget.Epoch{ID: "epoch-race", AutonomousCharged: true}
			charged.Attempts = []budget.Attempt{{
				ID: "incident-shutdown-race", EpochID: "epoch-race", Kind: budget.KindAutonomous,
				NodeUID: string(bpnTestNodeUID), ConfigUID: bpnTestConfigUID,
				BootID: currentHostBootID(), Counted: true,
			}}
			return &charged, nil
		}); err != nil {
			t.Fatal(err)
		}
		held := make(chan struct{})
		holderDone := make(chan struct{})
		go func() {
			defer close(holderDone)
			for {
				ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
				err := journal.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) {
					<-held
					return nil, nil
				})
				cancel()
				if !errors.Is(err, bootunit.ErrJournalBusy) {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		time.Sleep(100 * time.Millisecond)

		invocation := newChosenExecution(func(reason string, started func()) {})
		coordinator := invocation.coordinator
		var rebootCommitted atomic.Bool
		stopFeeds := 0
		manager := &blockpernode.RebootManager{
			Journal:      journal,
			NodeUID:      bpnTestNodeUID,
			ConfigUID:    bpnTestConfigUID,
			BootID:       func() string { return currentHostBootID() },
			Log:          logr.Discard(),
			StopFeeding:  func() { stopFeeds++ },
			OnCommitted:  func() { rebootCommitted.Store(true) },
			Preservation: coordinator,
			Reboot:       func(reason string) {},
		}
		shared := blockpernode.NewChoiceState()
		manager.UseChoiceState(shared)
		requestedExecutor := &blockpernode.RequestedExecutor{
			BootID:     func() string { return currentHostBootID() },
			NewEpoch:   func() (string, error) { return "local-race", nil },
			Log:        logr.Discard(),
			Invocation: coordinator,
		}
		requestedExecutor.UseChoiceState(shared)
		ledger := budget.NewLedger(nil, nil)
		return journal, manager, requestedExecutor, ledger, invocation, held, holderDone, &rebootCommitted, &stopFeeds
	}

	run := func(journal *bootunit.Journal, manager *blockpernode.RebootManager,
		requestedExecutor *blockpernode.RequestedExecutor, ledger *budget.Ledger,
		invocation *chosenExecution) chan struct{} {
		recoveryDone := make(chan struct{})
		go func() {
			defer close(recoveryDone)
			deferredStartupJournalRecovery(
				journal, ledger, requestedExecutor, manager,
				string(bpnTestNodeUID), bpnTestConfigUID,
				context.Background(), nil, invocation, logr.Discard())
		}()
		return recoveryDone
	}

	t.Run("seal before proof aborts the resume", func(t *testing.T) {
		journal, manager, executor, ledger, invocation, held, holderDone, committed, stopFeeds :=
			setup()
		coordinator := invocation.coordinator
		recoveryDone := run(journal, manager, executor, ledger, invocation)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !coordinator.RecoveryCallersRunning() {
			time.Sleep(5 * time.Millisecond)
		}
		if !coordinator.RecoveryCallersRunning() {
			t.Fatal("the deferred recovery never registered as a shutdown caller")
		}
		coordinator.Seal()
		close(held)
		<-holderDone
		select {
		case <-recoveryDone:
		case <-time.After(5 * time.Second):
			t.Fatal("the deferred recovery never finished after release")
		}
		if manager.Committed() || committed.Load() || *stopFeeds != 0 {
			t.Fatalf("the sealed resume latched: committed=%v flag=%v stopFeeds=%d",
				manager.Committed(), committed.Load(), *stopFeeds)
		}
		if blockPerNodeShutdownPreserved(committed, coordinator) {
			t.Fatal("an aborted resume kept the watchdog armed behind the close decision")
		}
		// The journal keeps the decision: a fresh manager still resumes it.
		if marker, err := journal.ReadArmingState(context.Background()); err != nil || marker == nil {
			t.Fatalf("the durable decision did not survive the aborted resume: (%v, %v)", marker, err)
		}
	})

	t.Run("a blocking CreateFlag preserves behind the latch", func(t *testing.T) {
		journal, manager, executor, ledger, invocation, held, holderDone, committed, stopFeeds :=
			setup()
		coordinator := invocation.coordinator
		flagGate := make(chan struct{})
		flagStarted := make(chan struct{})
		manager.CreateFlag = func() error {
			close(flagStarted)
			<-flagGate // blocks past the exit's caller drain
			return nil
		}
		recoveryDone := run(journal, manager, executor, ledger, invocation)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !coordinator.RecoveryCallersRunning() {
			time.Sleep(5 * time.Millisecond)
		}
		if !coordinator.RecoveryCallersRunning() {
			t.Fatal("the deferred recovery never registered as a shutdown caller")
		}
		close(held)
		<-holderDone
		// The recovery proceeds: latch (before CreateFlag), then blocks.
		select {
		case <-flagStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("the recovery never reached its blocking flag call")
		}

		// The exit: seal, drain with a SHORT bound (CreateFlag still
		// blocked, the caller unresolved), then the close decision.
		coordinator.Seal()
		drainDone := make(chan bool, 1)
		go func() {
			drainDone <- coordinator.ResolveRecoveryCallers(150 * time.Millisecond)
		}()
		select {
		case <-drainDone:
		case <-time.After(3 * time.Second):
			t.Fatal("the drain never expired past the blocked flag call")
		}
		// The latch - taken BEFORE the blocking call - preserves where the
		// committed flag (not yet published) could not.
		if !blockPerNodeShutdownPreserved(committed, coordinator) {
			t.Fatal("the close decision disarmed behind a latched resume blocked in CreateFlag")
		}
		if committed.Load() || *stopFeeds != 0 {
			t.Fatalf("the blocked resume published early: committed=%v stopFeeds=%d",
				committed.Load(), *stopFeeds)
		}

		// Release: the resume completes behind its own protection.
		close(flagGate)
		select {
		case <-recoveryDone:
		case <-time.After(5 * time.Second):
			t.Fatal("the deferred recovery never finished after the flag call returned")
		}
		if !manager.Committed() || !committed.Load() || *stopFeeds != 1 {
			t.Fatalf("the resumed decision completed wrong: committed=%v flag=%v stopFeeds=%d",
				manager.Committed(), committed.Load(), *stopFeeds)
		}
	})
}
