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
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/nodestate"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// journalAgent returns an agent wired only with what the journal helpers use.
// They deliberately touch nothing else, which is what lets a test exercise
// them without a cluster, a watchdog or a storage device.
func journalAgent(t *testing.T) (*SBRAgent, *bootunit.Journal) {
	t.Helper()
	j, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatalf("NewJournal: %v", err)
	}
	return &SBRAgent{
		journal:             j,
		nodeUID:             "node-uid-1",
		heartbeatDevicePath: "/dev/sbr",
	}, j
}

// stubArmingFlag replaces the real gate creation for the duration of a test
// and reports how often it was called. The real function writes to the host's
// state root, which a unit test must never touch: on a root CI runner it would
// create /var/lib/medik8s/state/sbr-armed, and everywhere else it fails
// silently, which makes the test's own behavior depend on who runs it.
func stubArmingFlag(t *testing.T) *int {
	t.Helper()
	flags := 0
	orig := createArmingFlag
	createArmingFlag = func() error {
		flags++
		return nil
	}
	t.Cleanup(func() { createArmingFlag = orig })
	return &flags
}

func TestRecordFenceDecisionWritesArmingStateAndOpensTheGate(t *testing.T) {
	agent, j := journalAgent(t)
	agent.recorderObject = &corev1.Node{ObjectMeta: metav1.ObjectMeta{UID: "config-uid-1"}}
	flags := stubArmingFlag(t)

	agent.recordFenceDecision(bootunit.SourceAutonomous, "storage unhealthy", "")

	if *flags != 1 {
		t.Errorf("gate opened %d times, want 1", *flags)
	}

	got, err := j.ReadArmingState(context.Background())
	if err != nil {
		t.Fatalf("ReadArmingState: %v", err)
	}
	if got == nil {
		t.Fatal("no arming state was recorded")
	}
	if got.Phase != bootunit.PhaseArmed {
		t.Errorf("phase = %q, want %q", got.Phase, bootunit.PhaseArmed)
	}
	if got.NodeUID != "node-uid-1" {
		t.Errorf("nodeUID = %q, want the agent's cached value", got.NodeUID)
	}
	if got.ConfigUID != "config-uid-1" {
		t.Errorf("configUID = %q, want the config the agent runs under", got.ConfigUID)
	}
	if got.Source != "Autonomous" {
		t.Errorf("source = %q, want Autonomous for a failure-driven fence", got.Source)
	}
	if len(got.IncidentID) != 2*bootunit.IncidentIDBytes {
		t.Errorf("incident ID %q is not a %d-byte hex identifier", got.IncidentID, bootunit.IncidentIDBytes)
	}
	if got.BeforeBootID == "" {
		t.Error("the decision carries no boot ID; the next start cannot tell it apart from a real reboot")
	}
}

func TestRecordFenceDecisionRecordsTheRequestedSource(t *testing.T) {
	agent, j := journalAgent(t)
	flags := stubArmingFlag(t)

	// A fence requested through a remediation (a peer's fence message) must
	// be distinguishable in the journal from an autonomous one: the release
	// protocol and the budget accounting treat the two differently.
	agent.recordFenceDecision(bootunit.SourceRequested, "fence message received", "")

	if *flags != 1 {
		t.Errorf("gate opened %d times, want 1", *flags)
	}

	got, err := j.ReadArmingState(context.Background())
	if err != nil {
		t.Fatalf("ReadArmingState: %v", err)
	}
	if got == nil || got.Source != bootunit.SourceRequested {
		t.Errorf("source = %v, want %q recorded verbatim", got, bootunit.SourceRequested)
	}
}

func TestRecordFenceDecisionOpensNoGateWithoutAJournal(t *testing.T) {
	agent := &SBRAgent{}
	flags := stubArmingFlag(t)

	agent.recordFenceDecision(bootunit.SourceAutonomous, "storage unhealthy", "")

	if *flags != 0 {
		t.Error("a gate must never be opened without a journal behind it")
	}
}

func TestResumePendingRebootDecisionKeepsADecisionFromThisBoot(t *testing.T) {
	agent, j := journalAgent(t)
	ctx := context.Background()

	// A decision written in the boot we are still running in: the agent died
	// between the write and the reboot. The decision must be kept and watchdog
	// petting withheld, because peers may already have applied OOS on their
	// own deadline.
	before := currentHostBootID()
	if before == "" {
		t.Skip("no host boot ID available on this platform")
	}
	if err := j.WriteArmingState(ctx, &bootunit.ArmingState{
		Version:      1,
		Phase:        bootunit.PhaseArmed,
		NodeUID:      "node-uid-1",
		IncidentID:   "incident-1",
		BeforeBootID: before,
	}); err != nil {
		t.Fatalf("WriteArmingState: %v", err)
	}

	agent.resumePendingRebootDecision()

	got, err := j.ReadArmingState(ctx)
	if err != nil {
		t.Fatalf("ReadArmingState: %v", err)
	}
	if got == nil {
		t.Fatal("the decision was dropped; the armed watchdog would be re-fed and the reboot abandoned")
	}
	if !agent.isSelfFenceDetected() {
		t.Error("watchdog petting was not withheld, so the armed watchdog cannot complete the reboot")
	}
	if !agent.fenceDecisionRecorded {
		t.Error("the decision was not latched; a later fence path could rewrite it with a new incident ID")
	}
}

func TestResumePendingRebootDecisionReportsTheResumedDecision(t *testing.T) {
	agent, j := journalAgent(t)
	rec := record.NewFakeRecorder(1)
	agent.recorder = rec
	agent.recorderObject = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node"}}

	ctx := context.Background()
	before := currentHostBootID()
	if before == "" {
		t.Skip("no host boot ID available on this platform")
	}
	if err := j.WriteArmingState(ctx, &bootunit.ArmingState{
		Version:      1,
		Phase:        bootunit.PhaseArmed,
		NodeUID:      "node-uid-1",
		IncidentID:   "incident-3",
		BeforeBootID: before,
		Source:       bootunit.SourceAutonomous,
	}); err != nil {
		t.Fatalf("WriteArmingState: %v", err)
	}

	agent.resumePendingRebootDecision()

	select {
	case ev := <-rec.Events:
		if !strings.Contains(ev, EventReasonRebootDecisionResumed) {
			t.Errorf("event %q does not carry reason %s", ev, EventReasonRebootDecisionResumed)
		}
		if !strings.Contains(ev, "incident-3") {
			t.Errorf("event %q does not identify the resumed incident", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event was emitted for a resumed reboot decision")
	}
}

func TestResumePendingRebootDecisionLeavesAnEarlierBootsDecision(t *testing.T) {
	agent, j := journalAgent(t)
	rec := record.NewFakeRecorder(1)
	agent.recorder = rec
	agent.recorderObject = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node"}}
	ctx := context.Background()

	if err := j.WriteArmingState(ctx, &bootunit.ArmingState{
		Version:      1,
		Phase:        bootunit.PhaseArmed,
		NodeUID:      "node-uid-1",
		IncidentID:   "incident-2",
		BeforeBootID: "a-different-boot",
	}); err != nil {
		t.Fatalf("WriteArmingState: %v", err)
	}

	agent.resumePendingRebootDecision()

	got, err := j.ReadArmingState(ctx)
	if err != nil {
		t.Fatalf("ReadArmingState: %v", err)
	}
	if got == nil {
		t.Fatal("a decision recorded for an earlier boot was erased before the boot unit could read it")
	}
	if agent.isSelfFenceDetected() {
		t.Error("an earlier boot's decision must not withhold watchdog petting in this boot")
	}
	select {
	case ev := <-rec.Events:
		t.Errorf("an earlier boot's decision emitted %q, want no event", ev)
	default:
	}
}

func TestRecordHeartbeatWriteWritesOnlyOnChange(t *testing.T) {
	agent, j := journalAgent(t)
	ctx := context.Background()

	agent.recordHeartbeatWrite(time.Millisecond, nil)
	agent.recordHeartbeatWrite(time.Millisecond, nil)
	agent.recordHeartbeatWrite(time.Millisecond, context.DeadlineExceeded)
	agent.recordHeartbeatWrite(time.Millisecond, context.DeadlineExceeded)

	// Four observations, two verdicts: healthy, then failing. The boot unit
	// reads the newest entry and needs nothing more, and the node's root
	// filesystem does not get a write per heartbeat.
	if got := ioEntryCount(t, j); got != 2 {
		t.Errorf("recorded %d I/O entries for 4 observations, want 2 (one per transition)", got)
	}
	if snap := j.ReadForArming(ctx, ""); !snap.StorageWasUnhealthy() {
		t.Error("the newest outcome is a failure, storage must read as unhealthy")
	}

	// A transition back is recorded as well.
	agent.recordHeartbeatWrite(time.Millisecond, nil)
	if got := ioEntryCount(t, j); got != 3 {
		t.Errorf("recorded %d I/O entries, want 3 after the recovery", got)
	}
	if snap := j.ReadForArming(ctx, ""); snap.StorageWasUnhealthy() {
		t.Error("a recovered write must clear the unhealthy verdict")
	}
}

// ioEntryCount reads the journal file the way a post-mortem would and counts
// the diagnostic ring, so a test can prove that unchanged outcomes are not
// written.
func ioEntryCount(t *testing.T, j *bootunit.Journal) int {
	t.Helper()
	raw, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatalf("read journal %s: %v", j.Path(), err)
	}
	var doc struct {
		IO []json.RawMessage `json:"io"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode journal: %v", err)
	}
	return len(doc.IO)
}

// TestSetSBRHealthyRecordsVerdictTransitions pins the agent half of the
// arming evidence: the storage verdict reaches the journal exactly on
// transitions, so the boot unit reads the published verdict after an unclean
// shutdown instead of the raw outcome of the last write.
func TestSetSBRHealthyRecordsVerdictTransitions(t *testing.T) {
	agent, j := journalAgent(t)
	ctx := context.Background()

	// The agent starts unhealthy (zero value); the first healthy verdict is
	// a transition and must be recorded.
	agent.setSBRHealthy(true)
	snap := j.ReadForArming(ctx, "")
	if snap.StorageWasUnhealthy() {
		t.Fatal("a healthy verdict must be recorded as healthy")
	}

	// The threshold crossing is the transition that matters: unhealthy.
	agent.setSBRHealthy(false)
	snap = j.ReadForArming(ctx, "")
	if !snap.StorageWasUnhealthy() {
		t.Fatal("an unhealthy verdict must be recorded as unhealthy")
	}

	// Repeated verdicts are not transitions and must not write: a healthy
	// node must not touch its journal once per heartbeat.
	res, err := j.Revision(ctx)
	if err != nil {
		t.Fatalf("read revision: %v", err)
	}
	agent.setSBRHealthy(false)
	if got, err := j.Revision(ctx); err != nil || got != res {
		t.Fatalf("revision moved from %d to %d (%v); a repeated verdict must not write", res, got, err)
	}

	// Recovery is a transition again.
	agent.setSBRHealthy(true)
	snap = j.ReadForArming(ctx, "")
	if snap.StorageWasUnhealthy() {
		t.Fatal("a recovered verdict must be recorded as healthy")
	}
}

// TestResumeRejectsForeignNodeUID pins the identity gate on the resume path:
// a decision recorded for a DIFFERENT Node object must not drive this host's
// watchdog — the cluster replaced the Node (deleting it is itself the
// evacuation), and completing the old Node's reboot now would fence the new
// incarnation for an incident it never had. Only a known-and-different pair
// is rejected; an unknown binding on either side cannot be validated and the
// resume proceeds on the host-level evidence.
func TestResumeRejectsForeignNodeUID(t *testing.T) {
	for _, tc := range []struct {
		name        string
		agentUID    string
		decisionUID string
		wantResume  bool
	}{
		{"both known and different: rejected", "uid-current", "uid-old", false},
		{"both known and equal: resumed", "uid-same", "uid-same", true},
		{"unknown decision binding: resumed", "uid-current", "", true},
		{"unknown current binding: resumed", "", "uid-old", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent, j := journalAgent(t)
			agent.nodeUID = tc.agentUID
			ctx := context.Background()

			boot := currentHostBootID()
			if boot == "" {
				t.Skip("cannot read the host boot ID on this platform")
			}
			arming := &bootunit.ArmingState{
				Version:      1,
				Phase:        bootunit.PhaseArmed,
				NodeUID:      tc.decisionUID,
				IncidentID:   "incident-f",
				BeforeBootID: boot,
				Source:       bootunit.SourceRequested,
			}
			if err := j.WriteArmingState(ctx, arming); err != nil {
				t.Fatalf("WriteArmingState: %v", err)
			}

			agent.resumePendingRebootDecision()
			if got := agent.fenceDecisionRecorded; got != tc.wantResume {
				t.Fatalf("fenceDecisionRecorded = %v, want %v", got, tc.wantResume)
			}
		})
	}
}

// The reset budget needs this Node's UID even when the boot unit is disabled
// (its default), so the UID is read independently of the unit.
func TestResolveNodeUID(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-uid-1"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(node).Build()

	if got := resolveNodeUID(context.Background(), c, "worker-1"); got != "node-uid-1" {
		t.Fatalf("resolveNodeUID = %q, want node-uid-1", got)
	}
	// An unreachable API leaves the binding unknown rather than inventing one.
	if got := resolveNodeUID(context.Background(), failingClient{}, "worker-1"); got != "" {
		t.Fatalf("resolveNodeUID on a failing client = %q, want empty", got)
	}
	if got := resolveNodeUID(context.Background(), c, ""); got != "" {
		t.Fatalf("resolveNodeUID without a node name = %q, want empty", got)
	}
}

// An epoch charged by a replaced Node must not limit the new one, including on
// the disabled-boot-unit path where the UID comes from resolveNodeUID rather
// than from the unit.
func TestLoadBudgetLedgerDropsAnEpochFromAReplacedNode(t *testing.T) {
	j, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// The predecessor charged this host's only autonomous attempt.
	stale := budget.State{
		SchemaVersion: budget.SchemaVersion,
		CurrentEpoch:  &budget.Epoch{ID: "local-old", AutonomousCharged: true, LastChargeAt: time.Now()},
		Attempts: []budget.Attempt{{
			ID: "incident-old", EpochID: "local-old", Kind: budget.KindAutonomous,
			NodeUID: "old-node-uid", Counted: true,
		}},
	}
	if err := j.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) {
		return &stale, nil
	}); err != nil {
		t.Fatal(err)
	}

	agent := &SBRAgent{
		journal:        j,
		nodeName:       "worker-1",
		nodeUID:        "new-node-uid",
		recorder:       record.NewFakeRecorder(8),
		recorderObject: &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1"}},
	}
	ledger := agent.loadBudgetLedger()
	if ledger == nil {
		t.Fatal("a journal-backed agent must get a ledger")
	}
	if !ledger.PermitsAutonomous() {
		t.Fatal("the replacement Node inherited its predecessor's spent budget")
	}
}

// The startup wiring itself is covered: with the boot unit disabled (its
// default) the UID comes from a direct Node read, and that binding is what lets
// the loaded ledger drop an epoch charged by a replaced Node.
func TestStartupNodeUIDWiringDropsAForeignEpochWhenTheBootUnitIsOff(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "new-node-uid"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(node).Build()

	// The boot unit reported nothing: it is disabled by default.
	if got := startupNodeUID(context.Background(), c, "worker-1", ""); got != "new-node-uid" {
		t.Fatalf("startupNodeUID = %q, want the UID read from the Node", got)
	}
	// When the unit did report one, it wins and no extra read happens.
	if got := startupNodeUID(context.Background(), failingClient{}, "worker-1", "from-unit"); got != "from-unit" {
		t.Fatalf("startupNodeUID = %q, want the boot unit's value", got)
	}

	j, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	stale := budget.State{
		SchemaVersion: budget.SchemaVersion,
		CurrentEpoch:  &budget.Epoch{ID: "local-old", AutonomousCharged: true, LastChargeAt: time.Now()},
		Attempts: []budget.Attempt{{
			ID: "incident-old", EpochID: "local-old", Kind: budget.KindAutonomous,
			NodeUID: "old-node-uid", Counted: true,
		}},
	}
	if err := j.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
		return &stale, nil
	}); err != nil {
		t.Fatal(err)
	}

	agent := &SBRAgent{
		journal:        j,
		nodeName:       "worker-1",
		nodeUID:        startupNodeUID(context.Background(), c, "worker-1", ""),
		recorder:       record.NewFakeRecorder(8),
		recorderObject: &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1"}},
	}
	if ledger := agent.loadBudgetLedger(); ledger == nil || !ledger.PermitsAutonomous() {
		t.Fatal("the replaced Node inherited its predecessor's spent budget through the startup wiring")
	}
}

// A storage-verdict transition refused by the journal's single-op admission
// is retained and retried on the observation cadence - the boot unit's
// evidence for a healthy-to-unhealthy transition cannot vanish for a whole
// boot because the journal happened to be busy at the transition instant. A
// later, different verdict replaces the retained one, and a non-busy failure
// gives the retry up.
func TestStorageVerdictSurvivesBusyJournalAdmission(t *testing.T) {
	if err := initializeLogger("info"); err != nil {
		t.Fatal(err)
	}
	journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}

	// Occupy the journal's admission deterministically: an admitted
	// budget mutation blocks on this channel after its caller deadline
	// already expired, so every journal caller is refused busy until the
	// channel closes.
	held := make(chan struct{})
	holderDone := make(chan struct{})
	go func() {
		defer close(holderDone)
		// The holder retries its admission: a probe racing its first
		// attempt can briefly hold the slot and busy-refuse the holder.
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
			err := journal.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) {
				<-held
				empty := budget.State{}
				return &empty, nil
			})
			cancel()
			if !errors.Is(err, bootunit.ErrJournalBusy) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	// Give the holder the head start it needs to win admission.
	time.Sleep(100 * time.Millisecond)

	untilBusy := func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := journal.ReadBudgetState(ctx)
		return errors.Is(err, bootunit.ErrJournalBusy) || errors.Is(err, bootunit.ErrJournalWaitExpired)
	}
	for i := 0; i < 100 && !untilBusy(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !untilBusy() {
		t.Fatal("the blocking holder never occupied journal admission")
	}

	agent := &SBRAgent{journal: journal}
	// A zero-value agent already reads healthy: the first transition
	// re-asserts the healthy verdict, the second publishes the unhealthy
	// transition. Both run while admission is busy, so the retained
	// pending entry must carry the LATEST (unhealthy) verdict.

	agent.setSBRHealthy(true)
	agent.setSBRHealthy(false)
	agent.verdictWriteMutex.Lock()
	pending := agent.unrecordedVerdict
	agent.verdictWriteMutex.Unlock()
	if pending == nil {
		t.Fatal("the busy-refused verdict transition was dropped instead of retained")
	}
	if pending.Status != "True" || pending.Reason != "StorageFailuresExceededThreshold" {
		t.Fatalf("retained verdict = %+v, want the unhealthy transition", *pending)
	}

	// Release admission and flush the retained verdict on the observation
	// cadence hook.
	close(held)
	<-holderDone
	journal.WaitForAdmittedWork()
	agent.retryUnrecordedVerdict()
	agent.verdictWriteMutex.Lock()
	stillPending := agent.unrecordedVerdict
	agent.verdictWriteMutex.Unlock()
	if stillPending != nil {
		t.Fatalf("the retained verdict did not flush once admission freed: %+v", *stillPending)
	}
	// The disk now carries the unhealthy transition as the boot unit's
	// evidence: the boot unit's arming snapshot reads the storage verdict
	// the transition published.
	snap := journal.ReadForArming(context.Background(), "")
	if !snap.StorageWasUnhealthy() {
		t.Fatalf("journal verdict shows healthy, want the retained unhealthy evidence on disk")
	}

	// A later, different transition replaces the retained verdict rather
	// than replaying an obsolete one.
	agent.setSBRHealthy(true)
	agent.verdictWriteMutex.Lock()
	pending = agent.unrecordedVerdict
	agent.verdictWriteMutex.Unlock()
	if pending != nil {
		t.Fatal("the healthy transition left a retained pending verdict behind")
	}
	snap = journal.ReadForArming(context.Background(), "")
	if snap.StorageWasUnhealthy() {
		t.Fatal("journal verdict still shows unhealthy, want the recovered verdict on disk")
	}
}

// A conclusive (non-busy) recording failure settles the verdict write like
// every other best-effort journal write - and it also settles any older
// pending verdict it supersedes: leaving the obsolete entry behind would
// let the observation cadence retry later write a stale verdict AFTER the
// newer transition, leaving the disk with evidence the live state already
// replaced.
func TestSupersededPendingVerdictDoesNotSurviveAConclusiveFailure(t *testing.T) {
	if err := initializeLogger("info"); err != nil {
		t.Fatal(err)
	}
	journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	agent := &SBRAgent{journal: journal}
	// A retained pending transition from an earlier busy refusal.
	unhealthy := agent.verdictEntry(false)
	agent.unrecordedVerdict = &unhealthy
	agent.unrecordedVerdictSeq = 1

	// Corrupt the journal: every category fails closed, and the failure is
	// conclusive - not an admission-busy refusal.
	if err := os.WriteFile(journal.Path(), []byte("not a journal document"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A newer, DIFFERENT transition whose recording fails conclusively.
	healthy := agent.verdictEntry(true)
	agent.recordVerdictEntry(healthy, 2)

	agent.verdictWriteMutex.Lock()
	pending := agent.unrecordedVerdict
	agent.verdictWriteMutex.Unlock()
	if pending != nil {
		t.Fatalf("an obsolete pending verdict survived the newer conclusive failure: %+v", *pending)
	}

	// The cadence retry has nothing left to write.
	agent.retryUnrecordedVerdict()
	agent.verdictWriteMutex.Lock()
	still := agent.unrecordedVerdict
	agent.verdictWriteMutex.Unlock()
	if still != nil {
		t.Fatalf("the retry resurrected a settled verdict: %+v", *still)
	}
}

// Concurrent transitions can interleave their health and verdict locks
// freely: the decision-time sequence guarantees the DISK never regresses.
// The reviewer's exact interleave: the peer monitor decides unhealthy
// (transition 1) and pauses BEFORE recording it; a concurrent heartbeat
// decides and records healthy (transition 2); the paused peer then resumes
// and would have written the obsolete unhealthy verdict LAST on the old
// lock-serialized scheme. The sequence check drops it at the recording
// boundary, and the cadence never replays it.
func TestConcurrentVerdictTransitionsNeverRegressOnDisk(t *testing.T) {
	if err := initializeLogger("info"); err != nil {
		t.Fatal(err)
	}
	journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	agent := &SBRAgent{journal: journal}

	// The paused older transition resumes after the newer one recorded.
	agent.recordVerdictEntry(agent.verdictEntry(true), 2)
	agent.recordVerdictEntry(agent.verdictEntry(false), 1)

	snap := journal.ReadForArming(context.Background(), "")
	if snap.StorageWasUnhealthy() {
		t.Fatal("the disk regressed to the obsolete unhealthy verdict")
	}
	agent.verdictWriteMutex.Lock()
	pending := agent.unrecordedVerdict
	agent.verdictWriteMutex.Unlock()
	if pending != nil {
		t.Fatalf("the obsolete transition left a retained verdict: %+v", *pending)
	}

	// The busy-refused variant: the older transition parks as the retained
	// pending verdict (busy at seq 1), the newer healthy transition
	// records (seq 2), and the cadence retry drops the obsolete pending
	// instead of writing it after the fact.
	stale := agent.verdictEntry(false)
	agent.verdictWriteMutex.Lock()
	agent.unrecordedVerdict = &stale
	agent.unrecordedVerdictSeq = 1
	agent.verdictWriteMutex.Unlock()
	agent.recordVerdictEntry(agent.verdictEntry(true), 2)
	agent.retryUnrecordedVerdict()
	agent.verdictWriteMutex.Lock()
	pending = agent.unrecordedVerdict
	agent.verdictWriteMutex.Unlock()
	if pending != nil {
		t.Fatalf("the cadence replayed an obsolete retained verdict: %+v", *pending)
	}
	snap = journal.ReadForArming(context.Background(), "")
	if snap.StorageWasUnhealthy() {
		t.Fatal("the disk holds the obsolete unhealthy verdict after the cadence")
	}
}

// The three residual ordering windows the fourth review round found. Each
// drives the sequenced verdict path directly against the exact interleaves:
// a stale busy-refusal replacing a newer pending, a stale drop clearing a
// newer pending, and a conclusive retry failure that must advance the
// watermark so a delayed older transition can never record behind it.
func TestVerdictOrderingGapsStayClosed(t *testing.T) {
	entry := func(healthy bool) nodestate.ConditionEntry {
		if healthy {
			return nodestate.ConditionEntry{Type: bootunit.StorageUnhealthyConditionType,
				Status: "False", Reason: "StorageRecovered"}
		}
		return nodestate.ConditionEntry{Type: bootunit.StorageUnhealthyConditionType,
			Status: "True", Reason: "StorageFailuresExceededThreshold"}
	}

	t.Run("a stale busy refusal never replaces a newer pending", func(t *testing.T) {
		if err := initializeLogger("info"); err != nil {
			t.Fatal(err)
		}
		journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		agent := &SBRAgent{journal: journal}

		// The newer transition (seq 3) gets busy-refused first.
		stalled := make(chan struct{})
		holderDone := make(chan struct{})
		go func() {
			defer close(holderDone)
			for {
				ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
				err := journal.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) {
					<-stalled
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
		agent.recordVerdictEntry(entry(true), 3)
		agent.verdictWriteMutex.Lock()
		pending := agent.unrecordedVerdict
		pendingSeq := agent.unrecordedVerdictSeq
		agent.verdictWriteMutex.Unlock()
		if pending == nil || pendingSeq != 3 {
			t.Fatalf("setup: the newer pending = (%v, seq %d), want seq 3", pending != nil, pendingSeq)
		}

		// The DELAYED older transition (seq 1) now also gets busy-refused:
		// it must NOT replace the newer pending.
		agent.recordVerdictEntry(entry(false), 1)
		agent.verdictWriteMutex.Lock()
		pending = agent.unrecordedVerdict
		pendingSeq = agent.unrecordedVerdictSeq
		agent.verdictWriteMutex.Unlock()
		close(stalled)
		<-holderDone
		journal.WaitForAdmittedWork()
		if pending == nil || pendingSeq != 3 || pending.Status != "False" {
			t.Fatalf("a stale busy refusal replaced the newer pending: pending=(%v, seq %d, status %s)",
				pending != nil, pendingSeq, func() string {
					if pending != nil {
						return string(pending.Status)
					}
					return ""
				}())
		}
		// The cadence delivers the NEWER verdict.
		agent.retryUnrecordedVerdict()
		snap := journal.ReadForArming(context.Background(), "")
		if snap.StorageWasUnhealthy() {
			t.Fatal("the cadence wrote the obsolete older verdict")
		}
	})

	t.Run("a stale drop never clears a newer pending", func(t *testing.T) {
		journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		agent := &SBRAgent{journal: journal}

		// seq 2 records; seq 5 gets busy-refused into the pending slot.
		agent.recordVerdictEntry(entry(true), 2)
		stale := entry(false)
		agent.verdictWriteMutex.Lock()
		agent.unrecordedVerdict = &stale
		agent.unrecordedVerdictSeq = 5
		agent.verdictWriteMutex.Unlock()

		// A delayed seq-3 transition arrives: older than the pending (5),
		// newer than the last recorded (2). The unified guard drops it
		// without touching the pending.
		agent.recordVerdictEntry(entry(true), 3)
		agent.verdictWriteMutex.Lock()
		pending := agent.unrecordedVerdict
		pendingSeq := agent.unrecordedVerdictSeq
		agent.verdictWriteMutex.Unlock()
		if pending == nil || pendingSeq != 5 {
			t.Fatalf("a stale drop cleared the newer pending: (%v, seq %d)", pending != nil, pendingSeq)
		}
		// The cadence delivers seq 5.
		agent.retryUnrecordedVerdict()
		agent.verdictWriteMutex.Lock()
		pending = agent.unrecordedVerdict
		agent.verdictWriteMutex.Unlock()
		if pending != nil {
			t.Fatalf("the cadence never delivered the retained seq-5 verdict: %+v", *pending)
		}
	})

	t.Run("a conclusive retry failure advances the watermark", func(t *testing.T) {
		if err := initializeLogger("info"); err != nil {
			t.Fatal(err)
		}
		journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		agent := &SBRAgent{journal: journal}

		// seq 2 becomes the retained pending; the journal goes corrupt so
		// the retry fails conclusively; the watermark must still advance.
		stale := entry(false)
		agent.verdictWriteMutex.Lock()
		agent.unrecordedVerdict = &stale
		agent.unrecordedVerdictSeq = 2
		agent.verdictWriteMutex.Unlock()
		if err := os.WriteFile(journal.Path(), []byte("not a journal document"), 0o600); err != nil {
			t.Fatal(err)
		}
		agent.retryUnrecordedVerdict()
		agent.verdictWriteMutex.Lock()
		watermark := agent.lastRecordedVerdictSeq
		agent.verdictWriteMutex.Unlock()
		if watermark < 2 {
			t.Fatalf("the conclusive retry failure left the watermark at %d, want >= 2", watermark)
		}

		// A delayed older transition (seq 1) must not record behind it.
		agent.recordVerdictEntry(entry(true), 1)
		snap := journal.ReadForArming(context.Background(), "")
		if snap.StorageWasUnhealthy() {
			t.Fatal("a delayed older transition recorded after a conclusive retry failure")
		}
	})
}

// The two coverage cases the fifth review round asked for: an incoming
// sequence at or below the SETTLED sequence while a newer verdict is
// pending (the other half of the unified guard), and a steady successful
// heartbeat - through the real production hook - retrying a busy-refused
// healthy verdict.
func TestVerdictCoverageRoundFive(t *testing.T) {
	entry := func(healthy bool) nodestate.ConditionEntry {
		if healthy {
			return nodestate.ConditionEntry{Type: bootunit.StorageUnhealthyConditionType,
				Status: "False", Reason: "StorageRecovered"}
		}
		return nodestate.ConditionEntry{Type: bootunit.StorageUnhealthyConditionType,
			Status: "True", Reason: "StorageFailuresExceededThreshold"}
	}

	t.Run("a stale transition below the settled sequence keeps the newer pending", func(t *testing.T) {
		if err := initializeLogger("info"); err != nil {
			t.Fatal(err)
		}
		journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		agent := &SBRAgent{journal: journal}

		// Settled at seq 4; the newer seq 6 is busy-refused into pending.
		agent.recordVerdictEntry(entry(true), 4)
		pendingHealthy := entry(true)
		agent.verdictWriteMutex.Lock()
		agent.unrecordedVerdict = &pendingHealthy
		agent.unrecordedVerdictSeq = 6
		agent.verdictWriteMutex.Unlock()

		// The incoming seq 2 is BELOW the settled sequence: the settled
		// half of the guard drops it without touching the pending 6.
		agent.recordVerdictEntry(entry(false), 2)
		agent.verdictWriteMutex.Lock()
		pending := agent.unrecordedVerdict
		pendingSeq := agent.unrecordedVerdictSeq
		agent.verdictWriteMutex.Unlock()
		if pending == nil || pendingSeq != 6 {
			t.Fatalf("the below-settled drop cleared the newer pending: (%v, seq %d)",
				pending != nil, pendingSeq)
		}

		// The cadence delivers the retained seq-6 verdict.
		agent.retryUnrecordedVerdict()
		agent.verdictWriteMutex.Lock()
		pending = agent.unrecordedVerdict
		agent.verdictWriteMutex.Unlock()
		if pending != nil {
			t.Fatalf("the cadence never delivered the retained seq-6 verdict: %+v", *pending)
		}
		if snapshot := journal.ReadForArming(context.Background(), ""); snapshot.StorageWasUnhealthy() {
			t.Fatal("the below-settled stale transition reached the disk")
		}
	})

	t.Run("a steady successful heartbeat retries a busy-refused healthy verdict", func(t *testing.T) {
		if err := initializeLogger("info"); err != nil {
			t.Fatal(err)
		}
		journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		agent := &SBRAgent{journal: journal}
		agent.setSBRHealthy(true) // the steady healthy state: no transition ever fires again

		// The healthy transition is busy-refused and retained.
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
		agent.setSBRHealthy(false)
		agent.setSBRHealthy(true)
		agent.verdictWriteMutex.Lock()
		pending := agent.unrecordedVerdict
		agent.verdictWriteMutex.Unlock()
		if pending == nil {
			t.Fatal("setup: the healthy transition was never retained as pending")
		}

		// A steady successful heartbeat - the real production hook, called
		// by the heartbeat loop on every success - retries the retained
		// verdict while admission is still busy, then delivers it after
		// the slot clears.
		agent.recordHeartbeatSuccess()
		agent.verdictWriteMutex.Lock()
		pending = agent.unrecordedVerdict
		agent.verdictWriteMutex.Unlock()
		if pending == nil {
			t.Fatal("the heartbeat hook dropped the retained verdict while admission was busy")
		}
		close(held)
		<-holderDone
		journal.WaitForAdmittedWork()
		agent.recordHeartbeatSuccess()
		agent.verdictWriteMutex.Lock()
		pending = agent.unrecordedVerdict
		agent.verdictWriteMutex.Unlock()
		if pending != nil {
			t.Fatalf("the steady heartbeat never delivered the retained verdict: %+v", *pending)
		}
		if snapshot := journal.ReadForArming(context.Background(), ""); snapshot.StorageWasUnhealthy() {
			t.Fatal("the disk holds the obsolete unhealthy verdict after the heartbeat delivery")
		}
	})
}
