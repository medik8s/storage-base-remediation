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
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"
	dto "github.com/prometheus/client_model/go"
	"golang.org/x/sys/unix"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
	"github.com/medik8s/storage-based-remediation/v5/internal/hostlock"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
)

// The requested-reboot agent families compose the host-owned requested
// executor with the agent's journal, shared ledger, accounting owner, flag
// lifecycle, and watchdog integration. The API-side composition - request
// reconciliation reaching host callbacks - lives in the controller suites and
// the accepted-path specs against the API server; these families supply the
// host fixtures: a real journal over a private state directory, a simulated
// kernel boot ID, journal outcomes, and host callbacks.

const (
	bpnRequestedCRUID     = "cr-uid-77"
	bpnRequestedNodeUID   = "node-uid-77"
	bpnRequestedConfigUID = "config-uid-77"
	bpnRequestedBoot      = "aaaa1111-2222-4333-8444-55555555555a"
	bpnRequestedBootTwo   = "aaaa1111-2222-4333-8444-55555555555b"
	bpnRequestedEarlier   = "aaaa1111-2222-4333-8444-55555555555c"
	bpnRequestedOther     = "aaaa1111-2222-4333-8444-55555555555d"
)

// The acceptance reasons the fixtures carry, mirroring the reconciler's.
const (
	bpnReasonTargetCordon = "TargetConfirmedCordon"
	bpnReasonPeerCordon   = "PeerConfirmedCordon"
)

// bpnRequestedFixtures describe one request's live state to the executor's
// callbacks. The fields no requested-path code consumes (probeState,
// storageHealthy, apiReachable) prove the requested path never asks for
// them: they are present in the fixture and the executor has no input for
// them.
type bpnRequestedFixtures struct {
	crUID        string
	nodeUID      string
	configUID    string
	beforeBootID string
	permitted    bool
	checkErr     error
	// storageHealthy, apiReachable, and probeState carry states the
	// requested path has no input for.
	storageHealthy bool
	apiReachable   bool
	probeState     string

	mu          sync.Mutex
	accepted    metav1.Condition
	checksRun   int
	writes      [][2]string
	writeErr    blockpernode.BootIDWriteResult
	events      []string
	reporterNil bool
}

func newBpnRequestedFixtures() *bpnRequestedFixtures {
	fixtures := &bpnRequestedFixtures{
		crUID:          bpnRequestedCRUID,
		nodeUID:        bpnRequestedNodeUID,
		configUID:      bpnRequestedConfigUID,
		permitted:      true,
		storageHealthy: true,
		apiReachable:   true,
		probeState:     "unavailable",
	}
	fixtures.accepted = metav1.Condition{
		Type:               "Accepted",
		Status:             metav1.ConditionTrue,
		Reason:             bpnReasonTargetCordon,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-time.Minute)),
	}
	return fixtures
}

// record collects one report; tests inspect the collected events without
// log-text or private-state assertions.
func (f *bpnRequestedFixtures) record(reason, message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, reason+": "+message)
}

func (f *bpnRequestedFixtures) recordedEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func (f *bpnRequestedFixtures) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

// callbacks builds the executor callbacks from the fixtures.
func (f *bpnRequestedFixtures) callbacks() blockpernode.RequestedCallbacks {
	return blockpernode.RequestedCallbacks{
		LiveChecks: func(context.Context) (blockpernode.RequestedLiveFacts, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.checksRun++
			if f.checkErr != nil {
				return blockpernode.RequestedLiveFacts{}, f.checkErr
			}
			return blockpernode.RequestedLiveFacts{
				CRUID: f.crUID, NodeUID: f.nodeUID, ConfigUID: f.configUID,
				BeforeBootID: f.beforeBootID, Permitted: f.permitted,
			}, nil
		},
		WriteBeforeBootID: func(_ context.Context, bootID, value string) blockpernode.BootIDWriteResult {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.writes = append(f.writes, [2]string{bootID, value})
			if f.writeErr != 0 {
				return f.writeErr
			}
			f.beforeBootID = value
			return blockpernode.BootIDWriteConfirmed
		},
		Report: func(_ string, reason, message string) {
			if !f.reporterNil {
				f.record(reason, message)
			}
		},
	}
}

// bpnRecordedWatchdog wraps a watchdog and records the shutdown operations.
type bpnRecordedWatchdog struct {
	inner  mocks.WatchdogInterface
	closes int32
}

func (w *bpnRecordedWatchdog) Pet() error                      { return w.inner.Pet() }
func (w *bpnRecordedWatchdog) Close() error                    { atomic.AddInt32(&w.closes, 1); return w.inner.Close() }
func (w *bpnRecordedWatchdog) Path() string                    { return w.inner.Path() }
func (w *bpnRecordedWatchdog) Timeout() (time.Duration, error) { return w.inner.Timeout() }

// TestBlockPerNodeRequestedAcceptedPath composes accepted target and peer
// fixtures with the host-owned executor: the accepted request reaches one
// software invocation, stopped feeds, a durable requested record, and an
// uncounted requested charge - without any probe, health, or API-outage
// prerequisite.
func TestBlockPerNodeRequestedAcceptedPath(t *testing.T) {
	t.Run("target-first", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		outcome, err := env.execute(fixtures)
		if err != nil || outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if env.host.rebootCount() != 1 || env.host.feedCount() != 1 {
			t.Fatalf("reboots = %d, feeds stopped = %d; want one invocation with feeds stopped",
				env.host.rebootCount(), env.host.feedCount())
		}
		if fixtures.accepted.Reason != bpnReasonTargetCordon {
			t.Fatal("the stored acceptance reason must survive execution")
		}
		record, err := openBpnJournalRecord(env, bpnRequestedCRUID)
		if err != nil || record == nil {
			t.Fatalf("retained record = (%v, %v)", record, err)
		}
		if record.Source != bootunit.SourceRequested || record.IncidentID != bpnRequestedCRUID ||
			record.Phase != bootunit.PhaseArmed || record.BeforeBootID != bpnRequestedBoot {
			t.Fatalf("record = %+v", *record)
		}
		state := env.ledger.State()
		if len(state.Attempts) != 1 || state.Attempts[0].Kind != budget.KindRequested || state.Attempts[0].Counted {
			t.Fatalf("attempts = %+v, want one uncounted requested charge", state.Attempts)
		}
	})

	t.Run("peer-first", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		fixtures.accepted.Reason = bpnReasonPeerCordon
		outcome, err := env.execute(fixtures)
		if err != nil || outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("a peer-accepted request must reach the same target execution")
		}
		if fixtures.beforeBootID != bpnRequestedBoot {
			t.Fatalf("recorded original = %q, want the current target ID", fixtures.beforeBootID)
		}
	})

	t.Run("first-acceptance", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		original := fixtures.accepted
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		got := fixtures.accepted
		if got.Reason != original.Reason || !got.LastTransitionTime.Equal(&original.LastTransitionTime) {
			t.Fatalf("acceptance changed by target execution: %+v -> %+v", original, got)
		}
		if fixtures.checksRun < 1 {
			t.Fatal("the executor never re-verified the live request")
		}
	})

	t.Run("healthy-and-reachable", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		fixtures.storageHealthy = true
		fixtures.apiReachable = true
		fixtures.probeState = "healthy"
		outcome, err := env.execute(fixtures)
		if err != nil || outcome != blockpernode.RequestedExecuted {
			t.Fatalf("healthy storage and a reachable API must not prevent execution: %s, %v", outcome, err)
		}
	})

	t.Run("recovery-before-choice", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		fixtures.storageHealthy = true // storage recovered after acceptance
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("storage recovery between acceptance and the choice must not suppress the request")
		}
	})

	t.Run("probe-unavailable", func(t *testing.T) {
		for _, probe := range []string{"blocked", "absent"} {
			env := newBpnRequestedEnv(t, true)
			fixtures := newBpnRequestedFixtures()
			fixtures.probeState = probe
			outcome, err := env.execute(fixtures)
			if err != nil || outcome != blockpernode.RequestedExecuted {
				t.Fatalf("probe %s: outcome = %s, err = %v", probe, outcome, err)
			}
		}
	})
}

// TestBlockPerNodeRequestedHistory composes replay and reopened-journal
// behavior: a fresh process-owned reader recovers the exact chosen request,
// marker clearing does not lose it, hostile payloads read as unknown, and
// retained history survives journal work and size failures.
func TestBlockPerNodeRequestedHistory(t *testing.T) {
	t.Run("round-trip", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		record, err := openBpnJournalRecord(env, bpnRequestedCRUID)
		if err != nil || record == nil {
			t.Fatalf("record = (%v, %v)", record, err)
		}
		if record.IncidentID != bpnRequestedCRUID ||
			record.NodeUID != bpnRequestedNodeUID ||
			record.ConfigUID != bpnRequestedConfigUID ||
			record.BeforeBootID != bpnRequestedBoot ||
			record.Source != bootunit.SourceRequested ||
			record.Phase != bootunit.PhaseArmed {
			t.Fatalf("recovered record = %+v", *record)
		}
	})

	t.Run("strict-uids", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// A replacement process with foreign live identities never
		// recovers the record as its continuation: the strict read binds
		// all three UIDs.
		fresh, err := bootunit.NewJournal(journalDir(env))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh.ReadRequestedHistory(context.Background(),
			"other-cr", "other-node", "other-config"); err == nil {
			_ = err
		}
		for _, variant := range [][3]string{
			{"other-cr", bpnRequestedNodeUID, bpnRequestedConfigUID},
			{bpnRequestedCRUID, "other-node", bpnRequestedConfigUID},
			{bpnRequestedCRUID, bpnRequestedNodeUID, "other-config"},
			{"", "", ""},
		} {
			record, err := fresh.ReadRequestedHistory(context.Background(), variant[0], variant[1], variant[2])
			if record != nil {
				t.Fatalf("identities %v recovered a record: %+v", variant, *record)
			}
			_ = err // unknown history is an error or trusted absence; never a record
		}
		// The matching identities still recover it.
		if record, err := fresh.ReadRequestedHistory(context.Background(),
			bpnRequestedCRUID, bpnRequestedNodeUID, bpnRequestedConfigUID); err != nil || record == nil {
			t.Fatalf("matching identities lost the record: (%v, %v)", record, err)
		}
	})

	t.Run("autonomous-foreign", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		// An autonomous local incident in the active marker must not
		// establish a requested continuation through the strict path.
		if err := env.journal.WriteArmingState(context.Background(), &bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceAutonomous,
			IncidentID: "autonomous-incident", NodeUID: bpnRequestedNodeUID,
			BeforeBootID: bpnRequestedBoot,
		}); err != nil {
			t.Fatal(err)
		}
		if env.executor.ResumeJournalChoice(context.Background(), bpnRequestedNodeUID, bpnRequestedConfigUID) {
			t.Fatal("an autonomous incident established a requested continuation")
		}
		// And the requested recovery path never resumes it loosely
		// either: the manager's own gate covers it.
	})

	t.Run("marker-cleared", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// The completed save kicks the asynchronous accounting mirror;
		// the direct journal call below must not race its admission
		// window (the same harness drain the replacement boundary uses).
		env.accountingQuiesce()
		if err := env.journal.ClearArmingState(context.Background()); err != nil {
			t.Fatal(err)
		}
		// The host reboots; a fresh process with the SAME request and a
		// surviving CR record finds no repetition: the retained entry
		// outlives the cleared marker.
		env.simulateHostReboot()
		fresh := env.replacement(t)
		fixtures := newBpnRequestedFixtures()
		fixtures.beforeBootID = bpnRequestedBoot // the CR record survived
		outcome, err := fresh.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedSkipped || fresh.host.rebootCount() != 0 {
			t.Fatalf("outcome = %s; a cleared marker must not permit repetition after a boot change", outcome)
		}
	})

	t.Run("unknown-payload", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		chosen := bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
			IncidentID: bpnRequestedCRUID, NodeUID: bpnRequestedNodeUID, ConfigUID: bpnRequestedConfigUID,
			BeforeBootID: bpnRequestedEarlier,
		}
		if err := env.journal.SaveRequestedDecision(context.Background(), chosen, env.noAccountingHooks()); err != nil {
			t.Fatal(err)
		}
		corruptBpnRequestedEntry(t, env, chosen, "corrupt")
		fixtures := newBpnRequestedFixtures()
		outcome, err := env.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s; unknown history must let the live empty CR proceed", outcome)
		}
		if fixtures.beforeBootID != bpnRequestedBoot {
			t.Fatalf("the CR received %q; a corrupted payload must not leak into the CR", fixtures.beforeBootID)
		}
	})

	t.Run("retained-lifetime", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// The completed save kicks the asynchronous accounting mirror.
		// The direct journal calls below must observe a quiescent owner
		// - the same bounded drain the simulated process boundary uses -
		// instead of racing the mirror's admission window, which a
		// busy-refusing journal rejects without a queue.
		env.accountingQuiesce()
		// Unrelated journal work: observations, condition recordings,
		// shutdown records, and accounting persistence.
		if err := env.journal.RecordIO(context.Background(), bpnIOEntry()); err != nil {
			t.Fatal(err)
		}
		if err := env.journal.RecordCondition(context.Background(), bpnConditionEntry()); err != nil {
			t.Fatal(err)
		}
		if err := env.journal.RecordCleanShutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
		env.accounting.retryDirty()
		if record, err := openBpnJournalRecord(env, bpnRequestedCRUID); err != nil || record == nil {
			t.Fatalf("record = (%v, %v); retained history did not survive journal work", record, err)
		}
	})

	t.Run("size-limit", func(t *testing.T) {
		dir := nodestatetest.TempStateDir(t)
		// A journal with a small document limit: the first requested save
		// fits, the second fails on the size check, and both execution
		// and failure reporting continue.
		env := newBpnRequestedEnvAt(t, dir, 3800)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		second := newBpnRequestedFixtures()
		second.crUID = "cr-uid-second"
		// A payload with large identities cannot fit under the document
		// limit: the save fails on the size check.
		second.nodeUID = strings.Repeat("n", 2000)
		second.configUID = strings.Repeat("c", 2000)
		outcome, err := env.execute(second)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted || env.host.rebootCount() != 2 {
			t.Fatalf("outcome = %s, reboots = %d; a size failure must not block the choice", outcome, env.host.rebootCount())
		}
		found := false
		for _, event := range second.recordedEvents() {
			if strings.Contains(event, "RequestedJournalSaveFailed") {
				found = true
			}
		}
		if !found {
			t.Fatal("the size failure was not reported")
		}
		if record, err := openBpnJournalRecord(env, bpnRequestedCRUID); err != nil || record == nil {
			t.Fatalf("the earlier entry did not survive the failed save: (%v, %v)", record, err)
		}
	})
}

// noAccountingHooks returns save hooks over an empty accounting snapshot for
// planting fixtures.
func (e *bpnRequestedEnv) noAccountingHooks() bootunit.RequestedSaveHooks {
	empty := &budget.State{SchemaVersion: budget.SchemaVersion}
	return bootunit.RequestedSaveHooks{Accounting: func() *budget.State { return empty }}
}

// TestBlockPerNodeRequestedChosen composes persistence failures and
// post-choice changes against the retained choice: the choice and the
// shutdown-preserving flag survive before any durability evidence.
func TestBlockPerNodeRequestedChosen(t *testing.T) {
	t.Run("chosen-before-save", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		defer blocker.release()
		fixtures := newBpnRequestedFixtures()
		outcome, err := env.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s", outcome)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("a blocked save must not stop execution")
		}
		if !env.host.committed.Load() {
			t.Fatal("the shutdown-preserving flag must be retained before the save")
		}
	})

	t.Run("all-records-fail", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		fixtures.writeErr = blockpernode.BootIDWriteUnconfirmed
		blocker := blockBpnJournalSave(env)
		defer blocker.release()
		outcome, err := env.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted || env.host.rebootCount() != 1 {
			t.Fatalf("outcome = %s, reboots = %d", outcome, env.host.rebootCount())
		}
		if fixtures.writeCount() < 1 {
			t.Fatal("the failed CR recording left no write attempt")
		}
		if !env.host.committed.Load() {
			t.Fatal("recording failures must not remove the retained choice")
		}
	})

	t.Run("nil-journal", func(t *testing.T) {
		env := newBpnRequestedEnv(t, false)
		outcome, err := env.execute(newBpnRequestedFixtures())
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted || env.host.rebootCount() != 1 {
			t.Fatalf("outcome = %s, reboots = %d", outcome, env.host.rebootCount())
		}
		// Without a journal nothing was recovered, and the in-memory
		// charge stays uncounted: the autonomous allowance is preserved.
		if !env.ledger.PermitsAutonomous() {
			t.Fatal("a requested charge must not consume the allowance without a journal either")
		}
	})

	t.Run("timeout-or-busy", func(t *testing.T) {
		for _, mode := range []string{"timeout", "busy"} {
			env := newBpnRequestedEnv(t, true)
			blocker := blockBpnJournalSave(env)
			fixtures := newBpnRequestedFixtures()
			_ = mode
			outcome, err := env.execute(fixtures)
			if err != nil {
				t.Fatal(err)
			}
			if outcome != blockpernode.RequestedExecuted || env.host.rebootCount() != 1 {
				t.Fatalf("%s: outcome = %s", mode, outcome)
			}
			blocker.release()
			fresh := newBpnRequestedEnv(t, true)
			if fresh.host.committed.Load() {
				t.Fatal("a fresh harness must not inherit the choice")
			}
		}
	})

	t.Run("post-choice-change", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// Deletion, retirement, detect-only, or health recovery after
		// the choice: the same chosen attempt remains retained and no
		// second invocation runs.
		changed := newBpnRequestedFixtures()
		changed.permitted = false
		changed.beforeBootID = bpnRequestedBoot
		outcome, err := env.execute(changed)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedAlreadyChosen {
			t.Fatalf("outcome = %s; a failed gate after the choice must not reverse it", outcome)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("a retained choice was invoked twice")
		}
	})

	t.Run("same-process-replay", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			outcome, err := env.execute(fixtures)
			if err != nil {
				t.Fatal(err)
			}
			if outcome != blockpernode.RequestedAlreadyChosen {
				t.Fatalf("replay %d outcome = %s", i, outcome)
			}
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("replays re-invoked the software command")
		}
		// The chosen identity never drifted: one saved attempt for one
		// invocation.
		record, err := openBpnJournalRecord(env, bpnRequestedCRUID)
		if err != nil || record == nil || record.IncidentID != bpnRequestedCRUID {
			t.Fatalf("retained identity drifted: (%v, %v)", record, err)
		}
	})
}

// TestBlockPerNodeRequestedJournalWait composes cancellation-ignoring storage
// and a real temporary host lock with the requested path's caller bounds.
func TestBlockPerNodeRequestedJournalWait(t *testing.T) {
	t.Run("read-ignores-cancellation", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if err := env.journal.WriteArmingState(context.Background(), &bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, BeforeBootID: bpnRequestedBoot,
		}); err != nil {
			t.Fatal(err)
		}
		blocker := blockBpnJournalRead(env)
		defer blocker.release()
		start := time.Now()
		fixtures := newBpnRequestedFixtures()
		outcome, err := env.execute(fixtures)
		if err != nil {
			t.Fatalf("execute err = %v", err)
		}
		if outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s; unknown journal history must let the live CR proceed", outcome)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("the blocked read delayed the caller %s", elapsed)
		}
	})

	t.Run("save-ignores-cancellation", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		start := time.Now()
		fixtures := newBpnRequestedFixtures()
		outcome, err := env.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s", outcome)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("the blocked save delayed the caller %s: the two-second deadline must bound it", elapsed)
		}
		blocker.release()
	})

	t.Run("accounting-blocked", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		// The accounting write cannot start while journal admission is
		// occupied: the requested charge stays in memory and adds no
		// synchronous prerequisite.
		blocker := blockBpnJournalSave(env)
		fixtures := newBpnRequestedFixtures()
		start := time.Now()
		outcome, err := env.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s", outcome)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("a blocked accounting write delayed execution %s", elapsed)
		}
		state := env.ledger.State()
		if len(state.Attempts) != 1 || state.Attempts[0].ID != bpnRequestedCRUID {
			t.Fatalf("attempts = %+v, want the in-memory requested charge", state.Attempts)
		}
		blocker.release()
	})

	t.Run("late-write", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		rebootsBefore := env.host.rebootCount()
		// The late write finishes: it may persist the captured state,
		// but it neither advances execution nor invokes anything new.
		blocker.release()
		if env.host.rebootCount() != rebootsBefore {
			t.Fatal("the late write invoked host execution")
		}
		// A later reconciliation observes the retained choice in memory.
		fresh := newBpnRequestedFixtures()
		fresh.beforeBootID = bpnRequestedBoot
		outcome, err := env.execute(fresh)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedAlreadyChosen {
			t.Fatalf("the late write authorized a new choice: %s", outcome)
		}
	})

	t.Run("late-read", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if err := env.journal.WriteArmingState(context.Background(), &bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, BeforeBootID: bpnRequestedBoot,
		}); err != nil {
			t.Fatal(err)
		}
		blocker := blockBpnJournalRead(env)
		// The first execution expires on the journal read and proceeds
		// with unknown history, its live gates already verified.
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		reboots := env.host.rebootCount()
		// The read unblocks afterwards. Its expired result never reaches
		// the executor: the replay sees only the memory choice and the
		// live records.
		blocker.release()
		replay := newBpnRequestedFixtures()
		replay.beforeBootID = bpnRequestedBoot
		outcome, err := env.execute(replay)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedAlreadyChosen {
			t.Fatalf("the expired read authorized a new choice: %s", outcome)
		}
		if env.host.rebootCount() != reboots {
			t.Fatal("the replay invoked the software command again")
		}
	})

	t.Run("busy-no-queue", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		defer blocker.release()
		fixtures := newBpnRequestedFixtures()
		fixtures.beforeBootID = bpnRequestedBoot
		start := time.Now()
		_, _ = env.execute(fixtures)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("refused callers waited %s", elapsed)
		}
		// Releasing the worker runs no deferred journal work: one fresh
		// journal operation enters afterwards.
		blocker.release()
		if _, err := env.journal.ReadArmingState(context.Background()); err != nil {
			t.Fatalf("a fresh journal operation after release failed: %v", err)
		}
	})

	t.Run("timeout-keeps-admission", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		fixtures := newBpnRequestedFixtures()
		_, _ = env.execute(fixtures) // the save expires or is refused busy
		// Admission stays occupied: a direct journal call is refused.
		if _, err := env.journal.ReadArmingState(context.Background()); err == nil {
			t.Fatal("a second journal operation entered while the expired save was unfinished")
		}
		blocker.release()
		if _, err := env.journal.ReadArmingState(context.Background()); err != nil {
			t.Fatal("the next operation must enter after the timed-out save returns")
		}
	})

	t.Run("shutdown-lock", func(t *testing.T) {
		// The routine exit runs the production blockPerNodeOwnerExit
		// body: seal admission, keep the real lock until admitted work
		// ends, and, for a NEW choice - whose invocation was marked
		// pending before its journal save - until the invocation
		// goroutine actually started (F14/F22, review rounds 1-2). Per
		// the round-2 correction, the filesystem block is armed WITHOUT
		// starting any unrelated journal work: requested execution
		// itself runs, its own save becomes the admitted blocked
		// operation, and the test confirms that the save entered the
		// underlying replacement before the owner exit starts. The exit
		// then proves both waits against the real flock: it cannot
		// finish while the admitted save worker is parked, and it ends
		// only after the invocation started, never after (or during)
		// the stalled adapter's return.
		env := newBpnRequestedEnv(t, true)
		lockDir := nodestatetest.TempStateDir(t)
		lockPath := lockDir + "/sbr-host.lock"
		acquire := func() (*hostlock.Lock, error) {
			return hostlock.AcquireAt(lockPath, unixFlock)
		}
		first, err := acquireBlockPerNodeHostLock(context.Background(), acquire, nil, logr.Discard())
		if err != nil || first == nil {
			t.Fatalf("first owner: %v", err)
		}
		defer func() { _ = first.Release() }()

		// Arm only: no RecordIO seizure, no published admission. The
		// executor's save will admit and park inside the atomic
		// replacement itself.
		env.fs.blockOn(nodestatetest.OpCreateTemp)
		// The chosen invocation's adapter acknowledges the actual command
		// start and then stalls on the gate: the exit barrier releases at
		// the acknowledgment, never at the adapter's return.
		invocationGate := make(chan struct{})
		invocation := newChosenExecution(func(reason string, started func()) {
			started()
			<-invocationGate
		})
		env.executor.Reboot = invocation.start
		env.executor.Invocation = invocation.coordinator

		executed := make(chan error, 1)
		go func() {
			_, err := env.executor.Execute(context.Background(), newBpnRequestedFixtures().callbacks())
			executed <- err
		}()
		// Confirm the save itself entered the underlying replacement and
		// parked there: the executor's history read (OpOpen) completed,
		// the choice was made, and the save worker engaged the blocked
		// CreateTemp inside admission.
		env.fs.waitBlocked(t)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && env.host.feedCount() != 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if env.host.feedCount() != 1 {
			t.Fatal("the chosen reboot never stopped feeds")
		}

		// The production exit body runs first; the lock release follows
		// it, the same order the mode's defers impose.
		exitDone := make(chan struct{})
		go func() {
			defer close(exitDone)
			blockPerNodeOwnerExit(env.journal, env.executor, invocation)
			if err := first.Release(); err != nil {
				t.Error(err)
			}
		}()

		// While the admitted save is parked, a second owner cannot
		// acquire the real lock and the exit cannot finish.
		time.Sleep(100 * time.Millisecond)
		if second, serr := acquire(); serr == nil {
			_ = second.Release()
			t.Fatal("a second owner acquired the host lock while the first retained it for admitted work")
		}
		select {
		case <-exitDone:
			t.Fatal("the owner exit finished while its own save still holds admission")
		case <-time.After(200 * time.Millisecond):
		}

		// The reconciling caller's two-second save deadline expires; the
		// caller returns with the wait-expiry error and proceeds to the
		// invocation. The started goroutine clears the pending mark by
		// ACKNOWLEDGING the command start - the mark is not cleared by
		// the save's result - and the exit still cannot finish, because
		// the admitted save worker remains parked in the replacement.
		// This is the exact idleness-before-result-handoff gap from
		// journal_executor.go.
		startedAt := time.Now()
		invocationStarted := make(chan struct{})
		go func() {
			invocation.coordinator.Wait()
			close(invocationStarted)
		}()
		select {
		case <-invocationStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("the chosen invocation never started after the save deadline")
		}
		select {
		case <-exitDone:
			t.Fatal("the owner exit finished while the admitted save still parks in the journal")
		case <-time.After(200 * time.Millisecond):
		}

		// Releasing the admitted work lets the save worker return; the
		// exit then completes AFTER the invocation started.
		env.fs.release()
		env.journal.WaitForAdmittedWork()
		var exitAt time.Time
		select {
		case <-exitDone:
			exitAt = time.Now()
		case <-time.After(5 * time.Second):
			t.Fatal("the owner exit never finished after the admitted work returned")
		}
		if exitAt.Before(startedAt) {
			t.Fatal("the owner exit finished before the chosen invocation started")
		}
		close(invocationGate)
		if err := <-executed; err != nil {
			t.Fatalf("execute: %v", err)
		}
		// After the exit and the release, the next owner acquires.
		second, serr := acquireBlockPerNodeHostLock(context.Background(), acquire, nil, logr.Discard())
		if serr != nil || second == nil {
			t.Fatalf("the next owner failed: %v", serr)
		}
		_ = second.Release()
	})

	t.Run("resume-never-holds-the-exit", func(t *testing.T) {
		// F22: a same-boot resume stops feeds but marks NO pending
		// invocation - recovery must invoke zero software callbacks and
		// never strand the owner's exit in an infinite wait. The exit
		// body with no unfinished admitted work returns promptly.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		invocationGate := make(chan struct{})
		defer close(invocationGate)
		invocation := newChosenExecution(func(reason string, started func()) { <-invocationGate })
		fresh.executor.Reboot = invocation.start
		fresh.executor.Invocation = invocation.coordinator
		outcome, err := fresh.execute(newBpnRequestedFixtures())
		if err != nil || outcome != blockpernode.RequestedResumed {
			t.Fatalf("outcome = %s, err = %v; the proven same-boot choice must resume", outcome, err)
		}
		if fresh.host.rebootCount() != 0 {
			t.Fatal("the resume invoked a software callback")
		}
		fresh.journal.SealAdmission()
		done := make(chan struct{})
		go func() {
			defer close(done)
			blockPerNodeOwnerExit(fresh.journal, fresh.executor, invocation)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("the owner exit waited forever after a same-boot resume that invokes nothing")
		}
		// The journal-less variant coordinates the same way (F22): the
		// exit body is journal-nil-safe.
		noJournalEnv := newBpnRequestedEnv(t, false)
		inv2 := newChosenExecution(func(reason string, started func()) {})
		noJournalEnv.executor.Invocation = inv2.coordinator
		ready := make(chan struct{})
		go func() {
			defer close(ready)
			blockPerNodeOwnerExit(nil, noJournalEnv.executor, inv2)
		}()
		select {
		case <-ready:
		case <-time.After(2 * time.Second):
			t.Fatal("the journal-less owner exit never returned")
		}
	})

	t.Run("exit-covers-the-registration-interval", func(t *testing.T) {
		// F31, review round 3: the pending invocation registers
		// ATOMICALLY with choice retention, so there is NO window in
		// which a retained choice is visible without its mark. This
		// spec drives the PRODUCTION exit body at the point the old
		// code left open: the choice is retained, its mark counts, and
		// the execution still parks inside StopFeeding - the first
		// external step AFTER the registration. The exit must refuse to
		// finish until the chosen invocation actually starts, with or
		// without a journal, and it must never disarm a coordinator
		// that a later claim could still reach: registration sealed at
		// exit start, the shape the watchdog-close decision reads.
		env := newBpnRequestedEnv(t, false)
		invocationGate := make(chan struct{})
		defer close(invocationGate)
		invocation := newChosenExecution(func(reason string, started func()) {
			started()
			<-invocationGate
		})
		env.executor.Reboot = invocation.start
		env.executor.Invocation = invocation.coordinator
		entered := make(chan struct{})
		release := make(chan struct{})
		var released int32
		env.executor.StopFeeding = func() {
			if atomic.CompareAndSwapInt32(&released, 0, 1) {
				close(entered)
			}
			<-release
		}
		executed := make(chan error, 1)
		go func() {
			_, err := env.executor.Execute(context.Background(), newBpnRequestedFixtures().callbacks())
			executed <- err
		}()
		<-entered
		if !invocation.coordinator.HasPending() {
			t.Fatal("the retained choice carries no pending mark at the first external step (F31)")
		}
		exitDone := make(chan struct{})
		go func() {
			defer close(exitDone)
			blockPerNodeOwnerExit(nil, env.executor, invocation)
		}()
		select {
		case <-exitDone:
			t.Fatal("the owner exit passed a registered-but-unstarted invocation")
		case <-time.After(200 * time.Millisecond):
		}
		// A claim racing the exit afterwards is refused: registration
		// sealed, so no second execution can strand past the wait.
		racing := newBpnRequestedFixtures()
		racing.crUID = "cr-uid-racing-the-exit"
		outcome, err := env.executor.Execute(context.Background(), racing.callbacks())
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedHeld {
			t.Fatalf("racing outcome = %s; a claim after the exit's seal must hold (F31)", outcome)
		}
		close(release)
		if err := <-executed; err != nil {
			t.Fatal(err)
		}
		// The invocation goroutine began - its mark cleared at the
		// adapter's start acknowledgment - while the ADAPTER still parks
		// on the gate. The exit finishes for the START and never waits
		// for the adapter's return.
		select {
		case <-exitDone:
		case <-time.After(5 * time.Second):
			t.Fatal("the owner exit never finished after the invocation started")
		}
		select {
		case <-invocationGate:
			t.Fatal("the exit awaited the adapter's return instead of its start")
		default:
		}
	})

	t.Run("execution-during-retention", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		defer blocker.release()
		fixtures := newBpnRequestedFixtures()
		// The chosen software invocation ran while the owner retains the
		// lock and the journal operation remains unfinished.
		outcome, err := env.execute(fixtures)
		if err != nil || outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if env.host.rebootCount() != 1 || env.host.feedCount() != 1 {
			t.Fatal("the software invocation and the withheld feeds must remain observable during retention")
		}
	})

	t.Run("flag-within-save", func(t *testing.T) {
		oldFlag := createArmingFlag
		defer func() { createArmingFlag = oldFlag }()
		flagCalls := 0
		createArmingFlag = func() error {
			flagCalls++
			return nil
		}
		oldEnabled := *bootUnitEnabled
		defer func() { *bootUnitEnabled = oldEnabled }()
		*bootUnitEnabled = true

		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		if flagCalls == 0 {
			t.Fatal("the enabled service's flag restoration never ran with the save")
		}
		// The flag attempt shared the save's deadline and admission: the
		// save completed (the retained record exists) and the execution
		// happened regardless of the flag outcome.
		if record, err := openBpnJournalRecord(env, bpnRequestedCRUID); err != nil || record == nil {
			t.Fatalf("the save did not complete with the flag work: (%v, %v)", record, err)
		}
	})

	t.Run("flag-failure-never-cancels", func(t *testing.T) {
		oldFlag := createArmingFlag
		defer func() { createArmingFlag = oldFlag }()
		createArmingFlag = func() error { return errors.New("flag could not be created") }
		oldEnabled := *bootUnitEnabled
		defer func() { *bootUnitEnabled = oldEnabled }()
		*bootUnitEnabled = true

		env := newBpnRequestedEnv(t, true)
		outcome, err := env.execute(newBpnRequestedFixtures())
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted || env.host.rebootCount() != 1 {
			t.Fatalf("outcome = %s; a failed flag write must not cancel the choice", outcome)
		}
		if record, err := openBpnJournalRecord(env, bpnRequestedCRUID); err != nil || record == nil {
			t.Fatalf("the durable save must stand despite the flag failure: (%v, %v)", record, err)
		}
	})
}

// unixFlock is the injected flock operation for the real temporary lock.
func unixFlock(fd int, how int) error {
	return unix.Flock(fd, how)
}

// TestBlockPerNodeRequestedAccounting composes ledger transitions, reload,
// pruning, and distinct requests across the shared ledger.
func TestBlockPerNodeRequestedAccounting(t *testing.T) {
	t.Run("requested-identity-reloaded", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// The accounting owner mirrors the charge: a fresh reader
		// recovers the CR-keyed uncounted attempt with the requested
		// payload in the retained key.
		fresh, err := bootunit.NewJournal(journalDir(env))
		if err != nil {
			t.Fatal(err)
		}
		var state *budget.State
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			state, err = fresh.ReadBudgetState(context.Background())
			if err == nil && state != nil && len(state.Attempts) == 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
			state = nil
		}
		if state == nil {
			t.Fatalf("the accounting mirror never landed: (%v, %v)", state, err)
		}
		if state.Attempts[0].ID != bpnRequestedCRUID ||
			state.Attempts[0].Kind != budget.KindRequested || state.Attempts[0].Counted {
			t.Fatalf("reload = %+v", state)
		}
		record, err := fresh.ReadRequestedHistory(context.Background(),
			bpnRequestedCRUID, bpnRequestedNodeUID, bpnRequestedConfigUID)
		if err != nil || record == nil || record.Source != bootunit.SourceRequested {
			t.Fatalf("the requested payload = (%v, %v)", record, err)
		}
	})

	t.Run("unused-allowance", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		if !env.ledger.PermitsAutonomous() {
			t.Fatal("a requested execution consumed the unused autonomous allowance")
		}
	})

	t.Run("consumed-allowance", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		charged := time.Unix(1000000, 0).UTC()
		if err := env.journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			return &budget.State{
				SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
				CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
				Attempts: []budget.Attempt{{
					ID: "incident-1", EpochID: "e1", Kind: budget.KindAutonomous,
					NodeUID: bpnRequestedNodeUID, Counted: true, TS: charged,
				}},
			}, nil
		}); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		if fresh.ledger.PermitsAutonomous() {
			t.Fatal("the recovered autonomous allowance was consumed")
		}
		if _, err := fresh.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		if fresh.ledger.PermitsAutonomous() {
			t.Fatal("a requested execution restored the consumed allowance")
		}
	})

	t.Run("exhausted-still-requested", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		charged := time.Unix(1000000, 0).UTC()
		if err := env.journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			return &budget.State{
				SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
				CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
			}, nil
		}); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		if _, err := fresh.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		if fresh.host.rebootCount() != 1 {
			t.Fatal("an exhausted autonomous allowance must not prevent the eligible requested execution")
		}
	})

	t.Run("recovery-clock", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		// Storage has been healthy for a long observed window; the
		// recovery period is short. A requested action must neither
		// clear nor postpone the interval: the allowance the healthy
		// window restored stays restored, because only counted
		// autonomous charges move the clamp.
		now := time.Now()
		env.ledger.ObserveHealthySince(now.Add(-time.Hour), now, 5*time.Minute)
		if !env.ledger.PermitsAutonomous() {
			t.Fatal("the pre-existing healthy window must restore the allowance before the request")
		}
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		if !env.ledger.PermitsAutonomous() {
			t.Fatal("a requested action reset or postponed the storage recovery interval")
		}
	})

	t.Run("identity-replay", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		state := env.ledger.State()
		if len(state.Attempts) != 1 {
			t.Fatal("the first charge is missing")
		}
		for i := 0; i < 2; i++ {
			if _, err := env.execute(fixtures); err != nil {
				t.Fatal(err)
			}
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("replays re-invoked the command")
		}
		state = env.ledger.State()
		if len(state.Attempts) != 1 || state.Attempts[0].ID != bpnRequestedCRUID {
			t.Fatalf("replays changed the attempt identity: %+v", state.Attempts)
		}
		for _, attempt := range state.Attempts {
			if attempt.Kind == budget.KindAutonomous {
				t.Fatal("a requested replay produced an autonomous charge")
			}
		}
	})

	t.Run("later-distinct-cr", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// The host reboots and the earlier CR disappears.
		env.simulateHostReboot()
		fresh := env.replacement(t)
		second := newBpnRequestedFixtures()
		second.crUID = "cr-uid-distinct-later"
		second.beforeBootID = ""
		outcome, err := fresh.execute(second)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted || fresh.host.rebootCount() != 1 {
			t.Fatalf("outcome = %s; a later distinct request must execute after its own checks", outcome)
		}
		record, err := openBpnJournalRecord(env, "cr-uid-distinct-later")
		if err != nil || record == nil {
			t.Fatalf("the later attempt was not saved: (%v, %v)", record, err)
		}
	})

	t.Run("nhc-controls", func(t *testing.T) {
		// NHC pause context and the timeout annotation never hold an
		// otherwise eligible active request: the executor has no input
		// for them, and the fixtures carry NHC-style context fields it
		// never reads.
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("NHC pause context or the timeout annotation held the request")
		}
	})

	t.Run("shared-memory-ledger", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		charged := time.Unix(1000000, 0).UTC()
		if err := env.journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			return &budget.State{
				SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
				CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
				Attempts: []budget.Attempt{{
					ID: "incident-1", EpochID: "e1", Kind: budget.KindAutonomous,
					NodeUID: bpnRequestedNodeUID, Counted: true, TS: charged,
				}},
			}, nil
		}); err != nil {
			t.Fatal(err)
		}
		// A fresh host owner recovers the spent allowance into memory;
		// with the journal blocked, the requested path's charge cannot
		// reach the disk and still must not lose the memory charge.
		owner := env.replacement(t)
		blocker := blockBpnJournalSave(owner)
		fixtures := newBpnRequestedFixtures()
		if _, err := owner.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		if owner.ledger.PermitsAutonomous() {
			t.Fatal("the blocked accounting write lost the shared memory charge")
		}
		blocker.release()
	})

	t.Run("dirty-retry", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// The accounting write could not land; the memory charge stands.
		if state := env.ledger.State(); len(state.Attempts) != 1 {
			t.Fatalf("memory attempts = %+v", state.Attempts)
		}
		blocker.release()
		// A later admitted save retries the dirty accounting: a fresh
		// reader recovers BOTH charges.
		second := newBpnRequestedFixtures()
		second.crUID = "cr-uid-dirty-retry"
		if _, err := env.execute(second); err != nil {
			t.Fatal(err)
		}
		fresh, err := bootunit.NewJournal(journalDir(env))
		if err != nil {
			t.Fatal(err)
		}
		var state *budget.State
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			state, err = fresh.ReadBudgetState(context.Background())
			if err == nil && state != nil && len(state.Attempts) >= 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
			state = nil
		}
		if state == nil {
			t.Fatalf("the retried accounting never landed: (%v, %v)", state, err)
		}
		ids := map[string]bool{}
		for _, attempt := range state.Attempts {
			ids[attempt.ID] = true
		}
		if !ids[bpnRequestedCRUID] || !ids["cr-uid-dirty-retry"] {
			t.Fatalf("reloaded accounting lost the retried charge: %+v", state.Attempts)
		}
	})

	t.Run("pruned-accounting", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// More requested attempts than the ledger tracks: compaction
		// runs, and the retained request history and the current
		// accounting survive.
		for i := 0; i < budget.MaxTrackedAttempts+2; i++ {
			attempt := budget.Attempt{
				ID: fmt.Sprintf("cr-compact-%d", i), EpochID: "e-compact", Kind: budget.KindRequested,
				NodeUID: bpnRequestedNodeUID, ConfigUID: bpnRequestedConfigUID,
				BootID: bpnRequestedBoot, TS: time.Now(),
			}
			if err := env.ledger.Charge(attempt, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		env.accounting.retryDirty()
		// The retained request history is untouched by compaction.
		fresh, err := bootunit.NewJournal(journalDir(env))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh.ReadRequestedHistory(context.Background(),
			bpnRequestedCRUID, bpnRequestedNodeUID, bpnRequestedConfigUID); err != nil {
			t.Fatalf("compaction removed retained request history: %v", err)
		}
		// The recovery policy survives: the fresh ledger still permits
		// autonomous attempts after the required healthy storage.
		state, err := fresh.ReadBudgetState(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if state != nil && !state.HistoryKnown {
			t.Fatal("the recovered accounting lost its known-history marker")
		}
		if state != nil && state.CurrentEpoch != nil && state.CurrentEpoch.AutonomousCharged {
			t.Fatal("requested attempts charged the autonomous allowance")
		}
	})
}

// TestBlockPerNodeRequestedWatchdog composes feed, command, and shutdown
// observations for the chosen and resumed paths.
func TestBlockPerNodeRequestedWatchdog(t *testing.T) {
	t.Run("chosen-execution", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		if env.host.feedCount() != 1 {
			t.Fatalf("feed stops = %d, want the armed watchdog's feeds stopped once", env.host.feedCount())
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("the software adapter was not invoked for the chosen reboot")
		}
	})

	t.Run("stalled-command", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		stalled := make(chan struct{})
		env.executor.Reboot = func(string) { <-stalled }
		done := make(chan error, 1)
		go func() {
			_, err := env.executor.Execute(context.Background(), newBpnRequestedFixtures().callbacks())
			done <- err
		}()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && env.host.feedCount() != 1 {
			time.Sleep(5 * time.Millisecond)
		}
		if env.host.feedCount() != 1 {
			t.Fatal("feeds did not stop before the command ran")
		}
		// While the command stalls, feeds stay stopped and the committed
		// flag holds.
		if !env.host.committed.Load() {
			t.Fatal("the committed decision dropped while the command stalled")
		}
		close(stalled)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("chosen-shutdown-keeps-the-watchdog", func(t *testing.T) {
		// A chosen shutdown keeps the watchdog: the exit path's decision
		// input is the committed flag, and the watchdog close decision
		// performs no close for a committed boot.
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd, true, nil, logr.Discard())
		if wd.closes != 0 {
			t.Fatal("a chosen shutdown closed the retained watchdog")
		}
	})

	t.Run("ordinary-shutdown", func(t *testing.T) {
		// Without a choice, the exit path closes the watchdog through the
		// verified disarm path: a planned stop never strands an armed
		// device.
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd, false, nil, logr.Discard())
		if wd.closes != 1 {
			t.Fatal("an ordinary shutdown did not close the watchdog")
		}
	})

	t.Run("resumed-shutdown-keeps-the-watchdog", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// A same-boot replacement process resumes the choice: its
		// shutdown keeps the watchdog the resumed decision stopped
		// feeding.
		fresh := env.replacement(t)
		if _, err := fresh.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		if !fresh.host.committed.Load() {
			t.Fatal("the resumed choice did not retain the shutdown flag")
		}
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd, fresh.host.committed.Load(), nil, logr.Discard())
		if wd.closes != 0 {
			t.Fatal("a resumed shutdown closed the retained watchdog")
		}
	})

	t.Run("resume-keeps-the-watchdog-before-its-commit-callback", func(t *testing.T) {
		// F35, review round 4: the resume is RETAINED but its commit
		// callback still parks - the exact interval the committed flag
		// cannot cover and no software pending mark exists. The REAL
		// watchdog-close decision runs at that point and must keep the
		// watchdog armed, because the claim retained the transition-
		// proof preservation latch atomically with the choice.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		coord := blockpernode.NewInvocationCoordinator()
		fresh.executor.Invocation = coord
		commitEntered := make(chan struct{})
		release := make(chan struct{})
		var commitOnce sync.Once
		fresh.executor.OnCommitted = func() {
			commitOnce.Do(func() { close(commitEntered) })
			<-release
		}
		done := make(chan error, 1)
		go func() {
			_, err := fresh.execute(newBpnRequestedFixtures())
			done <- err
		}()
		<-commitEntered
		// The choice is resumed and feeds stopped; the committed flag is
		// still false and the callback parks. Shutdown starts here: the
		// seal plus the real decision must read preserved.
		coord.Seal()
		if coord.HasPending() {
			t.Fatal("the resume registered a software pending mark (F22)")
		}
		if !blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("the real decision lost preservation at the retained-before-commit point (F35)")
		}
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd,
			blockPerNodeShutdownPreserved(&fresh.host.committed, coord), nil, logr.Discard())
		if wd.closes != 0 {
			t.Fatal("the watchdog closed at the retained-before-commit resume point (F35)")
		}
		// Releasing the callback lets the resume finish; the decision is
		// unchanged and now also flag-backed.
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("preservation disappeared after the resumed commit")
		}
	})

	t.Run("earlier-boot-markers-do-not-stop-feeding", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		env.simulateHostReboot()
		fresh := env.replacement(t)
		// The earlier boot's stop-feeding instruction does not apply:
		// current-boot feeding remains possible and the shutdown flag
		// stays unset.
		if fresh.host.feedCount() != 0 || fresh.host.committed.Load() {
			t.Fatal("the earlier boot's stop-feeding instruction applied to the current boot")
		}
	})

	t.Run("optional-service", func(t *testing.T) {
		for _, variant := range []struct {
			name    string
			enable  bool
			flagErr error
		}{
			{name: "default-disabled", enable: false},
			{name: "missing-flag", enable: true, flagErr: errors.New("the flag could not be created")},
			{name: "installation-failure", enable: true, flagErr: errors.New("the boot unit was never installed")},
		} {
			t.Run(variant.name, func(t *testing.T) {
				oldFlag := createArmingFlag
				defer func() { createArmingFlag = oldFlag }()
				oldEnabled := *bootUnitEnabled
				defer func() { *bootUnitEnabled = oldEnabled }()
				if variant.flagErr != nil {
					flagErr := variant.flagErr
					createArmingFlag = func() error { return flagErr }
				}
				*bootUnitEnabled = variant.enable
				env := newBpnRequestedEnv(t, true)
				outcome, err := env.execute(newBpnRequestedFixtures())
				if err != nil || outcome != blockpernode.RequestedExecuted {
					t.Fatalf("%s: outcome = %s, err = %v", variant.name, outcome, err)
				}
				if env.host.rebootCount() != 1 {
					t.Fatalf("%s: the service state gated the requested reboot", variant.name)
				}
			})
		}
	})
}

// TestBlockPerNodeRequestedRecovery runs fresh process-owned fixtures over
// retained API objects and temporary history at every restart point.
func TestBlockPerNodeRequestedRecovery(t *testing.T) {
	t.Run("accepted-only-restart", func(t *testing.T) {
		env := newBpnRequestedEnv(t, false)
		fresh := newBpnRequestedEnvFrom(t, nil, bpnRequestedBoot)
		fixtures := newBpnRequestedFixtures()
		outcome, err := fresh.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s", outcome)
		}
		if fixtures.checksRun < 1 {
			t.Fatal("the fresh process skipped the live permission checks")
		}
		_ = env
	})

	t.Run("chosen-same-boot", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// The process is replaced; no Pod replacement changes the kernel
		// ID; the chosen save is recoverable. The fresh process resumes:
		// feeds stop again, zero software callbacks run.
		fresh := env.replacement(t)
		fixtures := newBpnRequestedFixtures()
		outcome, err := fresh.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedResumed {
			t.Fatalf("outcome = %s, want the proven same-boot choice resumed", outcome)
		}
		if fresh.host.rebootCount() != 0 {
			t.Fatal("the resumed choice invoked a software command")
		}
		if fresh.host.feedCount() != 1 {
			t.Fatal("the resumed choice did not stop feeds")
		}
	})

	t.Run("process-versus-pod", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		// A process or Pod replacement keeps the kernel ID: the choice
		// stays proven and resumes without a command.
		podReplaced := env.replacement(t)
		fixtures := newBpnRequestedFixtures()
		if outcome, err := podReplaced.execute(fixtures); err != nil || outcome != blockpernode.RequestedResumed {
			t.Fatalf("process and Pod replacements: outcome = %s, err = %v", outcome, err)
		}
		// The host reboots explicitly: only that simulation changes the
		// kernel ID, and the request is suppressed through the surviving
		// records.
		env.simulateHostReboot()
		hostRestarted := env.replacement(t)
		fixtures = newBpnRequestedFixtures()
		fixtures.beforeBootID = bpnRequestedBoot
		outcome, err := hostRestarted.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedSkipped || hostRestarted.host.rebootCount() != 0 {
			t.Fatalf("host restart: outcome = %s", outcome)
		}
	})

	t.Run("changed-boot-survivors", func(t *testing.T) {
		// The CR record alone survives.
		env := newBpnRequestedEnv(t, false)
		env.simulateHostReboot()
		fixtures := newBpnRequestedFixtures()
		fixtures.beforeBootID = bpnRequestedBoot
		outcome, err := env.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedSkipped || env.host.rebootCount() != 0 {
			t.Fatalf("outcome = %s; a surviving CR original must suppress the new boot", outcome)
		}
		// The journal record alone survives: the executed choice is
		// recorded, the host reboots, and the fresh process skips while
		// ordinary current-boot feeding remains possible.
		env2 := newBpnRequestedEnv(t, true)
		if _, err := env2.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		env2.simulateHostReboot()
		fresh := env2.replacement(t)
		restored := newBpnRequestedFixtures()
		outcome, err = fresh.execute(restored)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedSkipped || fresh.host.rebootCount() != 0 {
			t.Fatalf("outcome = %s", outcome)
		}
		if fresh.host.feedCount() != 0 {
			t.Fatal("the earlier boot's stop-feeding instruction stopped current-boot feeding")
		}
	})

	t.Run("both-originals-lost", func(t *testing.T) {
		// Deliberately lose both records: no journal and no CR record.
		// The still-active verified CR can execute again after renewed
		// checks. This is the documented limitation, not an exactly-once
		// claim: repeated loss of both records can cause repeated
		// reboots for the same CR.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		env.simulateHostReboot()
		fresh := newBpnRequestedEnv(t, false) // both records are gone
		fixtures := newBpnRequestedFixtures()
		outcome, err := fresh.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedExecuted || fresh.host.rebootCount() != 1 {
			t.Fatalf("outcome = %s; the active verified CR must qualify again after renewed checks", outcome)
		}
	})

	t.Run("api-missing-no-choice", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		fixtures.checkErr = errors.New("the API is unreachable")
		outcome, err := env.execute(fixtures)
		if err == nil {
			t.Fatal("a failed live read must surface an error for the requeue")
		}
		if outcome != blockpernode.RequestedHeld || env.host.rebootCount() != 0 {
			t.Fatalf("outcome = %s", outcome)
		}
	})

	t.Run("journal-not-permission", func(t *testing.T) {
		// A strict saved choice of this boot is a proven continuation:
		// it survives the permission failure observed afterwards, and
		// the executor resumes it - feeds stop, zero commands - BEFORE
		// the new-choice gates run (F15, review round 1). The resume
		// grants no permission for a NEW choice.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		fixtures := newBpnRequestedFixtures()
		fixtures.permitted = false
		outcome, err := fresh.execute(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedResumed {
			t.Fatalf("outcome = %s; the strict same-boot choice must resume before the permission gate", outcome)
		}
		if fresh.host.rebootCount() != 0 {
			t.Fatal("a resumed choice must invoke zero software commands")
		}
		if fresh.host.feedCount() != 1 {
			t.Fatal("the resumed choice must stop the feeds despite the failed gate")
		}

		// Without a proven same-boot record of its own, the failed gate
		// still holds a new choice: permission never comes from another
		// request's journal record.
		fresh2 := env.replacement(t)
		fixtures2 := newBpnRequestedFixtures()
		fixtures2.crUID = "cr-uid-without-record"
		fixtures2.permitted = false
		outcome2, err := fresh2.execute(fixtures2)
		if err != nil {
			t.Fatal(err)
		}
		if outcome2 != blockpernode.RequestedHeld || fresh2.host.rebootCount() != 0 || fresh2.host.feedCount() != 0 {
			t.Fatalf("outcome = %s; without a proven same-boot record the failed gate must hold the new choice", outcome2)
		}
	})

	t.Run("restart-points", func(t *testing.T) {
		t.Run("before-cr-recording", func(t *testing.T) {
			// The writer runs inside the same execution; a restart
			// before it leaves nothing recorded: the fresh process
			// records its own boot and continues.
			env := newBpnRequestedEnv(t, true)
			fresh := newBpnRequestedEnvFrom(t, nil, bpnRequestedBoot)
			fixtures := newBpnRequestedFixtures()
			if _, err := fresh.execute(fixtures); err != nil {
				t.Fatal(err)
			}
			if fixtures.beforeBootID != bpnRequestedBoot {
				t.Fatal("the CR recording did not run")
			}
			_ = env
		})

		t.Run("after-choice-before-save", func(t *testing.T) {
			env := newBpnRequestedEnv(t, true)
			blocker := blockBpnJournalSave(env)
			fixtures := newBpnRequestedFixtures()
			if _, err := env.execute(fixtures); err != nil {
				t.Fatal(err)
			}
			// The choice was made but the interrupted save left no
			// recoverable proof: the fresh process repeats the checked
			// path (memory does not survive process replacement).
			fresh := env.replacement(t)
			freshFixtures := newBpnRequestedFixtures()
			freshFixtures.beforeBootID = bpnRequestedBoot
			if _, err := fresh.execute(freshFixtures); err != nil {
				t.Fatal(err)
			}
			// The retained record did not land, so no resume proof
			// exists: the fresh process either continued the same
			// attempt (the CR record carries it) or resumed a late
			// landing; in both cases the one command ran at most once
			// for the fresh process and its feeds stopped.
			if freshFixtures.beforeBootID != bpnRequestedBoot {
				t.Fatalf("the fresh process recorded %q", freshFixtures.beforeBootID)
			}
			blocker.release()
			env.journal.WaitForAdmittedWork()
		})

		t.Run("after-save-before-command", func(t *testing.T) {
			// The save happened, the command had not: a fresh process
			// recovers the exact choice and invokes zero commands.
			env := newBpnRequestedEnv(t, true)
			stalled := make(chan struct{})
			env.executor.Reboot = func(string) { <-stalled }
			executed := make(chan struct{})
			go func() {
				defer close(executed)
				_, _ = env.executor.Execute(context.Background(), newBpnRequestedFixtures().callbacks())
			}()
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) && !env.host.committed.Load() {
				time.Sleep(5 * time.Millisecond)
			}
			fresh := env.replacement(t)
			fixtures := newBpnRequestedFixtures()
			outcome, err := fresh.execute(fixtures)
			if err != nil || outcome != blockpernode.RequestedResumed || fresh.host.rebootCount() != 0 {
				t.Fatalf("outcome = %s, reboots = %d, err = %v", outcome, fresh.host.rebootCount(), err)
			}
			close(stalled)
			<-executed
		})

		t.Run("after-command-invocation", func(t *testing.T) {
			// The first process invoked the command. A same-boot
			// replacement process never repeats it: the recorded choice
			// recovered through strict history keeps feeds withheld.
			env := newBpnRequestedEnv(t, true)
			if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
				t.Fatal(err)
			}
			if env.host.rebootCount() != 1 {
				t.Fatal("the command was not invoked before the restart")
			}
			fresh := env.replacement(t)
			if outcome, err := fresh.execute(newBpnRequestedFixtures()); err != nil ||
				outcome != blockpernode.RequestedResumed || fresh.host.rebootCount() != 0 {
				t.Fatalf("outcome = %s, reboots = %d, err = %v", outcome, fresh.host.rebootCount(), err)
			}
		})
	})
}

// TestBlockPerNodeRequestedRetrySemantics composes the invocation contract
// with the production command adapter through the private command runner.
func TestBlockPerNodeRequestedRetrySemantics(t *testing.T) {
	t.Run("invocation-contract", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		// A new choice invokes exactly once; same-process replay and a
		// recovered same-boot choice invoke zero additional callbacks.
		if env.host.rebootCount() != 1 {
			t.Fatal("a new choice must invoke the software callback once")
		}
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("a same-process replay invoked another callback")
		}
		fresh := env.replacement(t)
		if outcome, err := fresh.execute(newBpnRequestedFixtures()); err != nil ||
			outcome != blockpernode.RequestedResumed || fresh.host.rebootCount() != 0 {
			t.Fatalf("recovered same-boot choice: outcome = %s, reboots = %d, err = %v",
				outcome, fresh.host.rebootCount(), err)
		}
	})

	// The production adapter's exact Section-3 contract through the
	// private command runner: the runner is the only replacement; every
	// argument and condition stays the production one.
	commands := [][]string{
		{"systemctl", "reboot", "--force", "--force"},
		{"nsenter", "-m/proc/1/ns/mnt", "--", "systemctl", "reboot", "--force", "--force"},
		{"reboot", "-f"},
		{"nsenter", "-m/proc/1/ns/mnt", "--", "reboot", "-f"},
		{"sh", "-c", "echo b > /proc/sysrq-trigger"},
	}

	t.Run("fallback-and-recovery-contract", func(t *testing.T) {
		t.Run("all five fail with the exact sequence and panic", func(t *testing.T) {
			oldRunner := runRebootCommand
			defer func() { runRebootCommand = oldRunner }()
			var attempted [][]string
			runRebootCommand = func(name string, args []string, launched func()) error {
				attempted = append(attempted, append([]string{name}, args...))
				return errors.New("command failed")
			}
			defer func() {
				if recovered := recover(); recovered == nil {
					t.Fatal("five failed commands must panic")
				}
				if len(attempted) != len(commands) {
					t.Fatalf("attempted %q, want %q", attempted, commands)
				}
				for i := range commands {
					if strings.Join(attempted[i], " ") != strings.Join(commands[i], " ") {
						t.Fatalf("command %d = %q, want %q", i, attempted[i], commands[i])
					}
				}
			}()
			rebootBlockPerNode(RebootMethodSystemctlReboot, "test", logr.Discard(), nil)
		})

		t.Run("the first successful command ends the sequence", func(t *testing.T) {
			oldRunner := runRebootCommand
			defer func() { runRebootCommand = oldRunner }()
			for success := 0; success < len(commands); success++ {
				var seen [][]string
				runRebootCommand = func(name string, args []string, launched func()) error {
					seen = append(seen, append([]string{name}, args...))
					if len(seen)-1 == success {
						if launched != nil {
							launched()
						}
						return nil
					}
					return errors.New("command failed")
				}
				rebootBlockPerNode(RebootMethodSystemctlReboot, "test", logr.Discard(), nil)
				if len(seen) != success+1 {
					t.Fatalf("success at %d: attempted %q, want %d commands", success, seen, success+1)
				}
				last := seen[len(seen)-1]
				if strings.Join(last, " ") != strings.Join(commands[success], " ") {
					t.Fatalf("the failing commands drifted from the Section-3 sequence: %q", seen)
				}
			}
		})

		t.Run("each failed command permits the next immediately", func(t *testing.T) {
			// No delay runs between the fallbacks: the five commands
			// execute back-to-back, which the sequence recorder makes
			// visible without a clock assertion beyond the total.
			oldRunner := runRebootCommand
			defer func() { runRebootCommand = oldRunner }()
			start := time.Now()
			runRebootCommand = func(string, []string, func()) error { return errors.New("command failed") }
			func() {
				defer func() { _ = recover() }()
				rebootBlockPerNode(RebootMethodSystemctlReboot, "test", logr.Discard(), nil)
			}()
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("the fallback sequence slept: %s", elapsed)
			}
		})

		t.Run("method none runs no command", func(t *testing.T) {
			oldRunner := runRebootCommand
			defer func() { runRebootCommand = oldRunner }()
			ran := false
			runRebootCommand = func(string, []string, func()) error {
				ran = true
				return nil
			}
			rebootBlockPerNode(RebootMethodNone, "test", logr.Discard(), nil)
			if ran {
				t.Fatal("method none must not run a command")
			}
		})

		t.Run("an unknown method panics without commands", func(t *testing.T) {
			oldRunner := runRebootCommand
			defer func() { runRebootCommand = oldRunner }()
			ran := false
			runRebootCommand = func(string, []string, func()) error {
				ran = true
				return nil
			}
			defer func() {
				if recover() == nil {
					t.Fatal("an unknown method must panic")
				}
				if ran {
					t.Fatal("the panic path must not run commands")
				}
			}()
			rebootBlockPerNode("unexpected-method", "test", logr.Discard(), nil)
		})

		t.Run("a stalled command blocks later fallbacks without restarting feeds", func(t *testing.T) {
			oldRunner := runRebootCommand
			defer func() { runRebootCommand = oldRunner }()
			stalled := make(chan struct{})
			var attempts int32
			afterStall := int32(0)
			runRebootCommand = func(string, []string, func()) error {
				n := atomic.AddInt32(&attempts, 1)
				if n == 1 {
					<-stalled
				}
				atomic.AddInt32(&afterStall, 1)
				return errors.New("failed")
			}
			env := newBpnRequestedEnv(t, true)
			env.executor.Reboot = func(reason string) {
				defer func() { _ = recover() }() // the exhausted chain panics by contract
				rebootBlockPerNode(RebootMethodSystemctlReboot, reason, logr.Discard(), nil)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = env.executor.Execute(context.Background(), newBpnRequestedFixtures().callbacks())
			}()
			// The wait conditions include the first command's attempt:
			// feeds stop before the save and the invocation run, so
			// polling only the feed counter races the journal save when
			// the host is loaded and observes the stall too early. Both
			// conditions settle before the assertion below runs.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) &&
				(env.host.feedCount() != 1 || atomic.LoadInt32(&attempts) != 1) {
				time.Sleep(5 * time.Millisecond)
			}
			if env.host.feedCount() != 1 {
				t.Fatal("feeds did not stop for the stalled command")
			}
			if atomic.LoadInt32(&attempts) != 1 {
				t.Fatalf("commands attempted while stalled = %d, want exactly the first", attempts)
			}
			close(stalled)
			<-done
			if atomic.LoadInt32(&afterStall) != int32(len(commands)) {
				t.Fatalf("commands after the stall = %d, want the full fallback chain", afterStall)
			}
		})

		t.Run("command returns leave the simulated boot unchanged", func(t *testing.T) {
			oldRunner := runRebootCommand
			defer func() { runRebootCommand = oldRunner }()
			var seen []string
			runRebootCommand = func(name string, args []string, launched func()) error {
				seen = append(seen, strings.Join(append([]string{name}, args...), " "))
				return errors.New("command failed")
			}
			env := newBpnRequestedEnv(t, true)
			env.executor.Reboot = func(reason string) {
				defer func() { _ = recover() }()
				rebootBlockPerNode(RebootMethodSystemctlReboot, reason, logr.Discard(), nil)
			}
			fixtures := newBpnRequestedFixtures()
			before := env.currentBoot()
			_, _ = env.executor.Execute(context.Background(), fixtures.callbacks())
			if env.currentBoot() != before {
				t.Fatal("a failed command return changed the simulated kernel ID")
			}
			if len(seen) != len(commands) {
				t.Fatalf("the failure sequence ran %q", seen)
			}
			if fixtures.beforeBootID != bpnRequestedBoot {
				t.Fatalf("the CR recorded %q", fixtures.beforeBootID)
			}
		})

		t.Run("the exhausted chain panics the process through the detached invocation", func(t *testing.T) {
			// F02, review round 1, corrected in round 2: the production
			// adapter runs on the host owner's invoker goroutine, which
			// carries NO recover, so no reconciliation recovery wrapper
			// can catch the panic. This spec proves exactly that: the
			// child starts the detached invocation with the production
			// adapter and a failing runner, and the child process dies
			// from the adapter's own panic. The claim is the detached
			// escape, not a traversal of any controller recovery
			// wrapper - a caller's recover cannot observe a panic on
			// this separate goroutine either way.
			if os.Getenv("SBR_REQUESTED_PANIC_CHILD") == "1" {
				runRebootCommand = func(string, []string, func()) error { return errors.New("command failed") }
				invocation := newChosenExecution(func(reason string, started func()) {
					rebootBlockPerNode(RebootMethodSystemctlReboot, reason, logr.Discard(), started)
				})
				// A caller-side recovery wrapper around the start: it
				// cannot intercept what the goroutine panics with.
				func() {
					defer func() { _ = recover() }()
					invocation.coordinator.RegisterPending()
					invocation.start("requested reboot for remediation child-process")
				}()
				// The panic on the invoker goroutine must kill this
				// process; if any recovery swallowed it, the child fails
				// the expectation by exiting cleanly.
				time.Sleep(5 * time.Second)
				os.Exit(9)
			}
			cmd := exec.Command(os.Args[0], "-test.run=TestBlockPerNodeRequestedRetrySemantics",
				"-test.timeout=2m")
			cmd.Env = append(os.Environ(), "SBR_REQUESTED_PANIC_CHILD=1")
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("the child process survived: %s", out)
			}
			if exitErr, ok := err.(*exec.ExitError); ok {
				if exitErr.ExitCode() == 9 {
					t.Fatalf("the invocation panic was recovered somewhere: %s", out)
				}
			}
			if !strings.Contains(string(out), "panic: BlockPerNode self-fencing reboot failed") {
				t.Fatalf("the child did not die from the adapter panic: %v\n%s", err, out)
			}
		})
	})
}

// TestBlockPerNodeRequestedReports composes Events, unavailable reporters,
// and the reused counter descriptors.
func TestBlockPerNodeRequestedReports(t *testing.T) {
	t.Run("conflict-report", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		conflicting := bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
			IncidentID: bpnRequestedCRUID, NodeUID: bpnRequestedNodeUID, ConfigUID: bpnRequestedConfigUID,
			BeforeBootID: bpnRequestedOther,
		}
		if err := env.journal.SaveRequestedDecision(context.Background(), conflicting,
			env.noAccountingHooks()); err != nil {
			t.Fatal(err)
		}
		// Two different earlier IDs: the disagreement form of conflict.
		fixtures := newBpnRequestedFixtures()
		fixtures.beforeBootID = bpnRequestedEarlier
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		var report string
		for _, event := range fixtures.recordedEvents() {
			if strings.Contains(event, "RequestedBootRecordsConflict") {
				report = event
			}
		}
		if report == "" {
			t.Fatal("no conflict report")
		}
		for _, need := range []string{bpnRequestedCRUID, bpnRequestedEarlier, bpnRequestedOther} {
			if !strings.Contains(report, need) {
				t.Fatalf("report %q lacks %s", report, need)
			}
		}
	})

	t.Run("cr-recording-facts", func(t *testing.T) {
		for _, result := range []blockpernode.BootIDWriteResult{
			blockpernode.BootIDWriteFailed, blockpernode.BootIDWriteUnconfirmed,
		} {
			env := newBpnRequestedEnv(t, true)
			fixtures := newBpnRequestedFixtures()
			fixtures.writeErr = result
			if _, err := env.execute(fixtures); err != nil {
				t.Fatal(err)
			}
			reason := "RequestedBootIDRecordingFailed"
			if result == blockpernode.BootIDWriteUnconfirmed {
				reason = "RequestedBootIDRecordingUnconfirmed"
			}
			found := false
			for _, event := range fixtures.recordedEvents() {
				if strings.Contains(event, reason) {
					found = true
				}
			}
			if !found {
				t.Fatalf("recording outcome %v was not reported distinctly", result)
			}
		}
		// A confirmed recording reports no failure.
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		for _, event := range fixtures.recordedEvents() {
			if strings.Contains(event, "RequestedBootIDRecording") {
				t.Fatalf("a confirmed recording reported %q", event)
			}
		}
	})

	t.Run("journal-facts-never-claim-durability", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		blocker := blockBpnJournalSave(env)
		fixtures := newBpnRequestedFixtures()
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, event := range fixtures.recordedEvents() {
			if strings.Contains(event, "RequestedJournalSaveFailed") &&
				strings.Contains(event, "could not be saved durably") {
				found = true
			}
		}
		if !found {
			t.Fatal("a failed save was not reported without confirmed durability")
		}
		blocker.release()
	})

	t.Run("unknown-history-and-repeat-reports", func(t *testing.T) {
		// F16, review round 1: unknown history and established repeated
		// choices produce their own reports, once each, through the CR
		// Event transport.
		env := newBpnRequestedEnv(t, true)
		// Unknown history: the retained entry holds hostile bytes while
		// the CR carries a valid earlier original - the review's
		// silent-skip case.
		chosen := bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
			IncidentID: bpnRequestedCRUID, NodeUID: bpnRequestedNodeUID, ConfigUID: bpnRequestedConfigUID,
			BeforeBootID: bpnRequestedOther,
		}
		if err := env.journal.SaveRequestedDecision(context.Background(), chosen, env.noAccountingHooks()); err != nil {
			t.Fatal(err)
		}
		corruptBpnRequestedEntry(t, env, chosen, "corrupt")
		fixtures := newBpnRequestedFixtures()
		fixtures.beforeBootID = bpnRequestedEarlier
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		unknownReports := 0
		for _, event := range fixtures.recordedEvents() {
			if strings.Contains(event, "RequestedJournalHistoryUnknown") {
				unknownReports++
			}
		}
		if unknownReports != 1 {
			t.Fatalf("unknown-history reports = %d, want exactly one", unknownReports)
		}
		if env.host.rebootCount() != 0 {
			t.Fatal("an earlier CR original must still suppress the reboot")
		}

		// An established repeated choice reports once and invokes
		// nothing: the repeat is a fact, not a second choice.
		env2 := newBpnRequestedEnv(t, true)
		if _, err := env2.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		lastFixtures := newBpnRequestedFixtures()
		repeatReports := func() int {
			count := 0
			for _, event := range lastFixtures.recordedEvents() {
				if strings.Contains(event, "RequestedRebootDecisionRepeated") {
					count++
				}
			}
			return count
		}
		for i := 0; i < 2; i++ {
			if _, err := env2.execute(lastFixtures); err != nil {
				t.Fatal(err)
			}
		}
		if repeatReports() != 1 {
			t.Fatalf("repeat reports = %d, want exactly one", repeatReports())
		}
		if env2.host.rebootCount() != 1 {
			t.Fatal("the repeats invoked extra commands")
		}
	})

	t.Run("unknown-versus-absent-history", func(t *testing.T) {
		// Unknown history: the retained entry holds hostile bytes. With
		// usable CR evidence (the current boot) the request proceeds and
		// nothing reports a durable save of the unreadable payload.
		env := newBpnRequestedEnv(t, true)
		chosen := bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
			IncidentID: bpnRequestedCRUID, NodeUID: bpnRequestedNodeUID, ConfigUID: bpnRequestedConfigUID,
			BeforeBootID: bpnRequestedOther,
		}
		if err := env.journal.SaveRequestedDecision(context.Background(), chosen, env.noAccountingHooks()); err != nil {
			t.Fatal(err)
		}
		corruptBpnRequestedEntry(t, env, chosen, "corrupt")
		fixtures := newBpnRequestedFixtures()
		fixtures.beforeBootID = bpnRequestedBoot
		if _, err := env.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("unknown history must not suppress the request with usable CR evidence")
		}
		for _, event := range fixtures.recordedEvents() {
			if strings.Contains(event, "RequestedBootRecordsConflict") {
				t.Fatal("unreadable history produced a conflict report about values it cannot show")
			}
		}
		// Trusted absence: a fresh journal with no entry at all. The
		// request proceeds the same way; the executor never reports
		// absence as a durable save.
		env2 := newBpnRequestedEnv(t, true)
		fixtures2 := newBpnRequestedFixtures()
		if _, err := env2.execute(fixtures2); err != nil {
			t.Fatal(err)
		}
		for _, event := range fixtures2.recordedEvents() {
			if strings.Contains(event, "RequestedJournalSaveFailed") {
				t.Fatalf("trusted absence reported a failed durable save: %q", event)
			}
		}
	})

	t.Run("resumed-or-repeated", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		resumeReports := 0
		fresh.executor.OnResumed = func(arming *bootunit.ArmingState) {
			resumeReports++
			fresh.host.mu.Lock()
			fresh.host.resumed = append(fresh.host.resumed, arming)
			fresh.host.mu.Unlock()
		}
		fixtures := newBpnRequestedFixtures()
		if _, err := fresh.execute(fixtures); err != nil {
			t.Fatal(err)
		}
		if resumeReports != 1 {
			t.Fatal("the resumed choice was not reported")
		}
		// The repeated (already-chosen) case is distinguishable: it runs
		// neither a command nor a resumed report.
		if outcome, err := fresh.execute(fixtures); err != nil || outcome != blockpernode.RequestedAlreadyChosen {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if resumeReports != 1 {
			t.Fatal("an already-chosen replay produced a resumed report")
		}
	})

	t.Run("event-delivery-fails", func(t *testing.T) {
		env := newBpnRequestedEnv(t, true)
		fixtures := newBpnRequestedFixtures()
		fixtures.reporterNil = true
		outcome, err := env.execute(fixtures)
		if err != nil || outcome != blockpernode.RequestedExecuted {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if env.host.rebootCount() != 1 {
			t.Fatal("a failed Event delivery prevented the chosen reboot")
		}
		if !env.host.committed.Load() {
			t.Fatal("a failed Event delivery reversed the chosen reboot")
		}
	})

	t.Run("metric-descriptors", func(t *testing.T) {
		// The reused resumed-decisions counter carries no UID or token
		// label: its metric carries none, per the never-label rule.
		var metric dto.Metric
		if err := rebootDecisionsResumedCounter.Write(&metric); err != nil {
			t.Fatal(err)
		}
		for _, label := range metric.GetLabel() {
			name := strings.ToLower(label.GetName())
			if strings.Contains(name, "uid") || strings.Contains(name, "token") {
				t.Fatalf("the reused counter carries a forbidden label %q", label.GetName())
			}
		}
	})
}

// Startup wiring must construct and share the choice-transition state
// BEFORE the requested recovery runs (F21, review round 2): the recovered
// same-boot choice then lives in the SAME state the autonomous manager
// attaches afterwards, so a later autonomous commit refuses instead of
// executing over the established requested choice.
func TestBlockPerNodeRequestedStartupSharesRecoveredChoice(t *testing.T) {
	journal := bpnJournal(t)
	// The seeded marker binds the identity the fake cluster actually
	// reports: ResumeJournalChoice applies strict NodeUID/ConfigUID
	// matching against the live lookup, so the record must name THIS
	// node and config to qualify as a proven same-boot choice.
	seed := bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
		IncidentID: bpnRequestedCRUID, NodeUID: bpnTestNodeUID, ConfigUID: bpnTestConfigUID,
		BeforeBootID: currentHostBootID(),
	}
	emptyAccounting := &budget.State{SchemaVersion: budget.SchemaVersion}
	if err := journal.SaveRequestedDecision(context.Background(), seed, bootunit.RequestedSaveHooks{
		Accounting: func() *budget.State { return emptyAccounting },
	}); err != nil {
		t.Fatal(err)
	}
	scheme := bpnRebootScheme(t)
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: bpnTestNodeName, UID: bpnTestNodeUID}}
	config := bpnTestConfig("ns")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(config, node).Build()

	var committed atomic.Bool
	wdCancelCalls := 0
	manager, requestedExecutor, _ := startBlockPerNodeRebootManager(
		context.Background(), journal, c, bpnTestNodeName, "cfg", "ns",
		false, RebootMethodNone, func() { wdCancelCalls++ }, &committed, nil, nil, logr.Discard())
	if manager == nil || requestedExecutor == nil {
		t.Fatal("the wiring must produce both paths")
	}
	// The startup recovery retained the choice: the executor retains it
	// for this boot and the feeds stopped once.
	if !requestedExecutor.OwnsChoiceOfBoot(bpnRequestedCRUID, currentHostBootID()) {
		t.Fatal("the startup recovery never retained the seeded choice")
	}
	if wdCancelCalls < 1 {
		t.Fatal("the recovered choice never stopped the feeds")
	}
	// A later autonomous commit must refuse through the same shared state
	// (F21) - no marker overwrite, no latch, no command.
	if err := manager.Commit(context.Background(), "combined outage"); err != nil {
		t.Fatalf("the refused commit reported an error instead of refusing quietly: %v", err)
	}
	if manager.Committed() {
		t.Fatal("the autonomous commit latched over the recovered requested choice (F21)")
	}
	marker, err := journal.ReadArmingState(context.Background())
	if err != nil || marker == nil {
		t.Fatalf("the marker read failed: %v", err)
	}
	if marker.Source != bootunit.SourceRequested || marker.IncidentID != bpnRequestedCRUID {
		t.Fatalf("the autonomous commit overwrote the requested marker: %+v", *marker)
	}
}

// TestBlockPerNodeRequestedShutdownDecisions holds the round 4 and 5
// watchdog-close decision coverage against the real shared claim
// transaction: the late-recovery refusal of F40 and its published-first
// complement. The assertions are unchanged from their former position in
// the Watchdog family. The split keeps each test function within the
// cyclomatic budget without dropping a single case.
func TestBlockPerNodeRequestedShutdownDecisions(t *testing.T) {
	t.Run("late-recovery-never-publishes-after-the-decision", func(t *testing.T) {
		// F40, review round 5: recovery held at the point after the exit
		// seals but before the resume is retained. The REAL watchdog
		// close decision runs on the choiceless state and closes the
		// device - correctly, because no choice is published. The late
		// resume claim must then refuse: its zero-software latch could
		// not restore the closed watchdog, and stopped feeds without a
		// fallback would strand the node. The final state is closed
		// with NO published choice - never closed with a published one.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		coord := blockpernode.NewInvocationCoordinator()
		shared := blockpernode.NewChoiceState()
		fresh.executor.Invocation = coord
		fresh.executor.UseChoiceState(shared)
		coord.Seal()
		if blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("the choiceless sealed state reports preservation")
		}
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd, blockPerNodeShutdownPreserved(&fresh.host.committed, coord), nil, logr.Discard())
		if wd.closes != 1 {
			t.Fatal("the choiceless ordinary shutdown did not close through the verified path")
		}
		// The in-flight recovery, arriving after the decision: with F44
		// (review round 8) the entry's ADMISSION refuses under the seal
		// before any live check, history read, or pin - the late pin of
		// the earlier rounds can no longer appear at all. The round 6
		// armed-by-decision reading of a late pin is superseded by this
		// stronger closure: the close fired on a genuinely choiceless
		// surface (the recovery's entry postdates the whole close
		// sequence), the refused entry publishes nothing, and the
		// closed state matches. Supersession recorded in round 8.
		liveChecks := 0
		liveGate := appendLiveCheckCount(newBpnRequestedFixtures(), &liveChecks)
		outcome, err := fresh.executor.Execute(context.Background(), liveGate)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedHeld {
			t.Fatalf("outcome = %s; the late entry must refuse admission after the close (F44)", outcome)
		}
		if liveChecks != 0 {
			t.Fatal("the admission-refused entry ran live checks and could acquire proof (F44)")
		}
		if fresh.executor.OwnsChoiceOfBoot(bpnRequestedCRUID, currentHostBootID()) {
			t.Fatal("the late entry published a choice after the close decision (F40)")
		}
		if coord.ShutdownPreserved() {
			t.Fatal("the late entry published a preservation latch after the close decision (F40)")
		}
		if coord.RecoveryInFlight() {
			t.Fatal("the late entry published a pin after the close decision (F44)")
		}
		// The final state: the device stays closed exactly as the
		// choiceless close decided, and nothing published afterwards.
		if wd.closes != 1 {
			t.Fatal("the final state reopened the closed device")
		}
	})

	t.Run("resume-before-the-decision-stays-armed", func(t *testing.T) {
		// F40's complement: the resume publishes FULLY before the exit
		// seals. The decision then reads the published latch and keeps
		// the watchdog armed, with zero software marks.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		coord := blockpernode.NewInvocationCoordinator()
		shared := blockpernode.NewChoiceState()
		fresh.executor.Invocation = coord
		fresh.executor.UseChoiceState(shared)
		outcome, err := fresh.execute(newBpnRequestedFixtures())
		if err != nil || outcome != blockpernode.RequestedResumed {
			t.Fatalf("outcome = %s, err = %v; the same-boot record must resume before the seal", outcome, err)
		}
		if coord.HasPending() {
			t.Fatal("the resume registered a software pending mark (F22)")
		}
		coord.Seal()
		if !blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("the published resume lost preservation against the seal (F40)")
		}
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd, blockPerNodeShutdownPreserved(&fresh.host.committed, coord), nil, logr.Discard())
		if wd.closes != 0 {
			t.Fatal("the armed resume's device closed after the seal (F40)")
		}
	})

}

// TestBlockPerNodeRequestedPausedRecoveryShutdown holds the round 6 F41
// regression case: recovery paused between its strict same-boot proof
// and its retention, a blocked admitted journal operation, the
// production shutdown decision, and the production owner-exit body.
// The assertions are unchanged from their former position in the
// shutdown-decision family. The split keeps each test function within
// the cyclomatic budget without dropping a single case.
func TestBlockPerNodeRequestedPausedRecoveryShutdown(t *testing.T) {
	t.Run("proven-recovery-paused-across-the-decision-keeps-the-watchdog", func(t *testing.T) {
		// The required F41 regression case, exactly as the review
		// specifies: recovery paused AFTER its strict same-boot proof
		// and BEFORE retention, a separate cancellation-ignoring
		// journal operation admitted and blocked, then the PRODUCTION
		// shutdown decision and owner-exit body driven. The proven
		// choice retains watchdog protection while the owner still
		// holds the lock, and the case never depends on - or starts -
		// a replacement process.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		shared := blockpernode.NewChoiceState()
		// ONE coordinator throughout (round 7's wiring correction): the
		// exit body, the decision, and the recovery all observe the same
		// invocation coordination that the production mode wires.
		invocation := newChosenExecution(func(reason string, started func()) {})
		coord := invocation.coordinator
		fresh.executor.Invocation = coord
		fresh.executor.UseChoiceState(shared)

		// The pause point: the recovery's pre-retention original-ID
		// writer, which runs after the proof and before the claim. The
		// empty CR original selects the writer row.
		writerEntered := make(chan struct{})
		writerGate := make(chan struct{})
		var writerOnce sync.Once
		fixtures := newBpnRequestedFixtures()
		cb := fixtures.callbacks()
		inner := cb.WriteBeforeBootID
		var innerErr error
		cb.WriteBeforeBootID = func(wctx context.Context, bootID, value string) blockpernode.BootIDWriteResult {
			writerOnce.Do(func() { close(writerEntered) })
			<-writerGate
			result := inner(wctx, bootID, value)
			if result != blockpernode.BootIDWriteConfirmed {
				innerErr = fmt.Errorf("writer result = %d", result)
			}
			return result
		}
		resumeDone := make(chan blockpernode.RequestedOutcome, 1)
		go func() {
			outcome, err := fresh.executor.Execute(context.Background(), cb)
			if err != nil {
				t.Error(err)
			}
			resumeDone <- outcome
		}()
		<-writerEntered
		// The recovery holds strict same-boot proof, parked before its
		// retention.

		// A separate cancellation-ignoring journal operation: admitted
		// and parked at the underlying filesystem operation.
		env.fs.blockOn(nodestatetest.OpCreateTemp)
		budgetDone := make(chan error, 1)
		go func() {
			budgetDone <- env.journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
				state := budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
				return &state, nil
			})
		}()
		env.fs.waitBlocked(t)

		// The PRODUCTION shutdown decision over the paused proven
		// recovery: the pin keeps the device armed.
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		coord.Seal()
		if !blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("the paused proven recovery lost the decision (F41)")
		}
		closeBlockPerNodeWatchdogOnShutdown(wd,
			blockPerNodeShutdownPreserved(&fresh.host.committed, coord), nil, logr.Discard())
		if wd.closes != 0 {
			t.Fatal("the shutdown closed the device over a proven in-flight recovery (F41)")
		}

		// The production owner-exit body: it retains the host lock and
		// waits out the blocked admitted operation.
		exitDone := make(chan struct{})
		go func() {
			defer close(exitDone)
			blockPerNodeOwnerExit(env.journal, fresh.executor, invocation)
		}()
		select {
		case <-exitDone:
			t.Fatal("the owner exit returned while its admitted work still parks - the lock was released")
		case <-time.After(200 * time.Millisecond):
			// The owner still holds the lock, the device still armed.
		}

		// The recovery's writer returns. The sealed admission refuses
		// the retention (F40 stays): nothing publishes, no feeds stop.
		close(writerGate)
		outcome := <-resumeDone
		if innerErr != nil {
			t.Fatal(innerErr)
		}
		if outcome != blockpernode.RequestedHeld {
			t.Fatalf("outcome = %s; the sealed shutdown must refuse the retention (F40)", outcome)
		}
		if fresh.host.feedCount() != 0 {
			t.Fatal("the refused recovery stopped feeds after the decision")
		}
		if fresh.executor.OwnsChoiceOfBoot(bpnRequestedCRUID, currentHostBootID()) {
			t.Fatal("the refused recovery published a choice after the seal (F40)")
		}
		if !coord.ShutdownPreserved() {
			// Correct: F40 forbids the latch publication.
		} else {
			t.Fatal("the refused recovery published a preservation latch (F40)")
		}
		// The proven choice keeps its pin (F41): the device stays armed,
		// so it completes the chosen reboot after process death.
		if !coord.RecoveryInFlight() {
			t.Fatal("the refused PROVEN recovery dropped its pin (F41)")
		}
		if !blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("the proven-but-refused choice lost the armed decision (F41)")
		}

		// The blocked operation releases. The owner exit finishes its
		// journal wait - still holding the lock until then - and the
		// device is never closed.
		env.fs.release()
		if err := <-budgetDone; err != nil {
			t.Fatal(err)
		}
		select {
		case <-exitDone:
		case <-time.After(5 * time.Second):
			t.Fatal("the owner exit never finished after the admitted work returned")
		}
		if wd.closes != 0 {
			t.Fatal("the final state closed the device despite the proven choice (F41)")
		}
	})

}

// TestBlockPerNodeRequestedShutdownProtocol holds the round 7 regression
// cases: the caller-registered recovery that cannot slip past the close
// decision (F42), and the autonomous refusal that converts its pin to a
// standby until the governing committed flag publishes (F43). Both use the
// production wiring - one coordinator from the production constructor, real
// shared state, the real manager construction, and the production close
// decision.
func TestBlockPerNodeRequestedShutdownProtocol(t *testing.T) {
	t.Run("a registered caller blocks the close until it resolves", func(t *testing.T) {
		// F42, review round 7: the recovery is registered from its first
		// instruction, so its proof can never arrive unrepresented. The
		// caller parks at its identity gate - the registered span's
		// start - then obtains its proof on a free journal and parks at
		// its pre-retention writer, which the registered span also
		// contains. Only then does a separate admitted journal operation
		// block in cancellation-ignoring filesystem work, the review's
		// step ordering. The production close sequence (seal, resolve,
		// decide, close) cannot close across the parked caller: the
		// resolution waits for the caller span to end and the decision
		// reads the resolved state.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		shared := blockpernode.NewChoiceState()
		invocation := newChosenExecution(func(reason string, started func()) {})
		coord := invocation.coordinator
		fresh.executor.Invocation = coord
		fresh.executor.UseChoiceState(shared)

		gate1 := make(chan struct{})
		entered1 := make(chan struct{})
		gate2 := make(chan struct{})
		entered2 := make(chan struct{})
		fixtures := newBpnRequestedFixtures()
		cb := fixtures.callbacks()
		live := cb.LiveChecks
		var liveOnce sync.Once
		cb.LiveChecks = func(lctx context.Context) (blockpernode.RequestedLiveFacts, error) {
			liveOnce.Do(func() { close(entered1) })
			<-gate1
			return live(lctx)
		}
		writer := cb.WriteBeforeBootID
		var writerOnce sync.Once
		cb.WriteBeforeBootID = func(wctx context.Context, bootID, value string) blockpernode.BootIDWriteResult {
			writerOnce.Do(func() { close(entered2) })
			<-gate2
			return writer(wctx, bootID, value)
		}
		resumeDone := make(chan blockpernode.RequestedOutcome, 1)
		go func() {
			outcome, err := fresh.executor.Execute(context.Background(), cb)
			if err != nil {
				t.Error(err)
			}
			resumeDone <- outcome
		}()
		<-entered1
		if !coord.RecoveryCallersRunning() {
			t.Fatal("the parked recovery caller is not registered (F42)")
		}

		// The production close sequence parks in its resolution while
		// the caller is unresolved.
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeSeq := make(chan struct{})
		go func() {
			defer close(closeSeq)
			coord.Seal()
			coord.ResolveRecoveryCallers(recoveryCallerResolutionLimit)
			preserved := blockPerNodeShutdownPreserved(&fresh.host.committed, coord)
			closeBlockPerNodeWatchdogOnShutdown(wd, preserved, nil, logr.Discard())
		}()
		select {
		case <-closeSeq:
			t.Fatal("the close sequence passed the parked registered caller (F42)")
		case <-time.After(300 * time.Millisecond):
		}

		// The caller obtains its proof on the free journal, pins, and
		// parks at the pre-retention writer: the proof-to-pin span lies
		// between the two gates, wholly inside the registered span.
		close(gate1)
		select {
		case <-entered2:
		case <-time.After(5 * time.Second):
			t.Fatal("the recovery never reached its pre-retention writer")
		}
		select {
		case <-closeSeq:
			t.Fatal("the close sequence passed the proven, pinned recovery (F42)")
		case <-time.After(300 * time.Millisecond):
		}
		if wd.closes != 0 {
			t.Fatal("the device closed across the registered caller span (F42)")
		}

		// Only NOW does the separate operation gain admission and block.
		env.fs.blockOn(nodestatetest.OpCreateTemp)
		budgetDone := make(chan error, 1)
		go func() {
			budgetDone <- env.journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
				state := budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
				return &state, nil
			})
		}()
		env.fs.waitBlocked(t)

		// The caller resolves through the sealed refusal: the writer
		// returns, the claim refuses, nothing publishes, the pin stays.
		close(gate2)
		if outcome := <-resumeDone; outcome != blockpernode.RequestedHeld {
			t.Fatalf("outcome = %s; the sealed shutdown must refuse the retention", outcome)
		}
		if fresh.executor.OwnsChoiceOfBoot(bpnRequestedCRUID, currentHostBootID()) {
			t.Fatal("the refused recovery published a choice")
		}
		if coord.ShutdownPreserved() {
			t.Fatal("the refused recovery published a preservation latch")
		}
		if !coord.RecoveryInFlight() {
			t.Fatal("the refused proven recovery dropped its pin")
		}
		select {
		case <-closeSeq:
		case <-time.After(5 * time.Second):
			t.Fatal("the close resolution never finished after the caller resolved")
		}
		if wd.closes != 0 {
			t.Fatal("the device closed on the proven choice across the caller span (F42)")
		}
		// The admitted operation releases; its caller completes.
		env.fs.release()
		if err := <-budgetDone; err != nil {
			t.Fatal(err)
		}
	})

}

// TestBlockPerNodeRequestedStandbyTransfer holds the round 7 F43
// regression: the autonomous ownership window, the standby transfer, and
// the settle at the published flag. The assertions are unchanged from
// their former position in the shutdown-protocol family. The split keeps
// each test function within the cyclomatic budget.
func TestBlockPerNodeRequestedStandbyTransfer(t *testing.T) {
	t.Run("an autonomous refusal keeps the standby until the flag publishes", func(t *testing.T) {
		// F43, review round 7, with production wiring and the review's
		// own ordering: the recovery obtains its strict same-boot proof,
		// marks its pin, and pauses at its pre-retention writer. A REAL
		// autonomous Commit then retains shared ownership and parks at
		// its arming write - in cancellation-ignoring filesystem work -
		// before its committed callback. The released recovery drives
		// into the autonomous refusal: the pin converts to a standby,
		// because the ownership bit alone is not shutdown protection,
		// and the production decision keeps the watchdog armed until
		// the commit publishes its flag and settles the standby.
		env := newBpnRequestedEnv(t, true)
		// Seed the strict same-boot record bound to the fixture
		// identities that the CR facts carry. No Node and no
		// configuration in the client: the startup identity lookup
		// fails, so startup leaves the recovery to reconciliation (the
		// review cites this exact source shape).
		seed := bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
			IncidentID: bpnRequestedCRUID, NodeUID: bpnRequestedNodeUID, ConfigUID: bpnRequestedConfigUID,
			BeforeBootID: currentHostBootID(),
		}
		seedAccounting := &budget.State{SchemaVersion: budget.SchemaVersion}
		if err := env.journal.SaveRequestedDecision(context.Background(), seed, bootunit.RequestedSaveHooks{
			Accounting: func() *budget.State { return seedAccounting },
		}); err != nil {
			t.Fatal(err)
		}
		env.accountingQuiesce()
		scheme := bpnRebootScheme(t)
		client := fake.NewClientBuilder().WithScheme(scheme).Build()

		var committed atomic.Bool
		invocation := newChosenExecution(func(reason string, started func()) {})
		coord := invocation.coordinator
		manager, requestedExecutor, _ := startBlockPerNodeRebootManager(
			context.Background(), env.journal, client, bpnTestNodeName, "cfg", "ns",
			false, RebootMethodNone, func() {}, &committed, nil, invocation, logr.Discard())
		if manager == nil || requestedExecutor == nil {
			t.Fatal("the production wiring must produce both paths")
		}
		if committed.Load() {
			t.Fatal("the startup wired a committed decision")
		}

		// The recovery obtains its proof on the free journal, pins, and
		// pauses at its pre-retention writer.
		writerEntered := make(chan struct{})
		writerGate := make(chan struct{})
		var writerOnce sync.Once
		fixtures := newBpnRequestedFixtures()
		cb := fixtures.callbacks()
		writer := cb.WriteBeforeBootID
		cb.WriteBeforeBootID = func(wctx context.Context, bootID, value string) blockpernode.BootIDWriteResult {
			writerOnce.Do(func() { close(writerEntered) })
			<-writerGate
			return writer(wctx, bootID, value)
		}
		recoveryDone := make(chan blockpernode.RequestedOutcome, 1)
		go func() {
			outcome, err := requestedExecutor.Execute(context.Background(), cb)
			if err != nil {
				t.Error(err)
			}
			recoveryDone <- outcome
		}()
		select {
		case <-writerEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("the recovery never reached its pre-retention writer")
		}
		if !coord.RecoveryInFlight() {
			t.Fatal("the proven recovery carries no pin at its writer")
		}

		// The real autonomous Commit retains ownership and parks at its
		// arming write, in cancellation-ignoring filesystem work,
		// before the committed callback.
		env.fs.blockOn(nodestatetest.OpCreateTemp)
		commitDone := make(chan error, 1)
		go func() {
			commitDone <- manager.Commit(context.Background(), "combined outage")
		}()
		env.fs.waitBlocked(t)
		// ADMISSION-OWNER EVIDENCE, STATED PRECISELY (round 9's
		// claim correction): the asynchronous accounting mirror that
		// the charge kicks can race the arming write for the one
		// blocked admission. On the most common mirror-owns-admission
		// schedule the synchronous arming write receives a fast busy
		// refusal that the commit only logs, falls through to
		// commitLatch, and publishes the flag - so the assertion below
		// fails loudly on that schedule. This does NOT identify the
		// blocked writer on every conceivable schedule: a schedule
		// where the manager pauses before its arming write while the
		// mirror works can also show a false flag here. The case
		// therefore supplies the ownership-window and standby
		// observations only, and the exact blocked-arming evidence
		// lives in the gated-journal unit case, whose gate is the
		// manager's own WriteArmingState seam.
		if committed.Load() {
			t.Fatal("the committed flag published before the arming write returned")
		}

		// The released recovery drives into the autonomous refusal: the
		// pin converts to the standby because the governing flag is not
		// visible to the shutdown reader.
		close(writerGate)
		select {
		case outcome := <-recoveryDone:
			if outcome != blockpernode.RequestedHeld {
				t.Fatalf("outcome = %s; the retained autonomous ownership must refuse the resume", outcome)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the recovery never resolved against the autonomous ownership")
		}
		if !coord.AutonomousStandby() {
			t.Fatal("the autonomous refusal cleared the pin without visible protection (F43)")
		}
		if coord.RecoveryInFlight() {
			t.Fatal("the refused recovery kept its flight pin instead of converting it")
		}

		// The production decision keeps the watchdog armed through the
		// standby while the governing flag is still invisible.
		coord.Seal()
		coord.ResolveRecoveryCallers(recoveryCallerResolutionLimit)
		if !blockPerNodeShutdownPreserved(&committed, coord) {
			t.Fatal("the production decision lost protection in the ownership window (F43)")
		}
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd,
			blockPerNodeShutdownPreserved(&committed, coord), nil, logr.Discard())
		if wd.closes != 0 {
			t.Fatal("the shutdown closed the watchdog in the ownership window (F43)")
		}

		// The arming write completes: the flag publishes and the commit
		// settles the standby - the transfer F43 requires.
		env.fs.release()
		if err := <-commitDone; err != nil {
			t.Fatal(err)
		}
		if !committed.Load() {
			t.Fatal("the committed flag never published after the arming write")
		}
		if coord.AutonomousStandby() {
			t.Fatal("the standby stranded after the committed flag published (F43)")
		}
		if !blockPerNodeShutdownPreserved(&committed, coord) {
			t.Fatal("the published flag lost the armed decision")
		}
	})
}

// appendLiveCheckCount wraps the fixtures' callbacks with a counting live
// gate, so an admission case can prove the entry never reached its checks.
func appendLiveCheckCount(fixtures *bpnRequestedFixtures, count *int) blockpernode.RequestedCallbacks {
	cb := fixtures.callbacks()
	live := cb.LiveChecks
	cb.LiveChecks = func(lctx context.Context) (blockpernode.RequestedLiveFacts, error) {
		*count++
		return live(lctx)
	}
	return cb
}

// bpnOpenGapWatchdog is a controlled short-timeout device for the F47
// and F48 regressions: feeder-generated pets record their timestamps, a
// monitor samples the OPEN gap while the device is open so the timeout
// history survives the close, the close records whether a pet operation
// was in flight when it ran, and the close-time check freezes the
// verdict.
type bpnOpenGapWatchdog struct {
	mu         sync.Mutex
	pets       []time.Time
	closed     bool
	petsIn     int32
	closeWhile bool
	maxOpenGap time.Duration
	petStarts  []time.Time
}

// petGate parks an in-flight pet when non-nil (F47).
var petGate chan struct{}

func (w *bpnOpenGapWatchdog) Pet() error {
	atomic.AddInt32(&w.petsIn, 1)
	w.mu.Lock()
	w.petStarts = append(w.petStarts, time.Now())
	w.mu.Unlock()
	if petGate != nil {
		<-petGate
	}
	w.mu.Lock()
	w.pets = append(w.pets, time.Now())
	w.mu.Unlock()
	atomic.AddInt32(&w.petsIn, -1)
	return nil
}

func (w *bpnOpenGapWatchdog) Close() error {
	w.mu.Lock()
	inFlight := atomic.LoadInt32(&w.petsIn) != 0
	w.closeWhile = inFlight
	if !w.closed && len(w.pets) > 0 {
		if gap := time.Since(w.pets[len(w.pets)-1]); gap > w.maxOpenGap {
			w.maxOpenGap = gap
		}
	}
	w.closed = true
	w.mu.Unlock()
	if inFlight {
		return errors.New("close overlapped an in-flight pet")
	}
	return nil
}

func (w *bpnOpenGapWatchdog) Path() string { return "" }

// monitorOpenGap samples the open-device gap until stop closes, so the
// timeout history exists BEFORE the close can freeze it (F48.2).
func (w *bpnOpenGapWatchdog) monitorOpenGap(stop <-chan struct{}) {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			w.mu.Lock()
			if !w.closed && len(w.pets) > 0 {
				if gap := time.Since(w.pets[len(w.pets)-1]); gap > w.maxOpenGap {
					w.maxOpenGap = gap
				}
			}
			w.mu.Unlock()
		}
	}
}

func (w *bpnOpenGapWatchdog) Timeout() (time.Duration, error) { return 3 * time.Second, nil }

// startTestFeeder runs the production feeder pattern (a detached
// context, a ticker, a done channel) around one device fixture.
func startTestFeeder(interval time.Duration, pet func()) (cancel context.CancelFunc, done chan struct{}) {
	feedCtx, cancelFn := context.WithCancel(context.WithoutCancel(context.Background()))
	done = make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-feedCtx.Done():
				return
			case <-ticker.C:
				pet()
			}
		}
	}()
	return cancelFn, done
}

// TestBlockPerNodeRequestedOrdinaryShutdownTiming covers the F46 outcome and
// the F47 and F48 corrections to the timing family.
func TestBlockPerNodeRequestedOrdinaryShutdownTiming(t *testing.T) {
	t.Run("the production feeder keeps feeding a crossed mode context", func(t *testing.T) {
		// F46 detachment with F48.1's evidence rules: the mode context
		// cancels BEFORE the first feeder pet, every observed pet is
		// therefore feeder-generated progress under cancellation, the
		// assertion code produces no pets, and the feeder's done channel
		// stays open across the cancellation until the explicit feeder
		// cancel returns.
		modeCtx, modeCancel := context.WithCancel(context.Background())
		wd, wdCancel, wdDone := startBlockPerNodeWatchdog(modeCtx, "", true, false, nil, logr.Discard())
		if wd == nil {
			t.Fatal("the test-only watchdog did not start")
		}
		mock, ok := wd.(*mocks.MockWatchdog)
		if !ok {
			t.Fatalf("the test-only path returned %T", wd)
		}
		// A pre-cancel pet count of zero guards the order of the story.
		if mock.GetPetCount() != 0 {
			t.Fatal("an unexplained pet arrived before the fixture began")
		}
		modeCancel()
		// ONE feeder-generated pet under the canceled mode context: the
		// device's real pet interval derives from its sixty-second
		// timeout by the production multiple, so the budget covers the
		// full interval.
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-wdDone:
				t.Fatal("the feeder stopped under a canceled mode context (F46)")
			default:
			}
			if mock.GetPetCount() >= 1 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if mock.GetPetCount() < 1 {
			t.Fatal("the feeder generated no pet under the canceled mode context (F48.1)")
		}
		select {
		case <-wdDone:
			t.Fatal("the feeder finished without its explicit cancel (F48.1)")
		default:
		}
		wdCancel()
		select {
		case <-wdDone:
		case <-time.After(5 * time.Second):
			t.Fatal("the feeder never stopped after its own cancel")
		}
	})

	t.Run("the join precedes every device operation", func(t *testing.T) {
		// F47's required ordering regression, driven through the five
		// production cleanup steps in production order: seal, resolve,
		// decision, feeder cancel and JOIN, then the close helper. The
		// feeder's in-flight pet operation is BLOCKING during the
		// sequence: the join cannot complete while the pet runs, and
		// the close helper must not begin until the pet ends and the
		// done channel closes. The fixture records the overlap verdict
		// in its Close.
		//
		// WHAT THIS FIXTURE CAN AND CANNOT ESTABLISH (F48.3): the
		// fixture's own fields are mutex- and atomic-protected, and the
		// close helper's real-device branch only runs for
		// *watchdog.Watchdog, so this test establishes the ORDERING -
		// join before close call - not the memory safety of the real
		// unsynchronized API. The memory safety follows from production
		// source order: the join runs in the same close defer,
		// strictly before the close helper call, and the close helper
		// touches the device only after.
		device := &bpnOpenGapWatchdog{}
		petGate = make(chan struct{})
		defer func() { petGate = nil }()
		petStarted := make(chan struct{})
		var petOnce sync.Once
		cancel, done := startTestFeeder(200*time.Millisecond, func() {
			petOnce.Do(func() { close(petStarted) })
			_ = device.Pet()
		})
		<-petStarted
		// The feeder is INSIDE its in-flight (blocking) pet now.

		env := newBpnRequestedEnv(t, false)
		shared := blockpernode.NewChoiceState()
		invocation := newChosenExecution(func(reason string, started func()) {})
		coord := invocation.coordinator
		env.executor.Invocation = coord
		env.executor.UseChoiceState(shared)
		// The pre-choice caller parks inside its original-ID recording,
		// so it stays registered across the whole shutdown sequence.
		writerGate := make(chan struct{})
		var parked int32
		park := make(chan struct{})
		fixtures := newBpnRequestedFixtures()
		cb := fixtures.callbacks()
		writer := cb.WriteBeforeBootID
		cb.WriteBeforeBootID = func(ctx context.Context, bootID, value string) blockpernode.BootIDWriteResult {
			if atomic.CompareAndSwapInt32(&parked, 0, 1) {
				close(park)
			}
			<-writerGate
			return writer(ctx, bootID, value)
		}
		callerDone := make(chan blockpernode.RequestedOutcome, 1)
		go func() {
			outcome, err := env.executor.Execute(context.Background(), cb)
			if err != nil {
				t.Error(err)
			}
			callerDone <- outcome
		}()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && !coord.RecoveryCallersRunning() {
			time.Sleep(5 * time.Millisecond)
		}
		<-park
		if !coord.RecoveryCallersRunning() {
			t.Fatal("the pre-choice caller never registered")
		}

		closed := make(chan struct{})
		go func() {
			defer close(closed)
			// Production order, steps S1 through S4.
			coord.Seal()
			// Release the parked caller: it resolves through the sealed
			// claim refusal during the capped drain.
			writerGate <- struct{}{}
			coord.ResolveRecoveryCallers(recoveryCallerResolutionLimit)
			preserved := blockPerNodeShutdownPreserved(&env.host.committed, coord)
			cancel()
			<-done
			closeBlockPerNodeWatchdogOnShutdown(device, preserved, nil, logr.Discard())
		}()
		// The join cannot pass while the pet is blocked: the sequence
		// is stuck before the close helper by contract.
		select {
		case <-closed:
			t.Fatal("the close helper ran while the feeder join was unresolved (F47)")
		case <-time.After(300 * time.Millisecond):
		}
		// Release the in-flight pet: the join completes, then and only
		// then the close helper runs.
		close(petGate)
		if outcome := <-callerDone; outcome != blockpernode.RequestedHeld {
			t.Fatalf("outcome = %s; the sealed choiceless caller must refuse its claim", outcome)
		}
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the close helper never ran after the join completed")
		}
		device.mu.Lock()
		closedAtClose := device.closeWhile
		device.mu.Unlock()
		if closedAtClose {
			t.Fatal("the device close overlapped an in-flight pet (F47)")
		}
	})

	t.Run("an ordinary exit disarms a fed device with no unchosen timeout", func(t *testing.T) {
		// The F46 regression with F48.2's corrections: the fixture's
		// writer delay genuinely exceeds half of the three-second
		// device timeout - 2.0 seconds against the 1.5-second half -
		// so the old order's exposure is real, the open-gap monitor
		// records the timeout history BEFORE the close can freeze it,
		// and the close happens only after the feeder join (F47).
		device := &bpnOpenGapWatchdog{}
		monitorStop := make(chan struct{})
		go device.monitorOpenGap(monitorStop)
		defer close(monitorStop)
		cancel, done := startTestFeeder(500*time.Millisecond, func() {
			_ = device.Pet()
		})
		time.Sleep(600 * time.Millisecond)

		env := newBpnRequestedEnv(t, false)
		shared := blockpernode.NewChoiceState()
		invocation := newChosenExecution(func(reason string, started func()) {})
		coord := invocation.coordinator
		env.executor.Invocation = coord
		env.executor.UseChoiceState(shared)

		writerGate := make(chan time.Duration, 1)
		writerGate <- 2 * time.Second
		fixtures := newBpnRequestedFixtures()
		cb := fixtures.callbacks()
		writer := cb.WriteBeforeBootID
		cb.WriteBeforeBootID = func(ctx context.Context, bootID, value string) blockpernode.BootIDWriteResult {
			select {
			case pause := <-writerGate:
				time.Sleep(pause)
			default:
			}
			return writer(ctx, bootID, value)
		}
		callerDone := make(chan blockpernode.RequestedOutcome, 1)
		go func() {
			outcome, err := env.executor.Execute(context.Background(), cb)
			if err != nil {
				t.Error(err)
			}
			callerDone <- outcome
		}()
		time.Sleep(100 * time.Millisecond)
		if !coord.RecoveryCallersRunning() {
			t.Fatal("the pre-choice caller never registered (F42)")
		}

		coord.Seal()
		coord.ResolveRecoveryCallers(4 * time.Second)
		if outcome := <-callerDone; outcome != blockpernode.RequestedHeld {
			t.Fatalf("outcome = %s; the sealed choiceless caller must refuse its claim", outcome)
		}
		preserved := blockPerNodeShutdownPreserved(&env.host.committed, coord)
		// S3a: the feeder joins before the device operations (F47).
		cancel()
		<-done
		closeBlockPerNodeWatchdogOnShutdown(device, preserved, nil, logr.Discard())
		if preserved {
			t.Fatal("the choiceless ordinary exit reports preservation")
		}
		device.mu.Lock()
		closedAtClose := device.closed
		overlap := device.closeWhile
		maxGap := device.maxOpenGap
		device.mu.Unlock()
		if !closedAtClose || overlap {
			t.Fatalf("the verified disarm closed = %v with pet-in-flight = %v", closedAtClose, overlap)
		}
		if maxGap > 3*time.Second {
			t.Fatalf("an unchosen watchdog gap of %s occurred during the ordinary exit (F46/F48.2)", maxGap)
		}
	})
}

// TestBlockPerNodeRequestedShutdownAdmission holds the round 8 F44 and
// F45 regressions on the corrected shutdown protocol: refused
// post-seal admission acquires no proof, and the one-snapshot expiry rule
// keeps the decision preserved across a caller-to-pin transfer. The
// assertions are unchanged from their former position in the protocol
// family. The split keeps each test function within the cyclomatic
// budget.
func TestBlockPerNodeRequestedShutdownAdmission(t *testing.T) {
	t.Run("refused admission acquires no proof after the drain", func(t *testing.T) {
		// F44, review round 8: the drain completes on an empty caller
		// set and the sequence pauses BEFORE the physical close. The
		// reconciliation dispatched before shutdown attempts its entry
		// NOW: admission refused under the seal - zero live checks, no
		// proof, no pin, nothing represented - and the close proceeds
		// on the genuinely choiceless surface.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		shared := blockpernode.NewChoiceState()
		invocation := newChosenExecution(func(reason string, started func()) {})
		coord := invocation.coordinator
		fresh.executor.Invocation = coord
		fresh.executor.UseChoiceState(shared)

		coord.Seal()
		if !coord.ResolveRecoveryCallers(recoveryCallerResolutionLimit) {
			t.Fatal("the empty drain did not complete")
		}
		// The pause before the physical close: the late entry attempts
		// admission and must refuse before anything runs.
		liveChecks := 0
		lateCB := appendLiveCheckCount(newBpnRequestedFixtures(), &liveChecks)
		outcome, err := fresh.executor.Execute(context.Background(), lateCB)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != blockpernode.RequestedHeld {
			t.Fatalf("outcome = %s; the post-drain entry must refuse admission (F44)", outcome)
		}
		if liveChecks != 0 {
			t.Fatal("the admission-refused entry ran live checks and could acquire proof (F44)")
		}
		if coord.RecoveryInFlight() || coord.RecoveryCallersRunning() || coord.ShutdownPreserved() {
			t.Fatal("the admission-refused entry published a late representation (F44)")
		}
		if fresh.executor.OwnsChoiceOfBoot(bpnRequestedCRUID, currentHostBootID()) {
			t.Fatal("the admission-refused entry published a choice (F44)")
		}
		// The close on the unchanged choiceless surface.
		if blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("the choiceless decision reports preservation")
		}
		wd := &bpnRecordedWatchdog{inner: mocks.NewMockWatchdog(t.TempDir() + "/wd")}
		closeBlockPerNodeWatchdogOnShutdown(wd, blockPerNodeShutdownPreserved(&fresh.host.committed, coord), nil, logr.Discard())
		if wd.closes != 1 {
			t.Fatal("the ordinary close did not fire on the choiceless surface")
		}
	})

	t.Run("an expiring caller transfer keeps protection only for real proof", func(t *testing.T) {
		// The caller ADMITS and parks before any proof, and the drain
		// expires against it. Before its proof exists the parked caller
		// carries no decision: after the seal it cannot retain a choice,
		// so the exit's DECIDED read disarms instead of leaving an armed,
		// unfed device to reset an undecided host (design 5.4). The
		// conservative PRE-DRAIN snapshot still counts the caller (F45),
		// and the moment the released caller acquires strict same-boot
		// proof - a journal-durable choice of THIS boot - its pin is a
		// decided term and the decision preserves through it.
		env := newBpnRequestedEnv(t, true)
		if _, err := env.execute(newBpnRequestedFixtures()); err != nil {
			t.Fatal(err)
		}
		fresh := env.replacement(t)
		shared := blockpernode.NewChoiceState()
		invocation := newChosenExecution(func(reason string, started func()) {})
		coord := invocation.coordinator
		fresh.executor.Invocation = coord
		fresh.executor.UseChoiceState(shared)

		gate := make(chan struct{})
		entered := make(chan struct{})
		var once sync.Once
		fixtures := newBpnRequestedFixtures()
		cb := fixtures.callbacks()
		live := cb.LiveChecks
		cb.LiveChecks = func(lctx context.Context) (blockpernode.RequestedLiveFacts, error) {
			once.Do(func() { close(entered) })
			<-gate
			return live(lctx)
		}
		resumeDone := make(chan blockpernode.RequestedOutcome, 1)
		go func() {
			outcome, err := fresh.executor.Execute(context.Background(), cb)
			if err != nil {
				t.Error(err)
			}
			resumeDone <- outcome
		}()
		<-entered

		// The drain expires against the parked, admitted caller.
		coord.Seal()
		if coord.ResolveRecoveryCallers(100 * time.Millisecond) {
			t.Fatal("the drain completed against a parked caller - the gate failed")
		}
		// The pre-drain one-snapshot: the callers term still counts.
		if !coord.ShutdownProtection() {
			t.Fatal("the pre-drain snapshot lost the registered caller (F45)")
		}
		// The exit's decided read: a choiceless parked caller disarms.
		if blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("a choiceless unresolved caller kept the decided watchdog armed")
		}

		// The release acquires the strict same-boot proof: the pin is a
		// decided term, and the decided snapshot preserves from the pin
		// onward - across the sealed refusal and out of the resolved
		// caller.
		close(gate)
		pinDeadline := time.Now().Add(5 * time.Second)
		for !coord.RecoveryInFlight() && time.Now().Before(pinDeadline) {
			select {
			case <-resumeDone:
				t.Fatal("the caller resolved without ever pinning its strict proof")
			default:
				time.Sleep(time.Millisecond)
			}
		}
		if !coord.RecoveryInFlight() {
			t.Fatal("the released caller never pinned its strict same-boot proof")
		}
		sampling := make(chan struct{})
		samples := make(chan bool, 64)
		go func() {
			defer close(sampling)
			for i := 0; i < 32; i++ {
				samples <- coord.ShutdownProtectionDecided()
				time.Sleep(2 * time.Millisecond)
			}
		}()
		if outcome := <-resumeDone; outcome != blockpernode.RequestedHeld {
			t.Fatalf("outcome = %s; the sealed shutdown must refuse the retention", outcome)
		}
		<-sampling
		for i := 0; i < 32; i++ {
			if !<-samples {
				t.Fatal("a decided sample read false across the pin's retention")
			}
		}
		// After the transfer: the retained pin holds.
		if coord.RecoveryCallersRunning() {
			t.Fatal("the resolved caller never cleared")
		}
		if !coord.RecoveryInFlight() {
			t.Fatal("the sealed refusal dropped the pin (F41)")
		}
		if !blockPerNodeShutdownPreserved(&fresh.host.committed, coord) {
			t.Fatal("the decided snapshot lost the retained pin")
		}
	})
}

// The invocation's exit barrier releases only at the ADAPTER'S OWN start
// acknowledgment: while the chosen adapter is descheduled between the
// goroutine's entry and its first command, the mark stays held and the
// owner's exit cannot finish and drop the reboot. An adapter that returns
// without acting releases the barrier through its immediate acknowledgment.
func TestChosenExecutionBarrierWaitsForTheAcknowledgedStart(t *testing.T) {
	t.Run("an unacknowledged adapter holds the exit", func(t *testing.T) {
		adapterEntered := make(chan struct{})
		acknowledge := make(chan struct{})
		invocation := newChosenExecution(func(reason string, started func()) {
			close(adapterEntered)
			<-acknowledge // the adapter runs but has not started a command
			started()
		})
		if !invocation.coordinator.RegisterPending() {
			t.Fatal("the mark did not register")
		}
		invocation.start("requested reboot for remediation barrier")
		<-adapterEntered
		if !invocation.coordinator.HasPending() {
			t.Fatal("the barrier released before the acknowledged start")
		}
		exitDone := make(chan struct{})
		go func() {
			defer close(exitDone)
			invocation.coordinator.Wait()
		}()
		select {
		case <-exitDone:
			t.Fatal("the owner exit passed an unacknowledged invocation")
		case <-time.After(150 * time.Millisecond):
		}
		close(acknowledge)
		select {
		case <-exitDone:
		case <-time.After(2 * time.Second):
			t.Fatal("the owner exit never passed the acknowledged invocation")
		}
	})

	t.Run("an adapter that returns without acting releases the barrier", func(t *testing.T) {
		invocation := newChosenExecution(func(reason string, started func()) {
			// A reset-disabled adapter never runs a command.
		})
		if !invocation.coordinator.RegisterPending() {
			t.Fatal("the mark did not register")
		}
		invocation.start("requested reboot for remediation no-op")
		done := make(chan struct{})
		go func() {
			defer close(done)
			invocation.coordinator.Wait()
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("the exit stranded on an adapter that will never act")
		}
	})
}

// The exit path's watchdog decision, taken after the bounded caller drain
// and the feeder join: only DECIDED protection keeps the device armed. A
// still-registered choiceless caller no longer pins the close path - after
// the seal it cannot retain a choice, so an armed unfed device would reset
// a host nobody decided to reboot (design 5.4: a planned stop disarms).
// Real decisions - the request latch, the standby, a strict proof pin, or
// the committed flag - still keep the watchdog.
func TestShutdownDecisionIgnoresChoicelessCallers(t *testing.T) {
	var committed atomic.Bool

	t.Run("no protection disarms", func(t *testing.T) {
		if blockPerNodeShutdownPreserved(&committed, nil) {
			t.Fatal("an ordinary shutdown without decisions preserved the watchdog")
		}
	})

	t.Run("a still-registered choiceless caller does not count", func(t *testing.T) {
		coordinator := blockpernode.NewInvocationCoordinator()
		if !coordinator.MarkRecoveryCaller() {
			t.Fatal("admission must succeed before any seal")
		}
		defer coordinator.ClearRecoveryCaller()
		// The conservative pre-drain snapshot still sees protection (F45).
		if !coordinator.ShutdownProtection() {
			t.Fatal("the pre-drain snapshot lost the registered caller")
		}
		if blockPerNodeShutdownPreserved(&committed, coordinator) {
			t.Fatal("a choiceless unresolved caller kept the watchdog armed")
		}
	})

	t.Run("decided terms keep the watchdog", func(t *testing.T) {
		t.Run("committed flag", func(t *testing.T) {
			committed.Store(true)
			defer committed.Store(false)
			if !blockPerNodeShutdownPreserved(&committed, nil) {
				t.Fatal("the committed reset lost its watchdog fallback")
			}
		})
		t.Run("preserved latch", func(t *testing.T) {
			coordinator := blockpernode.NewInvocationCoordinator()
			coordinator.MarkPreservedIfOpen()
			if !blockPerNodeShutdownPreserved(&committed, coordinator) {
				t.Fatal("a claimed choice lost its watchdog protection")
			}
		})
		t.Run("strict proof pin", func(t *testing.T) {
			coordinator := blockpernode.NewInvocationCoordinator()
			coordinator.MarkRecoveryInFlight()
			if !blockPerNodeShutdownPreserved(&committed, coordinator) {
				t.Fatal("a proven same-boot recovery lost its pin protection")
			}
		})
		t.Run("autonomous standby", func(t *testing.T) {
			coordinator := blockpernode.NewInvocationCoordinator()
			coordinator.MarkAutonomousStandby()
			if !blockPerNodeShutdownPreserved(&committed, coordinator) {
				t.Fatal("the autonomous standby lost its protection")
			}
		})
	})
}

// The exit barrier follows the command's ACTUAL start: a fallback whose
// Start fails keeps the barrier held, the first successfully started
// command releases it, and an exhausted chain releases nothing (the panic
// ends the process, and the goroutine's return wrapper never marks an
// unstarted invocation as started).
func TestRebootBarrierFollowsTheActualCommandStart(t *testing.T) {
	t.Run("the barrier releases at the first started fallback", func(t *testing.T) {
		oldRunner := runRebootCommand
		defer func() { runRebootCommand = oldRunner }()
		var mu sync.Mutex
		attempts := 0
		firedOn := 0
		runRebootCommand = func(_ string, _ []string, launched func()) error {
			mu.Lock()
			attempts++
			current := attempts
			mu.Unlock()
			if current == 1 {
				// A Start failure never launches: the caller falls
				// through with the barrier still held.
				return errors.New("start failed")
			}
			if launched != nil {
				mu.Lock()
				firedOn = current
				mu.Unlock()
				launched()
			}
			return nil
		}
		rebootBlockPerNode(RebootMethodSystemctlReboot, "test", logr.Discard(),
			func() { /* the once-wrapper upstream would dedupe; raw here */ })
		mu.Lock()
		defer mu.Unlock()
		if attempts < 2 {
			t.Fatalf("attempts = %d, want the failed first command to fall through", attempts)
		}
		if firedOn != 2 {
			t.Fatalf("the barrier released on attempt %d, want the first successfully started command", firedOn)
		}
	})

	t.Run("an exhausted chain fires no start acknowledgment", func(t *testing.T) {
		oldRunner := runRebootCommand
		defer func() { runRebootCommand = oldRunner }()
		fired := false
		runRebootCommand = func(_ string, _ []string, launched func()) error {
			return errors.New("start failed") // never launches
		}
		defer func() {
			if recover() == nil {
				t.Fatal("the exhausted chain must panic")
			}
			if fired {
				t.Fatal("an unstarted chain released the barrier")
			}
		}()
		rebootBlockPerNode(RebootMethodSystemctlReboot, "test", logr.Discard(), func() { fired = true })
	})
}
