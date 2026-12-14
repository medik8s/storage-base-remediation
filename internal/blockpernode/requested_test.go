package blockpernode

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/nodestate"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

const (
	testRequestedCRUID     = "cr-uid-1"
	testRequestedNodeUID   = "node-uid"
	testRequestedConfigUID = "config-uid"
	testRequestedBoot      = "11111111-1111-4111-8111-111111111111"
	testEarlierBoot        = "22222222-2222-4222-8222-222222222222"
	testOtherBoot          = "33333333-3333-4333-8333-333333333333"
)

// fakeRequestedHistory fakes the retained requested record storage.
type fakeRequestedHistory struct {
	mu      sync.Mutex
	records map[string]bootunit.ArmingState
	readErr error
	saveErr error
	saves   int
}

func newFakeRequestedHistory() *fakeRequestedHistory {
	return &fakeRequestedHistory{records: make(map[string]bootunit.ArmingState)}
}

func (f *fakeRequestedHistory) ReadRequestedHistory(
	_ context.Context, crUID, nodeUID, configUID string,
) (*bootunit.ArmingState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return nil, f.readErr
	}
	chosen, ok := f.records[crUID]
	if !ok {
		return nil, nil
	}
	if chosen.NodeUID != nodeUID || chosen.ConfigUID != configUID {
		return nil, errors.New("the retained record binds other identities")
	}
	arming := chosen
	return &arming, nil
}

func (f *fakeRequestedHistory) SaveRequestedDecision(
	_ context.Context, chosen bootunit.ArmingState,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saves++
	if f.saveErr != nil {
		return f.saveErr
	}
	f.records[chosen.IncidentID] = chosen
	return nil
}

// requestedExecutorHarness wires an executor with recording host callbacks.
type requestedExecutorHarness struct {
	executor    *RequestedExecutor
	history     *fakeRequestedHistory
	ledger      *budget.Ledger
	writeResult *BootIDWriteResult
	mu          sync.Mutex
	stopFeed    int
	reboots     []string
	committed   int
	resumed     []*bootunit.ArmingState
	events      []string
	writes      [][2]string
}

func newRequestedExecutorHarness(t *testing.T) *requestedExecutorHarness {
	t.Helper()
	h := &requestedExecutorHarness{history: newFakeRequestedHistory()}
	h.ledger = budget.NewLedger(nil, nil)
	h.executor = &RequestedExecutor{
		History:     h.history,
		Ledger:      h.ledger,
		BootID:      func() string { return testRequestedBoot },
		NewEpoch:    func() (string, error) { return "local-epoch", nil },
		StopFeeding: func() { h.mu.Lock(); h.stopFeed++; h.mu.Unlock() },
		Reboot:      func(reason string) { h.mu.Lock(); h.reboots = append(h.reboots, reason); h.mu.Unlock() },
		OnCommitted: func() { h.mu.Lock(); h.committed++; h.mu.Unlock() },
		OnResumed:   func(arming *bootunit.ArmingState) { h.mu.Lock(); h.resumed = append(h.resumed, arming); h.mu.Unlock() },
	}
	return h
}

// bpnFacts is a fixture identity set for callbacksFor.
type bpnFacts struct {
	crUID, nodeUID, configUID, beforeBootID string
	permitted                               bool
}

func newBpnFacts(beforeBootID, crUID string) bpnFacts {
	return bpnFacts{
		crUID: crUID, nodeUID: testRequestedNodeUID, configUID: testRequestedConfigUID,
		beforeBootID: beforeBootID, permitted: true,
	}
}

// callbacksFor builds executor callbacks from explicit facts.
func (h *requestedExecutorHarness) callbacksFor(f bpnFacts) RequestedCallbacks {
	return RequestedCallbacks{
		LiveChecks: func(context.Context) (RequestedLiveFacts, error) {
			return RequestedLiveFacts{
				CRUID: f.crUID, NodeUID: f.nodeUID, ConfigUID: f.configUID,
				BeforeBootID: f.beforeBootID, Permitted: f.permitted,
			}, nil
		},
		WriteBeforeBootID: func(_ context.Context, bootID, value string) BootIDWriteResult {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.writes = append(h.writes, [2]string{bootID, value})
			if h.writeResult != nil {
				return *h.writeResult
			}
			return BootIDWriteConfirmed
		},
		Report: func(_ string, reason, message string) {
			h.mu.Lock()
			h.events = append(h.events, reason+": "+message)
			h.mu.Unlock()
		},
	}
}

// callbacks returns executor callbacks whose live checks report the given
// CR value and permission.
func (h *requestedExecutorHarness) callbacks(crValue string, permitted bool) RequestedCallbacks {
	return RequestedCallbacks{
		LiveChecks: func(context.Context) (RequestedLiveFacts, error) {
			return RequestedLiveFacts{
				CRUID: testRequestedCRUID, NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
				BeforeBootID: crValue, Permitted: permitted,
			}, nil
		},
		WriteBeforeBootID: func(_ context.Context, bootID, value string) BootIDWriteResult {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.writes = append(h.writes, [2]string{bootID, value})
			if h.writeResult != nil {
				return *h.writeResult
			}
			return BootIDWriteConfirmed
		},
		Report: func(eventType, reason, message string) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.events = append(h.events, reason+": "+message)
		},
	}
}

// slot is the recorded original-ID write, if any.
func (h *requestedExecutorHarness) recordedWrites() [][2]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([][2]string(nil), h.writes...)
}

func (h *requestedExecutorHarness) rebootCalls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.reboots...)
}

func (h *requestedExecutorHarness) recordedEvents() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.events...)
}

// stopFeedCount reports how many times feeds stopped.
func (h *requestedExecutorHarness) stopFeedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopFeed
}

// committedCount reports how many times the shutdown flag was retained.
func (h *requestedExecutorHarness) committedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.committed
}

// resumedReports returns the resumed records the executor reported.
func (h *requestedExecutorHarness) resumedReports() []*bootunit.ArmingState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*bootunit.ArmingState(nil), h.resumed...)
}

func (h *requestedExecutorHarness) chosenRecord() *bootunit.ArmingState {
	h.executor.mu.Lock()
	defer h.executor.mu.Unlock()
	if chosen, ok := h.executor.chosen[testRequestedCRUID]; ok {
		record := chosen
		return &record
	}
	return nil
}

// TestRequestedExecutorComparisonTable exercises every row of the RR-04
// comparison table through the executor: the two valid-disagreement forms
// included.
func TestRequestedExecutorComparisonTable(t *testing.T) {
	type row struct {
		name    string
		crValue string
		journal *bootunit.ArmingState
		readErr error
		outcome RequestedOutcome
		reboots int
		writes  [][2]string // bootID, value
	}
	chosenCurrent := requestedRecordPtr(testRequestedBoot)
	chosenEarlier := requestedRecordPtr(testEarlierBoot)
	rows := []row{
		{"CR current, journal current: resume the same attempt", testRequestedBoot, chosenCurrent, nil, RequestedResumed, 0, nil},
		{"CR current, journal absent: continue the same attempt", testRequestedBoot, nil, nil, RequestedExecuted, 1, nil},
		{"CR current, journal unknown: continue the same attempt", testRequestedBoot, nil, errors.New("blocked"), RequestedExecuted, 1, nil},
		{"CR empty, journal current: resume and record the current boot", "", chosenCurrent, nil, RequestedResumed, 0, [][2]string{{testRequestedBoot, testRequestedBoot}}},
		{"CR earlier, journal same earlier: skip", testEarlierBoot, chosenEarlier, nil, RequestedSkipped, 0, nil},
		{"CR earlier, journal absent: skip", testEarlierBoot, nil, nil, RequestedSkipped, 0, nil},
		{"CR earlier, journal unknown: skip", testEarlierBoot, nil, errors.New("blocked"), RequestedSkipped, 0, nil},
		{"CR empty, journal earlier: skip and restore the earlier original", "", chosenEarlier, nil, RequestedSkipped, 0, [][2]string{{testRequestedBoot, testEarlierBoot}}},
		{"CR current, journal earlier: disagreement over a current ID", testRequestedBoot, chosenEarlier, nil, RequestedSkipped, 0, nil},
		{"CR earlier P, journal other earlier: disagreement of two earlier IDs", testEarlierBoot, requestedRecordPtr(testOtherBoot), nil, RequestedSkipped, 0, nil},
		{"CR empty, no matching record: outstanding, record and continue", "", nil, nil, RequestedExecuted, 1, [][2]string{{testRequestedBoot, testRequestedBoot}}},
		{"CR empty, journal read failure: proceed on the live CR", "", nil, errors.New("blocked"), RequestedExecuted, 1, [][2]string{{testRequestedBoot, testRequestedBoot}}},
		{"CR malformed, journal earlier: earlier evidence still prevents repetition", "garbage", chosenEarlier, nil, RequestedSkipped, 0, nil},
		{"CR malformed, no journal evidence: defer without repair", "garbage", nil, nil, RequestedDeferred, 0, nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h := newRequestedExecutorHarness(t)
			if r.journal != nil {
				h.history.records[testRequestedCRUID] = *r.journal
			}
			if r.readErr != nil {
				h.history.readErr = r.readErr
			}
			outcome, err := h.executor.Execute(context.Background(), h.callbacks(r.crValue, true))
			if err != nil {
				t.Fatalf("execute err = %v", err)
			}
			if outcome != r.outcome {
				t.Fatalf("outcome = %s, want %s", outcome, r.outcome)
			}
			if got := len(h.rebootCalls()); got != r.reboots {
				t.Fatalf("software invocations = %d, want %d", got, r.reboots)
			}
			if writes := h.recordedWrites(); len(writes) != len(r.writes) {
				t.Fatalf("writes = %v, want %v", writes, r.writes)
			}
		})
	}
}

func requestedRecordPtr(beforeBootID string) *bootunit.ArmingState {
	arming := requestedRecord(beforeBootID)
	return &arming
}

func requestedRecord(beforeBootID string) bootunit.ArmingState {
	return bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
		IncidentID: testRequestedCRUID, NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
		BeforeBootID: beforeBootID,
	}
}

// A failed gate before the choice prevents execution: the record failure
// exception never excuses a known failed gate.
func TestRequestedExecutorGateFailures(t *testing.T) {
	for name, permitted := range map[string]bool{
		"live gates fail": false,
		"live gates pass": true,
	} {
		t.Run(name, func(t *testing.T) {
			h := newRequestedExecutorHarness(t)
			outcome, err := h.executor.Execute(context.Background(), h.callbacks("", permitted))
			if err != nil {
				t.Fatal(err)
			}
			if permitted {
				if outcome != RequestedExecuted || len(h.rebootCalls()) != 1 {
					t.Fatalf("outcome = %s, reboots = %d, want execution", outcome, len(h.rebootCalls()))
				}
				return
			}
			if outcome != RequestedHeld || len(h.rebootCalls()) != 0 || len(h.recordedWrites()) != 0 {
				t.Fatalf("failed gates produced outcome %s", outcome)
			}
		})
	}

	t.Run("invalid current boot holds a new choice", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.executor.BootID = func() string { return "not-a-boot-id" }
		outcome, _ := h.executor.Execute(context.Background(), h.callbacks("", true))
		if outcome != RequestedHeld {
			t.Fatalf("outcome = %s, want held", outcome)
		}
	})
	t.Run("missing current boot holds a new choice", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.executor.BootID = func() string { return "" }
		outcome, _ := h.executor.Execute(context.Background(), h.callbacks("", true))
		if outcome != RequestedHeld {
			t.Fatalf("outcome = %s, want held", outcome)
		}
	})
}

// The recording-exception path: three failed updates still reach execution,
// while a gate failure observed during recording stops the new choice.
func TestRequestedExecutorRecordingOutcomes(t *testing.T) {
	t.Run("recording exhausted still executes", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		failed := BootIDWriteFailed
		h.writeResult = &failed
		outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedExecuted || len(h.rebootCalls()) != 1 {
			t.Fatalf("outcome = %s, reboots = %d", outcome, len(h.rebootCalls()))
		}
	})
	t.Run("gate failure during recording stops the choice", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		gateFailed := BootIDWriteGateFailed
		h.writeResult = &gateFailed
		outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedHeld || len(h.rebootCalls()) != 0 {
			t.Fatalf("outcome = %s, reboots = %d", outcome, len(h.rebootCalls()))
		}
	})
	t.Run("foreign value during recording stops the choice", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		foreign := BootIDWriteForeignValue
		h.writeResult = &foreign
		outcome, _ := h.executor.Execute(context.Background(), h.callbacks("", true))
		if outcome != RequestedHeld || len(h.rebootCalls()) != 0 {
			t.Fatalf("outcome = %s", outcome)
		}
	})
}

// Persistence failures never reverse a retained choice: the save is best
// effort, feeds stop, and the software reboot is invoked.
func TestRequestedExecutorChosenDespiteSaveFailure(t *testing.T) {
	for _, saveErr := range []error{
		errors.New("journal refused: busy"),
		errors.New("journal write failed"),
		nodestate.ErrDurabilityUnconfirmed,
	} {
		t.Run(saveErr.Error(), func(t *testing.T) {
			h := newRequestedExecutorHarness(t)
			h.history.saveErr = saveErr
			outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
			if err != nil {
				t.Fatal(err)
			}
			if outcome != RequestedExecuted {
				t.Fatalf("outcome = %s", outcome)
			}
			if reboots := h.rebootCalls(); len(reboots) != 1 {
				t.Fatalf("software invocations = %d, want 1", len(reboots))
			}
			if h.stopFeedCount() != 1 {
				t.Fatal("feeds did not stop for the chosen reboot")
			}
			if h.chosenRecord() == nil {
				t.Fatal("the choice was not retained")
			}
			// The failure is reported without claiming durability.
			reported := false
			for _, event := range h.recordedEvents() {
				if contains(event, "RequestedJournalSaveFailed") && contains(event, "could not be saved durably") {
					reported = true
				}
			}
			if !reported {
				t.Fatalf("the save failure was not reported: %v", h.recordedEvents())
			}
		})
	}
}

// Repeated reconciliation in one running process retains the same chosen
// attempt and invokes the software command exactly once.
func TestRequestedExecutorSameProcessReplay(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	if outcome, _ := h.executor.Execute(context.Background(), h.callbacks("", true)); outcome != RequestedExecuted {
		t.Fatalf("first outcome = %s", outcome)
	}
	for i := 0; i < 3; i++ {
		outcome, err := h.executor.Execute(context.Background(), h.callbacks(testRequestedBoot, true))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedAlreadyChosen {
			t.Fatalf("replay %d outcome = %s, want already-chosen", i, outcome)
		}
	}
	if reboots := h.rebootCalls(); len(reboots) != 1 {
		t.Fatalf("replays invoked the software command %d times", len(reboots))
	}
	if record := h.chosenRecord(); record == nil || record.IncidentID != testRequestedCRUID {
		t.Fatal("the retained attempt identity changed")
	}
}

// A chosen and saved attempt recovered in the same boot stops feeds without
// another software invocation, exactly as the autonomous resume does; a changed
// boot suppresses the old request through the original-record comparison.
func TestRequestedExecutorSameBootResumeMirrorsAutonomous(t *testing.T) {
	t.Run("same boot resumes with zero commands", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedResumed {
			t.Fatalf("outcome = %s, want resumed", outcome)
		}
		if reboots := h.rebootCalls(); len(reboots) != 0 {
			t.Fatalf("resume invoked %d software commands", len(reboots))
		}
		if h.stopFeedCount() != 1 {
			t.Fatal("the resumed decision did not stop feeds")
		}
		if len(h.resumedReports()) != 1 {
			t.Fatal("the resumed decision was not reported")
		}
		_ = h.ledger
	})
	t.Run("changed boot suppresses the old request", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testEarlierBoot)
		h.executor.BootID = func() string { return testRequestedBoot }
		outcome, err := h.executor.Execute(context.Background(), h.callbacks(testEarlierBoot, true))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedSkipped || len(h.rebootCalls()) != 0 || h.stopFeedCount() != 0 {
			t.Fatalf("changed boot outcome = %s", outcome)
		}
	})
}

// The startup resume requires the strict retained identity: a loose marker,
// foreign identities, or an invalid current boot never resume a choice.
func TestRequestedExecutorStartupResume(t *testing.T) {
	newMarker := func(source string, beforeBootID string) func(context.Context) (*bootunit.ArmingState, error) {
		return func(context.Context) (*bootunit.ArmingState, error) {
			return &bootunit.ArmingState{
				Version: 1, Phase: bootunit.PhaseArmed, Source: source,
				IncidentID: testRequestedCRUID, NodeUID: testRequestedNodeUID,
				BeforeBootID: beforeBootID,
			}, nil
		}
	}
	t.Run("strict same-boot marker resumes", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		h.executor.ReadMarker = newMarker(bootunit.SourceRequested, testRequestedBoot)
		if !h.executor.ResumeJournalChoice(context.Background(), testRequestedNodeUID, testRequestedConfigUID) {
			t.Fatal("the strict same-boot choice was not resumed")
		}
		if reboots := h.rebootCalls(); len(reboots) != 0 {
			t.Fatalf("resume invoked %d commands", len(reboots))
		}
		if h.stopFeedCount() != 1 || len(h.resumedReports()) != 1 {
			t.Fatal("the resume did not stop feeds or report")
		}
	})
	t.Run("autonomous marker is not the requested resume's to take", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.executor.ReadMarker = newMarker(bootunit.SourceAutonomous, testRequestedBoot)
		if h.executor.ResumeJournalChoice(context.Background(), testRequestedNodeUID, testRequestedConfigUID) {
			t.Fatal("an autonomous marker must not resume through the requested path")
		}
		if h.stopFeedCount() != 0 {
			t.Fatal("feeds stopped without a requested resume")
		}
	})
	t.Run("missing identities cannot establish continuation", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		h.executor.ReadMarker = newMarker(bootunit.SourceRequested, testRequestedBoot)
		if h.executor.ResumeJournalChoice(context.Background(), "", testRequestedConfigUID) {
			t.Fatal("a resume without the Node identity is not strict")
		}
	})
	t.Run("earlier-boot marker does not stop current-boot feeding", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testEarlierBoot)
		h.executor.ReadMarker = newMarker(bootunit.SourceRequested, testEarlierBoot)
		if h.executor.ResumeJournalChoice(context.Background(), testRequestedNodeUID, testRequestedConfigUID) {
			t.Fatal("an earlier-boot marker must not resume in the current boot")
		}
		if h.stopFeedCount() != 0 {
			t.Fatal("the earlier boot's stop-feeding instruction applied to this boot")
		}
	})
	t.Run("no history cannot establish continuation", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.executor.ReadMarker = newMarker(bootunit.SourceRequested, testRequestedBoot)
		if h.executor.ResumeJournalChoice(context.Background(), testRequestedNodeUID, testRequestedConfigUID) {
			t.Fatal("a marker without its strict retained record is not a proven choice")
		}
	})
}

// A current-ID failure after an established choice preserves the action; the
// same failure before a choice holds execution.
func TestRequestedExecutorCurrentIDFailure(t *testing.T) {
	t.Run("failure before the choice holds execution", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.executor.BootID = func() string { return "" }
		outcome, _ := h.executor.Execute(context.Background(), h.callbacks("", true))
		if outcome != RequestedHeld || len(h.rebootCalls()) != 0 {
			t.Fatalf("outcome = %s", outcome)
		}
	})
	t.Run("failure after an established choice preserves it", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		if outcome, _ := h.executor.Execute(context.Background(), h.callbacks("", true)); outcome != RequestedExecuted {
			t.Fatalf("first outcome = %s", outcome)
		}
		// The current ID becomes unreadable. The retained choice stands:
		// a same-process replay still reports already-chosen, and nothing
		// cancels the stopped feeds or the committed flag.
		h.executor.BootID = func() string { return "" }
		outcome, _ := h.executor.Execute(context.Background(), h.callbacks("", true))
		if outcome != RequestedHeld && outcome != RequestedAlreadyChosen {
			t.Fatalf("replay outcome = %s", outcome)
		}
		if h.stopFeedCount() < 1 || h.committedCount() < 1 {
			t.Fatal("the established choice did not survive the ID failure")
		}
	})
}

// Requested accounting keeps the autonomous allowance: an unused allowance
// stays unused, a consumed allowance stays consumed, and repeated chosen
// processing never produces an autonomous charge.
func TestRequestedExecutorAccounting(t *testing.T) {
	t.Run("requested charge is uncounted and idempotent", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
			t.Fatal(err)
		}
		if !h.ledger.PermitsAutonomous() {
			t.Fatal("a requested charge consumed the autonomous allowance")
		}
		state := h.ledger.State()
		if len(state.Attempts) != 1 || state.Attempts[0].Kind != budget.KindRequested || state.Attempts[0].Counted {
			t.Fatalf("attempts = %+v, want one uncounted requested attempt", state.Attempts)
		}
		if state.Attempts[0].ID != testRequestedCRUID {
			t.Fatalf("attempt ID = %q, want the CR UID", state.Attempts[0].ID)
		}
		if state.CurrentEpoch == nil || state.CurrentEpoch.AutonomousCharged {
			t.Fatalf("epoch = %+v, want the requested mark without the autonomous charge", state.CurrentEpoch)
		}
	})
	t.Run("a consumed allowance stays consumed", func(t *testing.T) {
		charged := firstChargeTime()
		spent := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
			Attempts: []budget.Attempt{{
				ID: "incident-1", EpochID: "e1", Kind: budget.KindAutonomous,
				NodeUID: testRequestedNodeUID, Counted: true, TS: charged,
			}},
		}
		ledger := budget.NewLedger(spent, nil)
		h := newRequestedExecutorHarness(t)
		h.ledger = ledger
		h.executor.Ledger = ledger
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
			t.Fatal(err)
		}
		if ledger.PermitsAutonomous() {
			t.Fatal("a requested execution restored the consumed allowance")
		}
		if len(h.rebootCalls()) != 1 {
			t.Fatal("the consumed autonomous allowance must not prevent the eligible requested execution")
		}
	})
	t.Run("the recovery rule is not restarted by a requested charge", func(t *testing.T) {
		charged := firstChargeTime()
		spent := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
		}
		ledger := budget.NewLedger(spent, nil)
		h := newRequestedExecutorHarness(t)
		h.ledger = ledger
		h.executor.Ledger = ledger
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
			t.Fatal(err)
		}
		// The epoch stays: a requested charge neither clears it nor
		// postpones the recovery clock the autonomous path measures.
		state := ledger.State()
		if state.CurrentEpoch == nil || !state.CurrentEpoch.AutonomousCharged {
			t.Fatalf("epoch = %+v, want the consumed epoch intact", state.CurrentEpoch)
		}
		if want := ledger.Exhausted(); want != budget.ReasonBudgetExhausted {
			t.Fatal("the refusal reason is not the budget")
		}
	})
}

// Reports: conflicts carry both original IDs with the request identity;
// recording outcomes are distinguishable; unavailable history and trusted
// absence stay distinguishable in what the executor reports.
func TestRequestedExecutorReports(t *testing.T) {
	t.Run("conflict report carries the request and both IDs", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testEarlierBoot)
		_, err := h.executor.Execute(context.Background(), h.callbacks(testRequestedBoot, true))
		if err != nil {
			t.Fatal(err)
		}
		var conflict string
		for _, event := range h.recordedEvents() {
			if contains(event, "RequestedBootRecordsConflict") {
				conflict = event
			}
		}
		if conflict == "" {
			t.Fatal("no conflict report")
		}
		for _, want := range []string{testRequestedCRUID, testRequestedBoot, testEarlierBoot} {
			if !contains(conflict, want) {
				t.Fatalf("conflict report %q lacks %s", conflict, want)
			}
		}
	})
	t.Run("malformed CR value is preserved, reported, deferred", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		outcome, err := h.executor.Execute(context.Background(), h.callbacks("garbage", true))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedDeferred {
			t.Fatalf("outcome = %s", outcome)
		}
		found := false
		for _, event := range h.recordedEvents() {
			if contains(event, "RequestedBootIDMalformed") && contains(event, "garbage") {
				found = true
			}
		}
		if !found {
			t.Fatalf("malformed value not preserved and reported: %v", h.recordedEvents())
		}
	})
	t.Run("recording outcomes are distinguishable", func(t *testing.T) {
		for _, result := range []BootIDWriteResult{BootIDWriteFailed, BootIDWriteUnconfirmed, BootIDWriteConfirmed} {
			h := newRequestedExecutorHarness(t)
			h.writeResult = &result
			if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
				t.Fatal(err)
			}
			events := h.recordedEvents()
			switch result {
			case BootIDWriteFailed:
				expectEvent(t, events, "RequestedBootIDRecordingFailed")
			case BootIDWriteUnconfirmed:
				expectEvent(t, events, "RequestedBootIDRecordingUnconfirmed")
			case BootIDWriteConfirmed:
				for _, event := range events {
					if contains(event, "RequestedBootIDRecording") {
						t.Fatalf("a confirmed recording must not report a failure: %v", events)
					}
				}
			}
		}
	})
	t.Run("failed event delivery never blocks execution", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		// No Report callback at all: the execution path must complete.
		cb := h.callbacks("", true)
		cb.Report = nil
		outcome, err := h.executor.Execute(context.Background(), cb)
		if err != nil || outcome != RequestedExecuted || len(h.rebootCalls()) != 1 {
			t.Fatalf("outcome = %s err = %v", outcome, err)
		}
	})
}

// Retained entries expose the host owner's in-memory requested choices for
// deliberate initialization of absent history.
func TestRequestedExecutorRetainedEntries(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
		t.Fatal(err)
	}
	entries := h.executor.RetainedEntries()
	if len(entries) != 1 {
		t.Fatalf("retained entries = %d, want 1", len(entries))
	}
	raw, ok := entries[bootunit.RequestedKey(testRequestedCRUID)]
	if !ok {
		t.Fatalf("retained key = %v", entries)
	}
	arming, err := bootunit.ParseArmingState(raw)
	if err != nil || arming == nil || arming.IncidentID != testRequestedCRUID {
		t.Fatalf("retained payload = (%v, %v)", arming, err)
	}
}

func contains(s, substr string) bool {
	return strings.Contains(s, substr)
}

// firstChargeTime is a fixed time for seeded accounting states.
func firstChargeTime() time.Time { return time.Unix(1000000, 0).UTC() }

// countEvents counts the collected events that carry the reason.
func countEvents(events []string, reason string) int {
	count := 0
	for _, event := range events {
		if contains(event, reason) {
			count++
		}
	}
	return count
}

func expectEvent(t *testing.T, events []string, reason string) {
	t.Helper()
	for _, event := range events {
		if contains(event, reason) {
			return
		}
	}
	t.Fatalf("no %s report in %v", reason, events)
}

// finiteJournal fakes a RebootJournal whose write can observe and interfere
// with the ordering between both decision paths.
type hookJournal struct {
	RebootJournal
	onWrite func()
}

func (h *hookJournal) WriteArmingState(ctx context.Context, arming *bootunit.ArmingState) error {
	if h.onWrite != nil {
		h.onWrite()
	}
	return nil
}

func (h *hookJournal) WriteBudgetState(ctx context.Context, mutate func(*budget.State) (*budget.State, error)) error {
	return nil
}

// ShareChoiceState serializes both decision paths: whichever claims the
// boot's decision first holds it, and the other path's later commit refuses
// or rechecks instead of writing a second marker or invoking a second
// command (F13, review round 1).
func TestRequestedExecutorSharedTransitions(t *testing.T) {
	newManager := func(journal RebootJournal, reboot *[]string) *RebootManager {
		manager := &RebootManager{
			Journal: journal, NodeUID: testRebootNodeUID, ConfigUID: "config",
			BootID: func() string { return testRequestedBoot },
			Log:    logr.Discard(),
			Reboot: func(reason string) { *reboot = append(*reboot, reason) },
		}
		if err := manager.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		return manager
	}

	t.Run("the requested choice blocks a later autonomous commit", func(t *testing.T) {
		reboots := []string{}
		journal := &hookJournal{RebootJournal: &fakeRebootJournal{}}
		written := false
		journal.onWrite = func() { written = true }
		manager := newManager(journal, &reboots)
		h := newRequestedExecutorHarness(t)
		ShareChoiceState(manager, h.executor)
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
			t.Fatal(err)
		}
		if rebootsLen := len(h.rebootCalls()); rebootsLen != 1 {
			t.Fatalf("requested reboots = %d", rebootsLen)
		}
		if err := manager.Commit(context.Background(), "combined outage"); err != nil {
			t.Fatal(err)
		}
		if written {
			t.Fatal("the autonomous commit wrote a marker although the requested choice held the boot")
		}
		if manager.Committed() {
			t.Fatal("the autonomous commit latched although the requested choice held the boot")
		}
		if len(reboots) != 0 {
			t.Fatalf("autonomous commands after the requested choice = %d, want none", len(reboots))
		}
	})

	t.Run("the autonomous choice blocks a later requested choice", func(t *testing.T) {
		reboots := []string{}
		journal := &fakeRebootJournal{}
		manager := newManager(journal, &reboots)
		h := newRequestedExecutorHarness(t)
		ShareChoiceState(manager, h.executor)
		if err := manager.Commit(context.Background(), "combined outage"); err != nil {
			t.Fatal(err)
		}
		if !manager.Committed() || len(reboots) != 1 {
			t.Fatalf("the autonomous commit did not complete: %v %v", manager.Committed(), reboots)
		}
		// Production wires the report branch to the atomic Committed
		// read; mirror it here.
		h.executor.OtherChosen = manager.Committed
		outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
		if err != nil {
			t.Fatal(err)
		}
		// The refusal is a held request, not an established repeat: this
		// request retains no choice, so no repeat fact exists (F20). The
		// concurrent report is the report.
		if outcome != RequestedHeld {
			t.Fatalf("outcome = %s, want held: the autonomous choice retains the boot", outcome)
		}
		if countEvents(h.recordedEvents(), "RequestedRebootDecisionRepeated") != 0 {
			t.Fatal("a refused request without a retained choice produced a false repeat report")
		}
		if countEvents(h.recordedEvents(), "RequestedRebootConcurrent") == 0 {
			t.Fatal("the concurrent decision was not reported")
		}
		if len(h.rebootCalls()) != 0 {
			t.Fatal("the requested path invoked a command although the autonomous choice held the boot")
		}
	})

	t.Run("a requested claim during the autonomous preparation aborts its marker write", func(t *testing.T) {
		reboots := []string{}
		journal := &hookJournal{RebootJournal: &fakeRebootJournal{}}
		manager := newManager(journal, &reboots)
		h := newRequestedExecutorHarness(t)
		ShareChoiceState(manager, h.executor)
		written := false
		journal.onWrite = func() {
			written = true
		}
		// The requested path claims inside the autonomous commit's
		// external window: the retain step after the preparation must
		// abort the commit instead of overwriting the requested marker.
		manager.CreateFlag = func() error {
			claim := &bootunit.ArmingState{
				Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
				IncidentID: "race-cr", NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
				BeforeBootID: testRequestedBoot,
			}
			if h.executor.claimChoice(claim, false) != refusalNone {
				return errors.New("the requested claim failed")
			}
			return nil
		}
		if err := manager.Commit(context.Background(), "combined outage"); err == nil {
			t.Fatal("the commit must abort when the requested path claims during preparation")
		}
		if written {
			t.Fatal("the aborted commit wrote its marker anyway")
		}
		if manager.Committed() {
			t.Fatal("the aborted commit latched")
		}
		if len(reboots) != 0 {
			t.Fatal("the aborted commit invoked a command")
		}
		// The requested claim inside the window must have SUCCEEDED and
		// survive the abort (F19): the correctability is with the
		// autonomous commit, not with the requested choice.
		if !h.executor.ownsChoice(testRequestedBoot, "race-cr") {
			t.Fatal("the requested claim during the autonomous window was lost")
		}
	})
}

// The requested charge's accounting change is marked only after the choice
// and the shutdown-preserving flag exist, and no synchronous accounting I/O
// runs on the charging path (F03, review round 1).
func TestRequestedExecutorChargeOrder(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	var sequence []string
	stopFeed := h.executor.StopFeeding
	h.executor.StopFeeding = func() { sequence = append(sequence, "feed"); stopFeed() }
	commit := h.executor.OnCommitted
	h.executor.OnCommitted = func() { sequence = append(sequence, "commit"); commit() }
	marked := false
	h.executor.OnAccountingChange = func() { marked = true }
	// The harness ledger carries the selected nil persistence callback:
	// any charge transition the executor makes stays in memory, and no
	// synchronous accounting I/O can run on the charging path.
	if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
		t.Fatal(err)
	}
	if !marked {
		t.Fatal("the requested charge did not mark the accounting transition")
	}
	if len(sequence) != 2 || sequence[0] != "feed" || sequence[1] != "commit" {
		t.Fatalf("sequence = %v, want feeds stopped and the flag retained before the charge", sequence)
	}
}

// A strict same-boot proven record resumes before the new-choice gates: the
// choice survives a failed gate observed after it was made (F15, review
// round 1).
func TestRequestedExecutorStrictRecoveryBeforeGates(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
	outcome, err := h.executor.Execute(context.Background(), h.callbacks("", false))
	if err != nil {
		t.Fatal(err)
	}
	if outcome != RequestedResumed {
		t.Fatalf("outcome = %s, want the proven same-boot choice resumed before the gates", outcome)
	}
	if len(h.rebootCalls()) != 0 {
		t.Fatal("the resume invoked a software command")
	}
	if h.stopFeedCount() != 1 {
		t.Fatal("the resume did not stop feeds")
	}
}

// Unknown history produces its own report once, and an established repeated
// choice produces the repeat report once (F16, review round 1).
func TestRequestedExecutorUnknownAndRepeatReports(t *testing.T) {
	t.Run("unknown history reports once", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.readErr = errors.New("the journal read failed")
		// A valid earlier CR original produces a silent skip without the
		// unknown-history report: this is the missing-report case the
		// review identified.
		facts := h.callbacks(testEarlierBoot, true)
		if _, err := h.executor.Execute(context.Background(), facts); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, event := range h.recordedEvents() {
			if contains(event, "RequestedJournalHistoryUnknown") {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("unknown-history reports = %d, want exactly one", count)
		}
		// A replay in the same process does not repeat the report.
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", false)); err != nil {
			t.Fatal(err)
		}
		count = 0
		for _, event := range h.recordedEvents() {
			if contains(event, "RequestedJournalHistoryUnknown") {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("unknown-history reports after replay = %d, want one", count)
		}
	})

	t.Run("an established repeat reports once", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
			t.Fatal(err)
		}
		repeats := func() int {
			count := 0
			for _, event := range h.recordedEvents() {
				if contains(event, "RequestedRebootDecisionRepeated") {
					count++
				}
			}
			return count
		}
		if repeats() != 0 {
			t.Fatal("the initial choice must not report a repeat")
		}
		for i := 0; i < 2; i++ {
			outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
			if err != nil || outcome != RequestedAlreadyChosen {
				t.Fatalf("replay %d outcome = %s, err = %v", i, outcome, err)
			}
		}
		if repeats() != 1 {
			t.Fatalf("repeat reports = %d, want exactly one", repeats())
		}
		if len(h.rebootCalls()) != 1 {
			t.Fatal("the replays invoked a command")
		}
	})
}

// The save outcome classification distinguishes completed transactions from
// failed durability (F17, review round 1).
func TestRequestedExecutorSaveOutcomeClassification(t *testing.T) {
	t.Run("an identical replay is a completed save", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.saveErr = nodestate.ErrNoChange
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
			t.Fatal(err)
		}
		for _, event := range h.recordedEvents() {
			if contains(event, "RequestedJournalSaveFailed") {
				t.Fatalf("an identical replay must not report missing durability: %q", event)
			}
		}
	})
	t.Run("a flag failure is reported as a completed save with a flag defect", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.saveErr = fmt.Errorf("%w: %w", bootunit.ErrArmingFlagRestoreFailed, errors.New("sync failed"))
		if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, event := range h.recordedEvents() {
			if contains(event, "RequestedBootUnitFlagRestoreFailed") && contains(event, "was saved") {
				found = true
			}
			if contains(event, "RequestedJournalSaveFailed") {
				t.Fatalf("a durable save must not report missing durability: %q", event)
			}
		}
		if !found {
			t.Fatal("the flag failure was not reported distinctly")
		}
	})
}

// A failed autonomous preparation releases its claim (F19): the next
// commit retried, and the requested path can still claim the boot. The
// round-2 review refuted the round-1 test that passed when the REQUESTED
// claim failed inside CreateFlag; this test asserts the release itself.
func TestAutoCommitReleasesPreparationOnPreChoiceErrors(t *testing.T) {
	newManagerWith := func(failFlag *int) (*RebootManager, *[]string) {
		reboots := &[]string{}
		manager := &RebootManager{
			Journal: &fakeRebootJournal{}, NodeUID: testRebootNodeUID, ConfigUID: "config",
			BootID:      func() string { return testRequestedBoot },
			NewIncident: func() (string, error) { return "incident-standby-1", nil },
			NewEpoch:    func() (string, error) { return "local-epoch-1", nil },
			Log:         logr.Discard(),
			Reboot:      func(reason string) { *reboots = append(*reboots, reason) },
		}
		if failFlag != nil {
			manager.CreateFlag = func() error {
				if *failFlag > 0 {
					*failFlag--
					return errors.New("flag temporarily fails")
				}
				return nil
			}
		}
		return manager, reboots
	}

	t.Run("a failed flag frees the state for the requested path", func(t *testing.T) {
		failures := 1
		manager, _ := newManagerWith(&failures)
		h := newRequestedExecutorHarness(t)
		ShareChoiceState(manager, h.executor)
		if err := manager.Commit(context.Background(), "combined outage"); err == nil {
			t.Fatal("the first commit must report its pre-choice error")
		}
		outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
		if err != nil || outcome != RequestedExecuted {
			t.Fatalf("outcome = %s, err = %v; the failed preparation must release the state (F19)", outcome, err)
		}
		if len(h.rebootCalls()) != 1 {
			t.Fatal("the requested choice never invoked")
		}
	})
	t.Run("a failed boot-ID read frees the state for a later commit", func(t *testing.T) {
		manager, reboots := newManagerWith(nil)
		h := newRequestedExecutorHarness(t)
		ShareChoiceState(manager, h.executor)
		manager.BootID = func() string { return "" }
		if err := manager.Commit(context.Background(), "outage"); err == nil {
			t.Fatal("the unreadable boot ID must fail the commit")
		}
		manager.BootID = func() string { return testRequestedBoot }
		if err := manager.Commit(context.Background(), "combined outage"); err != nil {
			t.Fatalf("the retried commit failed after the released preparation: %v", err)
		}
		if !manager.Committed() || len(*reboots) != 1 {
			t.Fatal("the retry never completed after the pre-choice release (F19)")
		}
	})
}

// The shared state keys execution suppression by the EXACT attempt identity
// and never imposes a per-process requested limit (F20): a later distinct
// request executes after an earlier choice. The invoker's once-gate is gone
// the same way.
func TestRequestedDistinctAttemptsShareNoLimit(t *testing.T) {
	t.Run("a distinct CR executes after an earlier request chose", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		firstFixtures := newBpnFacts("", "cr-uid-first")
		if _, err := h.executor.Execute(context.Background(), h.callbacksFor(firstFixtures)); err != nil {
			t.Fatal(err)
		}
		secondFixtures := newBpnFacts("", "cr-uid-later-distinct")
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(secondFixtures))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedExecuted {
			t.Fatalf("outcome = %s; a later distinct request must not inherit a limit (F20)", outcome)
		}
		if len(h.rebootCalls()) < 2 {
			t.Fatal("the distinct request never invoked; a global once or boolean still limits executions")
		}
	})
	t.Run("the same CR replays as an established repeat", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		fixtures := h.callbacks("", true)
		if _, err := h.executor.Execute(context.Background(), fixtures); err != nil {
			t.Fatal(err)
		}
		outcome, err := h.executor.Execute(context.Background(), fixtures)
		if err != nil || outcome != RequestedAlreadyChosen {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if countEvents(h.recordedEvents(), "RequestedRebootDecisionRepeated") != 1 {
			t.Fatal("the true repeat produced no repeat report")
		}
	})
}

// The coordinator's pending-mark protocol (F22): new choices mark pending,
// the mark clears only when the invocation goroutine runs, and the exit
// wait returns only then. An abandoned mark never strands the wait.
func TestInvocationCoordinatorMarksAndReleases(t *testing.T) {
	t.Run("the exit waits for the start and not for the adapter's return", func(t *testing.T) {
		c := NewInvocationCoordinator()
		c.RegisterPending()
		adapterDone := make(chan struct{})
		started := make(chan struct{})
		go func() {
			c.Started()
			close(started)
			<-adapterDone // the adapter stalls
		}()
		<-started
		waited := make(chan struct{})
		go func() {
			c.Wait()
			close(waited)
		}()
		select {
		case <-waited:
		case <-time.After(2 * time.Second):
			t.Fatal("the exit wait blocked on a stalled adapter after the start")
		}
		close(adapterDone)
	})
	t.Run("an unstarted mark holds the exit; Abandoned releases it", func(t *testing.T) {
		c := NewInvocationCoordinator()
		c.RegisterPending()
		waited1 := make(chan struct{})
		go func() {
			c.Wait()
			close(waited1)
		}()
		select {
		case <-waited1:
			t.Fatal("the exit passed an unstarted invocation")
		case <-time.After(150 * time.Millisecond):
		}
		c.Abandoned()
		select {
		case <-waited1:
		case <-time.After(2 * time.Second):
			t.Fatal("an abandoned mark never released the exit (F22)")
		}
	})
	t.Run("resume marks nothing and never holds the exit", func(t *testing.T) {
		c := NewInvocationCoordinator()
		waited := make(chan struct{})
		go func() {
			c.Wait()
			close(waited)
		}()
		select {
		case <-waited:
		case <-time.After(2 * time.Second):
			t.Fatal("the exit waited with no marks at all")
		}
	})
}

// An unknown current Node UID is not a verified foreign Node (F24): a
// disk charge bound to a Node the identity lookup could not establish must
// survive in memory or the write refuses.
func TestAccountingPreservationUnknownUID(t *testing.T) {
	charged := time.Unix(1000000, 0).UTC()
	chargedForNode := budget.Attempt{
		ID: "incident-1", EpochID: "e1", Kind: budget.KindAutonomous,
		NodeUID: "node-uid", Counted: true, TS: charged,
	}
	disk := &budget.State{
		SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
		CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
		Attempts:     []budget.Attempt{chargedForNode},
	}
	if bootunit.AccountingPreservesCharge(disk, nil, "") {
		t.Fatal("an empty current UID must require memory preservation for a node-bound charge (F24)")
	}
	// The foreign exception keeps requiring a NONEMPTY verified-different
	// identity: a known other Node's charge stays droppable.
	if !bootunit.AccountingPreservesCharge(disk, nil, "verified-other-node") {
		t.Fatal("a verified different current UID must keep the foreign-epoch exception")
	}
	memory := &budget.State{
		SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
		CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
		Attempts:     []budget.Attempt{chargedForNode},
	}
	if !bootunit.AccountingPreservesCharge(disk, memory, "") {
		t.Fatal("memory carrying the charge passes with an empty current UID")
	}
}

// An earlier CR original versus a same-boot journal original is a
// disagreement that reports and skips - never a resume (F26). A malformed
// CR value reports and defers even when the journal names the current boot.
func TestRequestedSameBootRecordConflictsReport(t *testing.T) {
	t.Run("an earlier CR original conflicts with a same-boot journal original", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		fixtures := h.callbacks(testEarlierBoot, true)
		outcome, err := h.executor.Execute(context.Background(), fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedSkipped {
			t.Fatalf("outcome = %s; the disagreement row must skip before any continuation (F26)", outcome)
		}
		if h.stopFeedCount() != 0 {
			t.Fatal("the conflicted request stopped feeds")
		}
		if countEvents(h.recordedEvents(), "RequestedBootRecordsConflict") != 1 {
			t.Fatal("the conflict report never fired")
		}
	})
	t.Run("a malformed CR value defers with its report despite a same-boot journal record", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		fixtures := h.callbacks("garbage", true)
		outcome, err := h.executor.Execute(context.Background(), fixtures)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedDeferred {
			t.Fatalf("outcome = %s; the malformed row must defer, same-boot record or not (F26)", outcome)
		}
		if h.stopFeedCount() != 0 {
			t.Fatal("a deferred request stopped feeds")
		}
		if countEvents(h.recordedEvents(), "RequestedBootIDMalformed") != 1 {
			t.Fatal("the malformed report never fired")
		}
	})
	t.Run("the recovery entry surfaces the same conflict before any gate", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		facts := RequestedLiveFacts{
			CRUID: testRequestedCRUID, NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
			BeforeBootID: testOtherBoot,
		}
		cb := h.callbacks("", false)
		outcome, err := h.executor.RecoverExistingChoice(context.Background(), facts, cb)
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedSkipped {
			t.Fatalf("outcome = %s; the recovery entry must apply the comparison table (F26)", outcome)
		}
		if h.stopFeedCount() != 0 {
			t.Fatal("the conflicted recovery stopped feeds")
		}
	})
}

// Committed reads the retained decision atomically (F27): the decision
// loop's latch and the reconciliation-goroutine report race freely under
// the race detector.
func TestCommittedIsConcurrencySafe(t *testing.T) {
	manager := &RebootManager{
		Journal: &fakeRebootJournal{}, NodeUID: testRebootNodeUID, ConfigUID: "config",
		BootID: func() string { return testRequestedBoot },
		Log:    logr.Discard(),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			_ = manager.Committed()
		}
	}()
	for i := 0; i < 5; i++ {
		manager.commitLatch("latch", false)
	}
	<-done
}

// Two concurrent reconciliations of the SAME attempt race the claim from a
// barrier (F29, review round 3): the lookup, the shared claim, the
// registration, and the insertion hold one short lock, so exactly one caller
// executes and the loser receives the same-attempt refusal with an
// established-repeat report - never a second invocation.
func TestRequestedConcurrentClaimSelectsOne(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	facts := newBpnFacts("", testRequestedCRUID)
	barrier := make(chan struct{})
	const callers = 2
	results := make(chan RequestedOutcome, callers)
	for i := 0; i < callers; i++ {
		go func() {
			<-barrier
			outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
			if err != nil {
				t.Error(err)
			}
			results <- outcome
		}()
	}
	close(barrier)
	executed, already := 0, 0
	deadline := time.After(6 * time.Second)
	for i := 0; i < callers; i++ {
		select {
		case outcome := <-results:
			switch outcome {
			case RequestedExecuted:
				executed++
			case RequestedAlreadyChosen:
				already++
			default:
				t.Fatalf("concurrent same-attempt outcome = %s", outcome)
			}
		case <-deadline:
			t.Fatal("a concurrent claimer never returned")
		}
	}
	if executed != 1 || already != 1 {
		t.Fatalf("outcomes = (executed %d, already-chosen %d); exactly one execution and one same-attempt refusal must occur (F29)", executed, already)
	}
	if len(h.rebootCalls()) != 1 {
		t.Fatalf("invocations = %d; exactly one same-attempt invocation may run (F29)", len(h.rebootCalls()))
	}
	if countEvents(h.recordedEvents(), "RequestedRebootDecisionRepeated") > 1 {
		t.Fatal("the losing concurrent claim reported more than one repeat")
	}
}

// A sealed coordinator refuses new invocation registration (F31, review
// round 3): shutdown seals registration BEFORE any wait or decision, so an
// Execute that races the exit retains no choice, stops no feeds, and invokes
// nothing when its mark was refused. A zero-software resume still proceeds.
func TestSealedRegistrationRefusesNewChoices(t *testing.T) {
	t.Run("a registration seals and refuses", func(t *testing.T) {
		c := NewInvocationCoordinator()
		if c.HasPending() {
			t.Fatal("a fresh coordinator shows a pending mark")
		}
		if !c.RegisterPending() {
			t.Fatal("a fresh coordinator refused a registration")
		}
		if !c.HasPending() {
			t.Fatal("the registered mark is invisible")
		}
		c.Abandoned()
		c.Seal()
		if c.RegisterPending() {
			t.Fatal("a sealed coordinator accepted a new registration")
		}
		if c.HasPending() {
			t.Fatal("an abandoned mark stayed pending")
		}
	})
	t.Run("an execution during sealed shutdown holds with no stray ownership", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		shared := NewChoiceState()
		// The refusal case runs WITH shared transition state and a real
		// coordinator (F36, review round 4): a sealed refusal must leave
		// NEITHER the shared map NOR the local map NOR the coordinator
		// changed, so no later claim receives a false same-attempt
		// refusal and autonomy stays eligible.
		h.executor.Invocation = coord
		h.executor.UseChoiceState(shared)
		coord.Seal()
		facts := newBpnFacts("", testRequestedCRUID)
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedHeld {
			t.Fatalf("outcome = %s; a sealed registration must hold the new choice (F31)", outcome)
		}
		if len(h.rebootCalls()) != 0 || h.stopFeedCount() != 0 {
			t.Fatal("the sealed execution invoked software or stopped feeds without a retained choice")
		}
		if h.executor.OwnsChoiceOfBoot(testRequestedCRUID, testRequestedBoot) {
			t.Fatal("the sealed execution retained a choice it never registered")
		}
		shared.mu.Lock()
		stray := len(shared.requested)
		shared.mu.Unlock()
		if stray != 0 {
			t.Fatalf("the sealed refusal left %d stray shared ownership entries (F36)", stray)
		}
		if coord.HasPending() {
			t.Fatal("the sealed refusal counted a pending invocation")
		}
		// A later claim for the same identity is NOT a repeat (F36): the
		// refused choice never existed, so an unsealed retry executes.
		fresh := NewInvocationCoordinator()
		freshExec := newRequestedExecutorHarness(t)
		freshExec.executor.Invocation = fresh
		freshExec.executor.UseChoiceState(NewChoiceState())
		retry := newBpnFacts("", testRequestedCRUID)
		if _, err := freshExec.executor.Execute(context.Background(), freshExec.callbacksFor(retry)); err != nil {
			t.Fatal(err)
		}
		if len(freshExec.rebootCalls()) != 1 {
			t.Fatal("the identity the sealed refusal rejected never executed on an unsealed retry (F36)")
		}
	})
	t.Run("a same-boot resume never publishes under a sealed shutdown", func(t *testing.T) {
		// F40, review round 5: the round 4 version of this case
		// accepted a resume after sealing, which proved acceptance but
		// never ran the watchdog-close decision alongside it. The
		// corrected coverage runs the decision FIRST: the shutdown
		// seals with no retained choice, the preservation reader
		// reports nothing, so the ordinary close of a choiceless
		// process is correct. The resume claim that arrives AFTER the
		// sealed decision must refuse without publishing - a late
		// zero-software latch could not restore a closed watchdog, and
		// stopped feeds without a fallback would strand the node. The
		// agent-level watchdog family proves the full device decision.
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		shared := NewChoiceState()
		h.executor.Invocation = coord
		h.executor.UseChoiceState(shared)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		coord.Seal()
		// The real decision input at this point: no choice exists, so
		// the ordinary close applies.
		if coord.ShutdownPreserved() {
			t.Fatal("the sealed shutdown with no choice reports preservation")
		}
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil {
			t.Fatal(err)
		}
		if outcome != RequestedHeld {
			t.Fatalf("outcome = %s; a not-yet-retained resume must refuse under a sealed shutdown (F40)", outcome)
		}
		if h.stopFeedCount() != 0 {
			t.Fatal("the refused late resume stopped feeds without a fallback")
		}
		if len(h.reboots) != 0 {
			t.Fatal("the refused late resume invoked software")
		}
		if coord.ShutdownPreserved() {
			t.Fatal("the refused late resume published a preservation latch after the close decision (F40)")
		}
		if h.executor.OwnsChoiceOfBoot(testRequestedCRUID, testRequestedBoot) {
			t.Fatal("the refused late resume retained a choice after the close decision")
		}
	})
}

// The pending mark registers ATOMICALLY with choice retention (F31): after
// the claim returns, the mark already counts, so an owner exit that starts
// mid-execution cannot pass before the invocation starts. The execution
// stalls inside StopFeeding - the executor's own external tail, after the
// registration - so the test observes the exact past-registration state the
// exit must cover.
func TestRegistrationIsAtomicWithRetention(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	coord := NewInvocationCoordinator()
	h.executor.Invocation = coord
	entered := make(chan struct{})
	release := make(chan struct{})
	h.executor.StopFeeding = func() {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		h.mu.Lock()
		h.stopFeed++
		h.mu.Unlock()
	}
	// The production invoker clears the mark when its goroutine starts;
	// the harness records the same boundary.
	h.executor.Reboot = func(reason string) {
		coord.Started()
		h.mu.Lock()
		h.reboots = append(h.reboots, reason)
		h.mu.Unlock()
	}
	facts := newBpnFacts("", testRequestedCRUID)
	execDone := make(chan error, 1)
	go func() {
		_, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		execDone <- err
	}()
	<-entered
	// The choice is retained and its mark registered; StopFeeding still
	// parks. An owner exit starting NOW seals and waits: it cannot finish
	// while the registered invocation has not started.
	if !coord.HasPending() {
		t.Fatal("the retained choice carries no pending registration mark (F31)")
	}
	exitDone := make(chan struct{})
	go func() {
		defer close(exitDone)
		coord.Seal()
		coord.Wait()
	}()
	select {
	case <-exitDone:
		t.Fatal("the owner exit passed a registered-but-unstarted invocation")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-execDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-exitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the owner exit never finished after the invocation started")
	}
}

// A trusted comparison outcome binds the later execution when the second
// history read returns unknown (F34, review round 3): the skip stays a skip,
// reproduced from trusted evidence, and the later unknown read never opens
// a new choice. Matching same-boot history stays a zero-software
// continuation rather than a fresh execution.
func TestTrustedOutcomeBindsUnknownSecondRead(t *testing.T) {
	t.Run("a trusted conflict skips the later execution after an unknown read", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		// The journal holds an earlier-boot original; the live CR names
		// the current boot: the disagreement row reports and skips.
		h.history.records[testRequestedCRUID] = requestedRecord(testEarlierBoot)
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil || outcome != RequestedSkipped {
			t.Fatalf("first comparison: outcome = %s, err = %v; the disagreement row must skip", outcome, err)
		}
		// The SECOND read of the same reconciliation returns unknown:
		// busy admission, expiry, any unreadable moment. The trusted
		// record this process already read still binds the comparison,
		// so the skip repeats and no new choice opens (F34).
		h.history.readErr = errors.New("admission is busy")
		second, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil {
			t.Fatal(err)
		}
		if second != RequestedSkipped {
			t.Fatalf("second comparison: outcome = %s; a trusted skip must bind the later unknown read (F34)", second)
		}
		if len(h.rebootCalls()) != 0 {
			t.Fatal("an invocation ran after a trusted skip")
		}
		if countEvents(h.recordedEvents(), "RequestedBootRecordsConflict") < 1 {
			t.Fatal("the conflict report vanished after the unknown read")
		}
	})
	t.Run("matching same-boot history suppresses repetition after an unknown read", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		facts := newBpnFacts("", testRequestedCRUID)
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil || outcome != RequestedResumed {
			t.Fatalf("first comparison: outcome = %s, err = %v; the same-boot record must resume", outcome, err)
		}
		h.history.readErr = errors.New("admission is busy")
		second, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil {
			t.Fatal(err)
		}
		if second != RequestedAlreadyChosen {
			t.Fatalf("second comparison: outcome = %s; the established choice must suppress repetition under an unknown read (F34)", second)
		}
		if len(h.reboots) != 0 {
			t.Fatal("a second software invocation followed the established choice")
		}
	})
	t.Run("the recovery entry's trusted skip binds the later execution", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.history.records[testRequestedCRUID] = requestedRecord(testEarlierBoot)
		facts := RequestedLiveFacts{
			CRUID: testRequestedCRUID, NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
			BeforeBootID: testRequestedBoot,
		}
		cb := h.callbacksFor(newBpnFacts(testRequestedBoot, testRequestedCRUID))
		outcome, err := h.executor.RecoverExistingChoice(context.Background(), facts, cb)
		if err != nil || outcome != RequestedSkipped {
			t.Fatalf("recovery: outcome = %s, err = %v; the trusted disagreement row must skip", outcome, err)
		}
		// The later normal execution reads unknown: the trusted skip
		// persists, and no new choice emerges from the discarded
		// journal evidence (F34).
		h.history.readErr = errors.New("admission is busy")
		second, serr := h.executor.Execute(context.Background(), cb)
		if serr != nil {
			t.Fatal(serr)
		}
		if second != RequestedSkipped {
			t.Fatalf("later execution: outcome = %s; the recovery's trusted skip must bind it (F34)", second)
		}
		if len(h.rebootCalls()) != 0 {
			t.Fatal("the later execution invoked software against a bound skip")
		}
	})
}

// A failed startup strict-history read reports unknown history through the
// wired mechanism (F32, review round 3), and the expired result never
// becomes permission: no choice is retained, so a later reconciliation
// decides through the live gates alone.
func TestStartupUnknownHistoryIsReported(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	h.executor.BootID = func() string { return testRequestedBoot }
	h.executor.ReadMarker = func(context.Context) (*bootunit.ArmingState, error) {
		marker := requestedRecord(testEarlierBoot)
		marker.Source = bootunit.SourceRequested
		marker.Phase = bootunit.PhaseArmed
		marker.IncidentID = testRequestedCRUID
		return &marker, nil
	}
	reported := make(chan string, 1)
	h.executor.OnUnknownHistory = func(incidentID, message string) {
		select {
		case reported <- incidentID + ": " + message:
		default:
		}
	}
	h.history.readErr = errors.New("admission is busy")
	if h.executor.ResumeJournalChoice(context.Background(), testRequestedNodeUID, testRequestedConfigUID) {
		t.Fatal("a failed strict read resumed a choice")
	}
	select {
	case got := <-reported:
		if !strings.Contains(got, testRequestedCRUID) || !strings.Contains(got, "admission is busy") {
			t.Fatalf("the startup report = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the startup strict-read failure was never reported (F32)")
	}
	if h.executor.OwnsChoiceOfBoot(testRequestedCRUID, testRequestedBoot) {
		t.Fatal("the failed startup read retained a choice - the expired result became permission")
	}
}

// The shutdown-preservation latch is TRANSITION-PROOF (F35, review round
// 4): the deterministic worst-case interleaving - seal, the committed flag
// reads false, the flag sets, the pending mark clears at the invocation's
// start - still reads true, because the latch is retained atomically with
// the claim and never cleared. A resume claim retains the same latch with
// zero software marks, from the moment the resumed choice exists and
// before its commit callback runs.
func TestShutdownPreservationIsTransitionProof(t *testing.T) {
	t.Run("the pending-to-committed transition never loses preservation", func(t *testing.T) {
		c := NewInvocationCoordinator()
		if c.ShutdownPreserved() {
			t.Fatal("a fresh coordinator shows preservation")
		}
		var committed atomic2Bool
		if !c.RegisterPending() {
			t.Fatal("the registration refused on a fresh coordinator")
		}
		// The exact F35 interleaving, driven deterministically: shutdown
		// seals and reads the committed flag first (false), the execution
		// commits, the invocation starts and clears the pending mark.
		c.Seal()
		firstFlagRead := committed.Load()
		firstPendingRead := c.HasPending()
		committed.Store(true)
		c.Started()
		if !c.ShutdownPreserved() {
			t.Fatal("preservation disappeared across the pending-to-committed transition (F35)")
		}
		preservedWithFlag := firstFlagRead || c.ShutdownPreserved()
		_ = preservedWithFlag
		_ = firstPendingRead
		// The monotonic latch stays true after the start as well: the
		// decision can never read false once a choice existed.
		if c.HasPending() {
			t.Fatal("the started invocation left its pending mark")
		}
		if !c.ShutdownPreserved() {
			t.Fatal("preservation cleared after the invocation started")
		}
	})
	t.Run("a resume claim preserves shutdown before its commit callback", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		h.executor.Invocation = coord
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		commits := 0
		committedResume := make(chan struct{})
		release := make(chan struct{})
		h.executor.OnCommitted = func() {
			if commits == 0 {
				commits++
				close(committedResume)
			}
			<-release
		}
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		done := make(chan error, 1)
		go func() {
			_, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
			done <- err
		}()
		<-committedResume
		// The resumed choice is retained and stopFeeding ran; the commit
		// callback still parks. The shutdown decision must read true here
		// with ZERO software marks (F35): the retention set the latch
		// atomically, before the callback.
		coord.Seal()
		if !coord.ShutdownPreserved() {
			t.Fatal("a resumed choice retired preservation before its commit callback (F35)")
		}
		if coord.HasPending() {
			t.Fatal("a resume registered a software pending mark (F22)")
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(h.reboots) != 0 {
			t.Fatal("the resume invoked software")
		}
	})
}

// atomic2Bool keeps the interleaving test free of the agent package while
// mirroring the production committed flag.
type atomic2Bool atomic.Bool

func (b *atomic2Bool) Load() bool   { return (*atomic.Bool)(b).Load() }
func (b *atomic2Bool) Store(v bool) { (*atomic.Bool)(b).Store(v) }

// The shared claim transaction serializes against the owner exit's seal on
// the coordinator mutex (F39, review round 5): a claim that is
// mid-transaction when the exit seals either completed its registration
// before the seal - so the shutdown decision reads preservation - or its
// registration refuses after the seal and nothing is published. The owner
// can never close the device while a choice publishes.
func TestSharedClaimTransactionAgainstConcurrentSealing(t *testing.T) {
	t.Run("a claim blocked mid-transaction refuses after the seal", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		shared := NewChoiceState()
		h.executor.Invocation = coord
		h.executor.UseChoiceState(shared)
		facts := newBpnFacts("", testRequestedCRUID)
		// Hold the shared mutex so the claim's transaction blocks after
		// the executor lock, midway into claimRequestedTx: the exit's
		// seal then commits on the coordinator mutex while the claim is
		// inside the transaction.
		shared.mu.Lock()
		claimed := make(chan RequestedOutcome, 1)
		go func() {
			outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
			if err != nil {
				t.Error(err)
			}
			claimed <- outcome
		}()
		// The exit: seal the coordinator and read the decision while the
		// claim still holds no coordinator state.
		coord.Seal()
		if coord.ShutdownPreserved() {
			t.Fatal("preservation appeared without a published choice")
		}
		shared.mu.Unlock()
		outcome := <-claimed
		if outcome != RequestedHeld {
			t.Fatalf("outcome = %s; the mid-transaction claim must refuse after the seal (F39)", outcome)
		}
		if !coord.ShutdownPreserved() {
			// Correct: nothing was published.
		} else {
			t.Fatal("the refused claim published preservation")
		}
		shared.mu.Lock()
		published := len(shared.requested)
		shared.mu.Unlock()
		if published != 0 || h.executor.OwnsChoiceOfBoot(testRequestedCRUID, testRequestedBoot) {
			t.Fatal("the refused claim published ownership after the seal (F39)")
		}
		if len(h.rebootCalls()) != 0 || h.stopFeedCount() != 0 {
			t.Fatal("the refused claim invoked software or stopped feeds after the seal")
		}
	})

	t.Run("a claim finishing before the seal keeps the decision armed", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		shared := NewChoiceState()
		h.executor.Invocation = coord
		h.executor.UseChoiceState(shared)
		h.executor.Reboot = func(reason string) {
			coord.Started()
			h.mu.Lock()
			h.reboots = append(h.reboots, reason)
			h.mu.Unlock()
		}
		facts := newBpnFacts("", testRequestedCRUID)
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil || outcome != RequestedExecuted {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		coord.Seal()
		if !coord.ShutdownPreserved() {
			t.Fatal("the completed choice lost preservation against the seal (F39)")
		}
	})

	t.Run("the claim and the seal race without ever closing on a published choice", func(t *testing.T) {
		for iteration := 0; iteration < 60; iteration++ {
			h := newRequestedExecutorHarness(t)
			coord := NewInvocationCoordinator()
			shared := NewChoiceState()
			h.executor.Invocation = coord
			h.executor.UseChoiceState(shared)
			h.executor.Reboot = func(reason string) {
				coord.Started()
				h.mu.Lock()
				h.reboots = append(h.reboots, reason)
				h.mu.Unlock()
			}
			crUID := fmt.Sprintf("cr-uid-race-%d", iteration)
			facts := newBpnFacts("", crUID)
			claimRes := make(chan RequestedOutcome, 1)
			sealRes := make(chan bool, 1)
			go func() {
				outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
				if err != nil {
					t.Error(err)
				}
				claimRes <- outcome
			}()
			go func() {
				coord.Seal()
				sealRes <- coord.ShutdownPreserved()
			}()
			outcome := <-claimRes
			decision := <-sealRes
			if outcome == RequestedExecuted && !coord.ShutdownPreserved() {
				t.Fatalf("iteration %d: a published choice carries no preservation latch (F39)", iteration)
			}
			if !decision && outcome == RequestedExecuted {
				t.Fatalf("iteration %d: the shutdown decision closed on a published choice (F39)", iteration)
			}
		}
	})
}

// The recovery-in-flight pin (F41, review round 6) holds the watchdog-close
// decision from the strict same-boot proof until the retention outcome:
// a completed retention hands protection to the monotonic latch, a governed
// refusal unpins the close path, and a sealed shutdown's refusal keeps the
// pin - the proven choice's watchdog stays armed by decision.
func TestRecoveryInFlightPinLifecycle(t *testing.T) {
	t.Run("a completed resume unpins and the latch governs", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		h.executor.Invocation = coord
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil || outcome != RequestedResumed {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if coord.RecoveryInFlight() {
			t.Fatal("a completed retention left its recovery pin up")
		}
		if !coord.ShutdownPreserved() {
			t.Fatal("the completed resume lost the preservation latch")
		}
	})
	t.Run("an established repeat unpins", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		h.executor.Invocation = coord
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		if _, err := h.executor.Execute(context.Background(), h.callbacksFor(facts)); err != nil {
			t.Fatal(err)
		}
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil || outcome != RequestedAlreadyChosen {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if coord.RecoveryInFlight() {
			t.Fatal("a governed refusal left its recovery pin up - a failed recovery pins the close path")
		}
	})
	t.Run("a sealed refusal of an admitted proven recovery keeps the pin", func(t *testing.T) {
		// F44, review round 8: the caller ADMITS first and parks at its
		// identity gate, the shutdown seals while it is admitted, and
		// the released caller obtains its proof - a post-seal pin from
		// a pre-seal admission is the represented, protected case. The
		// sealed claim refuses retention and the pin stays (F41). An
		// entry that arrives after the seal is the admission-refused
		// case of the handoffs family, which publishes nothing at all.
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		h.executor.Invocation = coord
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		gate := make(chan struct{})
		entered := make(chan struct{})
		var once sync.Once
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		cb := h.callbacksFor(facts)
		cb.LiveChecks = func(context.Context) (RequestedLiveFacts, error) {
			once.Do(func() { close(entered) })
			<-gate
			return RequestedLiveFacts{
				CRUID: facts.crUID, NodeUID: facts.nodeUID, ConfigUID: facts.configUID,
				BeforeBootID: facts.beforeBootID, Permitted: facts.permitted,
			}, nil
		}
		done := make(chan RequestedOutcome, 1)
		go func() {
			outcome, err := h.executor.Execute(context.Background(), cb)
			if err != nil {
				t.Error(err)
			}
			done <- outcome
		}()
		<-entered
		coord.Seal()
		close(gate)
		if outcome := <-done; outcome != RequestedHeld {
			t.Fatalf("outcome = %s; the sealed shutdown must refuse the admitted recovery's retention", outcome)
		}
		if !coord.RecoveryInFlight() {
			t.Fatal("the sealed refusal dropped the pin of an ADMITTED proven recovery (F41)")
		}
		if coord.ShutdownPreserved() {
			t.Fatal("the refused recovery published a preservation latch (F40)")
		}
	})
	t.Run("a paused pre-retention recovery pins the decision", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		h.executor.Invocation = coord
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		ifacts := newBpnFacts("", testRequestedCRUID)
		cb := h.callbacksFor(ifacts)
		writer := cb.WriteBeforeBootID
		cb.WriteBeforeBootID = func(ctx context.Context, bootID, value string) BootIDWriteResult {
			once.Do(func() { close(entered) })
			<-release
			return writer(ctx, bootID, value)
		}
		done := make(chan error, 1)
		go func() {
			_, err := h.executor.Execute(context.Background(), cb)
			done <- err
		}()
		<-entered
		if !coord.RecoveryInFlight() {
			t.Fatal("a recovery between proof and retention carries no pin (F41)")
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if coord.RecoveryInFlight() {
			t.Fatal("the completed retention never unpinned")
		}
	})
}

// gatedArmingJournal parks the manager's arming write behind a gate, with
// the same no-op journal contract the other test fakes use.
type gatedArmingJournal struct {
	gate    chan struct{}
	entered chan struct{}
	once    *sync.Once
}

func (j gatedArmingJournal) ReadArmingState(context.Context) (*bootunit.ArmingState, error) {
	return nil, nil
}

func (j gatedArmingJournal) ReadBudgetState(context.Context) (*budget.State, error) {
	return nil, nil
}

func (j gatedArmingJournal) WriteBudgetState(context.Context, func(*budget.State) (*budget.State, error)) error {
	return nil
}

func (j gatedArmingJournal) WriteArmingState(context.Context, *bootunit.ArmingState) error {
	j.once.Do(func() { close(j.entered) })
	<-j.gate
	return nil
}

// TestStandbyAndCallerHandoffs holds the round 7 lifecycle cases: the
// autonomous standby transfer against a real parked Commit, the flag-
// visible refusal, and the caller registration protocol. Their assertions
// are unchanged. The split keeps each test function within the
// cyclomatic budget.
func TestStandbyAndCallerHandoffs(t *testing.T) {
	t.Run("an autonomous refusal parks protection in a standby until the flag publishes", func(t *testing.T) {
		// F43, review round 7, production wiring: a REAL manager Commit
		// parked after its shared ownership retention at a gated arming
		// write, before its committed callback. The refused recovery
		// clears its flight pin and converts the protection to an
		// autonomous standby; the published flag settles it.
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		shared := NewChoiceState()
		var committed atomic.Bool
		gate := make(chan struct{})
		entered := make(chan struct{})
		var once sync.Once
		manager := &RebootManager{
			Journal: gatedArmingJournal{gate: gate, entered: entered, once: &once},
			NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
			BootID:       func() string { return testRequestedBoot },
			NewIncident:  func() (string, error) { return "incident-1", nil },
			NewEpoch:     func() (string, error) { return "local-epoch", nil },
			Log:          logr.Discard(),
			Preservation: coord,
			OnCommitted:  func() { committed.Store(true) },
		}
		manager.UseChoiceState(shared)
		h.executor.Invocation = coord
		h.executor.UseChoiceState(shared)
		h.executor.OtherChosen = committed.Load
		// The recovery's proof exists while the commit still runs.
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		commitDone := make(chan error, 1)
		go func() { commitDone <- manager.Commit(context.Background(), "combined outage") }()
		<-entered
		if committed.Load() {
			t.Fatal("the committed flag published before the arming write returned")
		}
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil || outcome != RequestedHeld {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if coord.RecoveryInFlight() {
			t.Fatal("the autonomous-governed refusal left its recovery pin up")
		}
		if !coord.AutonomousStandby() {
			t.Fatal("the refusal cleared the pin while the governing flag was invisible (F43)")
		}
		close(gate)
		if err := <-commitDone; err != nil {
			t.Fatal(err)
		}
		if !committed.Load() {
			t.Fatal("the committed flag never published")
		}
		if coord.AutonomousStandby() {
			t.Fatal("the standby stranded after the committed flag published (F43)")
		}
	})
	t.Run("an autonomous refusal with the flag visible clears without a standby", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		coord := NewInvocationCoordinator()
		shared := NewChoiceState()
		h.executor.Invocation = coord
		h.executor.UseChoiceState(shared)
		shared.mu.Lock()
		shared.autonomous = true
		shared.mu.Unlock()
		// The governing decision's committed flag is visible: the
		// transfer is safe and no standby appears.
		h.executor.OtherChosen = func() bool { return true }
		h.history.records[testRequestedCRUID] = requestedRecord(testRequestedBoot)
		facts := newBpnFacts(testRequestedBoot, testRequestedCRUID)
		outcome, err := h.executor.Execute(context.Background(), h.callbacksFor(facts))
		if err != nil || outcome != RequestedHeld {
			t.Fatalf("outcome = %s, err = %v", outcome, err)
		}
		if coord.RecoveryInFlight() || coord.AutonomousStandby() {
			t.Fatal("a flag-visible refusal installed or kept a protective indication")
		}
	})
	t.Run("registered callers resolve before the close reads them", func(t *testing.T) {
		c := NewInvocationCoordinator()
		if c.RecoveryCallersRunning() {
			t.Fatal("a fresh coordinator reports running callers")
		}
		if !c.ResolveRecoveryCallers(time.Second) {
			t.Fatal("an empty drain never completed")
		}
		c.MarkRecoveryCaller()
		c.MarkRecoveryCaller()
		if !c.RecoveryCallersRunning() {
			t.Fatal("registered callers are invisible")
		}
		c.ClearRecoveryCaller()
		c.ClearRecoveryCaller()
		if c.RecoveryCallersRunning() {
			t.Fatal("resolved callers still read as running")
		}
		// The guard holds: a stray clear cannot drive the count negative.
		c.ClearRecoveryCaller()
		if c.ResolveRecoveryCallers(time.Second) && c.RecoveryCallersRunning() {
			t.Fatal("a stray clear corrupted the caller counter")
		}
	})
}

// A reset-disabled executor never retains a NEW requested choice: no feed
// stop, no committed flag, no software invocation. A proven same-boot
// continuation still resumes - a resume is a continuation of an already
// made decision, not a new action the operator disabled.
func TestRequestedExecutorResetDisabled(t *testing.T) {
	newCase := func() *requestedExecutorHarness {
		h := newRequestedExecutorHarness(t)
		h.executor.ResetDisabled = true
		return h
	}

	t.Run("new choice held", func(t *testing.T) {
		h := newCase()
		outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
		if outcome != RequestedHeld || err != nil {
			t.Fatalf("outcome=%v err=%v; want Held", outcome, err)
		}
		if h.stopFeedCount() != 0 || h.committedCount() != 0 || len(h.rebootCalls()) != 0 {
			t.Fatalf("held choice acted: feeds=%d committed=%d reboots=%v",
				h.stopFeedCount(), h.committedCount(), h.rebootCalls())
		}
		if h.chosenRecord() != nil {
			t.Fatal("a reset-disabled executor retained a chosen attempt")
		}
	})

	t.Run("proven same-boot resume continues", func(t *testing.T) {
		h := newRequestedExecutorHarness(t)
		h.executor.ResetDisabled = true
		// The journal proves a choice recorded in the CURRENT boot, and the
		// CR field agrees: the comparison selects the resume row before any
		// new-choice gate.
		chosen := bootunit.ArmingState{Version: 1, Phase: bootunit.PhaseArmed,
			NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
			IncidentID: testRequestedCRUID, BeforeBootID: testRequestedBoot, Source: bootunit.SourceRequested}
		if err := h.history.SaveRequestedDecision(context.Background(), chosen); err != nil {
			t.Fatal(err)
		}
		outcome, err := h.executor.Execute(context.Background(), h.callbacks(testRequestedBoot, true))
		if outcome != RequestedResumed || err != nil {
			t.Fatalf("outcome=%v err=%v; want Resumed", outcome, err)
		}
		if h.stopFeedCount() != 1 {
			t.Fatalf("resumed choice feeds=%d; want the withheld feeds", h.stopFeedCount())
		}
		if len(h.rebootCalls()) != 0 {
			t.Fatalf("resume invoked software: %v", h.rebootCalls())
		}
	})
}

// The no-writer continuation row (the CR already names the current boot and
// no retained record exists) must not act on the permission facts taken
// BEFORE the journal history wait: the live gates are re-read after the
// wait, and a request that stopped being permitted - or whose recorded
// evidence changed - holds instead of rebooting.
func TestRequestedExecutorNoWriterPathRevalidates(t *testing.T) {
	outcomeOf := func(second RequestedLiveFacts, secondErr error) (RequestedOutcome, *requestedExecutorHarness) {
		h := newRequestedExecutorHarness(t)
		calls := 0
		cb := RequestedCallbacks{
			LiveChecks: func(context.Context) (RequestedLiveFacts, error) {
				calls++
				if calls == 1 {
					return RequestedLiveFacts{CRUID: testRequestedCRUID,
						NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
						BeforeBootID: testRequestedBoot, Permitted: true}, nil
				}
				return second, secondErr
			},
			WriteBeforeBootID: func(context.Context, string, string) BootIDWriteResult {
				t.Fatal("the no-writer row must not invoke the writer")
				return BootIDWriteFailed
			},
			Report: func(eventType, reason, message string) {
				h.mu.Lock()
				h.events = append(h.events, reason+": "+message)
				h.mu.Unlock()
			},
		}
		outcome, err := h.executor.Execute(context.Background(), cb)
		if err != nil && secondErr == nil {
			t.Fatalf("Execute: %v", err)
		}
		return outcome, h
	}

	t.Run("fresh permission proceeds", func(t *testing.T) {
		outcome, h := outcomeOf(RequestedLiveFacts{CRUID: testRequestedCRUID,
			NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
			BeforeBootID: testRequestedBoot, Permitted: true}, nil)
		if outcome != RequestedExecuted {
			t.Fatalf("outcome=%v; want Executed", outcome)
		}
		if len(h.rebootCalls()) != 1 {
			t.Fatalf("reboots=%v; want the single chosen invocation", h.rebootCalls())
		}
	})

	t.Run("permission lost during the history wait holds", func(t *testing.T) {
		outcome, h := outcomeOf(RequestedLiveFacts{CRUID: testRequestedCRUID,
			NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
			BeforeBootID: testRequestedBoot, Permitted: false}, nil)
		if outcome != RequestedHeld {
			t.Fatalf("outcome=%v; want Held", outcome)
		}
		if len(h.rebootCalls()) != 0 || h.committedCount() != 0 {
			t.Fatalf("stale-permission choice acted: reboots=%v committed=%d", h.rebootCalls(), h.committedCount())
		}
	})

	t.Run("read error during the re-check holds", func(t *testing.T) {
		outcome, h := outcomeOf(RequestedLiveFacts{}, errors.New("the live checks could not run"))
		if outcome != RequestedHeld {
			t.Fatalf("outcome=%v; want Held", outcome)
		}
		if len(h.rebootCalls()) != 0 {
			t.Fatalf("reboots=%v; a read error must hold", h.rebootCalls())
		}
	})

	t.Run("changed original evidence holds", func(t *testing.T) {
		outcome, h := outcomeOf(RequestedLiveFacts{CRUID: testRequestedCRUID,
			NodeUID: testRequestedNodeUID, ConfigUID: testRequestedConfigUID,
			BeforeBootID: testEarlierBoot, Permitted: true}, nil)
		if outcome != RequestedHeld {
			t.Fatalf("outcome=%v; want Held on changed evidence", outcome)
		}
		if len(h.rebootCalls()) != 0 {
			t.Fatalf("reboots=%v; changed evidence must re-decide, not act", h.rebootCalls())
		}
	})
}

// A recording that sent NO update and spent NO budget is retryable, not the
// three-write exception: the choice holds and nothing invokes.
func TestRequestedExecutorRetryableRecordingHolds(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	retry := BootIDWriteRetry
	h.writeResult = &retry
	outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true))
	if err != nil {
		t.Fatal(err)
	}
	if outcome != RequestedHeld {
		t.Fatalf("outcome=%v; want Held for an unspent recording", outcome)
	}
	if h.chosenRecord() != nil || h.stopFeedCount() != 0 || len(h.rebootCalls()) != 0 {
		t.Fatalf("retryable recording acted: choice=%v feeds=%d reboots=%v",
			h.chosenRecord(), h.stopFeedCount(), h.rebootCalls())
	}
	// The next pass with a working writer proceeds normally.
	h.writeResult = nil
	if outcome, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil || outcome != RequestedExecuted {
		t.Fatalf("retry pass outcome=%v err=%v; want Executed", outcome, err)
	}
	if len(h.rebootCalls()) != 1 {
		t.Fatalf("reboots=%v; want the single chosen invocation after retry", h.rebootCalls())
	}
}

// The autonomous retention latches the shutdown coordinator at the moment
// the decision is retained - before the arming write and the charge that
// still separate it from the committed flag - so a shutdown deciding inside
// that tail keeps the watchdog for the committed reset. A sealed
// coordinator refuses the late latch exactly like a late requested claim.
func TestAutoCommitLatchesPreservationAtRetention(t *testing.T) {
	journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ledger := budget.NewLedger(nil, nil)
	coordinator := NewInvocationCoordinator()
	latchedInCharge := false
	chargeWrapped := false
	manager := &RebootManager{
		Journal:      journal,
		NodeUID:      testRequestedNodeUID,
		ConfigUID:    testRequestedConfigUID,
		BootID:       func() string { return testRequestedBoot },
		NewIncident:  func() (string, error) { return "incident-latch-1", nil },
		NewEpoch:     func() (string, error) { return "local-epoch-1", nil },
		Log:          logr.Discard(),
		Reboot:       func(reason string) {},
		Preservation: coordinator,
		Ledger:       ledger,
		LedgerChange: func(op func()) {
			// The charge runs after the marker: by then the retention must
			// have latched the coordinator, or a shutdown deciding during
			// the journal tail would disarm the committed reset's fallback.
			latchedInCharge = coordinator.ShutdownPreserved()
			chargeWrapped = true
			op()
		},
	}
	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := manager.Commit(context.Background(), "combined outage"); err != nil {
		t.Fatal(err)
	}
	if !chargeWrapped {
		t.Fatal("the commit never charged through the ledger wrapper; the fixture lost its ledger wiring")
	}
	if !latchedInCharge {
		t.Fatal("the retention decision did not latch the shutdown coordinator before the journal tail")
	}
	if !coordinator.ShutdownPreserved() {
		t.Fatal("the committed reset lost its preservative latch")
	}
}

// A sealed coordinator refuses the autonomous retention latch AND the
// commit built on it: the retention rolls back, nothing charges, arms, or
// invokes, and the sealed shutdown keeps its decision - exactly as it
// would refuse a late requested claim.
func TestAutoCommitLatchRefusesAfterSeal(t *testing.T) {
	journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	coordinator := NewInvocationCoordinator()
	coordinator.Seal()
	reboots := 0
	stopFeeds := 0
	manager := &RebootManager{
		Journal:      journal,
		NodeUID:      testRequestedNodeUID,
		ConfigUID:    testRequestedConfigUID,
		BootID:       func() string { return testRequestedBoot },
		NewIncident:  func() (string, error) { return "incident-latch-2", nil },
		NewEpoch:     func() (string, error) { return "local-epoch-2", nil },
		Log:          logr.Discard(),
		Reboot:       func(reason string) { reboots++ },
		StopFeeding:  func() { stopFeeds++ },
		Preservation: coordinator,
	}
	if err := manager.Commit(context.Background(), "combined outage"); err == nil {
		t.Fatal("a commit the sealed shutdown refused must abort with an error")
	}
	if manager.Committed() || reboots != 0 || stopFeeds != 0 {
		t.Fatalf("the refused commit acted: committed=%v reboots=%d stopFeeds=%d",
			manager.Committed(), reboots, stopFeeds)
	}
	if coordinator.ShutdownPreserved() {
		t.Fatal("a sealed shutdown received a late autonomous preservation latch")
	}
	if marker, merr := journal.ReadArmingState(context.Background()); merr == nil && marker != nil {
		t.Fatalf("the refused commit wrote its arming marker: %+v", *marker)
	}
	// The same refusal holds with the shared choice state attached: the
	// retention rolls back and the state stays free for either path after
	// the exit completes.
	shared := NewChoiceState()
	manager.UseChoiceState(shared)
	if err := manager.Commit(context.Background(), "combined outage"); err == nil {
		t.Fatal("the shared-state commit the sealed shutdown refused must abort")
	}
	if shared.autonomousHeld() {
		t.Fatal("the refused commit left its retention in the shared state")
	}
}

// The autonomous arming marker is durable BEFORE the budget charge runs:
// the charge's ledger-change wrapper asynchronously kicks the budget mirror,
// whose admitted write would otherwise occupy the journal's single admission
// slot microseconds before the marker write and refuse it busy - losing the
// committed decision's recovery record on a perfectly healthy journal.
// Structurally: marker-then-charge means no mirror the charge starts, no
// matter how it is scheduled, can ever displace the already-durable marker.
func TestAutoCommitWritesItsMarkerBeforeTheChargeRuns(t *testing.T) {
	journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ledger := budget.NewLedger(nil, nil)
	reboots := []string{}
	manager := &RebootManager{
		Journal:     journal,
		NodeUID:     testRequestedNodeUID,
		ConfigUID:   testRequestedConfigUID,
		BootID:      func() string { return testRequestedBoot },
		NewIncident: func() (string, error) { return "incident-mirror-1", nil },
		NewEpoch:    func() (string, error) { return "local-epoch-1", nil },
		Log:         logr.Discard(),
		Reboot:      func(reason string) { reboots = append(reboots, reason) },
		Ledger:      ledger,
		// The wrapper models the host owner's charge transition and asserts
		// the recovery-critical ordering: the marker is already durable
		// when the charge - and everything the charge can kick - begins.
		LedgerChange: func(op func()) {
			marker, merr := journal.ReadArmingState(context.Background())
			if merr != nil || marker == nil {
				t.Errorf("the charge ran before the arming marker was durable: (%v, %v)", marker, merr)
			}
			op()
		},
	}
	if err := manager.Commit(context.Background(), "combined outage"); err != nil {
		t.Fatal(err)
	}
	if len(reboots) != 1 || !manager.Committed() {
		t.Fatalf("reboots=%v committed=%v; the commit must complete", reboots, manager.Committed())
	}
	marker, err := journal.ReadArmingState(context.Background())
	if err != nil || marker == nil {
		t.Fatalf("the arming marker = (%v, %v)", marker, err)
	}
	if marker.IncidentID != "incident-mirror-1" || marker.Source != bootunit.SourceAutonomous {
		t.Fatalf("marker = %+v, want the committed autonomous decision", *marker)
	}
}

// The reviewer's interleaving: a shared-state commit retains its decision,
// the shutdown seals BETWEEN the retention and the committed flag's
// publication, and the exit's watchdog decision must still preserve - the
// retention's MarkPreservedIfOpen latch (set inside the same critical
// section as the retention) is what the close path reads, not the flag
// alone.
func TestAutoCommitRetentionSurvivesSealBeforePublication(t *testing.T) {
	journal, err := bootunit.NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ledger := budget.NewLedger(nil, nil)
	coordinator := NewInvocationCoordinator()
	shared := NewChoiceState()
	reboots := 0
	manager := &RebootManager{
		Journal:      journal,
		NodeUID:      testRequestedNodeUID,
		ConfigUID:    testRequestedConfigUID,
		BootID:       func() string { return testRequestedBoot },
		NewIncident:  func() (string, error) { return "incident-seal-1", nil },
		NewEpoch:     func() (string, error) { return "local-epoch-1", nil },
		Log:          logr.Discard(),
		Reboot:       func(reason string) { reboots++ },
		Preservation: coordinator,
		Ledger:       ledger,
	}
	manager.UseChoiceState(shared)

	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The LedgerChange wrapper runs AFTER the retention (the latch is set)
	// and BEFORE the commitLatch publishes the committed flag: the exact
	// window the reviewer named. Seal there, then run the whole exit
	// decision - it must preserve.
	sealedInWindow := false
	manager.LedgerChange = func(op func()) {
		if !sealedInWindow {
			sealedInWindow = true
			coordinator.Seal()
		}
		op()
	}
	if err := manager.Commit(context.Background(), "combined outage"); err != nil {
		t.Fatalf("the commit failed: %v", err)
	}
	if !sealedInWindow {
		t.Fatal("the seal never ran inside the retention-publication window")
	}
	// The exit's post-join decision: the preserved latch reads true even
	// though the flag published after the seal.
	if !coordinator.ShutdownPreserved() {
		t.Fatal("the retention's latch did not survive the mid-commit seal")
	}
	if !manager.Committed() || reboots != 1 {
		t.Fatalf("committed=%v reboots=%d; the commit must complete behind its latch",
			manager.Committed(), reboots)
	}
	// And the close decision that reads only DECIDED protection preserves.
	if !coordinator.ShutdownProtectionDecided() {
		t.Fatal("the decided close read lost the retained decision's protection")
	}
}

// The unknown-history dedup map records DELIVERED reports only. A
// suppressed report (the pre-dispatch recovery entry on an unaccepted
// request) must not consume the once-per-request slot: the accepted
// Execute pass that follows must still deliver the fact exactly once.
func TestRequestedExecutorSuppressedUnknownHistoryDoesNotConsumeTheDedupSlot(t *testing.T) {
	h := newRequestedExecutorHarness(t)
	h.history.readErr = errors.New("journal admission busy")

	// The unaccepted recovery entry holds the report.
	events := 0
	cb := h.callbacks("", true)
	cb.SuppressUnknownHistory = true
	cb.Report = func(eventType, reason, message string) {
		h.mu.Lock()
		h.events = append(h.events, reason+": "+message)
		h.mu.Unlock()
	}
	if _, err := h.executor.RecoverExistingChoice(context.Background(), h.newFacts(), cb); err != nil {
		t.Fatal(err)
	}
	for _, e := range h.recordedEvents() {
		if strings.Contains(e, "RequestedJournalHistoryUnknown") {
			events++
		}
	}
	if events != 0 {
		t.Fatalf("the suppressed pass delivered %d unknown-history reports", events)
	}

	// The accepted Execute pass delivers it exactly once - the suppression
	// did not consume the dedup slot.
	if _, err := h.executor.Execute(context.Background(), h.callbacks("", true)); err != nil {
		t.Fatal(err)
	}
	events = 0
	for _, e := range h.recordedEvents() {
		if strings.Contains(e, "RequestedJournalHistoryUnknown") {
			events++
		}
	}
	if events != 1 {
		t.Fatalf("unknown-history reports after the accepted pass = %d, want exactly one", events)
	}
}

// newFacts returns the harness's standard identity set for the recovery
// entry, which takes its facts from the caller.
func (h *requestedExecutorHarness) newFacts() RequestedLiveFacts {
	return RequestedLiveFacts{
		CRUID:        testRequestedCRUID,
		NodeUID:      testRequestedNodeUID,
		ConfigUID:    testRequestedConfigUID,
		BeforeBootID: "",
	}
}
