package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/nodestate"

	corev1 "k8s.io/api/core/v1"

	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// accountingWriteTimeout bounds one admitted accounting write. Accounting
// submissions never run on the charging path: they are background work
// through the same journal admission.
const accountingWriteTimeout = 2 * time.Second

// blockPerNodeAccounting owns the persistence of the shared memory-only
// ledger. The ledger itself carries a nil persistence callback (plan
// Section 4): every accounting transition - a requested or autonomous
// charge, a recovery clear, a foreign-epoch drop - is marked here through a
// monotonically increasing generation. A submitted write captures the
// generation and the memory snapshot inside journal admission; its success
// clears only the captured generation, so newer transitions stay dirty, a
// late completion never discards newer memory accounting, and a failed
// write retries at the existing transition and observation points and after
// any completed requested transaction.
type blockPerNodeAccounting struct {
	journal *bootunit.Journal
	ledger  *budget.Ledger
	// nodeUID binds the charge-preservation rule: a disk charge held for
	// this Node must survive in memory before any replacement write.
	nodeUID string
	log     logr.Logger

	mu        sync.Mutex
	gen       uint64 // incremented on every accounting transition
	persisted uint64 // highest generation successfully mirrored
	inflight  bool
}

// newBlockPerNodeLedger builds the shared memory-only ledger and its
// accounting owner. The selected nil persistence callback keeps the ledger
// free of synchronous I/O; the owner marks and mirrors the transitions.
func newBlockPerNodeLedger(
	journal *bootunit.Journal, recovered *budget.State, nodeUID string, log logr.Logger,
) (*budget.Ledger, *blockPerNodeAccounting) {
	accounting := &blockPerNodeAccounting{journal: journal, nodeUID: nodeUID, log: log}
	accounting.ledger = budget.NewLedger(recovered, nil)
	return accounting.ledger, accounting
}

// mark records one accounting transition: memory moved ahead of the journal.
// It starts no journal operation. The requested charge's persistence rides
// the combined save; the autonomous and observation transitions submit
// through transition() below, and retryDirty covers a completed requested
// transaction.
func (a *blockPerNodeAccounting) mark() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.gen++
	a.mu.Unlock()
}

// transition runs one ledger mutation and submits the accounting mirror
// when the mutation changed the state or when an earlier write is still
// dirty. This is the submit point at the existing charge, recovery-clear,
// and foreign-epoch transitions: failed writes retry here even when the
// observation itself no longer changes the state.
func (a *blockPerNodeAccounting) transition(op func()) {
	if a == nil {
		if op != nil {
			op()
		}
		return
	}
	before, beforeErr := budget.Encode(a.ledger.State())
	if op != nil {
		op()
	}
	after, afterErr := budget.Encode(a.ledger.State())
	a.mu.Lock()
	if beforeErr == nil && afterErr == nil && before != after {
		a.gen++
	}
	dirty := a.gen != a.persisted
	a.mu.Unlock()
	if dirty {
		a.kick()
	}
}

// retryDirty submits the mirror when generations are still unpersisted. A
// completed requested transaction calls it - including the identical-replay
// case - so the combined save's accounting capture is confirmed by a
// separate admitted write whenever the host is otherwise idle.
func (a *blockPerNodeAccounting) retryDirty() {
	if a == nil {
		return
	}
	a.mu.Lock()
	dirty := a.gen != a.persisted
	a.mu.Unlock()
	if dirty {
		a.kick()
	}
}

// kick starts one background mirror write when none is in flight.
func (a *blockPerNodeAccounting) kick() {
	if a == nil || a.journal == nil {
		return
	}
	a.mu.Lock()
	if a.inflight {
		a.mu.Unlock()
		return
	}
	a.inflight = true
	a.mu.Unlock()
	go a.persistLoop()
}

// persistLoop mirrors generations until the journal shows the newest one.
// The completed write clears only the generation it captured: newer
// transitions observed as a higher generation trigger another write, and a
// stopped loop leaves them dirty for the next transition, observation, or
// requested completion.
func (a *blockPerNodeAccounting) persistLoop() {
	for {
		a.mu.Lock()
		if a.gen == a.persisted {
			a.inflight = false
			a.mu.Unlock()
			return
		}
		captured := a.gen
		a.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), accountingWriteTimeout)
		err := a.journal.WriteBudgetState(ctx, func(recovered *budget.State) (*budget.State, error) {
			// The snapshot is taken inside admission, so the write
			// mirrors the newest state the host can show, and the
			// recovered disk accounting is checked: a known disk
			// charge that this process's memory cannot preserve is
			// never replaced.
			mem := a.ledger.State()
			if recovered != nil && !bootunit.AccountingPreservesCharge(recovered, &mem, a.nodeUID) {
				return nil, fmt.Errorf("preserving the journal's recovered accounting charge that memory does not know")
			}
			next := mem
			return &next, nil
		})
		cancel()
		a.mu.Lock()
		if err != nil {
			a.inflight = false
			a.mu.Unlock()
			a.log.Error(err, "Cannot persist the shared reset-budget ledger; the in-memory accounting stands"+
				" and the write is retried at the next transition")
			return
		}
		a.persisted = captured
		a.mu.Unlock()
		// Loop: a higher generation submits again; an equal one exits.
	}
}

// chosenExecution runs the production software invocation on the host
// owner's goroutine. The panic of the exhausted command chain has
// process-level effect: no recovery wrapper owns this goroutine, and the
// peer controller's panic policy stays untouched (F02).
//
// The sync.Once of round 1 is gone (F20): execution suppression is keyed
// by the exact attempt identity inside the executor and the shared choice
// state, so a distinct request never inherits a process-global limit.
//
// The invocation's pending mark is the exit barrier, and it releases only
// on the ADAPTER'S OWN acknowledged start - the `started` callback the
// adapter calls immediately before its first command runs. Clearing the
// mark at goroutine entry instead would let a descheduled goroutine lose
// the reboot entirely: the owner's exit would complete and the process
// would die between "mark cleared" and "command executed", with no
// qualified watchdog to complete the reset (F-review). A stalled command
// still never holds the exit after it began, and an adapter that returns
// without acting (a reset-disabled method) releases the barrier through
// its immediate acknowledgment.
type chosenExecution struct {
	coordinator *blockpernode.InvocationCoordinator
	invoke      func(reason string, started func())
}

func newChosenExecution(invoke func(reason string, started func())) *chosenExecution {
	return &chosenExecution{
		coordinator: blockpernode.NewInvocationCoordinator(),
		invoke:      invoke,
	}
}

// start launches the adapter in its own goroutine with its started
// acknowledgment. The pending mark stays held until the adapter
// acknowledges the actual command start (or returns, which releases the
// barrier so the exit can never strand on an adapter that will not act).
func (c *chosenExecution) start(reason string) {
	if c == nil {
		return
	}
	pending := c.coordinator
	go func() {
		var once sync.Once
		started := func() { once.Do(pending.Started) }
		c.invoke(reason, started)
		started()
	}()
}

// blockPerNodeRequestedHistory adapts the host journal to the requested
// executor's internal interface. The read delegates to the strict journal
// reader; the save delegates to the combined journal transaction with the
// host owner's memory state (the latest accounting snapshot, the retained
// request entries, and the enabled boot unit's flag).
type blockPerNodeRequestedHistory struct {
	journal    *bootunit.Journal
	hooks      bootunit.RequestedSaveHooks
	accounting *blockPerNodeAccounting
}

// ReadRequestedHistory reads the strict retained requested record.
func (h *blockPerNodeRequestedHistory) ReadRequestedHistory(
	ctx context.Context, crUID, nodeUID, configUID string,
) (*bootunit.ArmingState, error) {
	return h.journal.ReadRequestedHistory(ctx, crUID, nodeUID, configUID)
}

// SaveRequestedDecision performs the combined save. After a completed
// transaction - a fresh save, an identical replay, or a durable save whose
// flag restoration failed - a separate admitted accounting write retries
// any generation still dirty; the requested transaction is never rewritten
// for that retry.
func (h *blockPerNodeRequestedHistory) SaveRequestedDecision(
	ctx context.Context, chosen bootunit.ArmingState,
) error {
	err := h.journal.SaveRequestedDecision(ctx, chosen, h.hooks)
	switch {
	case err == nil,
		errors.Is(err, nodestate.ErrNoChange),
		errors.Is(err, bootunit.ErrArmingFlagRestoreFailed):
		h.accounting.retryDirty()
	}
	return err
}

// newBlockPerNodeRequestedExecutor builds the host-owned requested executor
// and its journal adapter. A nil journal leaves the requested path fully
// available with unknown history: reads never confirm absence and saves
// report failure, but choices, feed stops, and software execution do not
// depend on the journal. resetDisabled mirrors the autonomous manager's
// treatment of --reboot-method=none (blockpernode_mode.go wires the same
// flag there): a reset-disabled host never retains a NEW requested choice.
func newBlockPerNodeRequestedExecutor(
	journal *bootunit.Journal,
	ledger *budget.Ledger,
	accounting *blockPerNodeAccounting,
	wdCancel context.CancelFunc,
	rebootCommitted *atomic.Bool,
	configEvent func(eventType, reason, message string),
	invocation *chosenExecution,
	resetDisabled bool,
	log logr.Logger,
) *blockpernode.RequestedExecutor {
	executor := &blockpernode.RequestedExecutor{
		Ledger:        ledger,
		BootID:        currentHostBootID,
		NewEpoch:      budget.NewLocalEpochID,
		Log:           log,
		ResetDisabled: resetDisabled,
		StopFeeding: func() {
			if wdCancel != nil {
				wdCancel()
			}
		},
		OnAccountingChange: accounting.mark,
		OnCommitted: func() {
			if rebootCommitted != nil {
				rebootCommitted.Store(true)
			}
		},
		OnResumed: func(arming *bootunit.ArmingState) {
			rebootDecisionsResumedCounter.Inc()
			if configEvent != nil && arming != nil {
				configEvent(corev1.EventTypeWarning, EventReasonRebootDecisionResumed,
					"Resumed a requested reboot decision recorded in this boot (request "+
						arming.IncidentID+"); watchdog petting is withheld")
			}
		},
		// The startup strict-history read has no CR Event transport: the
		// Configuration event reporter is the existing mechanism that
		// carries the unknown-history fact, reusing the reconciliation
		// report's reason so the fact stays one fact (F32).
		OnUnknownHistory: func(incidentID, message string) {
			if configEvent != nil {
				configEvent(corev1.EventTypeWarning, "RequestedJournalHistoryUnknown",
					"The requested journal history for the recorded marker's request "+
						incidentID+" counts as unknown: "+message+
						"; the live CR record governs every later decision")
			}
		},
	}
	// The chosen software invocation runs on the host owner's goroutine
	// through the production adapter. Tests that replace executor.Reboot
	// keep their synchronous recording callbacks.
	if invocation != nil {
		executor.Reboot = invocation.start
		executor.Invocation = invocation.coordinator
	}
	if journal != nil {
		history := &blockPerNodeRequestedHistory{journal: journal, accounting: accounting}
		history.hooks = bootunit.RequestedSaveHooks{
			Accounting: func() *budget.State {
				if ledger == nil {
					return nil
				}
				state := ledger.State()
				return &state
			},
			Retained: executor.RetainedEntries,
		}
		if *bootUnitEnabled {
			// The enabled boot unit alone has a flag lifecycle; a
			// disabled service adds no flag operation to the save.
			history.hooks.RestoreFlag = createArmingFlag
		}
		executor.History = history
		executor.ReadMarker = journal.ReadArmingState
	}
	return executor
}
