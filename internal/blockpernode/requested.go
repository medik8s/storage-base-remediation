package blockpernode

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/nodestate"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// requestedWaitLimit is the total caller deadline for one requested history
// read or one requested decision save, including admission, loads, updates,
// and related persistence. It applies even when the underlying storage
// ignores cancellation.
const requestedWaitLimit = 2 * time.Second

// requestedHistory is the internal requested-history interface (spec RR-07).
// nil, nil from the read means trusted history holds no matching entry; an
// error means unknown history. The save takes an already chosen, immutable
// decision; it never checks permission and never chooses a reboot.
type requestedHistory interface {
	ReadRequestedHistory(
		ctx context.Context,
		crUID, nodeUID, configUID string,
	) (*bootunit.ArmingState, error)
	SaveRequestedDecision(
		ctx context.Context,
		chosen bootunit.ArmingState,
	) error
}

// RequestedLiveFacts are the identities and the live original boot record that
// one synchronous pass of fresh live checks established for a request.
type RequestedLiveFacts struct {
	// CRUID is the live request's UID. The requested attempt ID.
	CRUID string
	// NodeUID is the live Node UID saved on the request.
	NodeUID string
	// ConfigUID is the applicable configuration UID saved on the request.
	ConfigUID string
	// BeforeBootID is the live CR value of the original boot record,
	// exactly as stored: valid, empty, or malformed.
	BeforeBootID string
	// Permitted reports that every live permission fact held when the
	// checks ran. A false value never supplies a reason to act.
	Permitted bool
}

// BootIDWriteResult classifies one bounded original-ID recording run.
type BootIDWriteResult int

const (
	// BootIDWriteConfirmed means the live CR now shows the intended value,
	// or a live read found it after an uncertain response.
	BootIDWriteConfirmed BootIDWriteResult = iota
	// BootIDWriteFailed means update attempts failed and no live read
	// could confirm the intended value.
	BootIDWriteFailed
	// BootIDWriteUnconfirmed means update attempts ended without a
	// response and without a confirming live read.
	BootIDWriteUnconfirmed
	// BootIDWriteForeignValue means the live CR carries a different
	// nonempty value; the writer never changes or removes it.
	BootIDWriteForeignValue
	// BootIDWriteGateFailed means the fresh revalidation observed a failed
	// live gate; recording stops and no new choice may follow.
	BootIDWriteGateFailed
	// BootIDWriteInvalidValue means the intended value itself failed
	// validation, so it can never reach the CR field.
	BootIDWriteInvalidValue
	// BootIDWriteRetry means the recording never sent an update: its
	// bounded reads failed transiently while the whole update budget
	// remains. A later reconciliation must retry the recording before the
	// choice proceeds - zero recorded writes is not the design's
	// three-write exception.
	BootIDWriteRetry
)

// String exposes the recording outcome for reports.
func (r BootIDWriteResult) String() string {
	switch r {
	case BootIDWriteConfirmed:
		return "confirmed"
	case BootIDWriteFailed:
		return "failed"
	case BootIDWriteUnconfirmed:
		return "unconfirmed"
	case BootIDWriteForeignValue:
		return "foreign-value"
	case BootIDWriteGateFailed:
		return "gate-failed"
	case BootIDWriteInvalidValue:
		return "invalid-value"
	case BootIDWriteRetry:
		return "retry"
	}
	return "unknown"
}

// RequestedCallbacks are the API-side operations the executor drives
// synchronously for the current request. The reconciler supplies them fresh;
// cached acceptance is never permission.
type RequestedCallbacks struct {
	// LiveChecks re-verifies every RR-02 permission fact through the live
	// API and returns the request's retained identities with its live
	// original boot record. An error is transient: the caller requeues.
	LiveChecks func(ctx context.Context) (RequestedLiveFacts, error)
	// WriteBeforeBootID records one validated boot ID into the live CR
	// under the bounded writer. bootID associates the attempt counter with
	// the current boot; value is the intended original.
	WriteBeforeBootID func(ctx context.Context, bootID, value string) BootIDWriteResult
	// Report delivers one requested-path Event on the affected CR. It is
	// best effort: a failed delivery never blocks or reverses anything.
	Report func(eventType, reason, message string)
	// SuppressUnknownHistory holds the unknown-history REPORT for a
	// request that is not actionable yet (the pre-dispatch recovery entry
	// on an unaccepted CR). The FACT stays true and, crucially, the
	// once-per-request dedup flag stays UNSET: the dedup is the
	// delivered-once bookkeeping, and a suppressed report was never
	// delivered - a later accepted pass must still be able to report the
	// unknown history exactly once. Suppressing at the Report callback
	// instead (dropping the event after the flag was set) would
	// permanently silence the fact for the request, which is precisely
	// the bug this field exists to prevent.
	SuppressUnknownHistory bool
}

// RequestedOutcome classifies one requested execution.
type RequestedOutcome int

const (
	// RequestedExecuted means a new choice was retained, feeds stopped,
	// and the software reboot was invoked.
	RequestedExecuted RequestedOutcome = iota
	// RequestedResumed means a proven same-boot choice was recovered:
	// feeds stopped, zero software callbacks.
	RequestedResumed
	// RequestedAlreadyChosen means the process already retains the choice
	// for this request and boot; nothing new happened.
	RequestedAlreadyChosen
	// RequestedHeld means a live gate failed; no new choice follows.
	RequestedHeld
	// RequestedSkipped means both original records identified an earlier
	// boot, or both records agreed to skip; no new choice follows.
	RequestedSkipped
	// RequestedDeferred means malformed nonempty CR evidence was
	// preserved, reported, and deferred without repair.
	RequestedDeferred
)

// String exposes the outcome for reports and requeue decisions.
func (o RequestedOutcome) String() string {
	switch o {
	case RequestedExecuted:
		return "executed"
	case RequestedResumed:
		return "resumed"
	case RequestedAlreadyChosen:
		return "already-chosen"
	case RequestedHeld:
		return "held"
	case RequestedSkipped:
		return "skipped"
	case RequestedDeferred:
		return "deferred"
	}
	return "unknown"
}

// RequestedExecutor owns requested choices on the host owner's side: choice
// retention, boot association, recording outcomes, execution suppression, and
// the best-effort requested save. It shares the host's ledger and shutdown
// decision with the autonomous manager; the two paths serialize their choice
// transitions through the same callbacks that stop feeds and preserve the
// watchdog on shutdown.
//
// A nil History means journal history is unknown: reads never confirm absence
// and saves always fail, but the requested path stays available.
type RequestedExecutor struct {
	// ResetDisabled suppresses every NEW requested choice, mirroring the
	// autonomous manager's treatment of a reset-disabled deployment
	// (--reboot-method=none): no choice is retained, no feed stops, no
	// software reboot is invoked, and no armed watchdog is left unfed.
	// Proven same-boot continuations keep their recovery: a resume is a
	// continuation of an already made decision, and a skipped or deferred
	// record keeps reporting without a reboot either way.
	ResetDisabled bool
	// History is the retained requested record storage.
	History requestedHistory
	// ReadMarker reads the active arming marker. It is nil when no journal
	// exists; startup resume then simply cannot establish a choice.
	ReadMarker func(context.Context) (*bootunit.ArmingState, error)
	// Ledger is the shared memory-only ledger. It may be nil.
	Ledger *budget.Ledger
	// BootID returns the current kernel boot ID through the validated
	// reader. Choices require it; retained choices survive its later
	// failure.
	BootID func() string
	// Now supplies the charge time. Defaults to time.Now.
	Now func() time.Time
	// NewEpoch assigns the outage epoch ID for a requested charge. Failure
	// falls back to "local-" + the CR UID, like the autonomous path.
	NewEpoch func() (string, error)
	// Log receives the executor's diagnostics.
	Log logr.Logger
	// StopFeeding stops the armed watchdog's feeds for this boot.
	StopFeeding func()
	// Reboot invokes the software reboot command sequence.
	Reboot func(reason string)
	// OnCommitted retains the shutdown-preserving choice flag.
	OnCommitted func()
	// OnResumed reports an established resumed choice. It receives the
	// recovered record.
	OnResumed func(*bootunit.ArmingState)
	// OnUnknownHistory reports one unknown-history fact that occurs
	// outside a reconciliation, where no CR Event transport exists: the
	// startup strict-history read. The host owner wires it to the
	// configuration reporting mechanism (F32).
	OnUnknownHistory func(incidentID, message string)
	// OtherChosen reports that the autonomous manager already retained a
	// choice for this boot. The requested path is not suppressed by it,
	// but the report keeps the two paths' evidence separable.
	OtherChosen func() bool
	// OnAccountingChange, when set, runs after the requested charge
	// transitioned the shared ledger. The host owner marks its accounting
	// generation there; it never starts synchronous journal work from the
	// charging path - the combined save persists the requested charge.
	OnAccountingChange func()
	// Invocation, when set, coordinates the chosen software invocations
	// with the host owner's routine exit: every new choice marks its
	// invocation pending before the journal save, and the mark clears
	// when the production invocation goroutine starts (or when no adapter
	// is wired). Resumed choices mark nothing - they invoke zero software
	// callbacks and must never hold the exit (F22).
	Invocation *InvocationCoordinator

	// transitions, when shared with the autonomous manager, serializes
	// choice transitions between both decision paths under one short
	// lock. See ShareChoiceState.
	transitions *ChoiceState

	// mu serializes choice transitions. External work — API calls, journal
	// I/O, Event delivery, software execution — never runs under it.
	mu     sync.Mutex
	chosen map[string]bootunit.ArmingState
	// knownRetained keeps retained records this process read but did not
	// choose, so deliberate initialization of absent history can restore
	// them from memory (plan Section 4).
	knownRetained map[string]bootunit.ArmingState
	// reportedRepeat deduplicates the established-repeat report: one
	// report per request and process.
	reportedRepeat map[string]bool
	// reportedUnknown deduplicates the unknown-history report.
	reportedUnknown map[string]bool
}

// Execute drives one request from live identity through original-record
// comparison and, for new choices, fresh live permission to host execution.
//
// The order is load-bearing. The RR-04 original-record comparison - with
// its conflict, malformed, and same-boot-continuation rows - runs BEFORE
// any new-choice permission gate (F26): conflicting or malformed evidence
// reports and stops whatever the journal says, and a proven same-boot rule
// selects its continuation; a proven choice is a continuation, not a new
// decision, and no failed gate, retirement, or detect-only observation
// reverses it (spec RR-10). Only a NEW choice consults the eleven live
// facts; it then runs the bounded recording, retains the choice and stops
// feeds before any requested-related journal admission, and the best-effort
// save and the software invocation follow (spec RR-06). After the choice is
// retained, no later failure or cancellation suppresses host execution or
// watchdog protection.
func (e *RequestedExecutor) Execute(ctx context.Context, cb RequestedCallbacks) (RequestedOutcome, error) {
	if e.BootID == nil || cb.LiveChecks == nil {
		return RequestedHeld, fmt.Errorf("the requested executor is not wired")
	}
	// Caller registration precedes EVERY window of this recovery,
	// including the live identity checks and the strict history read
	// (F42, review round 7): the proof can never arrive unrepresented,
	// because the registered caller span contains every interval from
	// entry to resolution. Admission closed by the owner's shutdown
	// (F44, review round 8) refuses BEFORE any live check or history
	// read: a reconciliation dispatched before shutdown acquires no
	// proof and publishes no late pin, and the reconciliation requeues
	// with the ordinary Held outcome.
	if e.Invocation != nil {
		if !e.Invocation.MarkRecoveryCaller() {
			return RequestedHeld, nil
		}
		defer e.Invocation.ClearRecoveryCaller()
	}
	// The current boot ID is required before anything. It associates the
	// attempt with a boot and validates the original records.
	current := e.BootID()
	if current == "" || !bootunit.ValidBootID(current) {
		return RequestedHeld, nil
	}

	// The live checks establish the request's exact identities. Their
	// failure is a live-read failure, not a permission result.
	facts, err := cb.LiveChecks(ctx)
	if err != nil {
		return RequestedHeld, err
	}
	return e.executeWithFacts(ctx, current, facts, cb, true)
}

// RecoverExistingChoice recovers a strict same-boot continuation for a
// request whose new-action gates would otherwise hold reconciliation
// (F23): the proven-choice rule of RR-10 must survive retiring
// assignments, detect-only mode, and every other hold that keeps new
// actions from running. The identities come from the caller's facts - the
// live CR's saved status - so replacement objects cannot inherit the
// attempt. The full RR-04 original-record comparison runs first (F26):
// conflicting and malformed evidence reports and stops here too. This
// entry never chooses, charges, saves, or invokes: outcomes that the
// table routes to a new choice return Held, and the new-choice gates stay
// with Execute.
func (e *RequestedExecutor) RecoverExistingChoice(
	ctx context.Context, facts RequestedLiveFacts, cb RequestedCallbacks,
) (RequestedOutcome, error) {
	// The recovery entry registers its caller for the same reason as
	// Execute (F42, review round 7): the span opens before the first
	// window of the recovery, and refused admission (F44) stops the
	// entry before its facts can establish anything.
	if e.Invocation != nil {
		if !e.Invocation.MarkRecoveryCaller() {
			return RequestedHeld, nil
		}
		defer e.Invocation.ClearRecoveryCaller()
	}
	if e.BootID == nil {
		return RequestedHeld, fmt.Errorf("the requested executor is not wired")
	}
	current := e.BootID()
	if current == "" || !bootunit.ValidBootID(current) {
		return RequestedHeld, nil
	}
	if facts.CRUID == "" || facts.NodeUID == "" || facts.ConfigUID == "" {
		// Without the exact identities no continuation can be
		// established, and none is inferred.
		return RequestedHeld, nil
	}
	return e.executeWithFacts(ctx, current, facts, cb, false)
}

// executeWithFacts is the shared core of Execute and RecoverExistingChoice.
// newChoices selects whether the new-choice permission gates and execution
// run, or whether the entry only surfaces continuations and record checks.
func (e *RequestedExecutor) executeWithFacts(
	ctx context.Context,
	current string,
	facts RequestedLiveFacts,
	cb RequestedCallbacks,
	newChoices bool,
) (RequestedOutcome, error) {
	// This process already retains a chosen attempt for this request and
	// boot: no later failure or gate observation reverses it, and repeated
	// reconciliation cannot create a second choice for the same attempt.
	// A distinct request still runs its own checks.
	if e.ownsChoice(current, facts.CRUID) {
		e.reportRepeat(cb, facts)
		return RequestedAlreadyChosen, nil
	}

	record, readErr := e.readHistory(facts)
	if readErr != nil {
		e.reportUnknownHistory(cb, facts, readErr)
		// A read returning unknown cannot discard TRUSTED history this
		// process already read for the same exact identity (F34): the
		// earlier comparison's evidence still binds, so a skip stays a
		// skip and a proven choice stays a resume. The fallback only
		// feeds the comparison table's continuation rows - historical
		// evidence never grants fresh permission, which stays a live
		// fact through the permission gates below.
		if trusted := e.trustedRetainedRecord(facts); trusted != nil {
			record = trusted
			readErr = nil
		}
	}
	if record != nil {
		e.rememberRetained(record)
	}

	// The full original-record comparison comes before continuation
	// selection and before any new-choice gate (F26): the same-boot rows
	// select their continuation inside the table, and the conflict and
	// malformed rows report and stop even when the journal names the
	// current boot.
	outcome, recordResult := e.compareOriginals(current, facts, record, readErr, cb)
	switch outcome {
	case RequestedResumed, RequestedSkipped, RequestedDeferred, RequestedHeld:
		return outcome, nil
	case RequestedExecuted:
	}
	if !newChoices {
		// The recovery entry found no continuation: the outstanding or
		// new-choice outcome belongs to Execute, which applies the
		// permission gates.
		return RequestedHeld, nil
	}
	if e.ResetDisabled {
		// A reset-disabled deployment never retains a new requested
		// choice: retaining one would stop feeding an armed watchdog and
		// let the hardware timeout perform the very reset the operator
		// disabled. Proven same-boot continuations returned above.
		return RequestedHeld, nil
	}
	if !facts.Permitted {
		return RequestedHeld, nil
	}
	if recordResult == nil {
		// No bounded writer runs on this pass, so nothing has re-read the
		// live gates since LiveChecks - and the journal history read
		// between them takes up to two seconds. A request can become
		// deleting, unaccepted, or unbound inside that wait; the decision
		// to reboot must not rest on the earlier permission result
		// (design 5.7 step 6). Re-run the live checks: fresh permission
		// and an unchanged original record proceed, anything else holds
		// for the next reconciliation.
		fresh, err := cb.LiveChecks(ctx)
		if err != nil {
			return RequestedHeld, err
		}
		if !fresh.Permitted {
			return RequestedHeld, nil
		}
		if fresh.BeforeBootID != facts.BeforeBootID ||
			fresh.NodeUID != facts.NodeUID || fresh.ConfigUID != facts.ConfigUID {
			// The request's recorded evidence or identity changed during
			// the reads: re-decide against the fresh record on the next
			// pass instead of acting on stale evidence.
			return RequestedHeld, nil
		}
	}

	// Record the original boot ID when the comparison asked for it and no
	// record the writer must not touch is in the way. The writer enforces
	// the process-scoped limits; its failures never grant or deny the
	// choice by themselves (spec RR-05: after three failed or unconfirmed
	// updates the previously verified request continues).
	if recordResult != nil {
		result := recordResult()
		if result == BootIDWriteGateFailed {
			return RequestedHeld, nil
		}
		if result == BootIDWriteForeignValue {
			// Another writer set a different value. Repairs are
			// impossible and overwrites forbidden: requeue through
			// fresh checks.
			return RequestedHeld, nil
		}
		if result == BootIDWriteRetry {
			// The recording sent no update and spent no budget: the read
			// preparation failed transiently. Zero recorded writes is not
			// the three-write exception, so the choice holds and the next
			// reconciliation retries the recording.
			return RequestedHeld, nil
		}
		e.reportRecording(cb, facts, result)
	}

	if e.OtherChosen != nil && e.OtherChosen() {
		e.reportEvent(cb, "Normal", "RequestedRebootConcurrent", fmt.Sprintf(
			"An autonomous reboot decision already exists for this boot while request %s was chosen",
			facts.CRUID))
	}

	chosen := bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed,
		IncidentID: facts.CRUID, NodeUID: facts.NodeUID, ConfigUID: facts.ConfigUID,
		BeforeBootID: current, Source: bootunit.SourceRequested,
	}
	switch refusedBy := e.claimChoice(&chosen, true); refusedBy {
	case refusalSameAttempt:
		// An established repeat of a real retained choice.
		e.reportRepeat(cb, facts)
		return RequestedAlreadyChosen, nil
	case refusalAutonomous:
		// The autonomous path retains this boot's decision. This request
		// has no retained choice, so no repeat fact exists (F20): the
		// concurrent report above is the report, and the held outcome
		// grants no new choice.
		return RequestedHeld, nil
	case refusalSealed:
		// The owner's shutdown sealed invocation registration (F31): no
		// choice was retained, no feed stopped, and nothing invokes.
		return RequestedHeld, nil
	}

	// The claim above retained the choice AND registered its pending
	// invocation atomically (F31), so the save-and-invoke tail below is
	// covered by the owner's exit from the moment the choice exists. The
	// choice and the shutdown-preserving flag are retained before any
	// requested-related journal admission (spec RR-06): the save is best
	// effort and its failure never reverses them. The charge follows the
	// flag; its accounting change is marked for the combined save, which
	// persists the requested attempt's accounting in the same transaction.
	e.stopFeeding()
	e.commit()
	e.charge(facts, current)

	// Recheck the retained choice after the external operations of the
	// recording and the charge: nothing between retains a different
	// decision, but the recheck is the shared-state rule.
	if !e.ownsChoice(current, facts.CRUID) {
		return RequestedAlreadyChosen, nil
	}

	saveCtx, cancel := context.WithTimeout(context.Background(), requestedWaitLimit)
	defer cancel()
	if err := e.save(saveCtx, chosen); err != nil {
		e.reportSaveOutcome(cb, facts, err)
	}

	e.invokeReboot(facts)
	return RequestedExecuted, nil
}

// invokeReboot runs the software reboot command sequence. A nil Reboot
// callback leaves the choice and the stopped feeds in place: an armed
// watchdog alone completes the reset, and a chosen decision must never strand
// on a missing callback. The invocation mark releases in that case - the
// owner's exit must not wait for an invocation that will never run (F22).
func (e *RequestedExecutor) invokeReboot(facts RequestedLiveFacts) {
	if e.Reboot == nil {
		e.Log.Error(nil, "No software reboot callback is wired; the armed watchdog alone completes the chosen requested reboot",
			"request", facts.CRUID)
		if e.Invocation != nil {
			e.Invocation.Abandoned()
		}
		return
	}
	e.Reboot(fmt.Sprintf("requested reboot for remediation %s", facts.CRUID))
}

// ResumeJournalChoice recovers a requested choice recorded in the boot that is
// still running, proven through the strict retained record — the exact
// identity in the marker's incident ID, the live Node and configuration
// identities, the chosen phase, and the same current boot ID. It stops feeds
// and invokes zero software callbacks, mirroring the autonomous resume. A
// loose marker alone never establishes the continuation.
func (e *RequestedExecutor) ResumeJournalChoice(ctx context.Context, nodeUID, configUID string) bool {
	if e.History == nil || e.ReadMarker == nil || e.BootID == nil {
		return false
	}
	// The startup recovery is a bounded caller too (F42, review round
	// 7): registration precedes its marker and strict-history reads,
	// and refused admission (F44) stops it before any read.
	if e.Invocation != nil {
		if !e.Invocation.MarkRecoveryCaller() {
			return false
		}
		defer e.Invocation.ClearRecoveryCaller()
	}
	arming, err := e.ReadMarker(ctx)
	if err != nil || arming == nil || arming.Phase != bootunit.PhaseArmed {
		if err != nil {
			e.Log.Error(err, "Cannot read the recorded reboot decision for requested recovery")
		}
		return false
	}
	if arming.Source != bootunit.SourceRequested || arming.IncidentID == "" {
		return false
	}
	if nodeUID == "" || configUID == "" {
		// The strict identity cannot be established: no continuation.
		e.Log.Info("Cannot establish the Node or configuration identity for requested recovery",
			"incidentID", arming.IncidentID)
		return false
	}
	current := e.BootID()
	if current == "" {
		// The choice stays retained in the journal; without the current
		// boot ID it cannot be resumed here, and no new decision may be
		// inferred.
		return false
	}
	record, err := e.readHistory(RequestedLiveFacts{
		CRUID: arming.IncidentID, NodeUID: nodeUID, ConfigUID: configUID,
	})
	if err != nil || record == nil {
		// A failed strict read after a proven marker is still an
		// unavailable-history fact (F32): report it through the same
		// mechanism the reconciliation report uses, because a later
		// successful reconciliation need not reproduce the error. The
		// unknown result never becomes permission - no choice is
		// retained and the live gates govern every later decision.
		if err != nil {
			e.reportStartupUnknownHistory(arming.IncidentID, err)
		} else {
			e.reportStartupUnknownHistory(arming.IncidentID,
				fmt.Errorf("the strict retained record for the marker's request is absent"))
		}
		return false
	}
	e.rememberRetained(record)
	if record.BeforeBootID != current {
		// An earlier boot's stop-feeding instruction does not apply to
		// the current boot.
		return false
	}
	// The strict record proves a chosen same-boot continuation (F41,
	// round 6): the pin precedes the claim, so a shutdown that decides
	// while this startup recovery is between proof and retention reads
	// the pin and keeps the watchdog armed.
	if e.Invocation != nil {
		e.Invocation.MarkRecoveryInFlight()
	}
	switch e.claimChoice(record, false) {
	case refusalNone:
	case refusalSameAttempt:
		// Already retained in this process: the recovery succeeded on an
		// earlier pass. Nothing new stops feeds, and the retained
		// choice's latch governs.
		if e.Invocation != nil {
			e.Invocation.ClearRecoveryInFlight()
		}
		return true
	case refusalAutonomous:
		// The autonomous decision holds this boot's shutdown action (F43,
		// review round 7): the ownership bit alone is not protection, so
		// the pin comes down only when the governing committed flag is
		// visible to the shutdown reader, and converts to an autonomous
		// standby until then.
		if e.Invocation != nil {
			if e.autonomousProtectionVisible() {
				e.Invocation.ClearRecoveryInFlight()
			} else {
				e.Invocation.ConvertPinToStandby()
			}
		}
		return false
	case refusalSealed:
		// The owner's shutdown sealed recovery admission before this
		// resume was retained (F40, review round 5). The pin stays
		// deliberately (F41, round 6): the proof preceded the shutdown
		// decision, so the decision read it and kept the device armed -
		// the watchdog completes the chosen reboot after process death.
		return false
	}
	// Retention completed: the claim's latch governs.
	if e.Invocation != nil {
		e.Invocation.ClearRecoveryInFlight()
	}
	e.stopFeeding()
	e.commit()
	if e.OnResumed != nil {
		e.OnResumed(record)
	}
	return true
}

// trustedRetainedRecord returns the record this process read earlier from
// trusted history for the exact identity, or nil. The strict reader
// validated the identity fields when it stored the record, and a record is
// immutable evidence about which boot a request chose, so the entry stays
// usable within this process whenever a later read returns unknown (F34).
func (e *RequestedExecutor) trustedRetainedRecord(facts RequestedLiveFacts) *bootunit.ArmingState {
	if facts.CRUID == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	record, ok := e.knownRetained[facts.CRUID]
	if !ok || record.NodeUID != facts.NodeUID || record.ConfigUID != facts.ConfigUID {
		return nil
	}
	stored := record
	return &stored
}

// readHistory reads the strict retained record for one request within the
// requested wait limit. Any error is unknown history.
func (e *RequestedExecutor) readHistory(facts RequestedLiveFacts) (*bootunit.ArmingState, error) {
	if e.History == nil {
		return nil, fmt.Errorf("no journal is available; the requested history is unknown")
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestedWaitLimit)
	defer cancel()
	return e.History.ReadRequestedHistory(ctx, facts.CRUID, facts.NodeUID, facts.ConfigUID)
}

// compareOriginals applies the RR-04 comparison table. It returns the outcome
// for the request and, when the original boot ID must be recorded, the
// deferred recording closure. The closure runs outside the comparison so the
// bounded writer's faults stay observable on their own.
func (e *RequestedExecutor) compareOriginals(
	current string,
	facts RequestedLiveFacts,
	record *bootunit.ArmingState,
	readErr error,
	cb RequestedCallbacks,
) (RequestedOutcome, func() BootIDWriteResult) {
	cr := facts.BeforeBootID
	crValid := cr != "" && bootunit.ValidBootID(cr)
	crMalformed := cr != "" && !crValid
	jEarlier := record != nil && record.BeforeBootID != current
	jSameBoot := record != nil && record.BeforeBootID == current

	switch {
	case crMalformed:
		// Preserve and report the value; never repair or treat it as
		// empty. A valid earlier-boot journal record still prevents
		// repetition. A same-boot record names no earlier boot, so the
		// deferral stands with the report either way (F26).
		e.reportEvent(cb, "Warning", "RequestedBootIDMalformed", fmt.Sprintf(
			"The original boot record of remediation %s is malformed (%q) and is preserved; a new requested choice is deferred",
			facts.CRUID, cr))
		if jEarlier {
			return RequestedSkipped, nil
		}
		return RequestedDeferred, nil

	case cr == current:
		if jSameBoot {
			// Both records name the current boot and the retained record
			// proves a chosen attempt: continue it as a resumed choice,
			// with zero software callbacks.
			return e.resumeChoice(facts, record, current, cb), nil
		}
		if readErr != nil || record == nil {
			// The CR identifies the current boot; journal history is
			// absent or unknown. Continue the same attempt toward a new
			// choice (the permission gates apply).
			return RequestedExecuted, nil
		}
		// The CR says the current boot; the journal says an earlier
		// one. The records disagree.
		e.reportConflict(cb, facts, cr, record.BeforeBootID)
		return RequestedSkipped, nil

	case cr != "" && crValid:
		if readErr != nil || record == nil {
			// The CR alone identifies an ended boot.
			return RequestedSkipped, nil
		}
		if jSameBoot {
			// The CR records an earlier boot while the journal records
			// the current one: a disagreement between two valid
			// originals. The conflict row comes before any continuation
			// (F26) - the same-boot record never turns an earlier CR
			// original into a resume.
			e.reportConflict(cb, facts, cr, record.BeforeBootID)
			return RequestedSkipped, nil
		}
		if record.BeforeBootID == cr {
			// Both records name the same earlier boot.
			return RequestedSkipped, nil
		}
		e.reportConflict(cb, facts, cr, record.BeforeBootID)
		return RequestedSkipped, nil

	default: // cr == ""
		if jSameBoot {
			// The empty CR record receives the current boot ID inside
			// the resume, and the proven choice continues with zero
			// software callbacks.
			return e.resumeChoice(facts, record, current, cb), nil
		}
		if readErr != nil {
			// Unknown journal history: use the live CR, which is
			// empty and Outstanding.
			return RequestedExecuted, func() BootIDWriteResult {
				return e.writeBeforeBootID(cb, current, current)
			}
		}
		if record == nil {
			// No surviving record: treat as Outstanding, subject to the
			// live gates that still apply to the new choice.
			return RequestedExecuted, func() BootIDWriteResult {
				return e.writeBeforeBootID(cb, current, current)
			}
		}
		// Journal-only earlier history: restore that original, never
		// the current boot, and skip the new reboot even when the
		// restoration fails.
		result := e.writeBeforeBootID(cb, current, record.BeforeBootID)
		e.reportRecording(cb, facts, result)
		return RequestedSkipped, nil
	}
}

// resumeChoice continues a strict same-boot proven choice: it is a
// continuation, not a new decision, so the original-record table selected
// it before every new-choice permission gate, and it survives the gate
// failures a later reconciliation observes. The empty live CR record still
// receives the current boot ID first (spec RR-04): the bounded writer
// runs, its outcome is reported, and no recording failure reverses the
// resume. Feeds stop, the shutdown flag is set, the choice is reported,
// no software command runs, and no invocation mark exists - the resumed
// choice must never hold the owner's exit (F22).
func (e *RequestedExecutor) resumeChoice(
	facts RequestedLiveFacts, record *bootunit.ArmingState, current string, cb RequestedCallbacks,
) RequestedOutcome {
	// This recovery HOLDS strict same-boot proof (F41, review round 6):
	// the comparison row selected it from a trusted record. The pin goes
	// up BEFORE the pre-retention work below, because that bounded writer
	// can park behind a cancellation-ignoring journal operation while the
	// routine exit waits indefinitely under the retained host lock - the
	// ordinary close of a choiceless process must not fire across this
	// window and abandon the proven choice with no watchdog left.
	if e.Invocation != nil {
		e.Invocation.MarkRecoveryInFlight()
	}
	if facts.BeforeBootID == "" {
		result := e.writeBeforeBootID(cb, current, current)
		e.reportRecording(cb, facts, result)
	}
	switch refusedBy := e.claimChoice(record, false); refusedBy {
	case refusalSameAttempt:
		// An established repeat of a retained choice: report the fact,
		// do not stop feeds twice. The retained choice's own latch
		// governs, so the recovery pin comes down.
		e.reportRepeat(cb, facts)
		if e.Invocation != nil {
			e.Invocation.ClearRecoveryInFlight()
		}
		return RequestedAlreadyChosen
	case refusalAutonomous:
		// The autonomous decision holds this boot's shutdown action;
		// no requested repeat fact exists (F20), and the resume
		// grants no software work in addition to it (F43, review
		// round 7): the ownership bit alone is not shutdown
		// protection. The pin comes down only when the governing
		// decision's committed flag is visible to the shutdown reader
		// - the same flag that reader consults. Until then the pin
		// converts to an autonomous standby that the autonomous path
		// settles the moment its committed flag publishes.
		e.reportEvent(cb, "Normal", "RequestedRebootConcurrent", fmt.Sprintf(
			"An autonomous reboot decision retains this boot while request %s holds a proven same-boot record",
			facts.CRUID))
		if e.Invocation != nil {
			if e.autonomousProtectionVisible() {
				e.Invocation.ClearRecoveryInFlight()
			} else {
				// The transfer is one coordinator critical section
				// (F45): no intermediate instant reads both the pin
				// and the standby as absent.
				e.Invocation.ConvertPinToStandby()
			}
		}
		return RequestedHeld
	case refusalSealed:
		// The owner's shutdown sealed recovery admission before this
		// resume was retained (F40, review round 5). The claim retains
		// nothing and stops no feeds. The pin STAYS deliberately
		// (F41, round 6): the proof already existed when the shutdown
		// decided, so the decision read the registered caller or the
		// pin and kept the watchdog armed - the device completes the
		// chosen reboot after process death, which is watchdog
		// protection, not a new retry.
		return RequestedHeld
	}
	// Retention completed: the claim retained the latch inside its
	// transaction, so the monotonic indication governs and the recovery
	// pin comes down.
	if e.Invocation != nil {
		e.Invocation.ClearRecoveryInFlight()
	}
	e.stopFeeding()
	e.commit()
	if e.OnResumed != nil {
		e.OnResumed(record)
	}
	e.reportEvent(cb, "Normal", "RequestedRebootDecisionResumed", fmt.Sprintf(
		"Recovered a requested reboot decision recorded in this boot (request %s); watchdog feeding is withheld and no software command is repeated",
		facts.CRUID))
	return RequestedResumed
}

// writeBeforeBootID invokes the coordinator's bounded writer.
func (e *RequestedExecutor) writeBeforeBootID(cb RequestedCallbacks, bootID, value string) BootIDWriteResult {
	if cb.WriteBeforeBootID == nil {
		return BootIDWriteUnconfirmed
	}
	return cb.WriteBeforeBootID(context.Background(), bootID, value)
}

// reportRecording exposes a recording outcome through the CR Event transport.
func (e *RequestedExecutor) reportRecording(cb RequestedCallbacks, facts RequestedLiveFacts, result BootIDWriteResult) {
	switch result {
	case BootIDWriteFailed:
		e.reportEvent(cb, "Warning", "RequestedBootIDRecordingFailed", fmt.Sprintf(
			"Recording the original boot ID for remediation %s failed; the chosen request continues",
			facts.CRUID))
	case BootIDWriteUnconfirmed:
		e.reportEvent(cb, "Warning", "RequestedBootIDRecordingUnconfirmed", fmt.Sprintf(
			"Recording the original boot ID for remediation %s is unconfirmed; the chosen request continues",
			facts.CRUID))
	}
}

// reportConflict reports both conflicting original records with the request
// identity (spec RR-11).
func (e *RequestedExecutor) reportConflict(cb RequestedCallbacks, facts RequestedLiveFacts, crValue, journalValue string) {
	e.reportEvent(cb, "Warning", "RequestedBootRecordsConflict", fmt.Sprintf(
		"Remediation %s holds conflicting original boot records: the CR records %q and the journal records %q; both are preserved and no new requested reboot was chosen",
		facts.CRUID, crValue, journalValue))
}

// reportSaveOutcome classifies the requested save result (spec RR-11): an
// identical completed transaction is a completed save, not a failure, and a
// durable save whose enabled flag restoration failed is reported as exactly
// that. Only a failed, refused, or expired save reports missing durability.
func (e *RequestedExecutor) reportSaveOutcome(cb RequestedCallbacks, facts RequestedLiveFacts, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, nodestate.ErrNoChange):
		// The identical transaction is already durable: the save
		// completed and no durability fact is missing.
		return
	case errors.Is(err, bootunit.ErrArmingFlagRestoreFailed):
		e.reportEvent(cb, "Warning", "RequestedBootUnitFlagRestoreFailed", fmt.Sprintf(
			"The requested reboot decision for remediation %s was saved, but the enabled boot unit's gate flag could not be restored: %v; the chosen reboot proceeds",
			facts.CRUID, err))
	default:
		e.reportSaveFailure(cb, facts, err)
	}
}

// reportRepeat reports an established repeated choice once per request and
// process. It reports the fact itself, never a second choice or a second
// software invocation.
func (e *RequestedExecutor) reportRepeat(cb RequestedCallbacks, facts RequestedLiveFacts) {
	e.mu.Lock()
	if e.reportedRepeat == nil {
		e.reportedRepeat = make(map[string]bool)
	}
	if e.reportedRepeat[facts.CRUID] {
		e.mu.Unlock()
		return
	}
	e.reportedRepeat[facts.CRUID] = true
	e.mu.Unlock()
	e.reportEvent(cb, "Normal", "RequestedRebootDecisionRepeated", fmt.Sprintf(
		"An established requested reboot decision for remediation %s repeats without a new choice or a new software invocation",
		facts.CRUID))
}

// reportUnknownHistory reports unknown requested history once per request
// and process: unavailable history stays distinguishable from trusted
// absence without ever claiming the read confirmed emptiness (spec RR-11).
// reportStartupUnknownHistory emits the startup read failure through the
// wired reporting mechanism, or the log when none is wired. A marker's
// request whose strict record could not be read counts as unknown history
// exactly as a failed reconciliation read does (F32).
func (e *RequestedExecutor) reportStartupUnknownHistory(incidentID string, err error) {
	if e.OnUnknownHistory != nil {
		e.OnUnknownHistory(incidentID, err.Error())
		return
	}
	e.Log.Error(err, "The requested history for the marker's request counts as unknown",
		"incidentID", incidentID)
}

func (e *RequestedExecutor) reportUnknownHistory(cb RequestedCallbacks, facts RequestedLiveFacts, err error) {
	if err == nil {
		return
	}
	if cb.SuppressUnknownHistory {
		// The fact is real but the request is not actionable yet. Hold the
		// report WITHOUT touching the dedup map: the map records
		// DELIVERED reports, and this one never reached anyone - a later
		// accepted pass must still deliver it once.
		return
	}
	e.mu.Lock()
	if e.reportedUnknown == nil {
		e.reportedUnknown = make(map[string]bool)
	}
	if e.reportedUnknown[facts.CRUID] {
		e.mu.Unlock()
		return
	}
	e.reportedUnknown[facts.CRUID] = true
	e.mu.Unlock()
	e.reportEvent(cb, "Warning", "RequestedJournalHistoryUnknown", fmt.Sprintf(
		"The requested journal history for remediation %s could not be read and counts as unknown: %v; the live CR record governs the comparison",
		facts.CRUID, err))
}

// reportEvent delivers one requested-path Event. A nil reporter is a no-op:
// delivery failure never gates or reverses execution.
func (e *RequestedExecutor) reportEvent(cb RequestedCallbacks, eventType, reason, message string) {
	if cb.Report != nil {
		cb.Report(eventType, reason, message)
	}
}

// reportSaveFailure reports a failed, timed-out, or refused save without ever
// claiming confirmed durability (spec RR-11).
func (e *RequestedExecutor) reportSaveFailure(cb RequestedCallbacks, facts RequestedLiveFacts, err error) {
	e.reportEvent(cb, "Warning", "RequestedJournalSaveFailed", fmt.Sprintf(
		"The requested reboot decision for remediation %s could not be saved durably: %v; the chosen reboot proceeds",
		facts.CRUID, err))
}

// charge records the requested attempt in the shared memory ledger. Requested
// attempts are uncounted: they neither consume nor restore the autonomous
// allowance. The charge transition is marked for the host's accounting
// generation; the combined save persists it, and no synchronous ledger or
// journal I/O runs inside the charging path.
func (e *RequestedExecutor) charge(facts RequestedLiveFacts, bootID string) {
	if e.Ledger == nil {
		return
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	epoch := ""
	if e.NewEpoch != nil {
		if id, err := e.NewEpoch(); err == nil {
			epoch = id
		} else {
			e.Log.Error(err, "Cannot generate a requested outage epoch ID; falling back to a local ID")
		}
	}
	if epoch == "" {
		epoch = "local-" + facts.CRUID
	}
	attempt := budget.Attempt{
		ID: facts.CRUID, EpochID: epoch, Kind: budget.KindRequested,
		NodeUID: facts.NodeUID, ConfigUID: facts.ConfigUID, BootID: bootID,
		TS: e.Now(),
	}
	before, beforeErr := budget.Encode(e.Ledger.State())
	if err := e.Ledger.Charge(attempt, e.Now()); err != nil {
		e.Log.Error(err, "Cannot charge the requested attempt to the shared ledger",
			"request", facts.CRUID)
	}
	// Idempotent charges are not transitions: mark the accounting
	// generation only when the ledger state actually changed.
	after, afterErr := budget.Encode(e.Ledger.State())
	if beforeErr == nil && afterErr == nil && before != after && e.OnAccountingChange != nil {
		e.OnAccountingChange()
	}
}

// save persists the chosen decision best effort within the requested wait
// limit. A conflict report here keeps the retained record intact.
func (e *RequestedExecutor) save(ctx context.Context, chosen bootunit.ArmingState) error {
	if e.History == nil {
		return fmt.Errorf("no journal is available; the requested decision cannot be saved")
	}
	return e.History.SaveRequestedDecision(ctx, chosen)
}

// Refusal reasons from claimChoice. They name WHY a claim refused, so the
// callers can report the true fact instead of inventing an established
// repeat that does not exist (F20).
const (
	// refusalNone means the claim succeeded.
	refusalNone = ""
	// refusalSameAttempt means this process already retains a choice for
	// the exact attempt identity: a real established repeat.
	refusalSameAttempt = "same-attempt"
	// refusalAutonomous means the autonomous path retains this boot's
	// decision. The request holds no retained choice of its own.
	refusalAutonomous = "autonomous"
	// refusalSealed means the owner's shutdown sealed invocation
	// registration before this claim registered its mark. No choice is
	// retained and nothing invokes (F31).
	refusalSealed = "sealed"
)

// autonomousProtectionVisible reports whether the governing autonomous
// decision's committed flag is observable to the shutdown reader (F43,
// review round 7). The host owner wires OtherChosen to the SAME atomic
// flag the shutdown decision reads, so this test and that reader observe
// one fact. A nil hook reads as invisible: the pin conservatively
// converts to a standby rather than clearing early.
func (e *RequestedExecutor) autonomousProtectionVisible() bool {
	return e.OtherChosen != nil && e.OtherChosen()
}

// claimChoice retains a choice for the exact attempt identity under the
// executor's map and the shared transition state. ONE short critical
// section covers the lookup, the shared claim, the invocation registration
// when the choice starts software, and the insertion (F29/F31): the losing
// concurrent caller of the same attempt receives refusalSameAttempt, no
// live map read stays outside the mutex, and a software-invoking choice is
// never visible without its pending registration mark. Suppression is
// keyed by the identity (F20): a distinct request never inherits a limit,
// and only a retained autonomous decision or a sealed shutdown refuses.
//
// startsSoftware selects whether the claim registers a pending invocation
// mark. A new choice that will invoke the reboot adapter passes true; a
// resumed choice passes false - same-boot recovery invokes zero software
// callbacks and never holds the owner's exit (F22).
func (e *RequestedExecutor) claimChoice(arming *bootunit.ArmingState, startsSoftware bool) string {
	if arming == nil || arming.IncidentID == "" {
		return refusalSameAttempt
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.chosen != nil {
		if _, ok := e.chosen[arming.IncidentID]; ok {
			// The same attempt is already retained; a later record never
			// replaces the retained choice.
			return refusalSameAttempt
		}
	}
	// The failure-atomic claim transaction (F36, review round 4): every
	// refusal - the local attempt, the shared attempt, the autonomous
	// decision, the sealed registration - is checked BEFORE any ownership
	// is published, and registration admission is secured inside the
	// shared critical section in the declared lock order. A refused claim
	// leaves neither map and no coordinator mark behind.
	//
	// refusalSameAttempt here names a retained attempt in the shared state
	// (for example a startup-recovered claim); refusalAutonomous names the
	// autonomous decision of this boot; refusalSealed names a shutdown
	// that sealed registration before this claim registered its mark.
	if refusedBy := e.transitions.claimRequestedTx(
		arming.IncidentID, arming.BeforeBootID, startsSoftware, e.Invocation,
	); refusedBy != refusalNone {
		return refusedBy
	}
	if e.chosen == nil {
		e.chosen = make(map[string]bootunit.ArmingState)
	}
	e.chosen[arming.IncidentID] = *arming
	e.rememberRetainedLocked(*arming)
	return refusalNone
}

// rememberRetained keeps one retained record this process read, so a later
// deliberate initialization of absent history can restore it from memory.
func (e *RequestedExecutor) rememberRetained(arming *bootunit.ArmingState) {
	if arming == nil || arming.IncidentID == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rememberRetainedLocked(*arming)
}

func (e *RequestedExecutor) rememberRetainedLocked(arming bootunit.ArmingState) {
	if e.knownRetained == nil {
		e.knownRetained = make(map[string]bootunit.ArmingState)
	}
	if _, ok := e.knownRetained[arming.IncidentID]; !ok {
		e.knownRetained[arming.IncidentID] = arming
	}
}

// ownsChoice reports whether the process retains a chosen attempt for the
// exact CR in the given boot. A retained choice survives later gate
// failures for that attempt; no other request is affected by it.
func (e *RequestedExecutor) ownsChoice(bootID, crUID string) bool {
	if crUID == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	chosen, ok := e.chosen[crUID]
	return ok && chosen.BeforeBootID == bootID
}

// OwnsChoiceOfBoot reports whether this executor retains a chosen attempt
// for the given request in the given boot. The host owner and its wiring
// tests use it to observe retained choices without private state.
func (e *RequestedExecutor) OwnsChoiceOfBoot(crUID, bootID string) bool {
	return e.ownsChoice(bootID, crUID)
}

// RetainedEntries serializes the process's retained requested records: the
// chosen attempts plus every retained record it read. The host owner
// supplies them to the combined save, so deliberate initialization of
// absent history preserves every known commitment.
func (e *RequestedExecutor) RetainedEntries() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	entries := make(map[string]string, len(e.knownRetained))
	for crUID, arming := range e.knownRetained {
		entries[bootunit.RequestedKey(crUID)] = arming.String()
	}
	// A chosen attempt is the current authority for its request: it wins
	// over any read-only copy of the same record.
	for crUID, chosen := range e.chosen {
		entries[bootunit.RequestedKey(crUID)] = chosen.String()
	}
	return entries
}

func (e *RequestedExecutor) stopFeeding() {
	if e.StopFeeding != nil {
		e.StopFeeding()
	}
}

func (e *RequestedExecutor) commit() {
	if e.OnCommitted != nil {
		e.OnCommitted()
	}
}
