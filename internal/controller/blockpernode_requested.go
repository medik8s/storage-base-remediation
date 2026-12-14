package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

// Bounds for one original-ID update and its follow-up live read, and the
// pause between unsuccessful attempts (spec RR-05).
const (
	beforeBootIDCallTimeout   = 2 * time.Second
	beforeBootIDRetryDelay    = time.Second
	beforeBootIDWriteAttempts = 3
	// beforeBootIDReadRetries bounds the transient-read retries BETWEEN
	// spent patches: a read blip must neither abandon the remaining
	// budgeted patches nor spin forever on a failing API.
	beforeBootIDReadRetries = 3
)

// reasonBootIDRecordingExhausted reports that the bounded writer spent its
// process-scoped update attempts without a confirmation.
const reasonBootIDRecordingExhausted = "RequestedBootIDRecordingExhausted"

// reasonRequestedJournalHistoryUnknown is the executor's unknown-history
// report reason. The pre-dispatch recovery entry suppresses it for requests
// that have not been accepted yet: a fresh request on a node whose journal
// is absent or busy would otherwise raise a warning before it is even
// actionable, while the accepted Execute path keeps reporting the same fact
// once.
const reasonRequestedJournalHistoryUnknown = "RequestedJournalHistoryUnknown"

// SetRequestedExecutor activates the requested connection between this
// reconciler and the host-owned requested executor. The caller must be the
// process that holds the exclusive host lock: activation is what gives
// accepted target requests access to the host's watchdog and journal.
func (r *SBRRemediationReconciler) SetRequestedExecutor(executor *blockpernode.RequestedExecutor) {
	r.requestedExecutor.Store(executor)
}

// requestedConnection returns the active requested executor, or nil while the
// connection is inactive: before the host owner wires it, in the operator's
// own reconciler, and in a process that lost the host lock.
func (r *SBRRemediationReconciler) requestedConnection() *blockpernode.RequestedExecutor {
	return r.requestedExecutor.Load()
}

// runRequestedExecution drives one accepted target request through the
// host-owned requested executor. The reconciler has just confirmed the
// cordon and the acceptance; the executor re-verifies every permission fact
// through fresh live reads before any new choice, because cached acceptance
// is never permission.
func (r *SBRRemediationReconciler) runRequestedExecution(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) (ctrl.Result, error) {
	return r.executeRequestedWith(ctx, remediation, true)
}

// recoverRequestedChoice gives a target request that the new-action gates
// would HOLD a chance to establish a strict same-boot continuation FIRST
// (F23): a proven choice is a recovery fact, not a new decision, so it
// must surface before the retiring-assignment, queued, and detect-only
// gates that stop new actions. The normal gates stay untouched for new
// choices: this entry charges nothing, saves nothing, and invokes nothing.
func (r *SBRRemediationReconciler) recoverRequestedChoice(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) {
	_, _ = r.executeRequestedWith(ctx, remediation, false)
}

func (r *SBRRemediationReconciler) executeRequestedWith(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, newChoices bool,
) (ctrl.Result, error) {
	executor := r.requestedConnection()
	if executor == nil {
		// No host owner in this process: keep the cordon loop only.
		return ctrl.Result{RequeueAfter: cordonRepairRecheck}, nil
	}
	// One writer, installed once, for the process lifetime (F38, review
	// round 4): the reconciler runs four workers, and every request shares
	// one counter owner. sync.Once serializes the installation, and the
	// later per-request wiring only fills fields that a non-test writer
	// leaves nil - a second request can never replace the writer, so no
	// reconciliation can lose another request's retained update counts.
	r.requestedWriterOnce.Do(func() {
		if r.requestedWriter == nil {
			r.requestedWriter = &beforeBootIDWriter{}
		}
		if r.requestedWriter.apiReader == nil {
			r.requestedWriter.apiReader = r.apiReader
		}
		if r.requestedWriter.wait == nil {
			r.requestedWriter.wait = time.Sleep
		}
		if r.requestedWriter.status == nil {
			r.requestedWriter.status = r.Status()
		}
	})
	writer := r.requestedWriter
	// The reporting callback is REQUEST-LOCAL execution state (F38): it
	// lives on this call's callback value, never on the shared writer, so
	// one request's exhausted-recording report can never fire on another
	// request's Event object.
	report := r.requestedStatusReporter(remediation)

	facts := blockpernode.RequestedLiveFacts{
		CRUID:        string(remediation.UID),
		NodeUID:      string(remediation.Status.NodeUID),
		ConfigUID:    string(remediation.Status.ConfigUID),
		BeforeBootID: remediation.Status.BeforeBootID,
	}
	cb := blockpernode.RequestedCallbacks{
		LiveChecks: func(checkCtx context.Context) (blockpernode.RequestedLiveFacts, error) {
			return verifyRequestedGates(checkCtx, r, client.ObjectKeyFromObject(remediation), remediation.UID)
		},
		WriteBeforeBootID: func(_ context.Context, bootID, value string) blockpernode.BootIDWriteResult {
			return writer.write(ctx, remediation, report, bootID, value, func(revalCtx context.Context) (blockpernode.RequestedLiveFacts, error) {
				return verifyRequestedGates(revalCtx, r, client.ObjectKeyFromObject(remediation), remediation.UID)
			})
		},
		Report: report,
	}
	var (
		outcome blockpernode.RequestedOutcome
		err     error
	)
	if newChoices {
		outcome, err = executor.Execute(ctx, cb)
	} else {
		if facts.NodeUID == "" || facts.ConfigUID == "" {
			// Unbound identities match nothing: no continuation.
			return ctrl.Result{}, nil
		}
		// The recovery-only entry applies the original-record comparison
		// without the new-choice gates. It holds the unknown-history
		// REPORT for requests that are not actionable yet: the warning
		// would fire through the pre-dispatch recovery read for every
		// fresh request on a node whose journal is absent or busy -
		// before the request is even accepted, and in detect-only mode.
		// The hold is expressed as the executor's SuppressUnknownHistory
		// flag, NOT a Report-callback filter: the executor's dedup map
		// records DELIVERED reports, and filtering at the callback would
		// set the once-per-request flag while swallowing the event -
		// permanently silencing the fact for a request that later becomes
		// accepted. With the flag, the unaccepted pass holds the report
		// without consuming the once-per-request slot, and the accepted
		// Execute pass still reports the unknown history exactly once.
		outcome, err = executor.RecoverExistingChoice(ctx, facts, blockpernode.RequestedCallbacks{
			WriteBeforeBootID:      cb.WriteBeforeBootID,
			Report:                 cb.Report,
			SuppressUnknownHistory: !acceptedCondition(remediation),
		})
		if err != nil {
			// Recovery is best effort: a transient read error never
			// holds the request's other work.
			return ctrl.Result{}, nil
		}
		switch outcome {
		case blockpernode.RequestedExecuted, blockpernode.RequestedHeld:
			// No continuation surfaced.
			return ctrl.Result{}, nil
		}
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	switch outcome {
	case blockpernode.RequestedExecuted,
		blockpernode.RequestedResumed,
		blockpernode.RequestedAlreadyChosen:
		// The chosen request keeps its cordon verified while the host
		// acts; nothing here needs a faster requeue.
		return ctrl.Result{RequeueAfter: cordonRepairRecheck}, nil
	default:
		// Held, skipped, and deferred states can change: recheck.
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
}

// requestedStatusReporter returns a best-effort Event reporter for the
// affected CR. A nil recorder is a no-op: a failed delivery never gates or
// reverses a permitted chosen reboot.
func (r *SBRRemediationReconciler) requestedStatusReporter(
	remediation *medik8sv1alpha1.StorageBasedRemediation,
) func(eventType, reason, message string) {
	return func(eventType, reason, message string) {
		if r.Recorder != nil {
			r.Recorder.Event(remediation, eventType, reason, message)
		}
	}
}

// verifyRequestedGates re-reads the request, its Node, and its configuration
// live, and reports whether every permission fact of spec RR-02 held. A
// failed gate is not an error: the request is held, and the state can change.
// No origin, creator, template, or owner reference is checked: a manually
// created eligible request reaches execution exactly like an NHC one.
func verifyRequestedGates(
	ctx context.Context, r *SBRRemediationReconciler,
	key client.ObjectKey, crUID types.UID,
) (blockpernode.RequestedLiveFacts, error) {
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := r.apiReader.Get(ctx, key, live); err != nil {
		if apierrors.IsNotFound(err) {
			return blockpernode.RequestedLiveFacts{}, fmt.Errorf("%w: request %s no longer exists", errCannotAct, key)
		}
		return blockpernode.RequestedLiveFacts{}, fmt.Errorf("get request %s: %w", key, err)
	}
	if live.UID != crUID {
		return blockpernode.RequestedLiveFacts{}, fmt.Errorf("%w: request %s was replaced", errCannotAct, key)
	}
	nodeName := targetNodeName(live)
	facts := blockpernode.RequestedLiveFacts{
		CRUID:        string(live.UID),
		NodeUID:      string(live.Status.NodeUID),
		ConfigUID:    string(live.Status.ConfigUID),
		BeforeBootID: live.Status.BeforeBootID,
	}
	if !live.DeletionTimestamp.IsZero() {
		return facts, nil
	}
	if !controllerutil.ContainsFinalizer(live, SBRRemediationFinalizer) {
		return facts, nil
	}
	if !acceptedCondition(live) {
		return facts, nil
	}
	if facts.NodeUID == "" || facts.ConfigUID == "" {
		// Empty identities are not wildcards; an unbound request is
		// not a verified one.
		return facts, nil
	}

	node := &corev1.Node{}
	if err := r.apiReader.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		if apierrors.IsNotFound(err) {
			return facts, fmt.Errorf("%w: Node %q does not exist", errCannotAct, nodeName)
		}
		return facts, fmt.Errorf("get Node %q: %w", nodeName, err)
	}
	if node.UID != live.Status.NodeUID {
		return facts, nil
	}
	if !node.Spec.Unschedulable {
		return facts, nil
	}

	config, err := r.assignedConfig(ctx, node)
	if err != nil {
		if isHoldError(err) {
			// A missing, conflicting, or retiring assignment holds
			// the request; the state can change back.
			return facts, nil
		}
		return facts, err
	}
	if config.UID != live.Status.ConfigUID {
		// Only the configuration the request is bound to can permit
		// the choice; a replacement cannot take over a bound request.
		return facts, nil
	}
	if !config.Spec.IsBlockPerNodeMode() {
		return facts, nil
	}
	if config.Spec.GetDetectOnlyMode() {
		// The target observed detect-only mode before the choice.
		return facts, nil
	}

	active, err := r.isActiveRequest(ctx, live)
	if err != nil {
		return facts, err
	}
	if !active {
		// A queued request acquires no original boot ID; it waits for
		// its turn under the global creation-and-UID order.
		return facts, nil
	}
	facts.Permitted = true
	return facts, nil
}

// isHoldError reports whether err leaves the request waiting on a changeable
// state instead of failing the reconciliation.
func isHoldError(err error) bool {
	return errors.Is(err, errNoActiveAssignment) ||
		errors.Is(err, errBindingMismatch) ||
		errors.Is(err, errCannotAct)
}

// beforeBootIDWriter records validated boot IDs into the live CR status under
// the process-scoped limits of spec RR-05. The update count is retained
// across reconciliations, keyed by the CR UID and the current boot, so an
// outer reconcile loop cannot grant a fresh set of attempts.
type beforeBootIDWriter struct {
	apiReader client.Reader
	status    client.StatusWriter
	// wait pauses between unsuccessful attempts. Tests inject a recorder.
	wait func(time.Duration)

	mu       sync.Mutex
	attempts map[string]int
}

// bootIDWriteKey identifies one recording budget: the request and the boot.
func bootIDWriteKey(crUID, bootID string) string {
	return crUID + "\x00" + bootID
}

// write records value into the live CR status of one remediation. The value
// write records value into the live CR status of one remediation. The value
// is validated before any update; an existing nonempty different value is
// never changed or removed; every API call - the revalidation, the update,
// and the follow-up read - carries its own two-second deadline; and at most
// three conditional status patches run for this process, request, and boot.
//
// The loop is bounded by the PATCH budget, not by loop rounds: a failed
// patch spends its budget slot and the writer keeps spending while budget
// remains (the design's exception covers three SPENT writes, never a
// partially spent one), while transient read failures carry their own
// bounded retry allowance so a read blip between two patches cannot
// silently abandon the remaining attempts. A recording that never spent a
// patch - read-only failures throughout - stays retryable: zero recorded
// writes must never reach the three-write exception.
func (w *beforeBootIDWriter) write(
	ctx context.Context,
	remediation *medik8sv1alpha1.StorageBasedRemediation,
	report func(eventType, reason, message string),
	bootID, value string,
	revalidate func(context.Context) (blockpernode.RequestedLiveFacts, error),
) blockpernode.BootIDWriteResult {
	if !bootunit.ValidBootID(value) {
		// An invalid value never reaches the CR field, and never
		// counts as an update attempt.
		return blockpernode.BootIDWriteInvalidValue
	}
	last := blockpernode.BootIDWriteFailed
	// attempted means a real PATCH was sent this recording chain:
	// updateOnce's own bounded reads can fail without spending the
	// budget, and only the budgeted patch count decides whether the
	// design's three-write exception can ever apply.
	prevAttempts := w.attemptCount(string(remediation.UID), bootID)
	attempted := prevAttempts > 0
	readRetries := 0
	// passes bounds the updateOnce route itself: its bounded reads can
	// fail without spending budget, and without a route bound a failing
	// API would spin the loop forever. The bound shares the write
	// budget's three attempts - a route that cannot even reach its own
	// patch has no better claim to retries than the patches do.
	passes := 0
	for w.attemptCount(string(remediation.UID), bootID) < beforeBootIDWriteAttempts {
		// Revalidation is one bounded call like every other: the
		// whole recording loop shares the two-second per-call limit.
		revalCtx, cancel := context.WithTimeout(ctx, beforeBootIDCallTimeout)
		facts, err := revalidate(revalCtx)
		cancel()
		if err != nil {
			if isHoldError(err) {
				// A known failed gate - absence, replacement, deletion,
				// missing Node - stops the recording and any new choice;
				// it is never a recording failure.
				return blockpernode.BootIDWriteGateFailed
			}
			if !attempted {
				// The fresh checks could not run and NO update was ever
				// sent: the whole update budget remains. Zero recorded
				// writes is not the design's three-write exception, so the
				// caller holds the request and a later reconciliation
				// retries the recording with the untouched budget.
				return blockpernode.BootIDWriteRetry
			}
			if readRetries < beforeBootIDReadRetries {
				// A transient read failure retries its preparation
				// without abandoning the remaining patches: the budget
				// is the exception's measure, and this blip did not
				// spend any of it.
				readRetries++
				w.wait(beforeBootIDRetryDelay)
				continue
			}
			// The read retries are exhausted. The exception's measure is
			// the SPENT patch count (spec RR-05): only a fully spent
			// budget lets the previously verified request proceed past a
			// failed recording; a partially spent one stays retryable
			// for a later reconciliation with its remaining budget.
			return w.exhaustionOrRetry(remediation, report, last, bootID, &attempted)
		}
		if !facts.Permitted {
			// A known failed gate stops recording and the choice.
			return blockpernode.BootIDWriteGateFailed
		}
		if facts.BeforeBootID == value {
			// A read never consumes the update count; the intended
			// value is already live and confirms everything.
			return blockpernode.BootIDWriteConfirmed
		}
		if facts.BeforeBootID != "" {
			// Another writer recorded a different original. It stays
			// untouched.
			return blockpernode.BootIDWriteForeignValue
		}
		if passes >= beforeBootIDWriteAttempts {
			// The patch route is exhausted without spending the whole
			// budget (its own reads kept failing): the same spent-count
			// rule governs - a zero or partially spent budget stays
			// retryable, only a fully spent one settles.
			break
		}
		passes++
		result := w.updateOnce(ctx, remediation, bootID, value)
		// Only a budgeted patch counts as an attempt: updateOnce reads
		// can fail without sending anything, and a read blip must never
		// open the three-write exception.
		if count := w.attemptCount(string(remediation.UID), bootID); count > prevAttempts {
			attempted = true
			prevAttempts = count
		}
		switch result {
		case blockpernode.BootIDWriteConfirmed,
			blockpernode.BootIDWriteGateFailed,
			blockpernode.BootIDWriteForeignValue:
			return result
		}
		last = result
		// The pause runs only when another attempt remains: the budget
		// never adds a trailing sleep.
		if w.attemptCount(string(remediation.UID), bootID) < beforeBootIDWriteAttempts {
			w.wait(beforeBootIDRetryDelay)
		}
	}
	// The loop left without a confirming write: the SPENT patch count
	// decides (spec RR-05). A fully spent budget settles on its last
	// result with the exhaustion report; any smaller spend - including
	// zero - stays retryable for a later reconciliation.
	return w.exhaustionOrRetry(remediation, report, last, bootID, &attempted)
}

// exhaustionOrRetry classifies a non-confirming recording exit by the spent
// patch budget: exactly three spent patches open the design's three-write
// exception (the earlier verified request proceeds, reported as exhausted),
// while any smaller spend returns BootIDWriteRetry so a later reconciliation
// retries the recording with the budget that remains. The attempted flag
// updates to the writer's own budget count, so an updateOnce whose bounded
// reads failed without spending anything can never open the exception.
func (w *beforeBootIDWriter) exhaustionOrRetry(
	remediation *medik8sv1alpha1.StorageBasedRemediation,
	report func(eventType, reason, message string),
	last blockpernode.BootIDWriteResult,
	bootID string,
	attempted *bool,
) blockpernode.BootIDWriteResult {
	spent := w.attemptCount(string(remediation.UID), bootID)
	if spent > 0 {
		*attempted = true
	}
	if spent < beforeBootIDWriteAttempts {
		return blockpernode.BootIDWriteRetry
	}
	w.reportExhausted(remediation, report, last)
	return last
}

// reportExhausted reports that the bounded update budget is spent through
// the REQUEST-LOCAL reporter it receives (F38): the shared writer holds no
// reporting state, so concurrent requests can never report on each other.
func (w *beforeBootIDWriter) reportExhausted(
	remediation *medik8sv1alpha1.StorageBasedRemediation,
	report func(eventType, reason, message string), last blockpernode.BootIDWriteResult,
) {
	if report == nil {
		return
	}
	report("Warning", reasonBootIDRecordingExhausted, fmt.Sprintf(
		"Recording the original boot ID for remediation %s spent its update attempts (%s); the request is not blocked by this",
		remediation.UID, last))
}

// updateOnce performs one conditional status patch and classifies its
// result. An uncertain response is checked through a live read before it
// becomes unconfirmed. Only the actual conditional status patch consumes the
// update budget; every read - including the read that prepares the patch -
// leaves the budget unchanged. The patch carries an explicit UID
// precondition next to the object version, and it changes only
// status.beforeBootID.
func (w *beforeBootIDWriter) updateOnce(
	ctx context.Context,
	remediation *medik8sv1alpha1.StorageBasedRemediation,
	bootID, value string,
) blockpernode.BootIDWriteResult {
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	readCtx, cancel := context.WithTimeout(ctx, beforeBootIDCallTimeout)
	defer cancel()
	if err := w.apiReader.Get(readCtx, client.ObjectKeyFromObject(remediation), live); err != nil {
		if apierrors.IsNotFound(err) {
			// A known absent request is a failed gate, not a
			// transient recording failure (F09, review round 1).
			return blockpernode.BootIDWriteGateFailed
		}
		return blockpernode.BootIDWriteFailed
	}
	if gate := gateFromLivePrerequisites(live, remediation.UID, targetNodeName(remediation)); gate != blockpernode.BootIDWriteConfirmed {
		return gate
	}
	if live.Status.BeforeBootID != "" && live.Status.BeforeBootID != value {
		return blockpernode.BootIDWriteForeignValue
	}
	// The raw merge patch states both preconditions explicitly - the
	// expected UID, which the API server enforces as immutable metadata,
	// and the object version - and changes only status.beforeBootID.
	patchData := []byte(fmt.Sprintf(
		`{"metadata":{"uid":%q,"resourceVersion":%q},"status":{"beforeBootID":%q}}`,
		string(live.UID), live.ResourceVersion, value))
	// The budget is consumed immediately before the actual patch.
	w.countAttempt(string(remediation.UID), bootID)
	writeCtx, writeCancel := context.WithTimeout(context.Background(), beforeBootIDCallTimeout)
	defer writeCancel()
	if w.status == nil {
		return blockpernode.BootIDWriteFailed
	}
	err := w.status.Patch(writeCtx, live, client.RawPatch(types.MergePatchType, patchData))
	switch {
	case err == nil:
		return blockpernode.BootIDWriteConfirmed
	case apierrors.IsNotFound(err):
		// The patch already proved the request is absent: a known failed
		// gate, never an uncertain outcome (F12/F09). Without this case a
		// NotFound fell through to the confirmation read, whose own
		// transient failure would leave the executor free to retain a
		// choice for a request whose absence was proven.
		return blockpernode.BootIDWriteGateFailed
	case apierrors.IsConflict(err):
		// A version conflict requires fresh identities, eligibility,
		// and saved-value checks before another update; the outer loop
		// revalidates.
		return blockpernode.BootIDWriteFailed
	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err):
		// The UID precondition failed, or the API rejected the write:
		// a known failed gate, not a recording failure (F12/F09).
		return blockpernode.BootIDWriteGateFailed
	default:
		// An uncertain response: a live read decides whether the
		// intended value landed.
		return w.confirmAfterUncertain(ctx, remediation, value)
	}
}

// gateFromLivePrerequisites checks the request's live state in the writer's
// own reads: the incarnation, the deletion timestamp, the finalizer, the
// acceptance, and the target the eligibility checks approved. Known
// absence, replacement, deletion, a removed finalizer, a removed
// acceptance, or a changed target is a gate failure that stops the
// recording and any new choice - never a mere recording failure. The
// acceptance check closes the write-time gap: a status writer can remove
// Acceptance between the revalidation and the writer's own read, and a
// patch built on that newer object must not record the original boot ID
// for an unaccepted request (the resourceVersion precondition alone would
// not conflict in that window). The expected-target check closes the same
// gap for the node-name annotation: a CR retargeted between the
// revalidation and the writer's read must re-run the full eligibility
// checks before its original ID can be recorded, and the requeue that the
// failed gate produces does exactly that. BootIDWriteConfirmed doubles as
// the zero "no gate failed" value here.
func gateFromLivePrerequisites(
	live *medik8sv1alpha1.StorageBasedRemediation, expectedUID types.UID, expectedTarget string,
) blockpernode.BootIDWriteResult {
	if live.UID != expectedUID {
		return blockpernode.BootIDWriteGateFailed
	}
	if !live.DeletionTimestamp.IsZero() {
		return blockpernode.BootIDWriteGateFailed
	}
	if !controllerutil.ContainsFinalizer(live, SBRRemediationFinalizer) {
		return blockpernode.BootIDWriteGateFailed
	}
	if !acceptedCondition(live) {
		return blockpernode.BootIDWriteGateFailed
	}
	if current := targetNodeName(live); current != expectedTarget {
		// The retargeted request carries eligibility this writer never
		// verified: stop and let the next reconciliation judge the new
		// target with the full live gates.
		return blockpernode.BootIDWriteGateFailed
	}
	return blockpernode.BootIDWriteConfirmed
}

// confirmAfterUncertain reads the live CR once more. Finding the intended
// value confirms the update without another write.
func (w *beforeBootIDWriter) confirmAfterUncertain(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, value string,
) blockpernode.BootIDWriteResult {
	readCtx, cancel := context.WithTimeout(ctx, beforeBootIDCallTimeout)
	defer cancel()
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := w.apiReader.Get(readCtx, client.ObjectKeyFromObject(remediation), live); err != nil {
		if apierrors.IsNotFound(err) {
			// A known absent request is a failed gate, not an
			// unconfirmed write (F09, review round 1).
			return blockpernode.BootIDWriteGateFailed
		}
		return blockpernode.BootIDWriteUnconfirmed
	}
	if gate := gateFromLivePrerequisites(live, remediation.UID, targetNodeName(remediation)); gate != blockpernode.BootIDWriteConfirmed {
		return gate
	}
	if live.Status.BeforeBootID == value {
		return blockpernode.BootIDWriteConfirmed
	}
	if live.Status.BeforeBootID != "" {
		return blockpernode.BootIDWriteForeignValue
	}
	return blockpernode.BootIDWriteUnconfirmed
}

// countAttempt reserves one update attempt for the process, request, and
// boot.
func (w *beforeBootIDWriter) countAttempt(crUID, bootID string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.attempts == nil {
		w.attempts = make(map[string]int)
	}
	w.attempts[bootIDWriteKey(crUID, bootID)]++
	return w.attempts[bootIDWriteKey(crUID, bootID)]
}

// attemptCount reports the update attempts spent for the process, request,
// and boot. The count survives across reconciliations.
func (w *beforeBootIDWriter) attemptCount(crUID, bootID string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.attempts[bootIDWriteKey(crUID, bootID)]
}
