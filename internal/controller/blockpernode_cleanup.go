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

package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// The bounded cleanup phase of a BlockPerNode remedi­ation request: after the
// configured peer OOS delay, a peer confirms the exact OutOfService taint on
// the bound Node, saves the first confirmation time, and then observes live
// Pods and VolumeAttachments for one fixed window. Success reports policy
// completion only. It never proves shutdown, workload removal, volume detach,
// or successful replacement workloads.

const (
	// cleanupObservationWindow is the one fixed observation window that the
	// first saved OOS confirmation starts. It is deliberately not
	// configurable: a peer replacement must not extend it.
	cleanupObservationWindow = 3 * time.Minute

	// cleanupFollowUpReadTimeout bounds the live request reads that run after
	// a scan or a Node write already ended its own context: without it, a
	// stalled read there would hold the reconcile worker with no deadline of
	// its own.
	cleanupFollowUpReadTimeout = 10 * time.Second

	// cleanupMaxConcurrentReconciles is the worker count of the BlockPerNode
	// remediation controller. The bounded workload observation runs inside a
	// reconcile and can hold one worker for the remaining observation window,
	// so several workers keep one request's blocked scan from delaying the
	// deletion and release of an unrelated request. The workqueue still
	// processes one request key at a time, so per-request ordering never
	// changes.
	cleanupMaxConcurrentReconciles = 4

	// ReasonWorkloadCleanupObserved completes the cleanup phase early: one
	// complete scan observed no relevant Pods or VolumeAttachments before
	// the deadline.
	ReasonWorkloadCleanupObserved = "WorkloadCleanupObserved"

	// ReasonOutOfServiceWaitCompleted completes the cleanup phase at the
	// saved deadline, including when workloads or attachments remain or
	// checks are incomplete.
	ReasonOutOfServiceWaitCompleted = "OutOfServiceWaitCompleted"

	// The terminal condition messages. They state policy completion only.
	cleanupMessageObserved = "SBR confirmed OutOfService and observed no relevant Pods or " +
		"VolumeAttachments. This result does not prove shutdown or replacement workload readiness."
	cleanupMessageWaitCompleted = "SBR completed the OutOfService observation window. Workloads or " +
		"attachments may remain. This result does not prove shutdown or replacement workload readiness."
)

// errOOSNotYetDue means the acceptance condition still has time left under
// the effective peer OOS delay. The request is scheduled until the delay
// passes, not held: the delay can only pass.
var errOOSNotYetDue = errors.New("the peer OutOfService delay has not passed")

// oosEligibilityFacts are the identities and times one cleanup attempt
// captured from its live reads. Every later write of the attempt compares
// the live objects against these facts.
type oosEligibilityFacts struct {
	key                types.NamespacedName
	crUID              types.UID
	nodeName           string
	nodeUID            types.UID
	acceptedTransition metav1.Time
	oosDelay           time.Duration
}

// shouldCleanupAsPeer reports whether this reconciler handles the request as
// an accepted, bound peer: the only state the cleanup path runs for. The
// assignment state is deliberately not consulted: the recorded decision
// removed that gate, and this route runs before it.
func shouldCleanupAsPeer(remediation *medik8sv1alpha1.StorageBasedRemediation, ownNodeName string) bool {
	return targetNodeName(remediation) != ownNodeName &&
		acceptedCondition(remediation) &&
		remediation.Status.NodeUID != "" && remediation.Status.ConfigUID != ""
}

// cleanupBlockPerNode runs the bounded cleanup phase for one accepted peer
// request. Every decision re-reads live state; the saved deadline bounds the
// observation, but never the live gates.
func (r *SBRRemediationReconciler) cleanupBlockPerNode(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) (ctrl.Result, error) {
	key := client.ObjectKeyFromObject(remediation)
	logger := logf.FromContext(ctx).WithValues("request", key, "phase", "cleanup")
	nodeName := targetNodeName(remediation)

	// Live Node identity: the cleanup acts only on the Node the request is
	// bound to, never on a replacement with the same name.
	node, err := r.liveNode(ctx, nodeName)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			logger.Info("Holding the cleanup", "reason", err.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		return ctrl.Result{}, err
	}
	if node.UID != remediation.Status.NodeUID {
		logger.Info("Holding the cleanup", "reason",
			fmt.Sprintf("request is bound to Node UID %q, live Node UID %q",
				remediation.Status.NodeUID, node.UID))
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}

	// The bound configuration, resolved through the saved UID. Name or
	// assignment state never replaces it in this path.
	config, err := r.configByUID(ctx, remediation.Status.ConfigUID)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			logger.Info("Holding the cleanup", "reason", err.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		return ctrl.Result{}, err
	}
	if !config.Spec.IsBlockPerNodeMode() || !config.DeletionTimestamp.IsZero() {
		logger.Info("Holding the cleanup", "reason", "bound configuration does not permit BlockPerNode actions")
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}

	// Detect-only mode holds every cleanup action: no new OOS, no
	// restoration, no workload check, and no result. Existing restrictions
	// stay until the release path removes them.
	if config.Spec.GetDetectOnlyMode() {
		logger.Info("Holding the cleanup", "reason", "detect-only mode is enabled")
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}

	// A recorded terminal result is preserved: later peers never rewrite it
	// and never start another observation window. Only restriction
	// maintenance remains.
	if cleanupTerminalRecorded(remediation) {
		return r.maintainCleanupResult(ctx, remediation, node)
	}

	// The one active request per target, evaluated live across namespaces.
	active, err := r.isActiveRequest(ctx, remediation)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !active {
		logger.Info("Holding the cleanup", "reason",
			"an older request for the Node is still active, including one that is deleting")
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}

	// Cordon repair keeps its existing assignment gate and stays a separate
	// action: its rejection or failure never holds the OOS policy. A repair
	// that did not run still schedules its own recheck, so a long peer OOS
	// delay never becomes the only retry for a missing cordon.
	repairPending := false
	if err := r.repairCordonForCleanup(ctx, remediation, node); err != nil {
		logger.Info("Cordon repair did not run", "reason", err.Error())
		repairPending = true
	}

	// Phase one: confirm the exact taint and save the first confirmed time.
	if remediation.Status.OOSConfirmedAt == nil {
		result, err := r.confirmOutOfService(ctx, remediation, config, nodeName)
		if err != nil || result.RequeueAfter > 0 {
			if repairPending && result.RequeueAfter > cordonRepairRecheck {
				result.RequeueAfter = cordonRepairRecheck
			}
			return result, err
		}
		// The save refreshed the in-hand copy. Read it back once more: every
		// later step must start from the live stored state.
		live, err := r.liveCleanupRequest(ctx, remediation)
		if err != nil {
			return requeueOnConflict(err)
		}
		*remediation = *live
		if live.Status.OOSConfirmedAt == nil {
			// The stored value remains absent: an uncertain write never
			// starts the window. Retry from live state.
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		if cleanupTerminalRecorded(live) {
			// Another writer completed this request while the attempt
			// confirmed its taint. The completed request goes to
			// restriction maintenance: no workload read and no new
			// observation window.
			return r.maintainAfterCompletion(ctx, remediation, nodeName)
		}
	}

	// Phase two: observe within the saved window.
	confirmedAt := remediation.Status.OOSConfirmedAt.Time
	deadline := remediation.Status.OOSConfirmedAt.Add(cleanupObservationWindow)
	if wait := time.Until(deadline); wait > 0 {
		outcome, err := r.runCleanupScan(ctx, remediation, node, deadline)
		if outcome.deleting {
			// A cancellation or a live read revealed deletion: stop new
			// cleanup actions and go straight to release.
			logger.Info("The request entered deletion during the scan; releasing")
			live, err := r.liveCleanupRequest(ctx, remediation)
			if err != nil {
				return ctrl.Result{}, err
			}
			*remediation = *live
			return r.releaseBlockPerNode(ctx, remediation)
		}
		if outcome.completed {
			// The live gate found a recorded terminal result before any
			// workload read ran: the completed request keeps restrictions
			// through the maintenance path only.
			return r.maintainAfterCompletion(ctx, remediation, nodeName)
		}
		if outcome.held != nil {
			// Live state stopped permitting this policy during the scan.
			// The state can change back, so the request requeues quietly.
			logger.Info("Holding the cleanup", "reason", outcome.held.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		if err != nil {
			return requeueOnConflict(err)
		}
		findings := outcome.findings
		facts := r.oosFacts(remediation)
		if findings.completeAndEmpty() {
			return r.publishCleanupResult(ctx, facts, true)
		}
		// Available findings are reported outside the reconcile path.
		r.submitCleanupFindings(ctx, remediation, findings)
		if wait := min(cordonRepairRecheck, time.Until(deadline)); wait > 0 {
			return ctrl.Result{RequeueAfter: wait}, nil
		}
		// The window ended while the scan ran: finish through the deadline
		// result below, after the final live checks.
	}
	logger.Info("The OutOfService observation window ended", "oosConfirmedAt", confirmedAt)
	return r.publishCleanupResult(ctx, r.oosFacts(remediation), false)
}

// oosFacts captures the identities one attempt works with.
func (r *SBRRemediationReconciler) oosFacts(
	remediation *medik8sv1alpha1.StorageBasedRemediation,
) oosEligibilityFacts {
	accepted := meta.FindStatusCondition(remediation.Status.Conditions,
		string(medik8sv1alpha1.SBRRemediationConditionAccepted))
	facts := oosEligibilityFacts{
		key:      client.ObjectKeyFromObject(remediation),
		crUID:    remediation.UID,
		nodeName: targetNodeName(remediation),
		nodeUID:  remediation.Status.NodeUID,
	}
	if accepted != nil {
		facts.acceptedTransition = accepted.LastTransitionTime
	}
	return facts
}

// cleanupTerminalRecorded reports whether the request already carries a
// terminal result, from this phase or any other writer.
func cleanupTerminalRecorded(remediation *medik8sv1alpha1.StorageBasedRemediation) bool {
	succeeded := meta.FindStatusCondition(remediation.Status.Conditions,
		string(medik8sv1alpha1.SBRRemediationConditionSucceeded))
	fenced := meta.FindStatusCondition(remediation.Status.Conditions,
		string(medik8sv1alpha1.SBRRemediationConditionFencingSucceeded))
	trueOrNull := func(condition *metav1.Condition) bool {
		return condition != nil && condition.Status == metav1.ConditionTrue
	}
	return trueOrNull(succeeded) || trueOrNull(fenced)
}

// confirmOutOfService waits out the effective peer OOS delay, confirms the
// exact taint through the ownership writer, and saves the first confirmed
// time. A failed or unconfirmed write never starts the observation window.
func (r *SBRRemediationReconciler) confirmOutOfService(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
	config *medik8sv1alpha1.StorageBasedRemediationConfig, nodeName string,
) (ctrl.Result, error) {
	logger := logf.FromContext(ctx).WithValues("request", client.ObjectKeyFromObject(remediation))
	facts := r.oosFacts(remediation)
	facts.oosDelay = config.Spec.GetPeerOOSDelay()

	accepted := meta.FindStatusCondition(remediation.Status.Conditions,
		string(medik8sv1alpha1.SBRRemediationConditionAccepted))
	if accepted == nil || accepted.Status != metav1.ConditionTrue {
		// The dispatch checked this; a race changed it. A fresh pass decides.
		logger.Info("Holding the cleanup", "reason", "the acceptance is gone")
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
	if wait := time.Until(accepted.LastTransitionTime.Add(facts.oosDelay)); wait > 0 {
		return ctrl.Result{RequeueAfter: wait}, nil
	}

	// The writer callback keeps the request copy whose live read qualified
	// the last successful addition attempt. The confirmation save patches
	// against exactly that version, so request state this attempt did not
	// qualify - a moved target or a changed acceptance - conflicts the
	// conditional write instead of becoming its base.
	var qualifying *medik8sv1alpha1.StorageBasedRemediation
	assumed, err := r.nodeWriter.AddOutOfServiceTaintForEpisode(ctx, nodeName, remediation.Status.NodeUID,
		remediation.UID, r.oosEligibilityQualifying(facts, &qualifying))
	if err != nil {
		switch {
		case errors.Is(err, noderestrictions.ErrTaintConflict):
			// The conflict stays: the peer reports it and keeps the request
			// pending. No confirmation time appears while it persists.
			logger.Info("The Node carries a conflicting OutOfService taint", "node", nodeName)
			r.submitTaintConflictReport(ctx, remediation, nodeName)
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		case errors.Is(err, errOOSNotYetDue):
			return ctrl.Result{}, fmt.Errorf("internal: %w arrived without a remaining delay", err)
		case errors.Is(err, errCannotAct):
			logger.Info("Holding the cleanup", "reason", err.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		default:
			// An API failure is returned for the normal controller retry: it
			// never starts the timer, and the next pass re-reads live state.
			return ctrl.Result{}, fmt.Errorf("confirm OutOfService on Node %q: %w", nodeName, err)
		}
	}
	r.reportAssumedOwnership(remediation, nodeName, "the OutOfService confirmation", assumed)

	// The writer confirmed the exact taint, also when another actor already
	// carried it. Confirm the addition did not outlive its request: a release
	// on another peer that found nothing owned changes no Node state, so an
	// addition that was in flight while the deletion finished can still
	// commit afterwards. An orphaned addition is released again, and no
	// confirmation time appears.
	orphaned, err := r.verifyOOSAddition(ctx, facts)
	if err != nil {
		return ctrl.Result{}, err
	}
	if orphaned {
		logger.Info("Holding the cleanup", "reason",
			"the request ended while its taint was confirmed")
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}

	// The exact taint must still be live on the bound Node at the moment of
	// the save: the writer may have confirmed it from an already-stale read,
	// including the no-write case, where an external removal after the
	// writer's Node read leaves the taint absent while the writer reports
	// success. A bounded live read decides; an absent taint starts no window.
	verifyCtx, cancel := context.WithTimeout(ctx, cleanupFollowUpReadTimeout)
	node, liveErr := r.liveNode(verifyCtx, nodeName)
	cancel()
	switch {
	case liveErr != nil && errors.Is(liveErr, errCannotAct):
		logger.Info("Holding the cleanup", "reason", liveErr.Error())
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	case liveErr != nil:
		return ctrl.Result{}, fmt.Errorf("verify the OOS confirmation on Node %q: %w", nodeName, liveErr)
	case node.UID != remediation.Status.NodeUID:
		logger.Info("Holding the cleanup", "reason",
			fmt.Sprintf("request is bound to Node UID %q, live Node UID %q",
				remediation.Status.NodeUID, node.UID))
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	case !hasExactOutOfServiceTaint(node):
		logger.Info("Holding the cleanup", "reason",
			"the exact taint disappeared before the confirmation was saved")
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}

	// The saved time quotes the moment of confirmation: time the writer spent
	// reading, checking, and retrying stays outside the observation window.
	confirmedAt := time.Now()
	if err := r.saveOOSConfirmation(ctx, remediation, qualifying, confirmedAt); err != nil {
		return requeueOnConflict(err)
	}
	return ctrl.Result{}, nil
}

// saveOOSConfirmation saves the confirmed time of this attempt in one
// conditional write against the request version that qualified the taint
// confirmation. A stored time always wins and is never replaced. A conflict
// or a lost response is not retried with the captured timestamp here: the
// caller requeues, and the fresh pass repeats live eligibility and taint
// confirmation before another save attempt.
func (r *SBRRemediationReconciler) saveOOSConfirmation(
	ctx context.Context,
	remediation, qualified *medik8sv1alpha1.StorageBasedRemediation, confirmedAt time.Time,
) error {
	if qualified == nil || qualified.UID != remediation.UID {
		// No live read qualified this attempt: the attempt never confirmed
		// OOS against request state it can name, so it saves nothing.
		return fmt.Errorf("%w: no qualifying request read for the confirmation",
			errCannotAct)
	}
	if !qualified.DeletionTimestamp.IsZero() {
		return fmt.Errorf("%w: request %s is being deleted",
			errCannotAct, client.ObjectKeyFromObject(remediation))
	}
	if cleanupTerminalRecorded(qualified) {
		// The qualifying read already carried its result: the window
		// belonged to the attempt that wrote it, and this attempt starts
		// nothing.
		return nil
	}
	if qualified.Status.OOSConfirmedAt != nil {
		// A stored time always wins. Preserving it also covers the case
		// where an earlier write committed although its response was lost.
		return nil
	}
	// The precondition is the qualifying version: a target move, an
	// acceptance change, or any other write in between conflicts here and
	// returns the caller to the full live gate.
	patch := client.MergeFromWithOptions(qualified.DeepCopy(), client.MergeFromWithOptimisticLock{})
	qualified.Status.OOSConfirmedAt = &metav1.Time{Time: confirmedAt}
	return r.Status().Patch(ctx, qualified, patch)
}

// oosEligibility is the writer callback of the OOS phase: it runs after
// every Node read, including after a conflict, and re-checks the full live
// gate before each addition attempt. A retiring assignment to the bound
// configuration closes the gate; no other assignment state is part of it.
func (r *SBRRemediationReconciler) oosEligibility(facts oosEligibilityFacts) noderestrictions.Eligible {
	return r.oosEligibilityQualifying(facts, nil)
}

// oosEligibilityQualifying additionally records, in qualified, the live
// request copy that passed every check of its attempt. A caller that changes
// the Node then patches request status against exactly that version, so
// state the attempt did not qualify never becomes a write base.
func (r *SBRRemediationReconciler) oosEligibilityQualifying(
	facts oosEligibilityFacts, qualified **medik8sv1alpha1.StorageBasedRemediation,
) noderestrictions.Eligible {
	return func(ctx context.Context, node *corev1.Node, _ noderestrictions.Record) error {
		current, err := r.cleanupLiveState(ctx, facts)
		if err != nil {
			return err
		}
		// The writer runs this check after every fresh Node read, so a write in
		// flight stops once the Node starts leaving the configuration.
		if assignmentRetiredOn(node, current.Status.ConfigUID) {
			return fmt.Errorf("%w: Node %q is leaving configuration %q",
				errCannotAct, node.Name, current.Status.ConfigUID)
		}
		// The acceptance due time is re-checked before each addition
		// attempt. The live gate above guarantees the matching acceptance,
		// so its transition time bounds the wait.
		accepted := meta.FindStatusCondition(current.Status.Conditions,
			string(medik8sv1alpha1.SBRRemediationConditionAccepted))
		if wait := time.Until(accepted.LastTransitionTime.Add(facts.oosDelay)); wait > 0 {
			return fmt.Errorf("%w: %s left", errOOSNotYetDue, wait)
		}
		if qualified != nil {
			// Recording happens only after every check of this attempt
			// passed, so a rejected or not-yet-due attempt never supplies a
			// write base.
			*qualified = current
		}
		return nil
	}
}

// cleanupLiveState re-reads the request, its bound configuration, and the
// bound Node live, and applies the live gate of the cleanup phase: expected
// identities, no deletion, the finalizer, the bound configuration in
// BlockPerNode mode without detect-only mode, and the one active request.
// It returns the fresh request copy. The saved deadline never removes one of
// these requirements.
func (r *SBRRemediationReconciler) cleanupLiveState(
	ctx context.Context, facts oosEligibilityFacts,
) (*medik8sv1alpha1.StorageBasedRemediation, error) {
	current := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := r.apiReader.Get(ctx, facts.key, current); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: request %s no longer exists", errCannotAct, facts.key)
		}
		return nil, fmt.Errorf("get request %s: %w", facts.key, err)
	}
	if current.UID != facts.crUID {
		return nil, fmt.Errorf("%w: request %s was replaced", errCannotAct, facts.key)
	}
	if !current.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("%w: request %s is being deleted", errCannotAct, facts.key)
	}
	if !hasFinalizer(current) {
		return nil, fmt.Errorf("%w: request %s has no finalizer", errCannotAct, facts.key)
	}
	if targetNodeName(current) != facts.nodeName {
		return nil, fmt.Errorf("%w: request %s now targets Node %q, not %q",
			errCannotAct, facts.key, targetNodeName(current), facts.nodeName)
	}
	if current.Status.NodeUID != facts.nodeUID {
		return nil, fmt.Errorf("%w: request %s is bound to Node UID %q, not %q",
			errCannotAct, facts.key, current.Status.NodeUID, facts.nodeUID)
	}
	if current.Status.ConfigUID == "" {
		return nil, fmt.Errorf("%w: request %s has no saved configuration", errCannotAct, facts.key)
	}
	// Matching live acceptance: every cleanup decision, including terminal
	// publication and the restoration paths that do not run the writer
	// callback, requires the acceptance this attempt started with.
	accepted := meta.FindStatusCondition(current.Status.Conditions,
		string(medik8sv1alpha1.SBRRemediationConditionAccepted))
	if accepted == nil || accepted.Status != metav1.ConditionTrue ||
		!accepted.LastTransitionTime.Equal(&facts.acceptedTransition) {
		return nil, fmt.Errorf("%w: request %s has no matching acceptance",
			errCannotAct, facts.key)
	}
	config, err := r.configByUID(ctx, current.Status.ConfigUID)
	if err != nil {
		return nil, err
	}
	if !config.Spec.IsBlockPerNodeMode() {
		return nil, fmt.Errorf("%w: configuration %q does not use BlockPerNode mode",
			errCannotAct, config.Name)
	}
	if !config.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("%w: configuration %q is being deleted", errCannotAct, config.Name)
	}
	if config.Spec.GetDetectOnlyMode() {
		return nil, fmt.Errorf("%w: configuration %q is in detect-only mode", errCannotAct, config.Name)
	}
	active, err := r.isActiveRequest(ctx, current)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, fmt.Errorf("%w: request %s is not the oldest request for Node %q",
			errCannotAct, facts.key, facts.nodeName)
	}
	return current, nil
}

// liveCleanupRequest reads the request live and checks its UID.
func (r *SBRRemediationReconciler) liveCleanupRequest(
	ctx context.Context, expected *medik8sv1alpha1.StorageBasedRemediation,
) (*medik8sv1alpha1.StorageBasedRemediation, error) {
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	key := client.ObjectKeyFromObject(expected)
	if err := r.apiReader.Get(ctx, key, live); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: request %s no longer exists", errCannotAct, key)
		}
		return nil, fmt.Errorf("get request %s: %w", key, err)
	}
	if live.UID != expected.UID {
		return nil, fmt.Errorf("%w: request %s was replaced", errCannotAct, key)
	}
	return live, nil
}

// verifyOOSAddition runs after a committed OOS taint addition. It closes the
// cross-peer race between an addition and a release: a release of a request
// that owns no restriction changes no Node state, so an addition that was in
// flight while the deletion finished can still commit afterwards, and the
// taint would outlive the request that owned it. Re-reading the request live
// detects that case, and the compensating release removes the restriction
// again. A request that still exists and is not deleting is safe: every
// later release finds the recorded owner and removes the restriction itself.
// The read is bounded, so it cannot stall the reconcile worker.
func (r *SBRRemediationReconciler) verifyOOSAddition(
	ctx context.Context, facts oosEligibilityFacts,
) (orphaned bool, err error) {
	logger := logf.FromContext(ctx).WithValues("request", facts.key)

	readCtx, cancel := context.WithTimeout(ctx, cleanupFollowUpReadTimeout)
	current := &medik8sv1alpha1.StorageBasedRemediation{}
	err = r.apiReader.Get(readCtx, facts.key, current)
	cancel()
	switch {
	case apierrors.IsNotFound(err):
		// The deletion finished, so nothing will release the committed
		// taint: undo it before it orphans.
	case err != nil:
		return false, fmt.Errorf("verify the OOS addition of %s: %w", facts.key, err)
	case current.UID != facts.crUID:
		// The request was replaced under its name: the replacement will
		// never release an owner that is not its own UID.
	case !current.DeletionTimestamp.IsZero():
		// The deletion has not finished: the release path still runs, finds
		// the recorded owner, and removes the restriction itself.
		return false, nil
	default:
		// The request lives on: the taint stays under its owner.
		return false, nil
	}
	if releaseErr := r.nodeWriter.Release(ctx, facts.nodeName, facts.nodeUID, facts.crUID,
		func(context.Context, *corev1.Node, noderestrictions.Record) error {
			return nil
		}); releaseErr != nil {
		logger.Error(releaseErr, "A committed OOS taint of a deleted request could not be released again",
			"node", facts.nodeName)
	}
	logger.Info("A committed OOS taint was released again: its request no longer exists",
		"node", facts.nodeName)
	return true, nil
}

// repairCordonForCleanup runs the existing cordon repair with its existing
// gates: the Node must carry an active assignment, and the writer re-checks
// canAct live. Its outcome never decides the OOS policy.
func (r *SBRRemediationReconciler) repairCordonForCleanup(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
) error {
	config, err := r.assignedConfig(ctx, node)
	if err != nil {
		return err
	}
	_, err = r.peerCordonAndAccept(ctx, remediation, config)
	return err
}

// maintainAfterCompletion routes a request that a scan-side live read found
// completed to the restriction-maintenance path with a fresh Node.
func (r *SBRRemediationReconciler) maintainAfterCompletion(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeName string,
) (ctrl.Result, error) {
	logger := logf.FromContext(ctx).WithValues("request", client.ObjectKeyFromObject(remediation))
	node, err := r.liveNode(ctx, nodeName)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			logger.Info("Holding the completed request", "reason", err.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		return ctrl.Result{}, err
	}
	if node.UID != remediation.Status.NodeUID {
		logger.Info("Holding the completed request", "reason",
			fmt.Sprintf("request is bound to Node UID %q, live Node UID %q",
				remediation.Status.NodeUID, node.UID))
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
	return r.maintainCleanupResult(ctx, remediation, node)
}

// maintainCleanupResult preserves a recorded terminal result and maintains
// the active restrictions: the exact taint through the OOS gate, and the
// cordon through its existing assignment gate. It never starts a new
// observation window and never writes a new terminal result.
func (r *SBRRemediationReconciler) maintainCleanupResult(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
) (ctrl.Result, error) {
	logger := logf.FromContext(ctx).WithValues("request", client.ObjectKeyFromObject(remediation))
	if !hasExactOutOfServiceTaint(node) {
		facts := r.oosFacts(remediation)
		config, err := r.configByUID(ctx, remediation.Status.ConfigUID)
		if err != nil {
			if errors.Is(err, errCannotAct) {
				return ctrl.Result{}, fmt.Errorf("internal: %w", err)
			}
			return ctrl.Result{}, err
		}
		facts.oosDelay = config.Spec.GetPeerOOSDelay()
		assumed, err := r.nodeWriter.AddOutOfServiceTaintForEpisode(ctx, targetNodeName(remediation),
			remediation.Status.NodeUID, remediation.UID, r.oosEligibility(facts))
		if err != nil {
			switch {
			case errors.Is(err, noderestrictions.ErrTaintConflict):
				r.submitTaintConflictReport(ctx, remediation, targetNodeName(remediation))
			case errors.Is(err, errCannotAct), errors.Is(err, errOOSNotYetDue):
				logger.Info("OutOfService maintenance did not run", "reason", err.Error())
			default:
				return ctrl.Result{}, fmt.Errorf("restore OutOfService on Node %q: %w",
					targetNodeName(remediation), err)
			}
		} else if orphaned, err := r.verifyOOSAddition(ctx, facts); err != nil {
			return ctrl.Result{}, err
		} else if orphaned {
			// The restored taint was released again: the request ended while
			// the write was in flight. Maintenance itself needs no other
			// action, and the next pass of a gone request holds quietly.
			logger.Info("A restored OOS taint was released again: its request no longer exists",
				"node", targetNodeName(remediation))
		}
		r.reportAssumedOwnership(remediation, targetNodeName(remediation), "the OutOfService restoration", assumed)
	}
	if err := r.repairCordonForCleanup(ctx, remediation, node); err != nil {
		logger.V(1).Info("Cordon maintenance did not run", "reason", err.Error())
	}
	return ctrl.Result{RequeueAfter: cordonRepairRecheck}, nil
}

// publishCleanupResult performs the final live gate, confirms or restores
// the exact taint, and writes the five terminal conditions in one
// conditional status update. earlyEvidence reports that one complete,
// empty scan finished in this same reconcile; the chosen reason always comes
// from the live saved deadline after the final checks. A conflict or a lost
// response never retries the captured decision: the fresh pass repeats
// every gate and preserves any recorded result.
func (r *SBRRemediationReconciler) publishCleanupResult(
	ctx context.Context, facts oosEligibilityFacts, earlyEvidence bool,
) (ctrl.Result, error) {
	key := facts.key
	logger := logf.FromContext(ctx).WithValues("request", key)

	live, err := r.cleanupLiveState(ctx, facts)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			logger.Info("Holding the terminal result", "reason", err.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		return ctrl.Result{}, err
	}
	// A recorded result is preserved, whatever its reason: the fresh pass
	// only maintains restrictions afterwards.
	if cleanupTerminalRecorded(live) {
		node, err := r.liveNode(ctx, facts.nodeName)
		if err != nil {
			return ctrl.Result{}, err
		}
		return r.maintainCleanupResult(ctx, live, node)
	}

	// The saved confirmation time still defines the deadline; without it no
	// result is published.
	if live.Status.OOSConfirmedAt == nil {
		logger.Info("Holding the terminal result", "reason", "no saved confirmation time")
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
	deadline := live.Status.OOSConfirmedAt.Add(cleanupObservationWindow)

	// The exact taint must be live on the bound Node before success: a taint
	// that disappeared is restored through the ownership writer, and the
	// saved time stays untouched.
	node, err := r.liveNode(ctx, facts.nodeName)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			logger.Info("Holding the terminal result", "reason", err.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		return ctrl.Result{}, err
	}
	if node.UID != live.Status.NodeUID {
		logger.Info("Holding the terminal result", "reason",
			fmt.Sprintf("request is bound to Node UID %q, live Node UID %q",
				live.Status.NodeUID, node.UID))
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
	if !hasExactOutOfServiceTaint(node) {
		config, err := r.configByUID(ctx, live.Status.ConfigUID)
		if err != nil {
			return ctrl.Result{}, err
		}
		restorationFacts := facts
		restorationFacts.oosDelay = config.Spec.GetPeerOOSDelay()
		assumed, err := r.nodeWriter.AddOutOfServiceTaintForEpisode(ctx, node.Name, node.UID, live.UID,
			r.oosEligibility(restorationFacts))
		if err != nil {
			switch {
			case errors.Is(err, noderestrictions.ErrTaintConflict):
				r.submitTaintConflictReport(ctx, live, node.Name)
				return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
			case errors.Is(err, errCannotAct), errors.Is(err, errOOSNotYetDue):
				logger.Info("Holding the terminal result", "reason", err.Error())
				return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
			default:
				return ctrl.Result{}, fmt.Errorf("restore OutOfService on Node %q: %w", node.Name, err)
			}
		}
		// The restoration committed: confirm it again did not outlive the
		// request, exactly like the confirmation phase does.
		orphaned, err := r.verifyOOSAddition(ctx, restorationFacts)
		if err != nil {
			return ctrl.Result{}, err
		}
		if orphaned {
			logger.Info("Holding the terminal result", "reason",
				"the request ended while its taint was restored")
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		r.reportAssumedOwnership(live, node.Name, "the OutOfService restoration", assumed)
	}

	// Choose the reason from the current saved deadline after the final
	// checks. An early result demands the complete empty scan from this
	// same reconcile.
	reason, message := ReasonOutOfServiceWaitCompleted, cleanupMessageWaitCompleted
	if time.Until(deadline) > 0 {
		if !earlyEvidence {
			// No valid early evidence: a fresh scan must run within the
			// remaining window.
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		reason, message = ReasonWorkloadCleanupObserved, cleanupMessageObserved
	}

	// One conditional update carries all five conditions together.
	patch := client.MergeFromWithOptions(live.DeepCopy(), client.MergeFromWithOptimisticLock{})
	for _, terminal := range []struct {
		conditionType medik8sv1alpha1.SBRRemediationConditionType
		status        metav1.ConditionStatus
	}{
		{medik8sv1alpha1.SBRRemediationConditionFencingSucceeded, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionSucceeded, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionReady, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionProcessing, metav1.ConditionFalse},
		{medik8sv1alpha1.SBRRemediationConditionFencingInProgress, metav1.ConditionFalse},
	} {
		meta.SetStatusCondition(&live.Status.Conditions, metav1.Condition{
			Type:               string(terminal.conditionType),
			Status:             terminal.status,
			Reason:             reason,
			Message:            message,
			ObservedGeneration: live.Generation,
		})
	}
	if err := r.Status().Patch(ctx, live, patch); err != nil {
		if apierrors.IsConflict(err) {
			// Another writer finished first, or unrelated state changed. The
			// fresh pass re-runs every gate and preserves a recorded result;
			// the captured decision is not retried here.
			return requeueOnConflict(err)
		}
		return ctrl.Result{}, fmt.Errorf("write the cleanup result of %s: %w", key, err)
	}
	logger.Info("The cleanup phase completed", "reason", reason)
	return ctrl.Result{RequeueAfter: cordonRepairRecheck}, nil
}

// hasExactOutOfServiceTaint reports whether the Node carries the taint with
// the key, the value, and the effect of the taint this policy confirms.
func hasExactOutOfServiceTaint(node *corev1.Node) bool {
	if node == nil {
		return false
	}
	for _, taint := range node.Spec.Taints {
		if taint.Key == corev1.TaintNodeOutOfService &&
			taint.Value == "nodeshutdown" &&
			taint.Effect == corev1.TaintEffectNoExecute {
			return true
		}
	}
	return false
}
