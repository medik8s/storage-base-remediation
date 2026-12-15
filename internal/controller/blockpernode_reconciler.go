package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/medik8s/common/pkg/annotations"
	"github.com/medik8s/common/pkg/boundary"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// errNoActiveAssignment means the Node has no active configuration assignment:
// the annotation is missing, unreadable, retiring, or recorded for another Node.
// The request can take no new action, but the state can change, so the request
// is requeued.
var errNoActiveAssignment = errors.New("the Node has no active configuration assignment")

// errBindingMismatch means the request is bound to another Node or configuration.
// The request can take no new action, and the state cannot change back, so the
// request is held quietly.
var errBindingMismatch = errors.New("the request is bound to another Node or configuration")

// errCannotAct means fresh reads show that the request can no longer change its Node.
var errCannotAct = errors.New("the request cannot act")

// errPeerNotYetDue means the write gate found a peer cordon delay that has not
// passed under the configuration in effect at write time. The request is
// requeued, not held: the delay can pass.
var errPeerNotYetDue = errors.New("the peer cordon delay has not passed")

// reasonPeerConfirmedCordon is the Accepted reason a peer writes after it
// confirmed the cordon for an unaccepted request.
const reasonPeerConfirmedCordon = "PeerConfirmedCordon"

// reasonTargetConfirmedCordon is the Accepted reason the target writes after it
// confirmed the cordon of its own Node.
const reasonTargetConfirmedCordon = "TargetConfirmedCordon"

// pendingRequestRecheck is how often a waiting request checks whether the older
// request for its Node is gone. Its deletion raises no event for the waiting request.
const pendingRequestRecheck = 10 * time.Second

// cordonRepairRecheck is how often an accepted request re-verifies that its
// cordon is still in place. The design restores a removed cordon while the
// request is active and detect-only mode is disabled.
const cordonRepairRecheck = 10 * time.Second

// isNewerRequest reports whether other targets the same Node and is older than
// current. A request that is being deleted still counts as existing: its
// deletion completes through releaseBlockPerNode, and until then the design
// keeps the ordering stable.
func isNewerRequest(other, current *medik8sv1alpha1.StorageBasedRemediation) bool {
	return targetNodeName(other) == targetNodeName(current) && isOlderRequest(other, current)
}

// isOlderRequest orders requests by creationTimestamp, then by UID.
func isOlderRequest(a, b *medik8sv1alpha1.StorageBasedRemediation) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.UID < b.UID
}

// requestExistsBefore scans a request list for an older request of the same
// Node. The list may come from the manager cache.
func requestExistsBefore(
	items []medik8sv1alpha1.StorageBasedRemediation, current *medik8sv1alpha1.StorageBasedRemediation, trust *boundary.Trust,
) bool {
	for i := range items {
		if trust.IsTrusted(items[i].Namespace) && isNewerRequest(&items[i], current) {
			return true
		}
	}
	return false
}

// isActiveRequest reports whether the request is the one allowed to act for its
// target Node. It considers every request for that Node in the cluster, in any
// namespace, against live data, so it is the check the write gate uses.
func (r *SBRRemediationReconciler) isActiveRequest(ctx context.Context,
	currentSbrCR *medik8sv1alpha1.StorageBasedRemediation) (bool, error) {
	if r.Gate == nil {
		return false, fmt.Errorf("episode selection requires namespace trust")
	}
	var all medik8sv1alpha1.StorageBasedRemediationList
	if err := r.apiReader.List(ctx, &all); err != nil {
		return false, fmt.Errorf("failed to list StorageBasedRemediation resources: %w", err)
	}
	return !requestExistsBefore(all.Items, currentSbrCR, r.Gate.Trust()), nil
}

// isActiveRequestEarly is the scan before any write. It reads through the
// reconciler's client, which the manager backs with its cache in production.
// The cache can be one event behind, so a stale scan can only delay a claim:
// the write gate repeats the check against live data before every Node write.
func (r *SBRRemediationReconciler) isActiveRequestEarly(ctx context.Context,
	currentSbrCR *medik8sv1alpha1.StorageBasedRemediation) (bool, error) {
	if r.Gate == nil {
		return false, fmt.Errorf("episode selection requires namespace trust")
	}
	var all medik8sv1alpha1.StorageBasedRemediationList
	if err := r.List(ctx, &all); err != nil {
		return false, fmt.Errorf("failed to list StorageBasedRemediation resources: %w", err)
	}
	return !requestExistsBefore(all.Items, currentSbrCR, r.Gate.Trust()), nil
}

// SetBlockPerNode makes the reconciler handle requests in BlockPerNode mode.
// apiReader reads live objects before every write. nodeWriter changes the
// restrictions on Nodes.
func (r *SBRRemediationReconciler) SetBlockPerNode(apiReader client.Reader, nodeWriter noderestrictions.Writer) {
	r.blockPerNode = true
	r.apiReader = apiReader
	r.nodeWriter = nodeWriter
	r.cleanupScans = newCleanupScanRegistry()
	r.cleanupReports = newCleanupReporter(apiReader, r.Client, r.cleanupRecorderOf)
}

// liveNode returns the Node with the name, read live.
func (r *SBRRemediationReconciler) liveNode(ctx context.Context, nodeName string) (*corev1.Node, error) {
	node := &corev1.Node{}
	if err := r.apiReader.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: Node %q does not exist", errCannotAct, nodeName)
		}
		return nil, fmt.Errorf("failed to get node %s: %w", nodeName, err)
	}
	return node, nil
}

// assignedConfig returns the configuration that is actively assigned to the
// Node. The assignment comes from the Node's owner annotation: a missing,
// unreadable, or retiring record, or one that names another Node, gives
// errNoActiveAssignment. A configuration whose deletion has started is not
// actively assigned either.
func (r *SBRRemediationReconciler) assignedConfig(
	ctx context.Context, node *corev1.Node,
) (*medik8sv1alpha1.StorageBasedRemediationConfig, error) {
	value, found := node.Annotations[blockpernode.OwnerAnnotation]
	if !found {
		return nil, fmt.Errorf("%w: Node %q has no assignment annotation",
			errNoActiveAssignment, node.Name)
	}
	owner, err := blockpernode.DecodeOwner(value)
	if err != nil {
		return nil, fmt.Errorf("%w: Node %q has an invalid assignment annotation: %v",
			errNoActiveAssignment, node.Name, err)
	}
	if owner.NodeUID != node.UID {
		return nil, fmt.Errorf("%w: Node %q has UID %q, the assignment names %q",
			errNoActiveAssignment, node.Name, node.UID, owner.NodeUID)
	}
	if owner.Phase != blockpernode.Active {
		return nil, fmt.Errorf("%w: Node %q assignment is %s", errNoActiveAssignment, node.Name, owner.Phase)
	}
	config, err := r.configByUID(ctx, owner.ConfigUID)
	if err != nil {
		return nil, err
	}
	if !config.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("%w: configuration %q is being deleted", errNoActiveAssignment, config.Name)
	}
	return config, nil
}

// ensureNodeUIDBound saves the live Node UID in the request status on first
// observation. It runs before the assignment check, so a Node that is replaced
// while it has no assignment cannot later be claimed by this request: the
// design binds the Node UID on first observation. A saved UID that names
// another Node is a permanent mismatch.
//
// A conflict is NOT retried in-place: the nodeUID was captured before the
// write, and the retry would persist a stale identity if the request's target
// changed in the meantime. The conflict bubbles to the caller's requeue path,
// and the fresh reconcile re-resolves the target and the Node.
func (r *SBRRemediationReconciler) ensureNodeUIDBound(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeUID types.UID,
) error {
	status := &remediation.Status
	if status.NodeUID != "" && status.NodeUID != nodeUID {
		return fmt.Errorf("%w: saved Node UID %q, live Node UID %q", errBindingMismatch, status.NodeUID, nodeUID)
	}
	if status.NodeUID == nodeUID {
		return nil
	}
	patch := client.MergeFromWithOptions(remediation.DeepCopy(), client.MergeFromWithOptimisticLock{})
	status.NodeUID = nodeUID
	return r.Status().Patch(ctx, remediation, patch)
}

// bindRequest saves the configuration UID in the request status when the
// request is bound to that configuration. The Node UID must already be saved.
// As with ensureNodeUIDBound, a conflict is not retried with the captured
// identities: it bubbles to the requeue path and the fresh reconcile re-resolves
// them. bindRequestOnce reports errBindingMismatch when the saved identities
// name another Node or configuration, leaving the saved values as they are.
func (r *SBRRemediationReconciler) bindRequest(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeUID, configUID types.UID,
) error {
	status := &remediation.Status
	if status.NodeUID != "" && status.NodeUID != nodeUID {
		return fmt.Errorf("%w: saved Node UID %q, live Node UID %q", errBindingMismatch, status.NodeUID, nodeUID)
	}
	if status.ConfigUID != "" && status.ConfigUID != configUID {
		return fmt.Errorf("%w: saved configuration UID %q, assigned configuration UID %q",
			errBindingMismatch, status.ConfigUID, configUID)
	}
	if status.NodeUID == nodeUID && status.ConfigUID == configUID {
		return nil
	}

	// The patch carries the resourceVersion that was read, so a change in the
	// meantime fails with a conflict and the next reconcile reads fresh data.
	patch := client.MergeFromWithOptions(remediation.DeepCopy(), client.MergeFromWithOptimisticLock{})
	status.NodeUID = nodeUID
	status.ConfigUID = configUID
	return r.Status().Patch(ctx, remediation, patch)
}

// configByUID returns the configuration with the UID.
func (r *SBRRemediationReconciler) configByUID(
	ctx context.Context, uid types.UID,
) (*medik8sv1alpha1.StorageBasedRemediationConfig, error) {
	if r.Gate == nil {
		return nil, fmt.Errorf("configuration lookup requires namespace trust")
	}
	var configs medik8sv1alpha1.StorageBasedRemediationConfigList
	if err := r.apiReader.List(ctx, &configs); err != nil {
		return nil, fmt.Errorf("list configurations: %w", err)
	}
	for i := range configs.Items {
		if r.Gate.Trust().IsTrusted(configs.Items[i].Namespace) && configs.Items[i].UID == uid {
			return &configs.Items[i], nil
		}
	}
	return nil, fmt.Errorf("%w: configuration %q does not exist", errCannotAct, uid)
}

// canAct returns the check that runs before every write to the Node. It matches
// noderestrictions.Eligible, so the Writer runs it again after every read of the
// Node, including after a conflict. A peer carries peerCordonDelay: its deadline
// is re-checked with the configuration in effect at write time, so a delay that
// increased after the reconcile started still holds the peer.
func (r *SBRRemediationReconciler) canAct(
	key types.NamespacedName, crUID types.UID, peer bool,
) noderestrictions.Eligible {
	return func(ctx context.Context, node *corev1.Node, _ noderestrictions.Record) error {
		current := &medik8sv1alpha1.StorageBasedRemediation{}
		if err := r.apiReader.Get(ctx, key, current); err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("%w: request %s no longer exists", errCannotAct, key)
			}
			return fmt.Errorf("get request %s: %w", key, err)
		}
		if current.UID != crUID {
			return fmt.Errorf("%w: request %s was replaced", errCannotAct, key)
		}
		if !current.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: request %s is being deleted", errCannotAct, key)
		}
		if !controllerutil.ContainsFinalizer(current, SBRRemediationFinalizer) {
			return fmt.Errorf("%w: request %s has no finalizer", errCannotAct, key)
		}
		if targetNodeName(current) != node.Name {
			return fmt.Errorf("%w: request %s now targets Node %q, not %q",
				errCannotAct, key, targetNodeName(current), node.Name)
		}
		if current.Status.NodeUID != node.UID {
			return fmt.Errorf("%w: request %s is bound to Node UID %q, not %q",
				errCannotAct, key, current.Status.NodeUID, node.UID)
		}

		owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
		if err != nil || owner.Phase != blockpernode.Active || owner.NodeUID != node.UID ||
			owner.ConfigUID != current.Status.ConfigUID {
			return fmt.Errorf("%w: Node %q is not actively assigned to configuration %q",
				errCannotAct, node.Name, current.Status.ConfigUID)
		}
		config, err := r.configByUID(ctx, owner.ConfigUID)
		if err != nil {
			return err
		}
		if !config.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: configuration %q is being deleted", errCannotAct, config.Name)
		}
		if config.Spec.GetDetectOnlyMode() {
			return fmt.Errorf("%w: configuration %q is in detect-only mode", errCannotAct, config.Name)
		}
		if peer && !acceptedCondition(current) {
			// The delay gives the target the first move on a request nobody
			// accepted yet. Once the request is accepted, a peer that repairs
			// a removed cordon acts on an established remediation, not a
			// first action, and must not be held by the delay again.
			if wait := time.Until(current.CreationTimestamp.Add(config.Spec.GetPeerCordonDelay())); wait > 0 {
				return fmt.Errorf("%w: %s left under configuration %q", errPeerNotYetDue, wait, config.Name)
			}
		}

		active, err := r.isActiveRequest(ctx, current)
		if err != nil {
			return err
		}
		if !active {
			return fmt.Errorf("%w: request %s is not the oldest request for Node %q", errCannotAct, key, node.Name)
		}
		return nil
	}
}

// peerCordonAndAccept cordons the target Node and accepts the request, once peerCordonDelay
// has passed since the request was created and no one accepted it yet. It returns
// how long to wait when the delay has not passed. An accepted request skips the
// delay: a peer that repairs its removed cordon is not taking a first action.
// The write gate re-checks the deadline with the configuration in effect at
// write time, for unaccepted requests only.
func (r *SBRRemediationReconciler) peerCordonAndAccept(
	ctx context.Context,
	remediation *medik8sv1alpha1.StorageBasedRemediation,
	config *medik8sv1alpha1.StorageBasedRemediationConfig,
) (time.Duration, error) {
	if !acceptedCondition(remediation) {
		due := remediation.CreationTimestamp.Add(config.Spec.GetPeerCordonDelay())
		if wait := time.Until(due); wait > 0 {
			return wait, nil
		}
	}
	return 0, r.cordonAndAccept(ctx, remediation, reasonPeerConfirmedCordon,
		"A peer confirmed the cordon of the target Node", true)
}

// acceptedCondition reports whether the request carries Accepted=True.
func acceptedCondition(remediation *medik8sv1alpha1.StorageBasedRemediation) bool {
	return meta.IsStatusConditionTrue(remediation.Status.Conditions,
		string(medik8sv1alpha1.SBRRemediationConditionAccepted))
}

// targetNodeName returns the name of the Node that the request targets: the NHC
// node-name annotation, or the request name when the annotation is absent.
func targetNodeName(remediation *medik8sv1alpha1.StorageBasedRemediation) string {
	if name := remediation.Annotations[annotations.NodeNameAnnotation]; name != "" {
		return name
	}
	return remediation.Name
}

// reconcileBlockPerNode handles a request in BlockPerNode mode. The peer handles
// requests for other Nodes; the target agent handles the request for its own Node.
func (r *SBRRemediationReconciler) reconcileBlockPerNode(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) (ctrl.Result, error) {
	logger := logf.FromContext(ctx).WithValues("request", client.ObjectKeyFromObject(remediation))

	// Read the request live before any phase is chosen: the cache can lag,
	// and a stale copy must neither authorize a scan nor delay a release.
	live, err := r.liveCleanupRequest(ctx, remediation)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			// The request is gone or was replaced under its name: its key
			// has nothing left to do.
			logger.Info("Holding the request", "reason", err.Error())
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	*remediation = *live

	nodeName := targetNodeName(remediation)

	// Strict existing-choice recovery comes before EVERY target dispatch
	// that can end this reconciliation early - including the deletion
	// release below (F23, review round 3): a proven same-boot choice is a
	// continuation that must survive a deletion observed after the saved
	// choice (RR-10), so the deletion gate must not hide it. The entry
	// never chooses, charges, saves, or invokes software; the deletion
	// release and every new-action gate below keep their full force for
	// requests without a proven continuation.
	if nodeName == r.ownNodeName {
		r.recoverRequestedChoice(ctx, remediation)
	}

	// A deleting request releases the restrictions it owns and lets its
	// deletion finish. This runs before the Node lookup, the assignment
	// lookup, any delay check, and any scan. Restrictions owned by another
	// request are not touched.
	if !remediation.DeletionTimestamp.IsZero() {
		return r.releaseBlockPerNode(ctx, remediation)
	}

	// An accepted, bound peer request runs the cleanup path: the delayed
	// OutOfService confirmation and the bounded workload observation. The
	// dispatch runs before the assignment resolution, and it never checks
	// NHC origin. An accepted request without saved bindings stays pending
	// here: the claim path below supplies them before acceptance. A peer
	// request that lost its SBR finalizer recovers it before the cleanup:
	// without it, the cleanup gate would hold the request forever, and a
	// later deletion would release nothing. The recovery repeats the claim
	// path's own write.
	if shouldCleanupAsPeer(remediation, r.ownNodeName) {
		if !hasFinalizer(remediation) {
			patch := client.MergeFromWithOptions(remediation.DeepCopy(), client.MergeFromWithOptimisticLock{})
			controllerutil.AddFinalizer(remediation, SBRRemediationFinalizer)
			if err := r.Patch(ctx, remediation, patch); err != nil {
				return requeueOnConflict(err)
			}
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return r.cleanupBlockPerNode(ctx, remediation)
	}

	// Bind the request to the live Node UID on first observation, before any
	// assignment check: a Node that is replaced while it has no assignment
	// must not be claimed later by this request.
	node, err := r.liveNode(ctx, nodeName)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			logger.Info("Holding the request", "reason", err.Error())
			return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
		}
		return ctrl.Result{}, err
	}
	if err := r.ensureNodeUIDBound(ctx, remediation, node.UID); err != nil {
		if errors.Is(err, errBindingMismatch) {
			logger.Info("Holding the request", "reason", err.Error())
			return ctrl.Result{}, nil
		}
		return requeueOnConflict(err)
	}

	config, err := r.assignedConfig(ctx, node)
	if errors.Is(err, errNoActiveAssignment) {
		logger.Info("Holding the request", "reason", err.Error())
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := r.bindRequest(ctx, remediation, node.UID, config.UID); err != nil {
		if errors.Is(err, errBindingMismatch) {
			logger.Info("Holding the request", "reason", err.Error())
			return ctrl.Result{}, nil
		}
		return requeueOnConflict(err)
	}

	active, err := r.isActiveRequestEarly(ctx, remediation)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !active {
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}

	// The active request carries the finalizer before any Node change.
	if !controllerutil.ContainsFinalizer(remediation, SBRRemediationFinalizer) {
		patch := client.MergeFromWithOptions(remediation.DeepCopy(), client.MergeFromWithOptimisticLock{})
		controllerutil.AddFinalizer(remediation, SBRRemediationFinalizer)
		if err := r.Patch(ctx, remediation, patch); err != nil {
			return requeueOnConflict(err)
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	// Both paths reach the Node through the Writer, which runs canAct before
	// every write. Only the peer path waits for peerCordonDelay, so only it sets wait.
	var wait time.Duration

	if nodeName == r.ownNodeName {
		err = r.selfCordonAndAccept(ctx, remediation)
	} else {
		wait, err = r.peerCordonAndAccept(ctx, remediation, config)
	}
	// errCannotAct comes from canAct, returned unchanged by the Writer: fresh reads
	// show the request cannot act now. That is a normal outcome, not a failure.
	// The state that produced it can change, so the request is requeued instead
	// of waiting for an event that may never come.
	if errors.Is(err, errCannotAct) {
		logger.Info("Holding the request", "reason", err.Error())
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
	if errors.Is(err, errPeerNotYetDue) {
		logger.Info("Holding the request", "reason", err.Error())
		return ctrl.Result{RequeueAfter: pendingRequestRecheck}, nil
	}
	if err != nil {
		return requeueOnConflict(err)
	}
	if wait > 0 {
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	if nodeName == r.ownNodeName {
		// The target confirmed the cordon and acceptance. It continues
		// into the requested-reboot protocol instead of stopping at
		// cordon repair; a peer-written acceptance reaches the same
		// entry.
		return r.runRequestedExecution(ctx, remediation)
	}
	// The request is accepted. Keep verifying that its cordon stays: the
	// design restores a cordon that was removed while the request is active.
	return ctrl.Result{RequeueAfter: cordonRepairRecheck}, nil
}

// selfCordonAndAccept cordons the agent's own Node and accepts its active request
// at once. The target does not wait for peerCordonDelay.
func (r *SBRRemediationReconciler) selfCordonAndAccept(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) error {
	return r.cordonAndAccept(ctx, remediation, reasonTargetConfirmedCordon,
		"The target confirmed the cordon of its own Node", false)
}

// cordonAndAccept cordons the target Node, confirms the cordon on the live Node,
// and sets Accepted=True with the reason. An existing acceptance keeps its reason
// and timestamp, but its cordon is still verified and repaired. A conflict is
// retried against fresh data.
func (r *SBRRemediationReconciler) cordonAndAccept(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, reason, message string, peer bool,
) error {
	return r.retryOnConflict(ctx, remediation, func() error {
		return r.cordonAndAcceptOnce(ctx, remediation, reason, message, peer)
	})
}

// cordonAndAcceptOnce is one attempt of cordonAndAccept. The cordon goes through
// the Writer, which runs canAct before it writes, so the owner is recorded in the
// same Node update. An already-cordoned Node keeps its cordon and its owner; a
// cordon that was removed is applied again, which restores a restriction the
// design requires while the request is active. A request that is already
// accepted is done once the Writer reports the cordon in place: it returns
// without a second confirmation pass. First acceptance follows only after a
// live read confirms the Node is unschedulable and canAct passes again.
func (r *SBRRemediationReconciler) cordonAndAcceptOnce(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, reason, message string, peer bool,
) error {
	accepted := string(medik8sv1alpha1.SBRRemediationConditionAccepted)
	alreadyAccepted := meta.IsStatusConditionTrue(remediation.Status.Conditions, accepted)

	key := client.ObjectKeyFromObject(remediation)
	check := r.canAct(key, remediation.UID, peer)
	nodeName := targetNodeName(remediation)

	assumed, err := r.nodeWriter.CordonForEpisode(ctx, nodeName, remediation.Status.NodeUID, remediation.UID, check)
	if err != nil {
		if apierrors.IsConflict(err) {
			// The Writer exhausted its own retries. Keep the conflict out of
			// the request-write retry loop: return it detached, so the
			// reconcile queue backs off instead of multiplying Node attempts.
			return fmt.Errorf("cordon Node %q: %v", nodeName, err)
		}
		return fmt.Errorf("cordon Node %q: %w", nodeName, err)
	}
	r.reportAssumedOwnership(remediation, nodeName, "the cordon", assumed)
	if alreadyAccepted {
		// A nil result from the Writer guarantees the live Node is as the
		// operation left it - cordoned by this write or already cordoned
		// when it was read, with the eligibility gate run against live data
		// before the write. The acceptance already exists and is not patched
		// again, so a second confirmation pass would only repeat live reads.
		return nil
	}

	// First acceptance: confirm the cordon on the live Node, and check again
	// before writing the status.
	node := &corev1.Node{}
	if err := r.apiReader.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		return fmt.Errorf("get Node %q: %w", nodeName, err)
	}
	if !node.Spec.Unschedulable {
		return fmt.Errorf("node %q is not cordoned", nodeName)
	}
	if err := check(ctx, node, noderestrictions.Record{}); err != nil {
		return err
	}

	patch := client.MergeFromWithOptions(remediation.DeepCopy(), client.MergeFromWithOptimisticLock{})
	meta.SetStatusCondition(&remediation.Status.Conditions, metav1.Condition{
		Type:               accepted,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: remediation.Generation,
	})
	return r.Status().Patch(ctx, remediation, patch)
}

// requeueOnConflict turns a conflict on a write into a prompt, quiet rerun:
// another reconciler wrote first, and the rerun reads fresh data and repeats
// every check. Any other error is returned as it is.
func requeueOnConflict(err error) (ctrl.Result, error) {
	if apierrors.IsConflict(err) {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return ctrl.Result{}, err
}

// requestWriteAttempts bounds how many times a write to a request runs.
const requestWriteAttempts = 3

// retryOnConflict runs write. After a conflict it reads the request again from
// the API server and runs write again, up to requestWriteAttempts times. Every
// run starts from fresh data, so it repeats all of its checks. A Node-write
// conflict is returned detached by the callers, so it does not multiply Node
// attempts in this loop.
func (r *SBRRemediationReconciler) retryOnConflict(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, write func() error,
) error {
	key := client.ObjectKeyFromObject(remediation)
	for attempt := 1; ; attempt++ {
		err := write()
		if !apierrors.IsConflict(err) || attempt >= requestWriteAttempts {
			return err
		}
		fresh := &medik8sv1alpha1.StorageBasedRemediation{}
		if err := r.apiReader.Get(ctx, key, fresh); err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("%w: request %s no longer exists", errCannotAct, key)
			}
			return fmt.Errorf("read request %s again: %w", key, err)
		}
		if fresh.UID != remediation.UID {
			return fmt.Errorf("%w: request %s was replaced", errCannotAct, key)
		}
		*remediation = *fresh
	}
}
