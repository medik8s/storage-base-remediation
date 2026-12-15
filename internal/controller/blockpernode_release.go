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

// The peer release protocol of a BlockPerNode remediation request. A deleting
// request releases the restrictions it owns on its original Node: through
// strict matching-owner writes for a readable or missing record, and through
// the current-episode assumption for an unreadable one. When the deleting
// request is the one that would act on the Node, it also removes the
// SBRRejoinPending condition and the boot unit's keyed cordon. The SBR
// finalizer goes only after live reads confirm the required results, or live
// reads confirm the original Node is gone or replaced. No release step waits
// for workloads, attachments, boot evidence, or the cleanup deadline, and
// nothing here waits for the Node to become schedulable.

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// boundNodeName returns the name of the Node that carries the saved UID. The
// target name is tried first; when no Node with that name has the UID - the
// name never existed, or the node-name annotation moved after the cordon - the
// Node list is scanned for the UID. An empty name means no live Node with the
// saved UID exists: live reads and the complete UID search confirmed the
// original Node is gone or replaced.
func (r *SBRRemediationReconciler) boundNodeName(
	ctx context.Context, targetName string, nodeUID types.UID,
) (string, error) {
	node, err := r.liveNode(ctx, targetName)
	switch {
	case err == nil && node.UID == nodeUID:
		return targetName, nil
	case err == nil, errors.Is(err, errCannotAct):
		// The name exists with another UID - the annotation moved or the
		// Node was replaced - or no Node with the name exists. Both fall
		// through to the UID scan.
	default:
		return "", err
	}
	nodes, err := r.listAllNodesLive(ctx)
	if err != nil {
		return "", err
	}
	for i := range nodes {
		if nodes[i].UID == nodeUID {
			return nodes[i].Name, nil
		}
	}
	return "", nil
}

// listAllNodesLive pages through every Node in the cluster. A result is
// usable only when the last page reports no continuation: an incomplete list
// never establishes the gone-or-replaced exception.
func (r *SBRRemediationReconciler) listAllNodesLive(ctx context.Context) ([]corev1.Node, error) {
	nodes := []corev1.Node{}
	token := ""
	for {
		var page corev1.NodeList
		if err := r.apiReader.List(ctx, &page, client.Continue(token)); err != nil {
			return nil, fmt.Errorf("list Nodes to resolve the bound Node: %w", err)
		}
		nodes = append(nodes, page.Items...)
		if page.Continue == "" {
			return nodes, nil
		}
		token = page.Continue
	}
}

// listAllRequestsLive pages through every remediation request across all
// namespaces. A result is usable only when the last page reports no
// continuation: an incomplete list never authorizes an absence or an
// ordering decision.
func (r *SBRRemediationReconciler) listAllRequestsLive(
	ctx context.Context,
) ([]medik8sv1alpha1.StorageBasedRemediation, error) {
	requests := []medik8sv1alpha1.StorageBasedRemediation{}
	token := ""
	for {
		var page medik8sv1alpha1.StorageBasedRemediationList
		if err := r.apiReader.List(ctx, &page, client.Continue(token)); err != nil {
			return nil, fmt.Errorf("list requests across namespaces: %w", err)
		}
		requests = append(requests, page.Items...)
		if page.Continue == "" {
			return requests, nil
		}
		token = page.Continue
	}
}

// canRelease returns the check that runs before a release write. Unlike canAct
// it allows a deleting request: release is the path that lets deletion finish.
// The request must still exist and must not have been replaced.
func (r *SBRRemediationReconciler) canRelease(key types.NamespacedName, crUID types.UID) noderestrictions.Eligible {
	return func(ctx context.Context, _ *corev1.Node, _ noderestrictions.Record) error {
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
		if current.DeletionTimestamp.IsZero() {
			retired, err := r.bindingRetired(ctx, current)
			if err != nil {
				return err
			}
			if !retired {
				return fmt.Errorf("%w: request %s is not deleting and its assignment is active", errCannotAct, key)
			}
		}
		return nil
	}
}

// canReleaseBootApplicable extends canRelease with the live boot-release
// selection: the writer runs it after every fresh read, so a conflict or a
// lost response re-decides applicability from live requests instead of
// trusting the selection of an earlier attempt.
func (r *SBRRemediationReconciler) canReleaseBootApplicable(
	key types.NamespacedName, crUID types.UID, nodeName string,
) noderestrictions.Eligible {
	release := r.canRelease(key, crUID)
	return func(ctx context.Context, node *corev1.Node, record noderestrictions.Record) error {
		if err := release(ctx, node, record); err != nil {
			return err
		}
		applicable, err := r.bootReleaseApplicable(ctx, key, crUID, nodeName)
		if err != nil {
			return err
		}
		if !applicable {
			return fmt.Errorf("%w: another live request precedes this one for the original Node",
				errCannotAct)
		}
		return nil
	}
}

// bootReleaseApplicable reports whether the request with key and crUID is the
// live request that would act on the original Node, under the SAME episode
// selection the claim path uses: requests match by the target name they
// CURRENTLY carry, ordered by creation time and UID. A request whose target
// annotation moved away no longer acts on the original Node - the claim path
// lets a newer request take the Node over - so it cannot release the boot
// restriction either; its own recorded restrictions still leave through the
// saved-UID release. A request that never bound counts through the target
// name it carries.
func (r *SBRRemediationReconciler) bootReleaseApplicable(
	ctx context.Context, key types.NamespacedName, crUID types.UID, nodeName string,
) (bool, error) {
	current := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := r.apiReader.Get(ctx, key, current); err != nil {
		if apierrors.IsNotFound(err) {
			return false, fmt.Errorf("%w: request %s no longer exists", errCannotAct, key)
		}
		return false, fmt.Errorf("get request %s: %w", key, err)
	}
	if current.UID != crUID {
		return false, fmt.Errorf("%w: request %s was replaced", errCannotAct, key)
	}
	// The request must still target the original Node by its current name:
	// an annotation that moved the target elsewhere moved the episode with
	// it, and whatever request now targets this Node is the one that would
	// act here.
	if targetNodeName(current) != nodeName {
		return false, nil
	}
	all, err := r.listAllRequestsLive(ctx)
	if err != nil {
		return false, fmt.Errorf("list requests for the boot-release selection: %w", err)
	}
	for i := range all {
		other := &all[i]
		if other.UID == current.UID {
			continue
		}
		if targetNodeName(other) != nodeName {
			continue
		}
		if isOlderRequest(other, current) {
			// An older live request still targets the original Node:
			// whether it is active or itself deleting, this request is not
			// the one that may release the boot restriction and the rejoin
			// condition.
			return false, nil
		}
	}
	return true, nil
}

// releaseBlockPerNode releases the restrictions that the deleting request
// owns, releases the applicable boot restrictions, and removes the finalizer,
// so the deletion can finish. Every attempt starts from the live deleting CR
// and resolves the original Node by the saved UID. The writer releases only
// restrictions whose owner is this request - or, for an unreadable record,
// what the current-episode assumption permits - so a release that arrives late
// cannot remove what a newer request owns.
func (r *SBRRemediationReconciler) releaseBlockPerNode(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(remediation, SBRRemediationFinalizer) {
		return ctrl.Result{}, nil
	}
	if nodeUID := remediation.Status.NodeUID; nodeUID != "" {
		// The request releases the Node it is BOUND to. The current target
		// name is not enough: the node-name annotation can change after the
		// cordon, and releasing under the new name would leave the bound
		// Node cordoned. Resolve the name by the saved UID first.
		nodeName, err := r.boundNodeName(ctx, targetNodeName(remediation), nodeUID)
		if err != nil {
			return ctrl.Result{}, err
		}
		if nodeName != "" {
			if err := r.releaseOnOriginalNode(ctx, remediation, nodeName, nodeUID); err != nil {
				return ctrl.Result{}, err
			}
		}
		// An empty resolved name means live reads and the complete UID search
		// confirmed the original Node is gone or replaced: nothing of this
		// request's Node remains to release. An empty saved Node UID - a
		// request that never bound - never authorizes a Node mutation either.
	}
	if err := r.removeRequestFinalizer(ctx, remediation); err != nil {
		return requeueOnConflict(err)
	}
	return ctrl.Result{}, nil
}

// releaseOnOriginalNode completes the required release writes on the live Node
// that carries the saved UID. The rejoin condition leaves through a
// conditional Node-status write first, so an interrupted release can resume
// from the partial state: the main-resource write that follows re-runs every
// check against live Node and request state, and the required results are
// confirmed before the caller reaches the finalizer.
func (r *SBRRemediationReconciler) releaseOnOriginalNode(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeName string,
	nodeUID types.UID,
) error {
	// Boot applicability is decided from live request selection for the
	// original Node: only the request that would act on the Node may release
	// its boot restriction and its rejoin condition. A pending request that
	// deletes releases only its own readable matching owner fields.
	applicable, err := r.bootReleaseApplicable(ctx,
		client.ObjectKeyFromObject(remediation), remediation.UID, nodeName)
	if err != nil {
		return err
	}
	if applicable {
		if err := r.releaseRejoinCondition(ctx, remediation, nodeName, nodeUID); err != nil {
			return err
		}
	}

	key := client.ObjectKeyFromObject(remediation)
	check := r.canRelease(key, remediation.UID)
	if applicable {
		check = r.canReleaseBootApplicable(key, remediation.UID, nodeName)
	}
	var assumed bool
	var releaseErr error
	if applicable {
		// The request that would act on the Node releases through the
		// episode operation: the current-episode assumption for an
		// unreadable record and the keyed boot-cordon removal belong to it.
		assumed, releaseErr = r.nodeWriter.ReleaseForEpisode(ctx, nodeName, nodeUID, remediation.UID, check)
	} else {
		// A deletion that does not own the Node's episode - a pending
		// request behind an older one, or a request whose target annotation
		// moved away - releases only its own readable matching owner fields,
		// with the keyed-cordon precaution: an unreadable record is never
		// assumed, the boot key is never touched, and an owned cordon the
		// boot unit's key also carries stays in place, because this release
		// may not remove that key.
		releaseErr = r.nodeWriter.ReleaseOrphaned(ctx, nodeName, nodeUID, remediation.UID, check)
	}
	if releaseErr != nil {
		switch {
		case apierrors.IsNotFound(releaseErr), errors.Is(releaseErr, noderestrictions.ErrNodeReplaced):
			// The name lost the UID between the resolution and the write. A
			// write error - including NotFound from an uncertain write -
			// never establishes absence by itself: resolve the original Node
			// through live reads again.
			vanished, resolveErr := r.originalNodeVanished(ctx, remediation, nodeUID)
			if resolveErr != nil {
				return resolveErr
			}
			if vanished {
				return nil
			}
			// The original Node still lives under a live name: a fresh
			// release attempt resolves and releases there.
			return fmt.Errorf("release Node %q: %w", nodeName, releaseErr)
		case apierrors.IsConflict(releaseErr):
			// The Writer exhausted its own retries. Keep the conflict out of
			// the request-write retry loop and let the reconcile queue back
			// off into a fresh release attempt.
			return fmt.Errorf("release Node %q: %v", nodeName, releaseErr)
		default:
			return fmt.Errorf("release Node %q: %w", nodeName, releaseErr)
		}
	}
	r.reportAssumedOwnership(remediation, nodeName, "the release", assumed)

	if applicable {
		return r.confirmBootRelease(ctx, remediation, nodeName, nodeUID)
	}
	return nil
}

// originalNodeVanished re-resolves the original Node through live reads. Only
// this live evidence - the name without the UID and a complete UID search with
// no find - establishes the gone-or-replaced exception. A failed or incomplete
// search reports an error instead.
func (r *SBRRemediationReconciler) originalNodeVanished(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeUID types.UID,
) (bool, error) {
	resolved, err := r.boundNodeName(ctx, targetNodeName(remediation), nodeUID)
	if err != nil {
		return false, err
	}
	return resolved == "", nil
}

// releaseRejoinCondition removes the SBRRejoinPending condition of the
// original Node through one conditional Node-status write. Every attempt -
// the first and every conflict retry - repeats the live CR identity,
// deletion, and applicability checks before the write: a Node version
// precondition says nothing about the separate request, and the selection
// that authorized the boot release can change under it. The write never
// touches the cordon: a Node whose cordon has no boot key keeps it in every
// case, and the main-resource release owns every cordon change. A failed
// required write stops the release, so the finalizer stays until a later
// attempt confirms the removal.
func (r *SBRRemediationReconciler) releaseRejoinCondition(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeName string,
	nodeUID types.UID,
) error {
	for attempt := 1; ; attempt++ {
		// The fresh request checks precede every status write: the expected
		// identity, the deleting state, and the live boot-release selection
		// decide again from data this attempt read itself.
		live, err := r.liveCleanupRequest(ctx, remediation)
		if err != nil {
			if errors.Is(err, errCannotAct) {
				// Gone or replaced: nothing authorizes a condition write in
				// this request's name anymore.
				return nil
			}
			return err
		}
		if live.DeletionTimestamp.IsZero() {
			retired, err := r.bindingRetired(ctx, live)
			if err != nil {
				return err
			}
			if !retired {
				return fmt.Errorf("%w: request %s is not deleting and its assignment is active",
					errCannotAct, client.ObjectKeyFromObject(remediation))
			}
		}
		applicable, err := r.bootReleaseApplicable(ctx,
			client.ObjectKeyFromObject(remediation), remediation.UID, nodeName)
		if err != nil {
			return err
		}
		if !applicable {
			// Another live request precedes this one: the boot release is
			// that request's to finish, and a fresh reconcile re-decides
			// this one's whole path.
			return fmt.Errorf("%w: the boot release of Node %q is no longer this request's to finish",
				errCannotAct, nodeName)
		}

		node, err := r.liveNode(ctx, nodeName)
		if err != nil {
			if errors.Is(err, errCannotAct) {
				return r.releaseAfterVanishedNode(ctx, remediation, nodeUID, err)
			}
			return err
		}
		if node.UID != nodeUID {
			return r.releaseAfterVanishedNode(ctx, remediation, nodeUID,
				fmt.Errorf("node %q has UID %q, not %q", nodeName, node.UID, nodeUID))
		}
		conditions, removed := withoutRejoinCondition(node.Status.Conditions)
		if !removed {
			return nil
		}
		patch := client.MergeFromWithOptions(node.DeepCopy(), client.MergeFromWithOptimisticLock{})
		node.Status.Conditions = conditions
		if err := r.Status().Patch(ctx, node, patch); err != nil {
			if apierrors.IsConflict(err) && attempt < requestWriteAttempts {
				continue
			}
			return fmt.Errorf("remove the %s condition of Node %q: %w",
				bootunit.RejoinConditionType, nodeName, err)
		}
		return nil
	}
}

// releaseAfterVanishedNode settles a failed identity check during release:
// the live evidence of boundNodeName decides, not the failed check.
func (r *SBRRemediationReconciler) releaseAfterVanishedNode(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeUID types.UID,
	cause error,
) error {
	vanished, err := r.originalNodeVanished(ctx, remediation, nodeUID)
	if err != nil {
		return err
	}
	if vanished {
		// Live reads confirmed the original Node is gone or replaced: the
		// boot restriction left with it.
		return nil
	}
	return cause
}

// confirmBootRelease confirms the required boot results on the live Node
// before the finalizer write: the rejoin condition is gone, and the boot key
// is gone - or another readable cordon owner holds the keyed cordon that
// stays preserved with it. An unconfirmed result stops the release here, so
// the finalizer stays until a fresh attempt completes from live state.
func (r *SBRRemediationReconciler) confirmBootRelease(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, nodeName string,
	nodeUID types.UID,
) error {
	node, err := r.liveNode(ctx, nodeName)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			return r.releaseAfterVanishedNode(ctx, remediation, nodeUID, err)
		}
		return err
	}
	if node.UID != nodeUID {
		return r.releaseAfterVanishedNode(ctx, remediation, nodeUID,
			fmt.Errorf("node %q has UID %q, not %q", nodeName, node.UID, nodeUID))
	}
	if hasRejoinCondition(node) {
		return fmt.Errorf("the %s condition of Node %q was not confirmed removed",
			bootunit.RejoinConditionType, nodeName)
	}
	if _, keyed := node.Annotations[bootunit.RejoinCordonAnnotation]; !keyed {
		return nil
	}
	if raw, found := node.Annotations[noderestrictions.AnnotationKey]; found {
		if record, err := noderestrictions.Decode(raw); err == nil &&
			record.CordonOwnerUID != "" && record.CordonOwnerUID != remediation.UID {
			// Another readable cordon owner keeps the keyed cordon: the
			// preserved restriction is the confirmed result.
			return nil
		}
	}
	return fmt.Errorf("the keyed cordon of Node %q was not confirmed released", nodeName)
}

// withoutRejoinCondition returns the conditions without the SBRRejoinPending
// entry, and whether one was present. hasRejoinCondition is the plain
// presence check the confirmation uses.
func hasRejoinCondition(node *corev1.Node) bool {
	for _, condition := range node.Status.Conditions {
		if condition.Type == bootunit.RejoinConditionType {
			return true
		}
	}
	return false
}

func withoutRejoinCondition(conditions []corev1.NodeCondition) ([]corev1.NodeCondition, bool) {
	kept := make([]corev1.NodeCondition, 0, len(conditions))
	removed := false
	for _, condition := range conditions {
		if condition.Type == bootunit.RejoinConditionType {
			removed = true
			continue
		}
		kept = append(kept, condition)
	}
	return kept, removed
}

// removeRequestFinalizer removes the SBR finalizer, which lets the deletion
// finish. It starts from a live read of the request: the expected UID, the
// finalizer's presence, and the live version decide whether a mutation is
// still needed and condition the write. A missing request, a replacement, or
// an already absent finalizer needs no stale mutation, and other finalizers
// stay untouched. Every failed response - conflicts included - returns to a
// fresh release attempt, which repeats the whole release check from live
// state before another finalizer patch.
func (r *SBRRemediationReconciler) removeRequestFinalizer(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) error {
	live, err := r.liveCleanupRequest(ctx, remediation)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			// Gone or replaced: nothing of this request remains that a
			// finalizer write could still act on.
			return nil
		}
		return err
	}
	if !controllerutil.ContainsFinalizer(live, SBRRemediationFinalizer) {
		return nil
	}
	patch := client.MergeFromWithOptions(live.DeepCopy(), client.MergeFromWithOptimisticLock{})
	controllerutil.RemoveFinalizer(live, SBRRemediationFinalizer)
	return r.Patch(ctx, live, patch)
}
