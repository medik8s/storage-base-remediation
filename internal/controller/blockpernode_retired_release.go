package controller

import (
	"context"
	"errors"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// assignmentRetiredOn reports whether the Node's assignment to the
// configuration is no longer Active. An unreadable assignment, or one to
// another configuration, is not retired.
func assignmentRetiredOn(node *corev1.Node, configUID types.UID) bool {
	owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
	return err == nil && owner.NodeUID == node.UID && owner.ConfigUID == configUID &&
		owner.Phase != blockpernode.Active
}

// bindingRetired reports whether the request is bound to a retiring assignment:
// the bound configuration is gone or deleting, or the original Node's assignment
// to it is no longer Active. A request that never bound is not retired.
func (r *SBRRemediationReconciler) bindingRetired(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) (bool, error) {
	configUID, nodeUID := remediation.Status.ConfigUID, remediation.Status.NodeUID
	if configUID == "" || nodeUID == "" {
		return false, nil
	}
	config, err := r.configByUID(ctx, configUID)
	if errors.Is(err, errCannotAct) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !config.DeletionTimestamp.IsZero() {
		return true, nil
	}
	nodeName, err := r.boundNodeName(ctx, targetNodeName(remediation), nodeUID)
	if err != nil || nodeName == "" {
		return false, err
	}
	node, err := r.liveNode(ctx, nodeName)
	if errors.Is(err, errCannotAct) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return assignmentRetiredOn(node, configUID), nil
}

// releaseRetiredBinding releases what the request owns under a retired
// assignment. Another peer's write can commit after the finalizer went, so a
// request without the finalizer still releases its own restrictions. It never
// touches the boot unit's keyed cordon: that can belong to a later assignment.
func (r *SBRRemediationReconciler) releaseRetiredBinding(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation,
) (ctrl.Result, error) {
	if hasFinalizer(remediation) {
		return r.releaseBlockPerNode(ctx, remediation)
	}
	nodeUID := remediation.Status.NodeUID
	nodeName, err := r.boundNodeName(ctx, targetNodeName(remediation), nodeUID)
	if err != nil || nodeName == "" {
		return ctrl.Result{}, err
	}
	node, err := r.liveNode(ctx, nodeName)
	if errors.Is(err, errCannotAct) {
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	record, err := noderestrictions.Decode(node.Annotations[noderestrictions.AnnotationKey])
	if err != nil || (record.CordonOwnerUID != remediation.UID && record.OOSOwnerUID != remediation.UID) {
		// Nothing on the Node is readably owned by this request.
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, r.nodeWriter.ReleaseOrphaned(ctx, nodeName, nodeUID, remediation.UID,
		r.canRelease(client.ObjectKeyFromObject(remediation), remediation.UID))
}
