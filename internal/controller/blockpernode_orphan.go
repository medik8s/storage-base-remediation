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

// CR-independent Node work: a Node whose ownership record names remediation
// CRs that no longer exist anywhere. The Node watch schedules this work with
// a key of its own - an empty namespace and the Node name - so no surviving
// request is needed to release an orphaned restriction. Every decision reads
// live: the owner absence check lists requests across all namespaces, the
// Node is reread before the release, and the strict writer re-runs the whole
// check after every fresh read, including after a conflict. Unreadable or
// missing ownership supplies no orphan owner, and nothing here releases the
// boot unit's keyed cordon or its condition: those carry no CR owner UID and
// stay with the local no-CR release path.

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// nodeHasSavedOwners reports whether the observed Node's ownership record
// names a saved owner. Unreadable ownership supplies no orphan owner: the
// orphan route never guesses, and only a live eligible episode write may
// replace the record.
func nodeHasSavedOwners(node *corev1.Node) bool {
	raw, found := node.Annotations[noderestrictions.AnnotationKey]
	if !found {
		return false
	}
	record, err := noderestrictions.Decode(raw)
	if err != nil {
		return false
	}
	return record.CordonOwnerUID != "" || record.OOSOwnerUID != ""
}

// reconcileOrphanNode handles the reconciliation key that the Node watch
// schedules for Node work: the key has an empty namespace and carries the
// Node name. It releases the restrictions whose saved owner has no live
// remediation CR anywhere in the cluster. The route runs only in
// BlockPerNode mode, before the request fetch: the request watches keep
// their namespaced keys, and the two kinds of key cannot collide.
func (r *SBRRemediationReconciler) reconcileOrphanNode(ctx context.Context, nodeName string) (ctrl.Result, error) {
	// The live Node comes first, and its UID is captured before any owner is
	// checked: a name alone never authorizes a mutation, and a replacement
	// Node invalidates every decision made under the old one.
	node, err := r.liveNode(ctx, nodeName)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			// The Node is gone: nothing remains to release.
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	nodeUID := node.UID

	raw, found := node.Annotations[noderestrictions.AnnotationKey]
	if !found {
		return ctrl.Result{}, nil
	}
	record, err := noderestrictions.Decode(raw)
	if err != nil {
		// Unreadable ownership supplies no orphan owner. A live eligible
		// episode write decides the record, never this route.
		return ctrl.Result{}, nil
	}

	for _, ownerUID := range []types.UID{record.CordonOwnerUID, record.OOSOwnerUID} {
		if ownerUID == "" {
			continue
		}
		if err := r.releaseOrphanedOwner(ctx, nodeName, nodeUID, ownerUID); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{}, nil
}

// releaseOrphanedOwner releases the bookkeeping of one saved owner that no
// live remediation CR carries, preserving a keyed cordon of the boot unit:
// that cordon belongs to the rejoin protocol, which releases it after
// sustained health when no CR claims the Node - a release that applies to a
// nonempty key value only, because a key with an empty value stays under
// the known rejoin deferral - so this release clears the stale owner
// without uncordoning what the boot key still explains.
// Owner absence is confirmed live before the attempt, and the writer's
// eligibility check repeats the complete owner-absence check plus the Node
// identity and matching-owner checks after every fresh Node read. A failed
// or incomplete request list is unknown absence: it stops the release
// instead of permitting one.
func (r *SBRRemediationReconciler) releaseOrphanedOwner(
	ctx context.Context, nodeName string, nodeUID, ownerUID types.UID,
) error {
	absent, err := r.ownerAbsentLive(ctx, ownerUID)
	if err != nil {
		return err
	}
	if !absent {
		return nil
	}
	check := func(ctx context.Context, node *corev1.Node, record noderestrictions.Record) error {
		if node.UID != nodeUID {
			return fmt.Errorf("node %q has UID %q, not the captured %q: a replacement Node changed nothing",
				nodeName, node.UID, nodeUID)
		}
		if record.CordonOwnerUID != ownerUID && record.OOSOwnerUID != ownerUID {
			return fmt.Errorf("node %q no longer names owner %q", nodeName, ownerUID)
		}
		// The complete owner-absence check repeats: a CR that reappeared - or
		// a failed or incomplete list - stops the release before the write.
		absent, err := r.ownerAbsentLive(ctx, ownerUID)
		if err != nil {
			return err
		}
		if !absent {
			return fmt.Errorf("owner %q is live again", ownerUID)
		}
		return nil
	}
	if err := r.nodeWriter.ReleaseOrphaned(ctx, nodeName, nodeUID, ownerUID, check); err != nil {
		if errors.Is(err, noderestrictions.ErrNodeReplaced) {
			// Live read-side evidence from the writer's own read: the name
			// carries another Node, so nothing of the orphaned episode
			// remains to release.
			return nil
		}
		if apierrors.IsNotFound(err) {
			// NotFound reaches here from a read and from an uncertain write:
			// the response alone is not evidence. A live read decides.
			return r.orphanNotFoundEvidence(ctx, nodeName, nodeUID, err)
		}
		return fmt.Errorf("release the orphaned owner %q on Node %q: %w", ownerUID, nodeName, err)
	}
	return nil
}

// orphanNotFoundEvidence settles a NotFound from the orphan's release with a
// live Node read: only the read establishes disappearance or replacement, and
// a Node that still carries the captured UID retains the error for another
// reconciliation.
func (r *SBRRemediationReconciler) orphanNotFoundEvidence(
	ctx context.Context, nodeName string, nodeUID types.UID, cause error,
) error {
	node, err := r.liveNode(ctx, nodeName)
	if err != nil {
		if errors.Is(err, errCannotAct) {
			// A live read confirms the name carries no Node: nothing of the
			// orphaned episode remains.
			return nil
		}
		return err
	}
	if node.UID != nodeUID {
		// A replacement Node holds restrictions of its own episode: nothing
		// of the orphaned one remains on it.
		return nil
	}
	// The same Node still lives, so the write failed without the Node
	// disappearing: retain the error for a fresh reconciliation.
	return fmt.Errorf("release the orphaned owner on Node %q: %w", nodeName, cause)
}

// ownerAbsentLive reports whether no live remediation CR in any trusted
// namespace carries the owner UID. A live CR that is itself deleting still
// counts as live: its own release path finishes its deletion, and a
// same-name replacement with another UID never keeps the old UID alive.
// Only a complete list of trusted requests answers - every page, no continuation left
// and a failed one is an unknown that the caller treats as no permission to
// release.
func (r *SBRRemediationReconciler) ownerAbsentLive(
	ctx context.Context, ownerUID types.UID,
) (bool, error) {
	all, err := r.listAllRequestsLive(ctx)
	if err != nil {
		return false, fmt.Errorf("list requests to check owner %q: %w", ownerUID, err)
	}
	for i := range all {
		if all[i].UID == ownerUID {
			return false, nil
		}
	}
	return true, nil
}
