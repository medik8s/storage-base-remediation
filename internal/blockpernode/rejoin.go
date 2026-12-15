package blockpernode

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/annotations"
	"github.com/medik8s/common/pkg/boundary"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

const outOfServiceTaint = "node.kubernetes.io/out-of-service"

// ArmingClearer removes the journal decision after a successful release.
type ArmingClearer interface {
	ClearArmingState(context.Context) error
}

// ArmingKeeper reads and clears the journal decision. The rejoin release
// prefers a keeper: it removes only the decision recorded for this Node, so
// a retry cannot remove a newer decision from a different incident.
type ArmingKeeper interface {
	ArmingClearer
	ReadArmingState(context.Context) (*bootunit.ArmingState, error)
	// ClearArmingStateFor removes the recorded decision only while it still
	// matches the expected one, atomically. The release's cleanup uses it so
	// a decision recorded after the release's read keeps its protection.
	ClearArmingStateFor(context.Context, *bootunit.ArmingState) (bool, error)
}

// RejoinReleaser releases the boot unit's keyed cordon after sustained healthy
// storage when no remediation CR claimed the Node. A peer owns the release
// whenever a CR exists, so this path must do nothing in that case.
type RejoinReleaser struct {
	Trust          *boundary.Trust
	Client         client.Client
	NodeName       string
	NodeUID        string
	Journal        ArmingClearer
	RecoveryPeriod time.Duration
	HealthyFor     func() (time.Duration, bool)
	// BootID reports the host's current boot ID. The arming cleanup uses it
	// to leave same-boot decisions alone: a decision recorded in the boot
	// that is still running is a pending reset owned by the reboot manager,
	// never a stale rejoin record.
	BootID func() string
	Log    logr.Logger

	// beforeFinalWrite runs after the condition write and immediately before
	// the fresh pre-write checks. Tests use it to change the cluster state
	// in the window the fresh checks must cover.
	beforeFinalWrite func(context.Context)
	injected         bool
}

// Release returns true only after it removed the condition, the keyed cordon
// and the journal arming state. Every interrupted write leaves a state the
// next cycle can safely redo.
func (r *RejoinReleaser) Release(ctx context.Context) (bool, error) {
	if r.Trust == nil {
		return false, fmt.Errorf("rejoin release requires namespace trust")
	}
	if r.Client == nil || r.NodeName == "" {
		return false, fmt.Errorf("rejoin releaser has no client or node name")
	}
	// An unverified Node binding cannot establish that the keyed cordon
	// belongs to this enrolled Node. Postpone the release until the
	// enrollment path re-establishes the identity; a same-named replacement
	// Node must never be uncordoned on identity borrowed from the name.
	if r.NodeUID == "" {
		return false, nil
	}
	node := &corev1.Node{}
	if err := r.Client.Get(ctx, client.ObjectKey{Name: r.NodeName}, node); err != nil {
		return false, fmt.Errorf("read node %s: %w", r.NodeName, err)
	}
	if !node.Spec.Unschedulable {
		return r.releasedNodeCleanup(ctx)
	}
	if node.Annotations[bootunit.RejoinCordonAnnotation] == "" {
		return false, nil
	}
	if !r.guardsHold(node) {
		return false, nil
	}
	claimed, err := r.claimedByRemediation(ctx, node)
	if err != nil {
		return false, err
	}
	if claimed || !r.healthyForPeriod() {
		return false, nil
	}
	// Read the decision this release is about to finish BEFORE the Node
	// writes: the clear at the end removes exactly this decision, so a
	// newer incident recorded later keeps its record. An unreadable record
	// postpones the whole release: proceeding blind would end in a clear
	// that cannot show WHAT it clears, and a retry one cycle later is
	// always available.
	expected, armingErr := r.readArming(ctx)
	if armingErr != nil {
		r.Log.Error(armingErr, "Cannot read the arming state before the release write; postponing the release")
		return false, nil
	}
	if r.isPendingReset(expected) {
		// A decision recorded in the boot that is still running means a
		// protected reset is in flight. Uncordoning now would release the
		// Node before the reboot that the decision already charged for.
		return false, nil
	}
	if err := r.clearRejoinCondition(ctx, node); err != nil {
		return false, err
	}
	// The status write takes time; a storage failure while it was in flight
	// invalidates the recovery evidence. Keep the cordon and retry.
	if !r.healthyForPeriod() {
		return false, nil
	}
	if r.beforeFinalWrite != nil {
		r.beforeFinalWrite(ctx)
	}
	released, err := r.writeFinalRelease(ctx, node)
	if err != nil || !released {
		return released, err
	}
	return r.finishArming(ctx, expected)
}

// readArming returns the recorded arming state when the journal can show it.
func (r *RejoinReleaser) readArming(ctx context.Context) (*bootunit.ArmingState, error) {
	keeper, ok := r.Journal.(ArmingKeeper)
	if !ok {
		return nil, nil
	}
	return keeper.ReadArmingState(ctx)
}

// isPendingReset reports whether arming is a decision recorded in the boot
// that is still running: a reset the reboot manager owns and must complete.
// It requires positive evidence - an armed record plus a matching, readable
// current boot ID - so an unreadable boot ID never blocks a release whose
// record is stale by every other measure.
func (r *RejoinReleaser) isPendingReset(arming *bootunit.ArmingState) bool {
	if arming == nil || arming.Phase != bootunit.PhaseArmed || r.BootID == nil {
		return false
	}
	current := r.BootID()
	return current != "" && arming.BeforeBootID != "" && arming.BeforeBootID == current
}

// guardsHold reports whether the node-local release guards hold on node:
// the Node UID matches the verified binding, the OutOfService taint is
// absent, and no remediation CR owns a restriction (an unreadable owner
// record is unknown ownership, and unknown never releases).
func (r *RejoinReleaser) guardsHold(node *corev1.Node) bool {
	if r.NodeUID != "" && string(node.UID) != r.NodeUID {
		return false
	}
	for _, taint := range node.Spec.Taints {
		if taint.Key == outOfServiceTaint {
			return false
		}
	}
	if raw, found := node.Annotations[noderestrictions.AnnotationKey]; found {
		record, err := noderestrictions.Decode(raw)
		if err != nil || record.CordonOwnerUID != "" {
			return false
		}
	}
	return true
}

// clearRejoinCondition removes the SBRRejoinPending condition when present.
func (r *RejoinReleaser) clearRejoinCondition(ctx context.Context, node *corev1.Node) error {
	conditions := make([]corev1.NodeCondition, 0, len(node.Status.Conditions))
	removed := false
	for _, condition := range node.Status.Conditions {
		if condition.Type == bootunit.RejoinConditionType {
			removed = true
			continue
		}
		conditions = append(conditions, condition)
	}
	if !removed {
		return nil
	}
	node.Status.Conditions = conditions
	if err := r.Client.Status().Update(ctx, node); err != nil {
		return fmt.Errorf("clear %s: %w", bootunit.RejoinConditionType, err)
	}
	return nil
}

// writeFinalRelease repeats the guards and the claim live before the
// uncordon write. CR creation does not change the Node's resource version,
// so a CR that appeared after an earlier check is only visible through this
// fresh read. Design 5.9 requires a fresh check before each write; the race
// after THIS check belongs to peer reconciliation.
func (r *RejoinReleaser) writeFinalRelease(ctx context.Context, node *corev1.Node) (bool, error) {
	fresh := &corev1.Node{}
	if err := r.Client.Get(ctx, client.ObjectKey{Name: r.NodeName}, fresh); err != nil {
		return false, fmt.Errorf("reread node %s before the release write: %w", r.NodeName, err)
	}
	if fresh.UID != node.UID || !fresh.Spec.Unschedulable ||
		fresh.Annotations[bootunit.RejoinCordonAnnotation] == "" ||
		!r.guardsHold(fresh) {
		return false, nil
	}
	freshClaims, err := r.claimedByRemediation(ctx, fresh)
	if err != nil {
		return false, err
	}
	if freshClaims || !r.healthyForPeriod() {
		return false, nil
	}
	fresh.Spec.Unschedulable = false
	delete(fresh.Annotations, bootunit.RejoinCordonAnnotation)
	if err := r.Client.Update(ctx, fresh); err != nil {
		return false, fmt.Errorf("uncordon %s and remove %s: %w",
			r.NodeName, bootunit.RejoinCordonAnnotation, err)
	}
	return true, nil
}

// releasedNodeCleanup runs when the Node is already schedulable: the cordon
// was released in an earlier cycle and only the arming cleanup may still be
// pending. Only a journal that can show the recorded decision can prove
// that; the cleanup finishes only a decision recorded in an earlier boot for
// this Node - a decision from the boot that is still running is a pending
// reset owned by the reboot manager, never a stale rejoin record.
func (r *RejoinReleaser) releasedNodeCleanup(ctx context.Context) (bool, error) {
	keeper, ok := r.Journal.(ArmingKeeper)
	if !ok {
		return false, nil
	}
	arming, err := keeper.ReadArmingState(ctx)
	if err != nil {
		r.Log.Error(err, "Cannot read the arming state for the rejoin cleanup; retrying")
		return false, nil
	}
	if arming == nil || arming.Phase != bootunit.PhaseArmed {
		return false, nil
	}
	if arming.NodeUID != "" && r.NodeUID != "" && arming.NodeUID != r.NodeUID {
		return false, nil
	}
	if r.isPendingReset(arming) {
		return false, nil
	}
	return r.finishArming(ctx, arming)
}

// finishArming clears the recorded arming state and reports completion only
// after the cleanup succeeds. It removes EXACTLY the decision this release
// read - atomically, through the conditional clear - so a decision recorded
// after the read keeps its record. A release that read no decision clears
// nothing: an unseen record is never this release's to remove. A failed
// clear keeps the release unfinished: the next cycle reaches the cleanup
// again even though the Node is already schedulable.
func (r *RejoinReleaser) finishArming(ctx context.Context, expected *bootunit.ArmingState) (bool, error) {
	if r.Journal == nil || expected == nil {
		// Nothing was read, so there is nothing this release was shown to
		// finish: clearing unread state could remove a newer decision that
		// appeared after the read.
		return true, nil
	}
	keeper, ok := r.Journal.(ArmingKeeper)
	if !ok {
		// The journal cannot show the recorded decision, so it can never
		// prove WHAT a clear would remove.
		return true, nil
	}
	cleared, err := keeper.ClearArmingStateFor(ctx, expected)
	if err != nil {
		r.Log.Error(err, "The cordon is released but the arming state was not cleared; retrying on the next cycle")
		return false, nil
	}
	if !cleared {
		r.Log.Info("The recorded arming state was replaced or already removed; this release has nothing left to clear",
			"incidentID", expected.IncidentID)
	}
	return true, nil
}

func (r *RejoinReleaser) healthyForPeriod() bool {
	if r.HealthyFor == nil {
		return false
	}
	healthyFor, ok := r.HealthyFor()
	return ok && healthyFor >= r.RecoveryPeriod
}

func (r *RejoinReleaser) claimedByRemediation(ctx context.Context, node *corev1.Node) (bool, error) {
	if r.Trust == nil {
		return false, fmt.Errorf("rejoin claims require namespace trust")
	}
	list := &v1alpha1.StorageBasedRemediationList{}
	if err := r.Client.List(ctx, list); err != nil {
		return false, fmt.Errorf("list remediation CRs: %w", err)
	}
	for _, cr := range list.Items {
		if !r.Trust.IsTrusted(cr.Namespace) {
			continue
		}
		// The same target resolution the remediation controller applies:
		// the NHC node-name annotation with a generated request name is how
		// requests normally arrive, so the CR's own name alone proves
		// nothing.
		if requestedNodeName(&cr) == r.NodeName {
			return true, nil
		}
		if r.NodeUID != "" && string(cr.Status.NodeUID) == r.NodeUID {
			return true, nil
		}
		if node.UID != "" && string(cr.Status.NodeUID) == string(node.UID) {
			return true, nil
		}
	}
	return false, nil
}

// requestedNodeName mirrors the controller's targetNodeName rule: the
// remediation request targets the Node named in the node-name annotation,
// falling back to the request's own name when the annotation is absent.
func requestedNodeName(remediation *v1alpha1.StorageBasedRemediation) string {
	if name := remediation.Annotations[annotations.NodeNameAnnotation]; name != "" {
		return name
	}
	return remediation.Name
}
