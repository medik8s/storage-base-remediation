/*
Copyright 2026.

Licensed under the License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package bootunit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/medik8s/common/pkg/nodeidentity"
)

// NodeClient is the subset of the node identity client the cordon-and-announce
// path needs. It is an interface so the retry behavior can be tested without
// an API server; production code passes a *nodeidentity.Client. Both write
// methods carry the resourceVersion of the snapshot the write was derived
// from, which the API server enforces together with the configured Node UID:
// a write cannot land on a Node revision that changed after that snapshot.
type NodeClient interface {
	GetOwnNode(ctx context.Context) (*nodeidentity.Node, error)
	PatchUnschedulableWithAnnotationsAtVersion(ctx context.Context, unschedulable bool, rv string, annotations map[string]string) (*nodeidentity.Node, error)
	PatchOwnNodeConditionAtVersion(ctx context.Context, rv string, cond nodeidentity.Condition) (*nodeidentity.Node, error)
}

// ErrForeignCordon reports that the Node is already cordoned by an owner
// other than SBR. The unit claims nothing in that case: stamping its
// ownership key on a foreign cordon would make the release protocol uncordon
// somebody else's restriction.
var ErrForeignCordon = errors.New("bootunit: the node is cordoned by another owner; not claiming it")

// ErrCordonReleased reports that the release protocol - a peer at CR cleanup,
// or the local rejoin release - removed the keyed cordon this unit wrote
// while it was still retrying. The incident the boot was armed for is over,
// and a cordon re-imposed now would strand the Node with no writer left to
// release it: the unit claims nothing more and the boot completes.
var ErrCordonReleased = errors.New("bootunit: the release protocol removed the keyed cordon during the boot; nothing to re-impose")

// Service provides the cordon-and-announce behavior the boot unit performs
// when the arming decision is Armed. It is separate from the arming logic so
// that the decision can be tested without any API interaction.
type Service struct {
	client NodeClient
}

// NewService creates a boot unit service from a node identity client. The
// client must already be configured with the pre-recorded identity
// (node name, expected UID, direct API endpoint, cert/key/CA paths).
func NewService(client NodeClient) *Service {
	return &Service{client: client}
}

// cordonRetryDelay is CordonRetryDelay as a package variable so tests can
// shrink it; production always uses the constant.
var cordonRetryDelay = CordonRetryDelay

// CordonAndAnnounce cordons the node and publishes the SBRRejoinPending
// condition. It retries with bounded backoff because the API may still be
// down at boot. A late cordon costs scheduling isolation, not correctness —
// kubelet is already off (the unit runs Before=kubelet.service).
//
// The cordon and the announcement are retried together: the cordon patch is
// idempotent, so re-applying it while the announcement catches up is
// harmless, and success is reported only once the condition is published —
// the release protocol matches on that condition, and a cordon without its
// announcement is a cordon nobody can explain. The cordon remains the
// safety property either way: it is applied first on every attempt.
//
// Every attempt is gated on a live read of the Node: the cordon write
// carries the resourceVersion that read observed, and the announcement the
// resourceVersion the cordon write returned, so a release that touched the
// Node in between conflicts the cordon write instead of landing. When a
// gate read shows the keyed cordon gone AFTER positive evidence showed it
// standing, the release protocol decided the incident is over, and the loop
// stops — no write of this unit may re-impose what the release just
// removed. The unit cannot read remediation CRs with its node identity, so
// the live keyed cordon itself is the gate's release evidence.
//
// Positive evidence only turns the landed state true: the cordon write
// succeeded, or a gate read or a confirm read observed the boot key on the
// live Node - including a keyed cordon an earlier process of this unit
// wrote, whose removal stops this process the same way. A failed write
// alone never sets it, because an error does not prove the API rejected the
// patch: the cordon can be stored while its response was lost. The error
// path checks the live Node for it - an attempted check, not a guaranteed
// answer, because the confirm read can fail too. Residual, acknowledged:
// a release that completes before this process's first successful keyed
// observation is, from this process's node-level view, indistinguishable
// from a write that never applied. The window runs from the boot's start
// to that first observation, and it stays open across a failed cordon
// write whose confirm read also failed, until the next successful gate.
// It lands in the same acknowledged residual class as the never-landed
// variant, and closing that class needs CR-read RBAC the unit does not
// hold.
//
// incidentID is the remediation incident the arming state was recorded for,
// and may be empty when the boot was armed by a weaker evidence tier. It is
// carried in the condition message ("incident <id>: <reason>"), which is
// what the release protocol matches to confirm it is releasing the incident
// it decided on — the condition's Reason stays a short CamelCase token per
// Kubernetes convention. The same ID is recorded as the value of the
// RejoinCordonAnnotation ownership key, in the same write that cordons.
func (s *Service) CordonAndAnnounce(ctx context.Context, decision ArmingDecision, incidentID string) error {
	var lastErr error
	// cordonLanded reports whether positive evidence shows a keyed hold
	// this process wrote or observed standing: its write succeeded, or a
	// gate read or a confirm read observed the boot key on the live Node -
	// including a key an earlier process of this unit wrote. A failed
	// write never sets it, because an error does not prove the API
	// rejected the patch.
	var cordonLanded bool
	for attempt := 1; attempt <= CordonRetryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("context cancelled before cordon completed: %w", err)
		}

		// The gate: one live read before every attempt, under the same
		// per-call deadline as the writes. It serves as the foreign-cordon
		// check — an administrator may have cordoned (drained) this node
		// before the reboot, and stamping the ownership key on their cordon
		// would make the release protocol uncordon it later — and as the
		// live-state precondition of this attempt's cordon write, which
		// carries the resourceVersion this read observed; the announcement
		// follows on the revision the cordon write returns. The read runs
		// per attempt and its cost is bounded like any other call; the
		// CordonTotalBudget math stays the nominal schedule (delays plus
		// one in-flight call), because the deadline on the context, not the
		// call count, is the hard bound — a slow API yields fewer
		// attempts, not a longer run.
		var attemptErr error
		current, gateErr := s.gateRead(ctx)
		if gateErr != nil {
			// Never write on state this process did not read: the failed
			// gate read fails the attempt like any other failure.
			attemptErr = fmt.Errorf("gate read: %w", gateErr)
		} else {
			_, keyed := current.Metadata.Annotations[RejoinCordonAnnotation]
			if keyed {
				// Gate-derived evidence: a keyed Node at any gate read is
				// a keyed hold this process wrote or observed standing -
				// including a key an earlier process wrote and a write
				// whose response was lost - whatever this process
				// recorded about its own writes.
				cordonLanded = true
			}
			switch {
			case !cordonLanded && current.Spec.Unschedulable && !keyed:
				// A foreign cordon, on any attempt: the unit claims nothing
				// and announces nothing — the cordon already keeps new
				// workloads off the node, which is the protection this unit
				// exists to provide, and it is not this unit's to release.
				return ErrForeignCordon
			case cordonLanded && !keyed:
				// The release protocol removed the keyed cordon that
				// positive evidence showed standing. Stop: re-imposing it
				// would strand the Node cordoned with no remaining writer —
				// the CR whose episode release ran here is going away, and
				// the rejoin protocol releases a keyed cordon only after
				// sustained health.
				return ErrCordonReleased
			}
			landed, err := s.tryCordonAndAnnounce(ctx, current, decision, incidentID)
			cordonLanded = cordonLanded || landed
			attemptErr = err
		}
		if attemptErr == nil {
			return nil
		}
		if permanentCordonFailure(attemptErr) {
			// No retry within this unit's lifetime can change the
			// outcome, and every further attempt only delays kubelet
			// for a cordon that will never land.
			return attemptErr
		}
		lastErr = attemptErr
		select {
		case <-ctx.Done():
			return fmt.Errorf("context cancelled during cordon retry: %w", ctx.Err())
		case <-time.After(cordonRetryDelay):
			continue
		}
	}
	return fmt.Errorf("cordon and announce failed after %d attempts: %w", CordonRetryAttempts, lastErr)
}

// gateRead performs the bounded live read the retry loop gates every
// attempt on.
func (s *Service) gateRead(ctx context.Context) (*nodeidentity.Node, error) {
	readCtx, cancel := context.WithTimeout(ctx, APITimeout)
	defer cancel()
	return s.client.GetOwnNode(readCtx)
}

// permanentCordonFailure reports whether err cannot succeed on a later retry
// within the unit's budget.
//
// ErrNodeNameMismatch means the Node object the identity was provisioned for
// was replaced: the UID precondition in every write fails the same way, now
// and on each retry. ErrInvalidConfig means the recorded identity itself is
// malformed, and only the agent's next start-up rewrites the descriptor.
//
// Everything else stays retryable on purpose. Network and API-recovery
// failures are the expected state at this point in the boot; authorization
// and conflict outcomes may clear as the API server recovers; and certificate
// validity errors can be an artifact of a skewed clock that NTP corrects
// while the unit is still retrying. The context budget bounds the rest.
func permanentCordonFailure(err error) bool {
	return errors.Is(err, nodeidentity.ErrNodeNameMismatch) ||
		errors.Is(err, nodeidentity.ErrInvalidConfig)
}

// tryCordonAndAnnounce performs one cordon-and-announce attempt against the
// snapshot the gate read returned. Both writes must succeed for the attempt
// to count: the cordon is the safety property, and the announcement is what
// the release protocol and administrators match on, so a cordon whose
// condition failed to publish is retried — the cordon patch is idempotent.
//
// The cordon write is preconditioned on the snapshot's resourceVersion, and
// the announcement on the resourceVersion the cordon write returned, so the
// condition publishes only on the Node revision where the cordon stands. An
// ErrConflict from either fails the attempt; the next gate read decides
// again whether another attempt is warranted.
//
// The reported boolean is positive live evidence that this attempt's keyed
// cordon stands: the write's own success, or a confirm read after its error
// observed the boot key on the live Node. A failed write or a failed confirm
// read reports false - never proof of absence - and the loop needs the
// boolean to tell a release from a foreign cordon on the next gate read.
//
// Each call runs under its own APITimeout, so one hung request cannot spend
// the whole CordonTotalBudget and leave no attempt for the announcement that
// makes the cordon explainable. The bound that always holds is the caller's
// context; a per-call deadline shortens it further and never extends it.
func (s *Service) tryCordonAndAnnounce(ctx context.Context, snapshot *nodeidentity.Node, decision ArmingDecision, incidentID string) (bool, error) {
	// Cordon: block new scheduling on this node, and record the cordon as
	// SBR-owned in the SAME write. The ownership key is what the release
	// protocol (a peer at CR cleanup, or the local agent when no CR exists)
	// matches on; a cordon without it would be preserved forever as
	// pre-existing. The key is written even when incidentID is empty:
	// presence carries ownership, the value is diagnostic.
	cordonCtx, cancelCordon := context.WithTimeout(ctx, APITimeout)
	cordoned, err := s.client.PatchUnschedulableWithAnnotationsAtVersion(cordonCtx, true,
		snapshot.Metadata.ResourceVersion,
		map[string]string{RejoinCordonAnnotation: incidentID})
	cancelCordon()
	if err != nil {
		cordonErr := fmt.Errorf("cordon: %w", err)
		// An error does not prove the API rejected the write: a transport
		// or decode failure can lose the response of a patch the API
		// stored. Confirm from the live Node whether the boot key stands.
		// The attempt still counts as failed and retries, because the
		// announcement did not publish.
		return s.keyedCordonLanded(ctx), cordonErr
	}

	message := decision.Reason
	if incidentID != "" {
		message = fmt.Sprintf("incident %s: %s", incidentID, decision.Reason)
	}

	// Announce: publish the rejoin condition. A failure here fails the
	// attempt so the retry loop publishes it; the cordon already in effect
	// is re-applied idempotently on the next attempt.
	announceCtx, cancelAnnounce := context.WithTimeout(ctx, APITimeout)
	defer cancelAnnounce()
	_, err = s.client.PatchOwnNodeConditionAtVersion(announceCtx,
		cordoned.Metadata.ResourceVersion, nodeidentity.Condition{
			Type:    RejoinConditionType,
			Status:  "True",
			Reason:  "BootUnit",
			Message: message,
		})
	if err != nil {
		return true, fmt.Errorf("announce: %w", err)
	}

	return true, nil
}

// keyedCordonLanded confirms from the live Node whether the keyed cordon
// stands after a cordon write reported an error: the API can store the patch
// and lose the response, and only a live read settles what the error could
// not. The confirm read has the same shape as the gate read. Its answer is
// positive evidence only: the boot key present proves the cordon wrote
// itself; an absent key or a failed read proves nothing about a cordon
// observed earlier, so both report false and the next gate read re-observes.
func (s *Service) keyedCordonLanded(ctx context.Context) bool {
	node, err := s.gateRead(ctx)
	if err != nil {
		return false
	}
	_, keyed := node.Metadata.Annotations[RejoinCordonAnnotation]
	return keyed
}
