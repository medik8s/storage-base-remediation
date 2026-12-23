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

package e2e

// S3: peer availability (groups 19, 20, 21, 31).
//
// The single-selected-node limit, the no-eligible-peer hold with restoration,
// and the separation between a blocked private probe and the peer manager:
// one peer's blocked I/O never stops another target's lifecycle. Peers are
// made ineligible by dropping their nodes' API egress, which is the design's
// own eligibility rule: a peer without API access can act on nothing.

import (
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
)

var _ = Describe("BlockPerNode S3: peers", Ordered, SpecPriority(4), Label("e2e", "bpn", "s3"), func() {
	var workers []string

	BeforeAll(func() {
		bpnCheckSuitePreconditions("S3")
		workers = bpnWorkers()
		Expect(workers).To(HaveLen(3), "S3 needs three selected workers")
	})

	It("shows the single selected node has no peer for its own request", func() {
		target := workers[0]
		config := bpnNewConfig(bpnConfigOptions{
			name:            "bpn-s3-single-node",
			nodeSelector:    map[string]string{"kubernetes.io/hostname": target},
			peerCordonDelay: 5 * time.Second,
			peerOOSDelay:    5 * time.Second,
		})
		Expect(bpnSelectedNodes(config)).To(HaveLen(1),
			"the single-node configuration must select exactly one node")

		By("creating a request the selected node can only accept for itself")
		cr := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
		})
		bpnWaitAccepted(cr, 2*time.Minute)
		bpnWaitCordoned(target, 2*time.Minute)

		By("asserting no peer work ever happens: no OOS, no saved time, no result")
		Consistently(func() bool {
			current := bpnGetCR(cr)
			fenced := bpnCondition(current, string(medik8sv1alpha1.SBRRemediationConditionFencingSucceeded))
			return current.Status.OOSConfirmedAt == nil && fenced == nil &&
				!bpnHasOOTSTaintKey(target)
		}, 20*time.Second, 5*time.Second).Should(BeTrue(),
			"the selected node has no peer: no OutOfService, no confirmation time, no terminal result")

		By("releasing the request")
		Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		bpnWaitGone(cr, 2*time.Minute)
		bpnWaitSchedulable(target, 2*time.Minute)
	})

	It("checks peer loss, restoration, and blocked-probe work with one configuration", func() {
		target, gone1, gone2 := workers[0], workers[1], workers[2]
		config := bpnNewConfig(bpnConfigOptions{
			name:            "bpn-s3-no-eligible-peer",
			peerCordonDelay: 5 * time.Second,
			peerOOSDelay:    5 * time.Second,
		})

		By("removing every eligible peer before the request exists: no API access")
		bpnBlockAPIFromNode(gone1)
		bpnBlockAPIFromNode(gone2)
		DeferCleanup(func() {
			bpnUnblockAPIFromNode(gone1)
			bpnUnblockAPIFromNode(gone2)
		})

		By("creating a request only the target can act on")
		cr := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
			bpnSeedOOSConfirmedAt(seeded, 4*time.Minute)
		})
		accepted := bpnWaitAccepted(cr, 2*time.Minute)

		By("asserting no peer publishes anything while none is eligible")
		Consistently(func() bool {
			current := bpnGetCR(cr)
			fenced := bpnCondition(current, string(medik8sv1alpha1.SBRRemediationConditionFencingSucceeded))
			return fenced == nil &&
				!bpnHasOOTSTaintKey(target) && len(current.Finalizers) > 0
		}, 10*time.Second, time.Second).Should(BeTrue(),
			"with no eligible peer: no OOS, no terminal result, and no finalizer removal")

		By("restoring one peer and checking it continues the saved identities")
		bpnUnblockAPIFromNode(gone1)
		bpnWaitTerminal(cr, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
		resumedAccepted := bpnCondition(bpnGetCR(cr), string(medik8sv1alpha1.SBRRemediationConditionAccepted))
		Expect(resumedAccepted.LastTransitionTime).To(Equal(accepted.LastTransitionTime),
			"the restored peer must keep the first acceptance time")
		Expect(bpnGetCR(cr).Status.NodeUID).To(Equal(bpnNode(target).UID),
			"the restored peer must keep the live CR identities")

		By("releasing the request through the restored peer")
		Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		bpnWaitGone(cr, 2*time.Minute)
		bpnWaitSchedulable(target, 2*time.Minute)
		Eventually(func() bool {
			return !bpnHasOOTSTaintKey(target)
		}, 2*time.Minute, 2*time.Second).Should(BeTrue())

		By("restoring the last peer: the reboot watcher completes its fallback restart")
		bpnUnblockAPIFromNode(gone2)
		bpnWaitNodeReady(gone2, 6*time.Minute)
		bpnWaitAgentPod(config.Name, gone2, 3*time.Minute)
		{
			target, blockedPeer, lostPeer := workers[0], workers[1], workers[2]

			By("losing one peer before the request exists and blocking the other's probe I/O")
			bpnBlockAPIFromNode(lostPeer)
			DeferCleanup(func() {
				bpnUnblockAPIFromNode(lostPeer)
			})
			bpnFault(blockedPeer, "hang")
			DeferCleanup(func() {
				// Best effort: the It body restores the mapping itself; this
				// cleanup only matters when the It fails mid-flow, and by then
				// the fixture's own lifecycle may already have released the
				// volume.
				bpnFaultBestEffort(blockedPeer, "restore")
			})

			By("holding the lifecycle back with a conflicting taint while the mode switches roll the agents")
			cr := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
				bpnSeedNoReboot(seeded)
				bpnSeedOOSConfirmedAt(seeded, 4*time.Minute)
				bpnSetConflictingOOTSTaint(target)
			})
			accepted := bpnWaitAccepted(cr, 2*time.Minute)

			By("waiting for the agent rollout the mode switches caused")
			bpnWaitAgentDaemonSetSettled(config.Name, 5*time.Minute)
			bpnWaitAgentPod(config.Name, blockedPeer, 2*time.Minute)

			By("selecting the peer's stable agent pod and its probe claim")
			probe := bpnSelectStableProbe(config.Name, blockedPeer)

			By("removing the storage report, then blocking the peer's current probe")
			bpnClearStorageCondition(blockedPeer)
			Eventually(func() error {
				return bpnFaultErr(blockedPeer, "hang")
			}, 2*time.Minute, 5*time.Second).Should(Succeed(),
				"blocking the current probe of %s failed: the fixture did not accept the fault", blockedPeer)

			By("checking the peer's active probe is blocked before it processes the request")
			bpnAssertBlockedProbe(config.Name, blockedPeer, probe)
			Expect(bpnTerminalResult(bpnGetCR(cr))).To(BeEmpty(),
				"the conflicting taint must hold the terminal result until the active probe is verified blocked")

			By("clearing the conflicting taint: only the peer with the blocked probe completes the lifecycle")
			bpnAssertSameProbe(config.Name, blockedPeer, probe)
			bpnRemoveOOTSTaints(target)
			bpnWaitTerminal(cr, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
			Expect(bpnGetCR(cr).Status.OOSConfirmedAt).NotTo(BeNil(),
				"the peer with the blocked probe confirmed the taint of another target's request")
			Expect(strings.Contains(bpnAgentLogs(config.Name, blockedPeer), cr.Name)).To(BeTrue(),
				"the blocked-probe peer's reconciler logs must show it worked the other target's request")

			By("restoring the blocked probe and checking the recorded deadlines never moved")
			bpnFault(blockedPeer, "restore")
			stillAccepted := bpnCondition(bpnGetCR(cr), string(medik8sv1alpha1.SBRRemediationConditionAccepted))
			Expect(stillAccepted.LastTransitionTime).To(Equal(accepted.LastTransitionTime),
				"peer loss must never rewrite the acceptance time")
			Expect(bpnTerminalResult(bpnGetCR(cr))).To(Equal(controller.ReasonOutOfServiceWaitCompleted))

			By("releasing through the blocked-probe peer and restoring the lost peer")
			Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
			bpnWaitGone(cr, 3*time.Minute)
			bpnWaitSchedulable(target, 3*time.Minute)
			Eventually(func() bool {
				return !bpnHasOOTSTaintKey(target)
			}, 3*time.Minute, 2*time.Second).Should(BeTrue())
			bpnUnblockAPIFromNode(lostPeer)
			bpnWaitNodeReady(lostPeer, 6*time.Minute)
			bpnWaitAgentPod(config.Name, lostPeer, 3*time.Minute)
		}
	})
})
