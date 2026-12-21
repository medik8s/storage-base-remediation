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

// S6: the requested reboot path (groups 1, 2, 13, 16, 17-requested,
// 19-one-reset, and the request accounting of 29).
//
// One watched container restart exercises requested execution, the boot-ID
// writer, the same-boot repeat suppression, and the uncounted accounting. The
// ended-boot comparison table of section 5.7 runs through seeded journal
// records plus agent-pod recreation: Kind cannot change the kernel boot ID, so
// earlier boots are seeded as canonical-shaped IDs that differ from the
// current one.

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

var _ = Describe("BlockPerNode S6: requested reboot", Ordered, SpecPriority(1), Label("e2e", "bpn", "s6"), func() {
	var workers []string

	BeforeAll(func() {
		bpnCheckSuitePreconditions("S6")
		workers = bpnWorkers()
		Expect(workers).To(HaveLen(3), "S6 needs three selected workers")
	})
	AfterEach(func() {
		for _, node := range workers {
			bpnUnblockAPIFromNode(node)
		}
	})
	AfterAll(func() {
		if len(bpnLiveConfigs().Items) == 0 {
			bpnReleaseOrphanedProbeVolumes()
			bpnCleanupStaleDeviceMappings()
		}
	})

	It("lets a peer accept first and preserves the first acceptance reason", func() {
		target := workers[0]
		config := bpnNewConfig(bpnConfigOptions{
			name:            "bpn-s6-peer-first",
			peerCordonDelay: 5 * time.Second,
			peerOOSDelay:    60 * time.Second,
		})

		By("blocking the target agent's API access so only a peer can accept")
		bpnBlockAPIFromNode(target)
		DeferCleanup(bpnUnblockAPIFromNode, target)

		By("creating the request and waiting for the peer's acceptance")
		cr := bpnCreateRemediation(testNamespace.Name, target)
		accepted := bpnWaitAccepted(cr, 2*time.Minute)
		Expect(accepted.Reason).To(Equal("PeerConfirmedCordon"),
			"with the target agent down, the peer accepts after the peer cordon delay")
		Expect(bpnGetCR(cr).Status.BeforeBootID).To(BeEmpty(),
			"a peer must never write the original boot ID")
		bpnWaitCordoned(target, 2*time.Minute)

		By("deleting the request before the target returns, and checking the release")
		Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		bpnWaitGone(cr, 3*time.Minute)
		bpnWaitSchedulable(target, 3*time.Minute)
		Eventually(func() bool {
			return !bpnHasOOTSTaintKey(target)
		}, 2*time.Minute, 2*time.Second).Should(BeTrue())

		By("waiting for the target's agent to return to the pool")
		bpnUnblockAPIFromNode(target)
		bpnWaitAgentPod(config.Name, target, 3*time.Minute)
	})

	It("executes a requested reboot, records its evidence, suppresses the repeat, and stays uncounted", func() {
		target := workers[1]
		bpnClearJournal(target)
		config := bpnNewConfig(bpnConfigOptions{
			name:            "bpn-s6-requested",
			peerCordonDelay: 5 * time.Second,
			peerOOSDelay:    5 * time.Second,
			bootUnit:        true,
			bootUnitTimeout: 30 * time.Second,
		})

		By("checking the target's original boot")
		bootID := bpnHostBootID(target)
		firstStart := bpnContainerStart(target)

		By("creating the request and waiting for the target's own execution")
		cr := bpnCreateRemediation(testNamespace.Name, target)
		accepted := bpnWaitAccepted(cr, 2*time.Minute)
		Expect(accepted.Reason).To(Equal("TargetConfirmedCordon"))
		bpnWaitCordoned(target, 2*time.Minute)

		By("checking the bounded boot-ID writer recorded the current boot")
		Eventually(func() string {
			return bpnGetCR(cr).Status.BeforeBootID
		}, 2*time.Minute, 3*time.Second).Should(Equal(bootID),
			"only the target writes the original boot ID at the moment of choice")

		By("checking the retained requested record in the journal")
		Eventually(func() map[string]any {
			return bpnRequestedRecord(target, string(cr.UID))
		}, 2*time.Minute, 3*time.Second).ShouldNot(BeNil(),
			"the chosen decision must be saved as the retained per-request record")
		record := bpnRequestedRecord(target, string(cr.UID))
		Expect(record["source"]).To(Equal(bootunit.SourceRequested))
		Expect(record["beforeBootID"]).To(Equal(bootID))
		Expect(record["incidentID"]).To(Equal(string(cr.UID)))
		bpnRestartAgentContainer(config.Name, workers[2])
		Expect(bpnWaitAccepted(cr, 20*time.Second).LastTransitionTime).To(Equal(accepted.LastTransitionTime))

		By("waiting for the watcher to complete the reboot")
		Eventually(func() bool {
			return !bpnContainerStart(target).Equal(firstStart)
		}, 8*time.Minute, 10*time.Second).Should(BeTrue(), "the requested reboot must restart the node")
		bpnWaitNodeReady(target, 8*time.Minute)
		bpnWaitAgentPreflight(config.Name, target)
		Expect(bpnGetCR(cr).Status.BeforeBootID).To(Equal(bootID),
			"the reboot evidence must survive the restart")

		By("asserting the resumed same-boot choice runs no second software callback")
		secondStart := bpnContainerStart(target)
		resumedOrRepeated := func() bool {
			for _, event := range bpnEvents("StorageBasedRemediation", cr.Name) {
				if event.Reason == "RequestedRebootDecisionResumed" ||
					event.Reason == "RequestedRebootDecisionRepeated" {
					return true
				}
			}
			for _, event := range bpnEvents("StorageBasedRemediationConfig", config.Name) {
				if event.Reason == "RebootDecisionResumed" {
					return true
				}
			}
			return false
		}
		Eventually(resumedOrRepeated, 3*time.Minute, 5*time.Second).Should(BeTrue(),
			"the restarted agent must resume the recorded same-boot choice with zero callbacks")

		By("losing the target agent once more: still exactly one reset (group 19)")
		previousPod := bpnAgentPodOn(config.Name, target)
		Expect(previousPod).NotTo(BeNil())
		previousClaim := &corev1.PersistentVolumeClaim{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{
			Namespace: testNamespace.Name, Name: previousPod.Name + "-storage-probe",
		}, previousClaim)).To(Succeed())
		bpnDeleteAgentPod(config.Name, target)
		bpnWaitAgentPreflight(config.Name, target)
		replacementPod := bpnAgentPodOn(config.Name, target)
		Expect(replacementPod).NotTo(BeNil())
		Expect(replacementPod.UID).NotTo(Equal(previousPod.UID))
		replacementClaim := &corev1.PersistentVolumeClaim{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{
			Namespace: testNamespace.Name, Name: replacementPod.Name + "-storage-probe",
		}, replacementClaim)).To(Succeed())
		Expect(replacementClaim.UID).NotTo(Equal(previousClaim.UID))
		Expect(bpnRequestedRecord(target, string(cr.UID))["beforeBootID"]).To(Equal(bootID),
			"replacing the pod and probe claim must preserve the original request record")
		Consistently(func() bool {
			return bpnContainerStart(target).Equal(secondStart)
		}, 30*time.Second, 10*time.Second).Should(BeTrue(),
			"peer and process loss must not repeat the reset")

		By("checking the requested attempt stays uncounted in the ledger (groups 13, 29)")
		budget := bpnBudgetState(target)
		Expect(budget).NotTo(BeNil(), "the ledger must be persisted")
		attempts, ok := budget["attempts"].([]any)
		Expect(ok).To(BeTrue(), "the ledger must hold attempts: %v", budget)
		requestedUncounted := false
		for _, entry := range attempts {
			attempt, ok := entry.(map[string]any)
			Expect(ok).To(BeTrue())
			if attempt["id"] == string(cr.UID) {
				Expect(attempt["kind"]).To(Equal("Requested"))
				Expect(attempt["counted"]).To(BeFalse(),
					"requested attempts do not consume the autonomous allowance")
				requestedUncounted = true
			}
			if attempt["kind"] == "Autonomous" && attempt["counted"] == true {
				Fail("a requested reboot must never charge the autonomous allowance")
			}
		}
		Expect(requestedUncounted).To(BeTrue(), "the requested attempt must be charged to the ledger")

		By("checking a requested decision does not require an autonomous boot delay")
		Expect(bpnNodeExecE(target, "test -f "+bpnHostUnitPath+" && echo installed")).To(Equal("installed"))

		By("deleting the request and checking the release clears the boot unit's leftovers")
		Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		bpnWaitGone(cr, 3*time.Minute)
		bpnWaitSchedulable(target, 3*time.Minute)
		Eventually(func() bool {
			rejoin := false
			for _, condition := range bpnNode(target).Status.Conditions {
				if condition.Type == bootunit.RejoinConditionType && condition.Status == "True" {
					rejoin = true
				}
			}
			return !bpnHasOOTSTaintKey(target) && !rejoin
		}, 3*time.Minute, 2*time.Second).Should(BeTrue(),
			"the release removes the owned taint and the boot unit's keyed leftovers")
	})

	It("applies the section 5.7 record table: restores, conflicts, malformed values, and corrupt journals", func() {
		target := workers[2]
		config := bpnNewConfig(bpnConfigOptions{
			name:            "bpn-s6-journal-history",
			peerCordonDelay: 120 * time.Second,
			peerOOSDelay:    120 * time.Second,
		})
		currentBootID := bpnHostBootID(target)
		earlierBootID := bpnValidBootIDVariant(currentBootID)

		By("case: journal-only earlier history restores the original ID and skips the reboot")
		bpnBlockAPIFromNode(target)
		DeferCleanup(bpnUnblockAPIFromNode, target)
		first := bpnCreateRemediation(testNamespace.Name, target)
		bpnWaitBindings(first, 2*time.Minute)
		bpnSeedRequestedRecord(target, string(bpnNode(target).UID), string(config.UID),
			string(first.UID), earlierBootID)
		bpnUnblockAPIFromNode(target)
		bpnDeleteAgentPod(config.Name, target)
		bpnWaitAgentPreflight(config.Name, target)
		start := bpnContainerStart(target)

		Eventually(func() string {
			return bpnGetCR(first).Status.BeforeBootID
		}, 3*time.Minute, 3*time.Second).Should(Equal(earlierBootID),
			"a matching journal record restores the original ID to the empty CR field")
		Consistently(func() bool {
			return bpnContainerStart(target).Equal(start)
		}, 30*time.Second, 10*time.Second).Should(BeTrue(),
			"an earlier-boot record must prevent a new reboot for this request")
		Expect(bpnRequestedRecord(target, string(first.UID))["beforeBootID"]).To(Equal(earlierBootID),
			"the journal record must be preserved")
		Expect(k8sClient.Delete(ctx, first)).To(Succeed())
		bpnWaitGone(first, 3*time.Minute)
		bpnWaitSchedulable(target, 3*time.Minute)

		By("case: the CR and the journal record disagreeing originals")
		bpnBlockAPIFromNode(target)
		start = bpnContainerStart(target)
		second := bpnCreateRemediation(testNamespace.Name, target)
		bpnWaitBindings(second, 2*time.Minute)
		bpnSeedStatus(second, func(current *medik8sv1alpha1.StorageBasedRemediation) {
			current.Status.BeforeBootID = currentBootID
		})
		crBootID := bpnGetCR(second).Status.BeforeBootID
		bpnSeedRequestedRecord(target, string(bpnNode(target).UID), string(config.UID),
			string(second.UID), earlierBootID)
		bpnUnblockAPIFromNode(target)
		bpnDeleteAgentPod(config.Name, target)
		bpnWaitAgentPreflight(config.Name, target)

		bpnWaitEvent("StorageBasedRemediation", second.Name, "RequestedBootRecordsConflict", 3*time.Minute)
		Consistently(func() bool {
			return bpnContainerStart(target).Equal(start)
		}, 30*time.Second, 10*time.Second).Should(BeTrue(),
			"conflicting valid records must prevent a new reboot and stay preserved")
		Expect(bpnGetCR(second).Status.BeforeBootID).To(Equal(crBootID),
			"the CR record must stay untouched")
		Expect(bpnRequestedRecord(target, string(second.UID))["beforeBootID"]).To(Equal(earlierBootID),
			"the journal record must stay untouched")
		Expect(k8sClient.Delete(ctx, second)).To(Succeed())
		bpnWaitGone(second, 3*time.Minute)
		bpnWaitSchedulable(target, 3*time.Minute)

		By("case: a malformed CR boot record is preserved, reported, and defers the reboot")
		bpnBlockAPIFromNode(target)
		start = bpnContainerStart(target)
		third := bpnCreateRemediation(testNamespace.Name, target)
		bpnWaitBindings(third, 2*time.Minute)
		bpnSeedStatus(third, func(current *medik8sv1alpha1.StorageBasedRemediation) {
			current.Status.BeforeBootID = "this-is-not-a-boot-id"
		})
		bpnSeedRequestedRecord(target, string(bpnNode(target).UID), string(config.UID),
			string(third.UID), earlierBootID)
		bpnUnblockAPIFromNode(target)
		bpnDeleteAgentPod(config.Name, target)
		bpnWaitAgentPreflight(config.Name, target)

		bpnWaitEvent("StorageBasedRemediation", third.Name, "RequestedBootIDMalformed", 3*time.Minute)
		Consistently(func() bool {
			return bpnContainerStart(target).Equal(start) &&
				bpnGetCR(third).Status.BeforeBootID == "this-is-not-a-boot-id"
		}, 30*time.Second, 10*time.Second).Should(BeTrue(),
			"a malformed original is preserved and reported, never repaired")
		Expect(k8sClient.Delete(ctx, third)).To(Succeed())
		bpnWaitGone(third, 3*time.Minute)
		bpnWaitSchedulable(target, 3*time.Minute)

		By("case: a corrupt journal stays corrupt and the CR record alone identifies the ended boot")
		bpnBlockAPIFromNode(target)
		start = bpnContainerStart(target)
		fourth := bpnCreateRemediation(testNamespace.Name, target)
		bpnWaitBindings(fourth, 2*time.Minute)
		bpnSeedStatus(fourth, func(current *medik8sv1alpha1.StorageBasedRemediation) {
			current.Status.BeforeBootID = earlierBootID
		})
		bpnBreakJournal(target)
		corrupt := bpnJournalRaw(target)
		bpnUnblockAPIFromNode(target)
		bpnDeleteAgentPod(config.Name, target)
		bpnWaitAgentPreflight(config.Name, target)

		bpnPollTrue("the RequestedJournalHistoryUnknown event", func() bool {
			for _, event := range bpnEvents("StorageBasedRemediation", fourth.Name) {
				if event.Reason == "RequestedJournalHistoryUnknown" {
					return true
				}
			}
			return false
		}, 10*time.Second, time.Second)
		Consistently(func() bool {
			return bpnContainerStart(target).Equal(start) && bpnJournalRaw(target) == corrupt
		}, 30*time.Second, 10*time.Second).Should(BeTrue(),
			"a corrupt journal is refused, never recreated: the CR record alone decides")
		Expect(k8sClient.Delete(ctx, fourth)).To(Succeed())
		bpnWaitGone(fourth, 3*time.Minute)
		bpnWaitSchedulable(target, 3*time.Minute)

		By("restoring a readable journal for the next suite")
		bpnClearJournal(target)
	})
})
