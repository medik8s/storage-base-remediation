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

// S1: the OOS lifecycle of one accepted request (groups 3, 4, 5, 6, 14, 26).
//
// The target's own cleanup runs against the standing cluster: the three-minute
// observation window is driven by backdated status.oosConfirmedAt seeds (the
// same mechanism the envtests use), the taint rules run against real
// restrictions, and the eligibility negative gate runs against the fixture's
// real device fault.

import (
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
)

var _ = Describe("BlockPerNode S1: OOS lifecycle", Ordered, SpecPriority(6), Label("e2e", "bpn", "s1"), func() {
	var workers []string

	BeforeAll(func() {
		bpnCheckSuitePreconditions("S1")
		workers = bpnWorkers()
		Expect(workers).To(HaveLen(3), "S1 needs three selected workers")
	})

	It("checks the lifecycle, saved times, taint rules, and release with one configuration", func() {
		config := bpnNewConfig(bpnConfigOptions{
			name: "bpn-s1-lifecycle",
			// The held creation resumes execution when the seeding is done.
			// The peer delay must exceed the target's resume path (the
			// configuration event plus at most one agent pod replacement the
			// mode switch rolls), so the target keeps the first acceptance and
			// case 1 keeps its TargetConfirmedCordon reason. No case in this
			// suite waits for a peer acceptance.
			peerCordonDelay: 3 * time.Minute,
			peerOOSDelay:    10 * time.Second,
		})
		target := workers[0]

		By("marking an unrelated Node annotation and checking a kubelet condition survives (group 26)")
		Eventually(func() error {
			node := bpnNode(target)
			if node.Annotations == nil {
				node.Annotations = map[string]string{}
			}
			node.Annotations["bpn-e2e/untouched"] = "1"
			return k8sClient.Update(ctx, node)
		}, 2*time.Minute, 3*time.Second).Should(Succeed())
		readyBefore := false
		for _, condition := range bpnNode(target).Status.Conditions {
			if condition.Type == corev1.NodeReady && condition.Status == corev1.ConditionTrue {
				readyBefore = true
			}
		}
		Expect(readyBefore).To(BeTrue())

		By("case 1: the deadline result with all five terminal conditions (groups 4, 5)")
		startBefore := bpnContainerStart(target)
		first := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
			bpnSeedOOSConfirmedAt(seeded, 4*time.Minute)
		})
		accepted := bpnWaitAccepted(first, 2*time.Minute)
		Expect(accepted.Reason).To(Equal("TargetConfirmedCordon"),
			"the target's own acceptance carries the target reason")
		bpnWaitCordoned(target, 2*time.Minute)
		Eventually(func() error {
			current := bpnGetCR(first)
			if current.Status.NodeUID == "" {
				return fmt.Errorf("status.nodeUID is empty")
			}
			if current.Status.NodeUID != bpnNode(target).UID {
				return fmt.Errorf("status.nodeUID %q is not the live node UID", current.Status.NodeUID)
			}
			if current.Status.ConfigUID != config.UID {
				return fmt.Errorf("status.configUID %q is not the configuration UID", current.Status.ConfigUID)
			}
			return nil
		}, 2*time.Minute, 2*time.Second).Should(Succeed())
		bpnWaitTerminal(first, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
		Expect(bpnHasExactOOTSTaint(target)).To(BeTrue(),
			"the exact OutOfService taint must be live on the bound node before success")

		current := bpnGetCR(first)
		seededAt := current.Status.OOSConfirmedAt.Time
		Expect(seededAt.IsZero()).To(BeFalse(), "the saved confirmation time must be present")
		Expect(bpnContainerStart(target).Equal(startBefore)).To(BeTrue(),
			"policy success requires no reboot: the recorded original boot identifies an ended boot")

		By("checking the recorded result survives a peer replacement (group 5)")
		bpnDeleteAgentPod(config.Name, workers[1])
		bpnWaitAgentPreflight(config.Name, workers[1])
		Eventually(func() string {
			return bpnTerminalResult(bpnGetCR(first))
		}, 2*time.Minute, 5*time.Second).Should(Equal(controller.ReasonOutOfServiceWaitCompleted),
			"the recorded terminal result and its reason must survive a peer replacement")
		Expect(bpnGetCR(first).Status.OOSConfirmedAt.Time).To(Equal(seededAt),
			"the first saved confirmation time must never change")

		By("checking unrelated Node state survived every SBR write (group 26)")
		node := bpnNode(target)
		Expect(node.Annotations["bpn-e2e/untouched"]).To(Equal("1"))
		readyStill := false
		for _, condition := range node.Status.Conditions {
			if condition.Type == corev1.NodeReady && condition.Status == corev1.ConditionTrue {
				readyStill = true
			}
		}
		Expect(readyStill).To(BeTrue(), "the kubelet-written Ready condition must survive SBR's status writes")

		By("releasing the request and waiting for the owned release")
		Expect(k8sClient.Delete(ctx, first)).To(Succeed())
		bpnWaitGone(first, 2*time.Minute)
		bpnWaitSchedulable(target, 2*time.Minute)
		Eventually(func() bool {
			return !bpnHasOOTSTaintKey(target)
		}, 2*time.Minute, 2*time.Second).Should(BeTrue(), "the release must remove the owned taint")
		Expect(bpnHasOwnerAnnotation(target)).To(BeFalse(),
			"the release must clear the ownership record once nothing is owned")

		By("case 2: no early completion while workloads remain, and the deadline result regardless (groups 3, 4)")
		secondTarget := workers[1]
		second := bpnCreateHeldRemediation(config.Name, testNamespace.Name, secondTarget, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
			bpnSeedOOSConfirmedAt(seeded, 2*time.Minute+40*time.Second)
		})
		bpnWaitAccepted(second, 2*time.Minute)
		bpnWaitCordoned(secondTarget, 2*time.Minute)
		bpnWaitTerminal(second, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
		Expect(bpnTerminalResult(bpnGetCR(second))).NotTo(Equal(controller.ReasonWorkloadCleanupObserved),
			"workloads remain on the node, so no early completion may be recorded")
		workloadsRemain := false
		for _, event := range bpnEvents("StorageBasedRemediation", second.Name) {
			if event.Reason == controller.ReasonWorkloadsRemain {
				workloadsRemain = true
			}
		}
		if !workloadsRemain {
			GinkgoWriter.Printf("note: no WorkloadsRemain event was delivered; the design makes event delivery best-effort\n")
		}
		Expect(bpnHasExactOOTSTaint(secondTarget)).To(BeTrue(),
			"remaining workloads must not block the deadline result")
		Expect(k8sClient.Delete(ctx, second)).To(Succeed())
		bpnWaitGone(second, 2*time.Minute)
		Eventually(func() bool {
			return !bpnHasOOTSTaintKey(secondTarget)
		}, 2*time.Minute, 2*time.Second).Should(BeTrue())

		By("case 3: the peer's own saved window, deleted before any result (group 7)")
		third := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
		})
		bpnWaitAccepted(third, 2*time.Minute)
		Eventually(func() bool {
			return bpnGetCR(third).Status.OOSConfirmedAt != nil
		}, 2*time.Minute, 3*time.Second).Should(BeTrue(),
			"the peer must confirm the taint and save the first oosConfirmedAt")
		Expect(bpnTerminalResult(bpnGetCR(third))).To(BeEmpty(),
			"no terminal result may be published while the observation window is open")
		Expect(k8sClient.Delete(ctx, third)).To(Succeed())
		bpnWaitGone(third, 2*time.Minute)
		bpnWaitSchedulable(target, 2*time.Minute)
		Eventually(func() bool {
			return !bpnHasOOTSTaintKey(target)
		}, 2*time.Minute, 2*time.Second).Should(BeTrue(),
			"deletion releases the owned restrictions without waiting for the window, workload removal, or a reboot")
		bpnWaitNodeReady(target, 2*time.Minute)
		{
			target := workers[2]

			By("pre-occupying the taint key with a conflicting value")
			cr := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
				bpnSeedNoReboot(seeded)
				bpnSetConflictingOOTSTaint(target)
				bpnSeedOOSConfirmedAt(seeded, 4*time.Minute)
			})
			bpnWaitAccepted(cr, 2*time.Minute)

			By("holding the result while the conflicting taint occupies the key")
			Consistently(func() bool {
				return bpnTerminalResult(bpnGetCR(cr)) == "" && bpnHasOOTSTaintKey(target)
			}, 20*time.Second, 5*time.Second).Should(BeTrue(),
				"a conflicting same-key taint must stay pending: no terminal result, taint preserved")
			bpnWaitEvent("StorageBasedRemediation", cr.Name, controller.ReasonOutOfServiceTaintConflict, 2*time.Minute)

			By("confirming the exact taint after the conflict clears, then restoring a removed active restriction")
			bpnRemoveOOTSTaints(target)
			bpnWaitTerminal(cr, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
			seededAt := bpnGetCR(cr).Status.OOSConfirmedAt.Time
			bpnRemoveOOTSTaints(target)
			Eventually(func() bool {
				return bpnHasExactOOTSTaint(target)
			}, 2*time.Minute, 5*time.Second).Should(BeTrue(),
				"the peer must restore the removed active restriction")
			Expect(bpnGetCR(cr).Status.OOSConfirmedAt.Time).To(Equal(seededAt),
				"restoration must keep the original saved time")

			By("releasing the request")
			Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
			bpnWaitGone(cr, 2*time.Minute)
			Eventually(func() bool {
				return !bpnHasOOTSTaintKey(target)
			}, 2*time.Minute, 2*time.Second).Should(BeTrue())

			By("checking the eligibility negative gate: storage failure and a cordon alone add no OOS (group 14)")
			bpnCordon(target)
			bpnFault(target, "hang")
			DeferCleanup(func() {
				bpnFaultBestEffort(target, "restore")
				bpnUncordon(target)
			})
			Eventually(func() bool {
				return bpnHasStorageCondition(target, corev1.ConditionTrue)
			}, 30*time.Second, time.Second).Should(BeTrue(),
				"the local agent must report the injected storage failure")
			Consistently(func() bool {
				return !bpnHasOOTSTaintKey(target)
			}, 25*time.Second, 5*time.Second).Should(BeTrue(),
				"no peer may add OutOfService without an eligible live remediation CR")
			remediations := &medik8sv1alpha1.StorageBasedRemediationList{}
			Expect(k8sClient.List(ctx, remediations)).To(Succeed())
			Expect(remediations.Items).To(BeEmpty())
			bpnFault(target, "restore")
			bpnUncordon(target)
		}
	})
})
