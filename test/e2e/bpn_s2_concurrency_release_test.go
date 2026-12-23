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

// S2: concurrency, ordering, and release (groups 9, 22, 23, 24, 25).
//
// Pure API races against the live request and Node objects: oldest-CR ordering
// across namespaces, pending restrictions, orphaned ownership records, forced
// finalizer removal, the foreign-cordon preservation rule, and the
// unreadable-owner exception of the current episode.

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

var _ = Describe("BlockPerNode S2: concurrency and release", Ordered, SpecPriority(5), Label("e2e", "bpn", "s2"), func() {
	var workers []string
	var secondNamespace *corev1.Namespace

	BeforeAll(func() {
		bpnCheckSuitePreconditions("S2")
		workers = bpnWorkers()
		Expect(workers).To(HaveLen(3), "S2 needs three selected workers")
		secondNamespace = &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: testNamespace.Name + "-second"},
		}
		err := k8sClient.Create(ctx, secondNamespace)
		if err != nil && !apierrors.IsAlreadyExists(err) {
			Expect(err).NotTo(HaveOccurred(), "second namespace creation failed")
		}
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, secondNamespace)
		})
	})
	AfterEach(func() {
		for _, node := range workers {
			bpnUnblockAPIFromNode(node)
		}
	})

	It("checks request ordering, conditional ownership, and orphan release with one configuration", func() {
		config := bpnNewConfig(bpnConfigOptions{
			name:            "bpn-s2-ordering",
			peerCordonDelay: 5 * time.Second,
			peerOOSDelay:    5 * time.Second,
		})
		target := workers[0]

		By("creating the oldest request and a newer one for the same node")
		first := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
		})
		bpnWaitAccepted(first, 2*time.Minute)
		firstAccepted := bpnCondition(bpnGetCR(first), string(medik8sv1alpha1.SBRRemediationConditionAccepted))

		second := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: target, Namespace: secondNamespace.Name},
		}
		Expect(k8sClient.Create(ctx, second)).To(Succeed())
		DeferCleanup(func() {
			forced := second.DeepCopy()
			forced.Finalizers = nil
			_ = k8sClient.Update(ctx, forced)
			_ = k8sClient.Delete(ctx, forced)
		})
		secondKey := types.NamespacedName{Namespace: second.Namespace, Name: second.Name}

		By("asserting the newer request acquires nothing while the oldest is active")
		Consistently(func() bool {
			current := &medik8sv1alpha1.StorageBasedRemediation{}
			if err := k8sClient.Get(ctx, secondKey, current); err != nil {
				return false
			}
			return bpnCondition(current, string(medik8sv1alpha1.SBRRemediationConditionAccepted)) == nil &&
				current.Status.OOSConfirmedAt == nil &&
				current.Status.BeforeBootID == ""
		}, 20*time.Second, 5*time.Second).Should(BeTrue(),
			"a pending request acquires no acceptance, confirmation time, or original boot ID")

		By("deleting the pending request and checking the active one keeps its restrictions")
		Expect(k8sClient.Delete(ctx, second)).To(Succeed())
		Consistently(func() bool {
			return bpnNode(target).Spec.Unschedulable
		}, 15*time.Second, 5*time.Second).Should(BeTrue(),
			"a pending request never releases the active request's restriction")

		By("deleting the active request and letting a waiting one act (ordering across namespaces)")
		third := bpnCreateHeldRemediation(config.Name, secondNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
		})
		DeferCleanup(func() {
			forced := third.DeepCopy()
			forced.Finalizers = nil
			_ = k8sClient.Update(ctx, forced)
			_ = k8sClient.Delete(ctx, forced)
		})
		Expect(k8sClient.Delete(ctx, first)).To(Succeed())
		bpnWaitGone(first, 2*time.Minute)
		// The released node is schedulable only for the instant before the
		// next request acts: third qualified for acceptance long ago and
		// cordons it again, which is exactly the design's ordering rule.
		bpnWaitAccepted(third, 2*time.Minute)
		bpnWaitCordoned(target, 2*time.Minute)
		thirdAccepted := bpnCondition(bpnGetCR(third), string(medik8sv1alpha1.SBRRemediationConditionAccepted))

		By("checking the first acceptance survives a peer replacement (competing writers)")
		bpnDeleteAgentPod(config.Name, workers[1])
		bpnWaitAgentPreflight(config.Name, workers[1])
		after := bpnCondition(bpnGetCR(third), string(medik8sv1alpha1.SBRRemediationConditionAccepted))
		Expect(after.LastTransitionTime).To(Equal(thirdAccepted.LastTransitionTime),
			"the first Accepted=True transition time must survive competing writers")
		Expect(after.Reason).To(Equal(thirdAccepted.Reason))
		Expect(after.LastTransitionTime).NotTo(Equal(firstAccepted.LastTransitionTime),
			"the later request must have its own acceptance time")

		By("releasing the last request of the ordering case")
		Expect(k8sClient.Delete(ctx, third)).To(Succeed())
		bpnWaitGone(third, 2*time.Minute)
		bpnWaitSchedulable(target, 2*time.Minute)

		By("binding a request to a foreign Node UID through the status subresource (group 25)")
		for _, node := range workers {
			bpnBlockAPIFromNode(node)
		}
		held := bpnCreateRemediation(testNamespace.Name, target)
		bpnSeedStatus(held, func(current *medik8sv1alpha1.StorageBasedRemediation) {
			current.Status.NodeUID = types.UID("11111111-2222-4111-8111-111111111111")
		})
		for _, node := range workers {
			bpnUnblockAPIFromNode(node)
		}

		By("asserting no actor touches the live node: the request is bound to another Node")
		Consistently(func() bool {
			current := bpnGetCR(held)
			acceptedCondition := bpnCondition(current, string(medik8sv1alpha1.SBRRemediationConditionAccepted))
			return acceptedCondition == nil && !bpnNode(target).Spec.Unschedulable && !bpnHasOOTSTaintKey(target)
		}, 20*time.Second, 5*time.Second).Should(BeTrue(),
			"a request bound to a replaced Node UID must leave the live Node unchanged")

		By("force-removing the held request")
		forced := bpnGetCR(held)
		forced.Finalizers = nil
		_ = k8sClient.Update(ctx, forced)
		Expect(k8sClient.Delete(ctx, forced)).To(Succeed())
		bpnWaitGone(held, 2*time.Minute)
		{
			target := workers[1]
			other := workers[2]

			By("pre-cordoning the node the way an administrator would")
			bpnCordon(target)
			cr := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
				bpnSeedNoReboot(seeded)
				bpnSeedOOSConfirmedAt(seeded, 4*time.Minute)
			})
			bpnWaitAccepted(cr, 2*time.Minute)
			bpnWaitTerminal(cr, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
			record := bpnOwnerRecord(target)
			Expect(record.CordonOwnerUID).To(BeEmpty(),
				"a pre-existing cordon is not SBR's: no cordon ownership is claimed")

			By("deleting the request: the owned taint goes, the foreign cordon stays")
			Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
			bpnWaitGone(cr, 2*time.Minute)
			Eventually(func() bool {
				return !bpnHasOOTSTaintKey(target)
			}, 2*time.Minute, 2*time.Second).Should(BeTrue())
			Consistently(func() bool {
				return bpnNode(target).Spec.Unschedulable
			}, 15*time.Second, 5*time.Second).Should(BeTrue(),
				"the pre-existing cordon must remain after the owned release")
			bpnUncordon(target)

			By("writing an unreadable owner record and letting a request act through it")
			bpnSetOwnerAnnotation(target, "this-is-not-json{")
			cr = bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
				bpnSeedNoReboot(seeded)
				bpnSeedOOSConfirmedAt(seeded, 4*time.Minute)
			})
			bpnWaitAccepted(cr, 2*time.Minute)
			bpnWaitTerminal(cr, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
			bpnWaitEvent("StorageBasedRemediation", cr.Name, controller.ReasonRemediationOwnerAssumed, 2*time.Minute)

			By("deleting the request: the assumed record, cordon, and taint are removed together")
			Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
			bpnWaitGone(cr, 2*time.Minute)
			bpnWaitSchedulable(target, 2*time.Minute)
			Eventually(func() bool {
				return !bpnHasOOTSTaintKey(target) && !bpnHasOwnerAnnotation(target)
			}, 2*time.Minute, 2*time.Second).Should(BeTrue(),
				"the deleting release removes the unreadable record, the cordon, and the exact OOS taint")

			By("creating a request and forcing its finalizer away while it owns restrictions")
			orphan := bpnCreateHeldRemediation(config.Name, testNamespace.Name, other, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
				bpnSeedNoReboot(seeded)
			})
			bpnWaitAccepted(orphan, 2*time.Minute)
			Eventually(func() bool {
				return bpnGetCR(orphan).Status.OOSConfirmedAt != nil
			}, 2*time.Minute, 3*time.Second).Should(BeTrue())
			savedOwner := bpnNode(other).Annotations[noderestrictions.AnnotationKey]
			Expect(bpnOwnerRecord(other).CordonOwnerUID).To(Equal(orphan.UID))
			Expect(bpnOwnerRecord(other).OOSOwnerUID).To(Equal(orphan.UID))
			forcedOrphan := bpnGetCR(orphan)
			forcedOrphan.Finalizers = nil
			Expect(k8sClient.Update(ctx, forcedOrphan)).To(Succeed())
			Expect(k8sClient.Delete(ctx, orphan)).To(Succeed())
			bpnWaitGone(orphan, 2*time.Minute)

			restrictionsReleased := func() bool {
				return !bpnNode(other).Spec.Unschedulable && !bpnHasOOTSTaintKey(other) &&
					!bpnHasOwnerAnnotation(other)
			}
			By("waiting for request deletion to release the restrictions without a Node write from the test")
			Eventually(restrictionsReleased, 3*time.Minute, 5*time.Second).Should(BeTrue(),
				"the request deletion must release the cordon, taint, and owner record")

			By("replaying a late owned Node write after the restrictions were released")
			Eventually(func() error {
				node := bpnNode(other)
				node.Spec.Unschedulable = true
				exact := false
				for _, taint := range node.Spec.Taints {
					if taint.Key == bpnOOTSTaint.Key && taint.Value == bpnOOTSTaint.Value &&
						taint.Effect == bpnOOTSTaint.Effect {
						exact = true
					}
				}
				if !exact {
					node.Spec.Taints = append(node.Spec.Taints, bpnOOTSTaint)
				}
				node.Annotations[noderestrictions.AnnotationKey] = " " + savedOwner
				return k8sClient.Update(ctx, node)
			}, 20*time.Second, time.Second).Should(Succeed())
			By("waiting for the Node watch to release the late write")
			Eventually(restrictionsReleased, 3*time.Minute, 5*time.Second).Should(BeTrue(),
				"the Node watch must release the late cordon, taint, and owner record")

			By("seeding a synthetic owner record for a request that never existed")
			bpnCordon(other)
			bpnSetExactOOTSTaint(other)
			bpnSetOwnerAnnotation(other,
				`{"cordonOwnerUID":"11111111-1111-4111-8111-111111111111","oosOwnerUID":"11111111-1111-4111-8111-111111111111"}`)

			By("waiting for the peers to release the synthetic orphan")
			Eventually(func() bool {
				return !bpnNode(other).Spec.Unschedulable && !bpnHasOOTSTaintKey(other) &&
					!bpnHasOwnerAnnotation(other)
			}, 3*time.Minute, 5*time.Second).Should(BeTrue(),
				"the Node watch must release restrictions whose owner has no live request anywhere")
		}
	})
})
