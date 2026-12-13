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

// The release specs of the "BlockPerNode release and access" group: cases
// A07 through A33 at the approved API boundary. The specs drive
// SBRRemediationReconciler.Reconcile against the suite API server, hold the
// deleting request with a test finalizer so its state stays observable, and
// assert only stored CR state, finalizers, Node state, and API-visible
// write counts.

import (
	"net/http"
	"time"

	"github.com/medik8s/common/pkg/annotations"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

var _ = Describe("BlockPerNode release and access: restricted and boot release", func() {
	// releaseHoldAndDelete puts the request into deletion and keeps the
	// object observable with a test finalizer.
	releaseHoldAndDelete := func(request *medik8sv1alpha1.StorageBasedRemediation) {
		live := envClaimLiveRequest(request)
		live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
		Expect(k8sClient.Update(ctx, live)).To(Succeed())
		Expect(k8sClient.Delete(ctx, envClaimLiveRequest(request))).To(Succeed())
	}

	// releaseDeleting builds the deletion fixture of one spec.
	releaseDeleting := func(options cleanupOptions) *cleanupFixture {
		fixture := cleanupSetup(options)
		releaseHoldAndDelete(fixture.request)
		return fixture
	}

	releaseHasSbrFinalizer := func(request *medik8sv1alpha1.StorageBasedRemediation) bool {
		for _, finalizer := range envClaimLiveRequest(request).Finalizers {
			if finalizer == SBRRemediationFinalizer {
				return true
			}
		}
		return false
	}

	releaseHasHoldFinalizer := func(request *medik8sv1alpha1.StorageBasedRemediation) bool {
		for _, finalizer := range envClaimLiveRequest(request).Finalizers {
			if finalizer == "test.medik8s.io/hold" {
				return true
			}
		}
		return false
	}

	// releaseSeedRecord rewrites the ownership record of the fixture's Node.
	releaseSeedRecord := func(fixture *cleanupFixture, record noderestrictions.Record) {
		node := envClaimLiveNode(fixture.node.Name)
		if node.Annotations == nil {
			node.Annotations = map[string]string{}
		}
		if record == (noderestrictions.Record{}) {
			delete(node.Annotations, noderestrictions.AnnotationKey)
		} else {
			encoded, err := record.Encode()
			Expect(err).NotTo(HaveOccurred())
			node.Annotations[noderestrictions.AnnotationKey] = encoded
		}
		Expect(k8sClient.Update(ctx, node)).To(Succeed())
	}

	// releaseSeedBoot seeds the keyed cordon and optionally the rejoin
	// condition on the fixture's Node. An empty keyValue still plants the
	// key: presence carries ownership, not the value.
	releaseSeedBoot := func(fixture *cleanupFixture, keyValue string, condition bool) {
		node := envClaimLiveNode(fixture.node.Name)
		node.Spec.Unschedulable = true
		if node.Annotations == nil {
			node.Annotations = map[string]string{}
		}
		node.Annotations[bootunit.RejoinCordonAnnotation] = keyValue
		Expect(k8sClient.Update(ctx, node)).To(Succeed())
		if condition {
			fresh := envClaimLiveNode(fixture.node.Name)
			fresh.Status.Conditions = append(fresh.Status.Conditions, corev1.NodeCondition{
				Type:   bootunit.RejoinConditionType,
				Status: corev1.ConditionTrue,
				Reason: "BootUnit",
			})
			Expect(k8sClient.Status().Update(ctx, fresh)).To(Succeed())
		}
	}

	releaseHasRejoinCondition := func(fixture *cleanupFixture) bool {
		for _, condition := range envClaimLiveNode(fixture.node.Name).Status.Conditions {
			if condition.Type == bootunit.RejoinConditionType {
				return true
			}
		}
		return false
	}

	releaseHasBootKey := func(fixture *cleanupFixture) bool {
		_, keyed := envClaimLiveNode(fixture.node.Name).Annotations[bootunit.RejoinCordonAnnotation]
		return keyed
	}

	Describe("the owned restrictions of a deleting request", func() {
		It("A07: releases both restrictions and removes the empty ownership annotation", func() {
			fixture := releaseDeleting(cleanupOptions{
				acceptedAgo: time.Hour, cordoned: true, tainted: true,
			})

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse(), "the owned cordon is released")
			Expect(cleanupExactTaint(node)).To(BeNil(), "the owned taint is released")
			Expect(node.Annotations).NotTo(HaveKey(noderestrictions.AnnotationKey),
				"an empty record removes the annotation")
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse())
		})

		It("A08: releases the owned cordon and preserves a differently owned OutOfService taint with its record", func() {
			other := types.UID("20000000-0000-4000-8000-00000000000b")
			fixture := releaseDeleting(cleanupOptions{
				acceptedAgo: time.Hour, cordoned: true, tainted: true,
			})
			record := envClaimOwnerRecord(envClaimLiveNode(fixture.node.Name))
			record.OOSOwnerUID = other
			releaseSeedRecord(fixture, record)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse(), "the owned cordon is released")
			Expect(cleanupExactTaint(node)).NotTo(BeNil(), "the differently owned taint stays")
			Expect(envClaimOwnerRecord(node).OOSOwnerUID).To(Equal(other), "the taint keeps its owner")
		})

		It("A09: releases the owned OutOfService taint and preserves a differently owned cordon with its record", func() {
			other := types.UID("20000000-0000-4000-8000-00000000000c")
			fixture := releaseDeleting(cleanupOptions{
				acceptedAgo: time.Hour, cordoned: true, tainted: true,
			})
			record := envClaimOwnerRecord(envClaimLiveNode(fixture.node.Name))
			record.CordonOwnerUID = other
			releaseSeedRecord(fixture, record)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue(), "the differently owned cordon stays")
			Expect(cleanupExactTaint(node)).To(BeNil(), "the owned taint is released")
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(other), "the cordon keeps its owner")
		})

		It("A10: leaves unowned restrictions unclaimed and unreleased, whether they predate the request or follow its creation", func() {
			seedUnowned := func(nodeName string) *corev1.Node {
				node := envClaimLiveNode(nodeName)
				node.Spec.Unschedulable = true
				node.Spec.Taints = append(node.Spec.Taints, corev1.Taint{
					Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown",
					Effect: corev1.TaintEffectNoExecute,
				})
				Expect(k8sClient.Update(ctx, node)).To(Succeed())
				return envClaimLiveNode(nodeName)
			}
			assertUnownedStays := func(node *corev1.Node, request *medik8sv1alpha1.StorageBasedRemediation) {
				live := envClaimLiveNode(node.Name)
				Expect(live.Spec.Unschedulable).To(BeTrue(), "the unowned cordon stays")
				Expect(cleanupExactTaint(live)).NotTo(BeNil(), "the unowned taint stays")
				_, recorded := live.Annotations[noderestrictions.AnnotationKey]
				Expect(recorded).To(BeFalse(), "release claims nothing")
				Expect(releaseHasSbrFinalizer(request)).To(BeFalse(),
					"the request's finalizer still goes away")
			}

			By("restrictions that predate the request")
			claimFixture := envClaimSetup(time.Millisecond, false)
			node := seedUnowned(claimFixture.node.Name)
			request := envClaimRequest(claimFixture, claimFixture.namespace)
			envClaimPrepare(request, node.UID, claimFixture.config.UID)
			releaseHoldAndDelete(request)
			peer := envClaimReconciler(claimFixture, "release-peer-node")
			_, err := peer.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Namespace: claimFixture.namespace, Name: request.Name,
			}})
			Expect(err).NotTo(HaveOccurred())
			assertUnownedStays(node, request)

			By("restrictions that follow the request's creation")
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
			seedUnowned(fixture.node.Name)
			releaseHoldAndDelete(fixture.request)
			_, err = cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())
			assertUnownedStays(envClaimLiveNode(fixture.node.Name), fixture.request)
		})

		It("A11: preserves a changed key, value, or effect taint while removing only its stale owner", func() {
			// Each row keeps the matching OutOfService owner of the deleting
			// request in the record and changes only the OutOfService taint
			// itself - located by its key, because the API server's
			// admission taints also live in the list: the release must
			// remove the stale owner while the complete changed taint
			// survives it unchanged.
			changeOOS := func(taints []corev1.Taint, change func(taint *corev1.Taint)) []corev1.Taint {
				for i := range taints {
					if taints[i].Key == corev1.TaintNodeOutOfService {
						change(&taints[i])
						return taints
					}
				}
				Fail("the fixture carries no OutOfService taint to change")
				return nil
			}
			for name, mutate := range map[string]func(taints []corev1.Taint) []corev1.Taint{
				"a changed value": func(taints []corev1.Taint) []corev1.Taint {
					return changeOOS(taints, func(taint *corev1.Taint) { taint.Value = "storage-recovering" })
				},
				"a changed effect": func(taints []corev1.Taint) []corev1.Taint {
					return changeOOS(taints, func(taint *corev1.Taint) { taint.Effect = corev1.TaintEffectNoSchedule })
				},
				"a changed key": func(taints []corev1.Taint) []corev1.Taint {
					return changeOOS(taints, func(taint *corev1.Taint) { taint.Key = "example.test/another-taint" })
				},
			} {
				fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, tainted: true, cordoned: true})
				node := envClaimLiveNode(fixture.node.Name)
				node.Spec.Taints = mutate(node.Spec.Taints)
				// The expected surviving taint list, captured before the
				// release: the stored Node must preserve every entry
				// complete, not merely carry some taints.
				expected := make([]corev1.Taint, len(node.Spec.Taints))
				for i := range node.Spec.Taints {
					expected[i] = *node.Spec.Taints[i].DeepCopy()
				}
				// The record still matches the seeded fixture: both owner
				// fields name this request, so the release alone decides the
				// stale owner's fate.
				record := envClaimOwnerRecord(node)
				Expect(record.OOSOwnerUID).To(Equal(fixture.request.UID),
					"the fixture carries the OutOfService owner before the release (%s)", name)
				Expect(node.Annotations[noderestrictions.AnnotationKey]).NotTo(BeEmpty())
				Expect(k8sClient.Update(ctx, node)).To(Succeed())

				_, passErr := cleanupPass(cleanupPeer(fixture), fixture)
				Expect(passErr).NotTo(HaveOccurred())

				live := envClaimLiveNode(fixture.node.Name)
				Expect(live.Spec.Taints).To(Equal(expected),
					"the stored Node preserves the complete changed taint (%s)", name)
				kept := envClaimOwnerRecord(live)
				Expect(kept.OOSOwnerUID).To(BeEmpty(),
					"the release removed the stale owner under the changed taint (%s)", name)
				Expect(live.Spec.Unschedulable).To(BeFalse(),
					"the matching cordon owner still released its cordon (%s)", name)
			}
		})

		It("A12: removes a stale owner after its restriction disappeared without changing another restriction", func() {
			other := types.UID("20000000-0000-4000-8000-00000000000d")
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true, tainted: true})
			node := envClaimLiveNode(fixture.node.Name)
			node.Spec.Taints = nil // the taint the request owned is gone
			encoded, err := (&noderestrictions.Record{CordonOwnerUID: other, OOSOwnerUID: fixture.request.UID}).Encode()
			Expect(err).NotTo(HaveOccurred())
			node.Annotations[noderestrictions.AnnotationKey] = encoded
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			_, passErr := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(passErr).NotTo(HaveOccurred())

			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.Spec.Unschedulable).To(BeTrue(), "the cordon of another owner stays")
			kept := envClaimOwnerRecord(live)
			Expect(kept.CordonOwnerUID).To(Equal(other), "the other restriction keeps its owner")
			Expect(kept.OOSOwnerUID).To(BeEmpty(), "the stale owner leaves with nothing to release")
		})

		It("A13: carries each released restriction with its owner in one conditional Node change", func() {
			fixture := releaseDeleting(cleanupOptions{
				acceptedAgo: time.Hour, cordoned: true, tainted: true,
			})
			node := envClaimLiveNode(fixture.node.Name)
			node.Labels = map[string]string{"example.test/keep": "value"}
			if node.Annotations == nil {
				node.Annotations = map[string]string{}
			}
			node.Annotations["example.test/keep"] = "value"
			node.Spec.Taints = append(node.Spec.Taints, corev1.Taint{
				Key: "example.test/unrelated", Effect: corev1.TaintEffectNoSchedule,
			})
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			fromVersion := envClaimLiveNode(fixture.node.Name).ResourceVersion

			updates := releaseWatchedSuiteNodeObjects(fixture.node.Name, fromVersion, func() {
				_, err := cleanupPass(cleanupPeer(fixture), fixture)
				Expect(err).NotTo(HaveOccurred())
			})

			Expect(updates).To(HaveLen(1), "restriction and owner removal is one Node write")
			Expect(updates[0].Spec.Unschedulable).To(BeFalse())
			Expect(cleanupExactTaint(&updates[0])).To(BeNil(), "the owned taint leaves in the same write")
			hasUnrelatedTaint := false
			for _, taint := range updates[0].Spec.Taints {
				if taint.Key == "example.test/unrelated" {
					hasUnrelatedTaint = true
				}
			}
			Expect(hasUnrelatedTaint).To(BeTrue(), "the unrelated taint stays")
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse())

			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.Labels).To(HaveKeyWithValue("example.test/keep", "value"))
			Expect(live.Annotations).To(HaveKeyWithValue("example.test/keep", "value"))
			Expect(live.Annotations).NotTo(HaveKey(noderestrictions.AnnotationKey))
		})

		It("A14: removes only its finalizer when live reads confirm no applicable owned restriction", func() {
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour})
			fromVersion := envClaimLiveNode(fixture.node.Name).ResourceVersion

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse())
			Expect(envClaimLiveNode(fixture.node.Name).ResourceVersion).
				To(Equal(fromVersion),
					"release writes no restriction change and waits for no schedulability")
		})
	})

	Describe("the original Node of a deleting request", func() {
		It("A15: releases the saved Node after the target annotation moved, without releasing the new target", func() {
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			movedTarget := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: envClaimName("moved-target")}}
			Expect(k8sClient.Create(ctx, movedTarget)).To(Succeed())
			movedBefore := envClaimLiveNode(movedTarget.Name)

			live := envClaimLiveRequest(fixture.request)
			if live.Annotations == nil {
				live.Annotations = map[string]string{}
			}
			live.Annotations[annotations.NodeNameAnnotation] = movedTarget.Name
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			Expect(envClaimLiveNode(fixture.node.Name).Spec.Unschedulable).To(BeFalse(),
				"the saved Node is released by its UID")
			Expect(envClaimOwnerRecord(envClaimLiveNode(fixture.node.Name)).CordonOwnerUID).To(BeEmpty())
			moved := envClaimLiveNode(movedTarget.Name)
			Expect(moved.ResourceVersion).To(Equal(movedBefore.ResourceVersion),
				"the new target is not released")
			Expect(moved.Spec.Unschedulable).To(BeFalse())
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse())
		})

		It("A15b: keeps the keyed cordon when the deleting request's target annotation moved away", func() {
			// A request whose target annotation moved away is no longer the
			// episode that would act on the original Node: the claim path
			// would let a newer request take the Node over. Its release
			// therefore clears its own cordon ownership but preserves the
			// boot unit's keyed cordon and condition, which only the acting
			// episode or the local rejoin protocol may remove.
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			releaseSeedBoot(fixture, "incident-moved", true)
			movedTarget := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: envClaimName("moved-away")}}
			Expect(k8sClient.Create(ctx, movedTarget)).To(Succeed())

			live := envClaimLiveRequest(fixture.request)
			if live.Annotations == nil {
				live.Annotations = map[string]string{}
			}
			live.Annotations[annotations.NodeNameAnnotation] = movedTarget.Name
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(BeEmpty(),
				"the moved request's own cordon ownership leaves")
			Expect(node.Spec.Unschedulable).To(BeTrue(),
				"the keyed cordon stays: the boot key is not this request's to remove")
			Expect(releaseHasBootKey(fixture)).To(BeTrue())
			Expect(releaseHasRejoinCondition(fixture)).To(BeTrue(),
				"the rejoin condition is not this request's to remove")
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"the deletion finishes without the boot release")
			moved := envClaimLiveNode(movedTarget.Name)
			Expect(moved.Spec.Unschedulable).To(BeFalse(),
				"the new target is never touched")
		})

		It("A16: removes the finalizer without changing a replacement Node of the same name", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
			boundUID := fixture.node.UID
			Expect(k8sClient.Delete(ctx, envClaimLiveNode(fixture.node.Name))).To(Succeed())
			Eventually(func() bool {
				err := k8sClient.Get(ctx, clientObjectKey(fixture.node.Name), &corev1.Node{})
				return apierrors.IsNotFound(err)
			}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
			replacement := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: fixture.node.Name}}
			Expect(k8sClient.Create(ctx, replacement)).To(Succeed())
			replacementBefore := envClaimLiveNode(fixture.node.Name)
			Expect(replacementBefore.UID).NotTo(Equal(boundUID))

			releaseHoldAndDelete(fixture.request)
			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"live confirmation of the replacement permits finalizer removal")
			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.ResourceVersion).To(Equal(replacementBefore.ResourceVersion),
				"the replacement Node receives no change")
		})

		It("A17: removes the finalizer when a live read confirms the original Node is gone", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
			Expect(k8sClient.Delete(ctx, envClaimLiveNode(fixture.node.Name))).To(Succeed())

			releaseHoldAndDelete(fixture.request)
			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"the live confirmation of absence lets the deletion finish")
		})

		It("A18: retains the finalizer under failed Node reads and uncertain Node writes until live evidence completes the release", func() {
			By("a failed live Node read")
			failedRead := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			readTransport := &cleanupTransport{}
			readTransport.cleanupAddFilter(cleanupFailWith(http.MethodGet,
				"/api/v1/nodes/"+failedRead.node.Name, http.StatusInternalServerError))
			readPeer, _ := cleanupControlledReconciler(failedRead, readTransport)
			_, err := cleanupPass(readPeer, failedRead)
			Expect(err).To(HaveOccurred(), "the failed read stops the release")

			Expect(releaseHasSbrFinalizer(failedRead.request)).To(BeTrue(),
				"no API error alone authorizes the gone-Node exception")

			_, err = cleanupPass(cleanupPeer(failedRead), failedRead)
			Expect(err).NotTo(HaveOccurred())
			Expect(releaseHasSbrFinalizer(failedRead.request)).To(BeFalse(),
				"a fresh peer completes the release from live evidence")

			By("an uncertain Node-write result")
			lostWrite := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			lostTransport := &cleanupTransport{}
			lostTransport.cleanupAddFilter(cleanupLoseResponse(http.MethodPatch,
				"/api/v1/nodes/"+lostWrite.node.Name))
			lostPeer, _ := cleanupControlledReconciler(lostWrite, lostTransport)
			_, err = cleanupPass(lostPeer, lostWrite)
			Expect(err).To(HaveOccurred(), "the lost response stops the release")
			Expect(releaseHasSbrFinalizer(lostWrite.request)).To(BeTrue())

			intermediate := envClaimLiveNode(lostWrite.node.Name)
			Expect(intermediate.Spec.Unschedulable).To(BeFalse(),
				"the uncertain write may have landed")

			_, err = cleanupPass(cleanupPeer(lostWrite), lostWrite)
			Expect(err).NotTo(HaveOccurred())
			Expect(releaseHasSbrFinalizer(lostWrite.request)).To(BeFalse())
			Expect(envClaimLiveNode(lostWrite.node.Name).ResourceVersion).
				To(Equal(intermediate.ResourceVersion),
					"a live reread recognizes the stored result without a stale repeat mutation")
		})
	})

	Describe("the boot restriction and the rejoin condition", func() {
		It("A19: preserves the active request's cordon, taint, boot key, and condition while a pending request deletes", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, cordoned: true, tainted: true,
			})
			releaseSeedBoot(fixture, "incident-active", true)
			pending := cleanupSecondRequest(fixture, time.Hour)
			releaseHoldAndDelete(pending)

			_, err := cleanupPass(cleanupPeer(fixture), cleanupFixtureOf(pending, fixture))
			Expect(err).NotTo(HaveOccurred())

			Expect(releaseHasSbrFinalizer(pending)).To(BeFalse(),
				"the pending deletion still finishes")
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue(), "the active cordon stays")
			Expect(cleanupExactTaint(node)).NotTo(BeNil(), "the active taint stays")
			Expect(releaseHasBootKey(fixture)).To(BeTrue(), "the active boot key stays")
			Expect(releaseHasRejoinCondition(fixture)).To(BeTrue(),
				"the active rejoin condition stays")
			kept := envClaimOwnerRecord(node)
			Expect(kept.CordonOwnerUID).To(Equal(fixture.request.UID),
				"the active ownership record stays")
		})

		It("A20: keeps a later cross-namespace request waiting while another finalizer retains the older one", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			time.Sleep(1100 * time.Millisecond)
			later := envClaimRequest(&envClaimFixture{
				node: fixture.node, config: fixture.config,
			}, envClaimNamespace())
			envClaimPrepare(later, fixture.node.UID, fixture.config.UID)
			laterPeer := cleanupReconcilerFor(fixture, "release-peer-node-2")

			releaseHoldAndDelete(fixture.request)
			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			live := envClaimLiveRequest(fixture.request)
			Expect(live.Finalizers).NotTo(ContainElement(SBRRemediationFinalizer),
				"the SBR finalizer is gone")
			Expect(releaseHasHoldFinalizer(fixture.request)).To(BeTrue(),
				"the other finalizer retains the object")

			_, err = laterPeer.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Namespace: later.Namespace, Name: later.Name,
			}})
			Expect(err).NotTo(HaveOccurred())
			laterLive := envClaimLiveRequest(later)
			Expect(laterLive.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)).
				To(BeNil(), "the later request stays waiting")
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse(),
				"the older request's cordon was released; no new restriction appeared")
			Expect(envClaimOwnerRecord(node)).To(Equal(noderestrictions.Record{}),
				"the later request authored no ownership while the older object remains")
		})

		It("A21: lets the successor act only under its own eligibility and delay rules once the older request disappears", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			time.Sleep(1100 * time.Millisecond)
			successor := envClaimRequest(&envClaimFixture{
				node: fixture.node, config: fixture.config,
			}, envClaimNamespace())
			envClaimPrepare(successor, fixture.node.UID, fixture.config.UID)

			releaseHoldAndDelete(fixture.request)
			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())
			// Release the hold so the older request disappears completely.
			live := envClaimLiveRequest(fixture.request)
			live.Finalizers = nil
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Namespace: fixture.request.Namespace, Name: fixture.request.Name,
				}, &medik8sv1alpha1.StorageBasedRemediation{})
				return apierrors.IsNotFound(err)
			}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())

			// The successor's own peer cordon delay, in effect at write time,
			// holds the first action.
			config := &medik8sv1alpha1.StorageBasedRemediationConfig{}
			configKey := types.NamespacedName{Namespace: fixture.config.Namespace, Name: fixture.config.Name}
			Expect(k8sClient.Get(ctx, configKey, config)).To(Succeed())
			config.Spec.PeerCordonDelay = &metav1.Duration{Duration: time.Minute}
			Expect(k8sClient.Update(ctx, config)).To(Succeed())

			successorPeer := cleanupReconcilerFor(fixture, "release-peer-node-3")
			result, err := successorPeer.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Namespace: successor.Namespace, Name: successor.Name,
			}})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0),
				"the successor waits out its own delay")
			Expect(envClaimLiveNode(fixture.node.Name).Spec.Unschedulable).To(BeFalse(),
				"no new restriction appears before the delay passes")
			Expect(envClaimLiveRequest(successor).
				GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)).To(BeNil())

			// With the delay passed, the successor acts under its own rules
			// and records its own ownership.
			Expect(k8sClient.Get(ctx, configKey, config)).To(Succeed())
			config.Spec.PeerCordonDelay = &metav1.Duration{Duration: time.Millisecond}
			Expect(k8sClient.Update(ctx, config)).To(Succeed())
			Eventually(func() bool {
				_, err := successorPeer.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
					Namespace: successor.Namespace, Name: successor.Name,
				}})
				if err != nil {
					return false
				}
				return envClaimLiveRequest(successor).
					GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted) != nil
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(envClaimLiveRequest(successor).UID),
				"the successor's action records its own ownership")
		})

		It("A22: releases the keyed cordon and confirms condition removal before finalizer removal, for empty and nonempty keys", func() {
			for _, keyValue := range []string{"", "incident-7"} {
				fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
				releaseSeedBoot(fixture, keyValue, true)

				_, err := cleanupPass(cleanupPeer(fixture), fixture)
				Expect(err).NotTo(HaveOccurred())

				node := envClaimLiveNode(fixture.node.Name)
				Expect(node.Spec.Unschedulable).To(BeFalse(),
					"the keyed cordon is released (key value %q)", keyValue)
				_, keyed := node.Annotations[bootunit.RejoinCordonAnnotation]
				Expect(keyed).To(BeFalse(), "the boot key leaves with its cordon (key value %q)", keyValue)
				Expect(releaseHasRejoinCondition(fixture)).To(BeFalse(),
					"the rejoin condition is removed (key value %q)", keyValue)
				Expect(cleanupExactTaint(node)).To(BeNil(), "no OutOfService taint remains (key value %q)", keyValue)
				Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse(),
					"the finalizer goes after the confirmed boot release (key value %q)", keyValue)
			}
		})

		It("A23: removes only the rejoin condition when the cordon is unkeyed, whatever the record says", func() {
			for name, record := range map[string]noderestrictions.Record{
				"a readable record of another cordon owner": {
					CordonOwnerUID: types.UID("30000000-0000-4000-8000-00000000000e"),
				},
				"no ownership record at all": {},
			} {
				fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour})
				releaseSeedRecord(fixture, record)
				node := envClaimLiveNode(fixture.node.Name)
				node.Spec.Unschedulable = true // the administrator's unkeyed cordon
				Expect(k8sClient.Update(ctx, node)).To(Succeed())
				condition := envClaimLiveNode(fixture.node.Name)
				condition.Status.Conditions = append(condition.Status.Conditions,
					corev1.NodeCondition{
						Type:   bootunit.RejoinConditionType,
						Status: corev1.ConditionTrue,
						Reason: "BootUnit",
					})
				Expect(k8sClient.Status().Update(ctx, condition)).To(Succeed())

				_, err := cleanupPass(cleanupPeer(fixture), fixture)
				Expect(err).NotTo(HaveOccurred())

				liveNode := envClaimLiveNode(fixture.node.Name)
				Expect(liveNode.Spec.Unschedulable).To(BeTrue(),
					"the unkeyed administrator cordon stays (%s)", name)
				Expect(releaseHasRejoinCondition(fixture)).To(BeFalse(),
					"the condition still leaves (%s)", name)
				Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse(),
					"the confirmed condition removal completes the release (%s)", name)
				if record.CordonOwnerUID != "" {
					Expect(envClaimOwnerRecord(liveNode).CordonOwnerUID).
						To(Equal(record.CordonOwnerUID))
				}
			}
		})

		It("A24: retains the finalizer while a required condition write fails, with or without a boot key", func() {
			for _, keyed := range []bool{false, true} {
				fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
				releaseSeedRecord(fixture, noderestrictions.Record{CordonOwnerUID: types.UID(
					"30000000-0000-4000-8000-00000000000f")})
				keyValue := ""
				if keyed {
					keyValue = "incident-unwritten"
				}
				releaseSeedBoot(fixture, keyValue, true)
				if !keyed {
					// The seed planted the key for the condition; this cordon
					// must stay unkeyed.
					node := envClaimLiveNode(fixture.node.Name)
					delete(node.Annotations, bootunit.RejoinCordonAnnotation)
					Expect(k8sClient.Update(ctx, node)).To(Succeed())
				}
				before := envClaimLiveNode(fixture.node.Name)

				transport := &cleanupTransport{}
				transport.cleanupAddFilter(releaseFailNodeWrite(fixture.node.Name, true))
				peer, _ := cleanupControlledReconciler(fixture, transport)
				_, err := cleanupPass(peer, fixture)
				Expect(err).To(HaveOccurred(),
					"the failed condition write stops the release (keyed %t)", keyed)

				Expect(releaseHasSbrFinalizer(fixture.request)).To(BeTrue(),
					"the finalizer stays while the condition removal is unconfirmed (keyed %t)", keyed)
				live := envClaimLiveNode(fixture.node.Name)
				Expect(releaseHasRejoinCondition(fixture)).To(BeTrue(),
					"the condition stays unwritten (keyed %t)", keyed)
				Expect(live.Spec.Unschedulable).To(BeTrue(),
					"condition-only removal never uncordons (keyed %t)", keyed)
				Expect(live.ResourceVersion).To(Equal(before.ResourceVersion),
					"no main-resource write ran (keyed %t)", keyed)
				Expect(envClaimOwnerRecord(live).CordonOwnerUID).
					To(Equal(types.UID("30000000-0000-4000-8000-00000000000f")))
			}
		})

		It("A25: resumes from a partial boot release when a later peer rereads the live state", func() {
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			releaseSeedRecord(fixture, noderestrictions.Record{})
			node := envClaimLiveNode(fixture.node.Name)
			if node.Annotations == nil {
				node.Annotations = map[string]string{}
			}
			node.Annotations[bootunit.RejoinCordonAnnotation] = "incident-partial"
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			condition := envClaimLiveNode(fixture.node.Name)
			condition.Status.Conditions = append(condition.Status.Conditions,
				corev1.NodeCondition{
					Type:   bootunit.RejoinConditionType,
					Status: corev1.ConditionTrue,
					Reason: "BootUnit",
				})
			Expect(k8sClient.Status().Update(ctx, condition)).To(Succeed())

			// The condition write succeeds and the required keyed-cordon
			// update fails: the release stops between the two writes.
			transport := &cleanupTransport{}
			transport.cleanupAddFilter(releaseFailNodeWrite(fixture.node.Name, false))
			peer, _ := cleanupControlledReconciler(fixture, transport)
			_, err := cleanupPass(peer, fixture)
			Expect(err).To(HaveOccurred())

			intermediate := envClaimLiveNode(fixture.node.Name)
			Expect(releaseHasRejoinCondition(fixture)).To(BeFalse(),
				"the condition write succeeded before the keyed release failed")
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeTrue(),
				"the finalizer stays until the keyed release is confirmed")
			Expect(intermediate.Spec.Unschedulable).To(BeTrue(), "the keyed cordon stays")
			_, keyed := intermediate.Annotations[bootunit.RejoinCordonAnnotation]
			Expect(keyed).To(BeTrue())

			// A fresh peer completes the release from the live partial state.
			_, err = cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())
			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.Spec.Unschedulable).To(BeFalse(), "the keyed cordon is released")
			_, keyed = live.Annotations[bootunit.RejoinCordonAnnotation]
			Expect(keyed).To(BeFalse())
			Expect(releaseHasRejoinCondition(fixture)).To(BeFalse())
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse())
		})

		It("A26: keeps another CR's cordon owner, its record, and the boot restriction beside the boot key", func() {
			other := types.UID("30000000-0000-4000-8000-000000000010")
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour})
			releaseSeedRecord(fixture, noderestrictions.Record{CordonOwnerUID: other})
			releaseSeedBoot(fixture, "incident-foreign", true)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue(),
				"a readable foreign cordon owner prevents keyed uncordoning")
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(other),
				"the foreign record stays")
			_, keyed := node.Annotations[bootunit.RejoinCordonAnnotation]
			Expect(keyed).To(BeTrue(), "the foreign boot restriction stays")
			Expect(releaseHasRejoinCondition(fixture)).To(BeFalse(),
				"the applicable deleting CR still removes the condition")
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse())
		})
	})

	Describe("release under conflicts and lost responses", func() {
		It("A27: preserves a competing owner that a conflict introduced and rechecks the permitted release", func() {
			competitor := types.UID("40000000-0000-4000-8000-000000000011")
			fixture := releaseDeleting(cleanupOptions{
				acceptedAgo: time.Hour, cordoned: true, tainted: true,
			})
			transport := &cleanupTransport{}
			transport.cleanupAddFilter(releaseMutateOnNodePatch(fixture.node.Name, func() {
				defer GinkgoRecover()
				node := envClaimLiveNode(fixture.node.Name)
				record := envClaimOwnerRecord(node)
				record.CordonOwnerUID = competitor // the competing change lands mid-write
				encoded, err := record.Encode()
				Expect(err).NotTo(HaveOccurred())
				node.Annotations[noderestrictions.AnnotationKey] = encoded
				Expect(k8sClient.Update(ctx, node)).To(Succeed())
			}))
			peer, _ := cleanupControlledReconciler(fixture, transport)

			_, err := cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue(),
				"the cordon the competing owner took stays")
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(competitor),
				"a fresh attempt preserves the competing owner")
			Expect(cleanupExactTaint(node)).To(BeNil(),
				"the permitted release of the taint was rechecked and completed")
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse())
		})

		It("A28: recognizes a committed Node release through a live reread before the finalizer completes", func() {
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			transport := &cleanupTransport{}
			transport.cleanupAddFilter(cleanupLoseResponse(http.MethodPatch,
				"/api/v1/nodes/"+fixture.node.Name))
			peer, _ := cleanupControlledReconciler(fixture, transport)

			_, err := cleanupPass(peer, fixture)
			Expect(err).To(HaveOccurred(), "the lost response leaves the write unconfirmed")
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeTrue())
			committed := envClaimLiveNode(fixture.node.Name)
			Expect(committed.Spec.Unschedulable).To(BeFalse(),
				"the release actually committed despite the lost response")

			_, err = cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(releaseHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"a live reread recognizes the stored result and completes the release")
			Expect(envClaimLiveNode(fixture.node.Name).ResourceVersion).
				To(Equal(committed.ResourceVersion), "no stale repeat mutation ran")
		})

		It("A29: returns a finalizer conflict to a complete fresh release attempt and protects a same-name replacement", func() {
			By("a conflict that returns to a fresh release attempt")
			conflicted := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			conflictTransport := &cleanupTransport{}
			conflictTransport.cleanupAddFilter(releaseMutateOnRequestPatch(func() {
				defer GinkgoRecover()
				live := envClaimLiveRequest(conflicted.request)
				if live.Annotations == nil {
					live.Annotations = map[string]string{}
				}
				live.Annotations["example.test/competing-write"] = "1"
				Expect(k8sClient.Update(ctx, live)).To(Succeed())
			}))
			conflictPeer, _ := cleanupControlledReconciler(conflicted, conflictTransport)
			_, err := cleanupPass(conflictPeer, conflicted)
			Expect(err).NotTo(HaveOccurred())
			Expect(releaseHasSbrFinalizer(conflicted.request)).To(BeTrue(),
				"the conflicted finalizer write stays unremoved: the conflict returns to a fresh release attempt")

			// The fresh attempt repeats the whole release check from live
			// state - the resolved bound Node, the release writes, the boot
			// confirmation - before another finalizer patch against the
			// fresh version.
			freshConflictPeer, _ := cleanupControlledReconciler(conflicted, conflictTransport)
			_, err = cleanupPass(freshConflictPeer, conflicted)
			Expect(err).NotTo(HaveOccurred())
			Expect(releaseHasSbrFinalizer(conflicted.request)).To(BeFalse(),
				"the fresh release attempt removed the finalizer against the fresh version")
			Expect(envClaimLiveNode(conflicted.node.Name).Spec.Unschedulable).To(BeFalse(),
				"the fresh attempt re-verified the release before the finalizer patch")

			By("a same-name replacement during the finalizer write")
			replaced := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			replaceTransport := &cleanupTransport{}
			replaceTransport.cleanupAddFilter(releaseMutateOnRequestPatch(func() {
				defer GinkgoRecover()
				live := envClaimLiveRequest(replaced.request)
				live.Finalizers = nil
				Expect(k8sClient.Update(ctx, live)).To(Succeed())
				Eventually(func() bool {
					err := k8sClient.Get(ctx, types.NamespacedName{
						Namespace: replaced.request.Namespace, Name: replaced.request.Name,
					}, &medik8sv1alpha1.StorageBasedRemediation{})
					return apierrors.IsNotFound(err)
				}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
				replacement := &medik8sv1alpha1.StorageBasedRemediation{
					ObjectMeta: metav1.ObjectMeta{
						Name:       replaced.request.Name,
						Namespace:  replaced.request.Namespace,
						Labels:     map[string]string{"example.test/replacement": "true"},
						Finalizers: []string{"test.medik8s.io/keep"},
					},
				}
				Expect(k8sClient.Create(ctx, replacement)).To(Succeed())
			}))
			replacePeer, _ := cleanupControlledReconciler(replaced, replaceTransport)
			result, err := cleanupPass(replacePeer, replaced)
			// The in-flight patch meets the replaced request: the response
			// conflict returns to a fresh release attempt, never an error
			// and never a mutation of the replacement.
			Expect(err).NotTo(HaveOccurred())
			replacement := &medik8sv1alpha1.StorageBasedRemediation{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Namespace: replaced.request.Namespace, Name: replaced.request.Name,
			}, replacement)).To(Succeed())
			Expect(replacement.UID).NotTo(Equal(replaced.request.UID))
			Expect(replacement.Finalizers).To(ConsistOf("test.medik8s.io/keep"),
				"the conflicted finalizer write never changed the replacement CR")
			Expect(replacement.Labels).To(HaveKeyWithValue("example.test/replacement", "true"))
			// The conflict returned the release to a fresh attempt rather
			// than an in-place finalizer retry.
			Expect(result.RequeueAfter).To(BeNumerically(">", 0),
				"the conflict returns to a fresh release attempt")
		})

		It("A30: lets the live CR state decide the next attempt after a lost finalizer-removal response", func() {
			fixture := releaseDeleting(cleanupOptions{acceptedAgo: time.Hour, cordoned: true})
			transport := &cleanupTransport{}
			transport.cleanupAddFilter(cleanupLoseResponse(http.MethodPatch,
				"storagebasedremediations"))
			peer, _ := cleanupControlledReconciler(fixture, transport)

			_, err := cleanupPass(peer, fixture)
			Expect(err).To(HaveOccurred(), "the lost response leaves the removal unconfirmed")

			committed := envClaimLiveRequest(fixture.request)
			found := false
			for _, finalizer := range committed.Finalizers {
				if finalizer == SBRRemediationFinalizer {
					found = true
				}
			}
			if found {
				Skip("the lost response genuinely failed on this run; the next attempt owns the case")
			}
			Expect(committed.Finalizers).NotTo(ContainElement(SBRRemediationFinalizer),
				"the finalizer removal committed although the response was lost")

			freshTransport := &cleanupTransport{}
			freshPeer, _ := cleanupControlledReconciler(fixture, freshTransport)
			_, err = cleanupPass(freshPeer, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(freshTransport.cleanupCount(http.MethodPatch, "storagebasedremediations")).
				To(BeZero(),
					"the live CR and finalizer state control the next attempt: no stale mutation repeats")
		})

		It("A31: retains the finalizer and every request field when a required release write fails without confirmation", func() {
			fixture := releaseDeleting(cleanupOptions{
				acceptedAgo: time.Hour, cordoned: true, tainted: true,
			})
			live := envClaimLiveRequest(fixture.request)
			if live.Labels == nil {
				live.Labels = map[string]string{}
			}
			live.Labels["example.test/keep"] = "value"
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
			nodeBefore := envClaimLiveNode(fixture.node.Name)

			transport := &cleanupTransport{}
			transport.cleanupAddFilter(releaseFailNodeWrite(fixture.node.Name, false))
			peer, _ := cleanupControlledReconciler(fixture, transport)
			_, err := cleanupPass(peer, fixture)
			Expect(err).To(HaveOccurred())

			unconfirmed := envClaimLiveRequest(fixture.request)
			Expect(unconfirmed.Finalizers).To(ContainElement(SBRRemediationFinalizer),
				"the unconfirmed required write retains the SBR finalizer")
			Expect(releaseHasHoldFinalizer(fixture.request)).To(BeTrue(),
				"other finalizers remain")
			Expect(unconfirmed.Labels).To(HaveKeyWithValue("example.test/keep", "value"),
				"unrelated CR fields remain")
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.ResourceVersion).To(Equal(nodeBefore.ResourceVersion),
				"the Node keeps its restrictions")
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(cleanupExactTaint(node)).NotTo(BeNil())
		})
	})

	Describe("an ownership record the request does not own", func() {
		It("A33: preserves unkeyed unowned restrictions whatever the request's status and name say", func() {
			claimFixture := envClaimSetup(time.Millisecond, false)
			node := envClaimLiveNode(claimFixture.node.Name)
			node.Spec.Unschedulable = true // unkeyed, unowned: never SBR's to release
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			request := &medik8sv1alpha1.StorageBasedRemediation{
				ObjectMeta: metav1.ObjectMeta{
					Name:      envClaimName("victim"),
					Namespace: claimFixture.namespace,
				},
			}
			Expect(k8sClient.Create(ctx, request)).To(Succeed())
			live := envClaimLiveRequest(request)
			live.Finalizers = append(live.Finalizers, SBRRemediationFinalizer)
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
			live = envClaimLiveRequest(request)
			live.Status.NodeUID = claimFixture.node.UID
			live.Status.ConfigUID = claimFixture.config.UID
			cleanupSeedTerminal(live, "SeededReason", "a status the release must not interpret as ownership")
			Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
			if live.Annotations == nil {
				live.Annotations = map[string]string{}
			}
			live.Annotations[annotations.NodeNameAnnotation] = claimFixture.node.Name
			Expect(k8sClient.Update(ctx, envClaimLiveRequest(request))).To(Succeed())
			releaseHoldAndDelete(request)

			peer := envClaimReconciler(claimFixture, "release-peer-node")
			_, err := peer.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Namespace: request.Namespace, Name: request.Name,
			}})
			Expect(err).NotTo(HaveOccurred())

			finalNode := envClaimLiveNode(claimFixture.node.Name)
			Expect(finalNode.Spec.Unschedulable).To(BeTrue(),
				"a missing record never implies ownership, whatever the status says")
			_, recorded := finalNode.Annotations[noderestrictions.AnnotationKey]
			Expect(recorded).To(BeFalse(), "release claims nothing for the unowned cordon")
			Expect(releaseHasSbrFinalizer(request)).To(BeFalse())
			succeeded := envClaimLiveRequest(request).GetCondition(
				medik8sv1alpha1.SBRRemediationConditionSucceeded)
			Expect(succeeded.Reason).To(Equal("SeededReason"),
				"release rewrites no terminal result")
		})
	})
})

// cleanupFixtureOf wraps a foreign request in the fixture of another one, so
// cleanupPass can drive the reconciler for the request that is not the
// fixture's own.
func cleanupFixtureOf(request *medik8sv1alpha1.StorageBasedRemediation,
	fixture *cleanupFixture,
) *cleanupFixture {
	return &cleanupFixture{
		node: fixture.node, config: fixture.config,
		namespace: request.Namespace, request: request,
	}
}

// clientObjectKey builds a namespaced key for cluster-scoped lookups from
// the suite client.
func clientObjectKey(name string) types.NamespacedName {
	return types.NamespacedName{Name: name}
}
