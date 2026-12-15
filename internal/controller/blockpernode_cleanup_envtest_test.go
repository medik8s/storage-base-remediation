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

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

// The delayed OOS peer path and the stored deadline: cases A01 through A11,
// A23, A24, and A26 at the approved API boundary.
var _ = Describe("BlockPerNode bounded cleanup: the delayed OOS peer path", func() {
	Describe("the peer delay and the origin", func() {
		It("confirms OutOfService for a due request without any NHC-created origin", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			live := envClaimLiveRequest(fixture.request)
			Expect(live.Annotations).To(BeEmpty(), "the request carries no origin annotation")

			result, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(cordonRepairRecheck),
				"a completed request continues the maintenance cadence")
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).NotTo(BeNil())
			Expect(envClaimOwnerRecord(node).OOSOwnerUID).To(Equal(live.UID))
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).NotTo(BeNil())
			cleanupRequireResult(fixture, ReasonWorkloadCleanupObserved)
		})

		It("holds a request whose acceptance delay has not elapsed, without an OOS timer", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: 30 * time.Second, oosDelay: time.Minute})

			result, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 25*time.Second))
			Expect(result.RequeueAfter).To(BeNumerically("<=", time.Minute))
			Expect(cleanupExactTaint(envClaimLiveNode(fixture.node.Name))).To(BeNil())
			cleanupRequireNoResult(fixture)
		})

		It("runs no cleanup and no OOS for a request nobody accepted, whatever the delay", func() {
			fixture := cleanupSetup(cleanupOptions{unaccepted: true, oosDelay: time.Hour})
			peer := cleanupPeer(fixture)

			for pass := 0; pass < 3; pass++ {
				_, err := cleanupPass(peer, fixture)
				Expect(err).NotTo(HaveOccurred())
			}

			// The claim path accepted the request; the OOS delay keeps the
			// cleanup phase away: no confirmation time starts a window.
			Expect(envClaimAccepted(fixture.request)).NotTo(BeNil())
			Expect(cleanupExactTaint(envClaimLiveNode(fixture.node.Name))).To(BeNil())
			cleanupRequireNoResult(fixture)
		})

		It("keeps the stored acceptance reason and transition time of another actor", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			before := envClaimAccepted(fixture.request)
			Expect(before).NotTo(BeNil())

			// A first pass confirms OOS and observes the empty Node; a second
			// pass runs the full maintenance. Both must keep the acceptance.
			peer := cleanupPeer(fixture)
			for pass := 0; pass < 2; pass++ {
				_, err := cleanupPass(peer, fixture)
				Expect(err).NotTo(HaveOccurred())
			}

			after := envClaimAccepted(fixture.request)
			Expect(after.Reason).To(Equal(before.Reason))
			Expect(after.LastTransitionTime).To(Equal(before.LastTransitionTime))
		})
	})

	Describe("an assignment that blocks cordon repair", func() {
		It("confirms OutOfService while the assignment annotation is missing", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			node := envClaimLiveNode(fixture.node.Name)
			delete(node.Annotations, blockpernode.OwnerAnnotation)
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			_, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			node = envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).NotTo(BeNil(), "the OOS gate has no assignment requirement")
			Expect(node.Spec.Unschedulable).To(BeFalse(), "the cordon repair kept its assignment gate")
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).NotTo(BeNil())
		})

		It("closes new OutOfService updates while the assignment is retiring", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			envClaimAssign(envClaimLiveNode(fixture.node.Name), fixture.config, blockpernode.Retiring)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).To(BeNil(),
				"retirement closes new OutOfService updates before release")
			cleanupRequireNoResult(fixture)
		})

		It("confirms OutOfService while the assignment names another configuration", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			other := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: envClaimName("cfg"), Namespace: fixture.namespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageVolumeMode: &[]medik8sv1alpha1.SharedStorageVolumeModeType{
						medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode}[0],
					SharedStorageClass: "cleanup-sc",
				},
			}
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			envClaimAssign(envClaimLiveNode(fixture.node.Name), other, blockpernode.Active)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).NotTo(BeNil())
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).NotTo(BeNil())
		})
	})

	Describe("the one active request", func() {
		It("lets only the older request confirm OOS across namespaces", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			newer := cleanupSecondRequest(fixture, time.Second)
			newerFixture := &cleanupFixture{
				node: fixture.node, config: fixture.config, namespace: newer.Namespace, request: newer,
			}

			// The newer request runs first: a newer request stays pending
			// while the older one exists.
			result, err := cleanupPass(cleanupPeer(newerFixture), newerFixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0))
			Expect(envClaimLiveRequest(newer).Status.OOSConfirmedAt).To(BeNil())

			owner := envClaimOwnerRecord(envClaimLiveNode(fixture.node.Name))
			Expect(owner.OOSOwnerUID).To(BeEmpty(), "no request confirmed OOS yet")

			// The older request acts.
			_, err = cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).NotTo(BeNil())
			Expect(envClaimOwnerRecord(node).OOSOwnerUID).To(Equal(envClaimLiveRequest(fixture.request).UID))
			Expect(envClaimLiveRequest(newer).Status.OOSConfirmedAt).To(BeNil())
		})

		It("keeps the newer request pending behind a deleting older request", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			older := envClaimLiveRequest(fixture.request)
			older.Finalizers = append(older.Finalizers, "test.medik8s.io/hold")
			Expect(k8sClient.Update(ctx, older)).To(Succeed())
			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(fixture.request))).To(Succeed())

			newer := cleanupSecondRequest(fixture, time.Second)
			newerFixture := &cleanupFixture{
				node: fixture.node, config: fixture.config, namespace: newer.Namespace, request: newer,
			}
			result, err := cleanupPass(cleanupPeer(newerFixture), newerFixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0))

			// A deleting older request still counts as existing.
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).To(BeNil())
			Expect(envClaimLiveRequest(newer).Status.OOSConfirmedAt).To(BeNil())
		})
	})

	Describe("the exact taint and its ownership", func() {
		It("writes the exact taint and its owner in one Node update", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, cordoned: true,
			})
			peer := cleanupPeer(fixture)
			start := envClaimLiveNode(fixture.node.Name).ResourceVersion

			updates := envClaimWatchNode(fixture.node.Name, start, func() {
				result, err := cleanupPass(peer, fixture)
				Expect(err).NotTo(HaveOccurred())
				Expect(result.RequeueAfter).To(Equal(cordonRepairRecheck))
			})

			node := envClaimLiveNode(fixture.node.Name)
			Expect(updates).To(Equal(1), "the taint and its owner are one Node write")
			Expect(cleanupExactTaint(node)).NotTo(BeNil())
			Expect(envClaimOwnerRecord(node).OOSOwnerUID).To(Equal(envClaimLiveRequest(fixture.request).UID))
			// The cordon in place and its owner are untouched.
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(envClaimLiveRequest(fixture.request).UID))
		})

		It("confirms a pre-existing exact taint without taking its ownership", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, cordoned: true,
			})
			node := envClaimLiveNode(fixture.node.Name)
			node.Spec.Taints = append(node.Spec.Taints, corev1.Taint{
				Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown", Effect: corev1.TaintEffectNoExecute,
			})
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			before := envClaimLiveNode(fixture.node.Name)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			after := envClaimLiveNode(fixture.node.Name)
			Expect(after.ResourceVersion).To(Equal(before.ResourceVersion),
				"a pre-existing taint is confirmed by the read alone")
			Expect(envClaimOwnerRecord(after).OOSOwnerUID).To(BeEmpty())
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).NotTo(BeNil())
		})

		It("keeps the Node untouched while the exact key and effect carry another value", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, cordoned: true,
			})
			conflicting := corev1.Taint{
				Key: corev1.TaintNodeOutOfService, Value: "another-actor", Effect: corev1.TaintEffectNoExecute,
			}
			node := envClaimLiveNode(fixture.node.Name)
			node.Spec.Taints = append(node.Spec.Taints, conflicting)
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			before := envClaimLiveNode(fixture.node.Name)

			result, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0), "the request waits while the conflict persists")
			after := envClaimLiveNode(fixture.node.Name)
			Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
			Expect(after.Spec.Taints).To(ContainElement(conflicting))
			cleanupRequireNoResult(fixture)
		})
	})

	Describe("writes that do not confirm", func() {
		It("saves no time and retries from live state after a failed Node write", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, cordoned: true,
			})
			transport := &cleanupTransport{}
			failingPeer, _ := cleanupControlledReconciler(fixture, transport)
			// Every Node write of this pass fails at the API boundary.
			transport.cleanupAddFilter(cleanupFailWith("PATCH", "/api/v1/nodes", 503))

			_, err := cleanupPass(failingPeer, fixture)
			Expect(err).To(HaveOccurred())
			Expect(cleanupExactTaint(envClaimLiveNode(fixture.node.Name))).To(BeNil())
			cleanupRequireNoResult(fixture)

			// The retry goes through the live API again.
			livePeer, _ := cleanupControlledReconciler(fixture, &cleanupTransport{})
			result, err := cleanupPass(livePeer, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(cordonRepairRecheck))
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).NotTo(BeNil())
			Expect(envClaimOwnerRecord(node).OOSOwnerUID).To(Equal(envClaimLiveRequest(fixture.request).UID))
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).NotTo(BeNil())
		})

		It("never duplicates a taint whose commit succeeded with a lost response", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, cordoned: true,
			})
			transport := &cleanupTransport{}
			losingPeer, _ := cleanupControlledReconciler(fixture, transport)
			transport.cleanupAddFilter(cleanupOnce(cleanupLoseResponse("PATCH", "/api/v1/nodes")))

			// The Node write committed, but its response was lost: the
			// reconcile reports an error and starts no timer.
			_, err := cleanupPass(losingPeer, fixture)
			Expect(err).To(HaveOccurred())
			cleanupRequireNoResult(fixture)

			// The taint of the first PATCH is live before the retry runs,
			// with its owner, and the request still has no confirmation
			// time: the retry must confirm the committed state, never
			// produce it.
			persisted := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(persisted)).NotTo(BeNil(),
				"the lost-response PATCH committed before the retry")
			Expect(envClaimOwnerRecord(persisted).OOSOwnerUID).
				To(Equal(envClaimLiveRequest(fixture.request).UID))
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).To(BeNil(),
				"no timer started from the lost response")

			// The live Node already carries the taint: the fresh pass
			// confirms it by reading, writes nothing new, and saves the time.
			livePeer, _ := cleanupControlledReconciler(fixture, &cleanupTransport{})
			result, err := cleanupPass(livePeer, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(cordonRepairRecheck))
			node := envClaimLiveNode(fixture.node.Name)
			count := 0
			for _, taint := range node.Spec.Taints {
				if taint.Key == corev1.TaintNodeOutOfService {
					count++
				}
			}
			Expect(count).To(Equal(1), "the retry must not add a second taint")
			Expect(envClaimOwnerRecord(node).OOSOwnerUID).To(Equal(envClaimLiveRequest(fixture.request).UID))
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).NotTo(BeNil())
		})

		It("preserves the first API-stored confirmation time after a lost status response", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			transport := &cleanupTransport{}
			losingPeer, _ := cleanupControlledReconciler(fixture, transport)
			transport.cleanupAddFilter(cleanupOnce(
				cleanupLoseResponse("PATCH", "/status")))

			// The confirmation write committed, but its response was lost.
			_, err := cleanupPass(losingPeer, fixture)
			Expect(err).To(HaveOccurred())
			live := envClaimLiveRequest(fixture.request)
			Expect(live.Status.OOSConfirmedAt).NotTo(BeNil(),
				"the commit landed even though the response was lost")
			stored := *live.Status.OOSConfirmedAt

			// Every later attempt preserves the stored first time.
			peer, _ := cleanupControlledReconciler(fixture, &cleanupTransport{})
			for pass := 0; pass < 2; pass++ {
				_, err := cleanupPass(peer, fixture)
				Expect(err).NotTo(HaveOccurred())
			}
			live = envClaimLiveRequest(fixture.request)
			Expect(live.Status.OOSConfirmedAt).NotTo(BeNil())
			Expect(live.Status.OOSConfirmedAt.Time).To(Equal(stored.Time))
			cleanupRequireResult(fixture, ReasonWorkloadCleanupObserved)
		})

		It("preserves the stored time when a competing writer conflicts the confirmation", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			transport := &cleanupTransport{}
			conflictingPeer, _ := cleanupControlledReconciler(fixture, transport)
			// A competing client changes the request while the confirmation
			// PATCH is in flight: the filter selects the request-status
			// write, mutates the object once, and lets the stale patch
			// continue to the server.
			transport.cleanupAddFilter(cleanupMutateOnStatusPatch(func() {
				live := envClaimLiveRequest(fixture.request)
				if live.Annotations == nil {
					live.Annotations = map[string]string{}
				}
				live.Annotations["test.medik8s.io/competing"] = "1"
				Expect(k8sClient.Update(ctx, live)).To(Succeed())
			}))

			result, err := cleanupPass(conflictingPeer, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0), "the conflict requeues a fresh pass")
			// The competing change landed, and the confirmation time did
			// not: the stale status patch was rejected.
			Expect(envClaimLiveRequest(fixture.request).Annotations).
				To(HaveKeyWithValue("test.medik8s.io/competing", "1"))
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).To(BeNil())

			// The fresh pass repeats live eligibility and taint confirmation
			// before another save, and every later pass preserves the time
			// it stores.
			peer, _ := cleanupControlledReconciler(fixture, &cleanupTransport{})
			_, err = cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred())
			confirmed := envClaimLiveRequest(fixture.request)
			Expect(confirmed.Status.OOSConfirmedAt).NotTo(BeNil())
			stored := *confirmed.Status.OOSConfirmedAt
			Expect(stored.Time).NotTo(BeZero())

			_, err = cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt.Time).To(Equal(stored.Time))
			// The confirmed Node carries the exact taint through the fresh
			// eligibility and taint confirmation of the second pass.
			Expect(cleanupExactTaint(envClaimLiveNode(fixture.node.Name))).NotTo(BeNil())
		})
	})

	Describe("peer replacement and the saved deadline", func() {
		It("resumes the saved window with a new peer before the deadline", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, confirmedAgo: 2 * time.Second,
			})
			cleanupPod(fixture, "remaining-workload")
			stored := *envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt

			first := cleanupReconcilerFor(fixture, "cleanup-peer-one")
			result, err := cleanupPass(first, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(cordonRepairRecheck),
				"a nonempty scan repeats within the window")
			cleanupRequireNoTerminal(fixture)

			// A replacement peer resumes the same window.
			second := cleanupReconcilerFor(fixture, "cleanup-peer-two")
			result, err = cleanupPass(second, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0))
			Expect(result.RequeueAfter).To(BeNumerically("<=", cordonRepairRecheck))
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt.Time).
				To(Equal(stored.Time), "the replacement peer resumes the saved window")
			cleanupRequireNoTerminal(fixture)
		})

		It("completes through the deadline reason with a replacement peer after expiry", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, confirmedAgo: 4 * time.Minute,
			})
			cleanupPod(fixture, "remaining-workload")

			first := cleanupReconcilerFor(fixture, "cleanup-peer-one")
			_, err := cleanupPass(first, fixture)
			Expect(err).NotTo(HaveOccurred())
			cleanupRequireResult(fixture, ReasonOutOfServiceWaitCompleted)

			// The replacement peer preserves the recorded result.
			recorded := envClaimLiveRequest(fixture.request)
			second := cleanupReconcilerFor(fixture, "cleanup-peer-two")
			result, err := cleanupPass(second, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(cordonRepairRecheck))
			preserved := envClaimLiveRequest(fixture.request)
			for _, conditionType := range []medik8sv1alpha1.SBRRemediationConditionType{
				medik8sv1alpha1.SBRRemediationConditionSucceeded,
				medik8sv1alpha1.SBRRemediationConditionFencingSucceeded,
			} {
				before := recorded.GetCondition(conditionType)
				after := preserved.GetCondition(conditionType)
				Expect(after.Reason).To(Equal(before.Reason))
				Expect(after.LastTransitionTime).To(Equal(before.LastTransitionTime))
				Expect(after.Status).To(Equal(before.Status))
			}
			Expect(preserved.Status.OOSConfirmedAt.Time).
				To(Equal(recorded.Status.OOSConfirmedAt.Time))
			// Maintenance keeps the exact taint.
			Expect(cleanupExactTaint(envClaimLiveNode(fixture.node.Name))).NotTo(BeNil())
		})
	})

	Describe("eligibility that changes before publication", func() {
		It("prevents a stale success when the finalizer disappears mid-write", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, confirmedAgo: 2 * time.Second,
			})
			transport := &cleanupTransport{}
			peer, _ := cleanupControlledReconciler(fixture, transport)
			// A competing client removes the SBR finalizer while the
			// terminal publication patch is in flight: the filter selects
			// the request-status write, mutates the object once, and lets
			// the stale patch continue to the server. The captured decision
			// is not retried.
			transport.cleanupAddFilter(cleanupMutateOnStatusPatch(func() {
				live := envClaimLiveRequest(fixture.request)
				finalizers := live.Finalizers[:0]
				for _, finalizer := range live.Finalizers {
					if finalizer != SBRRemediationFinalizer {
						finalizers = append(finalizers, finalizer)
					}
				}
				live.Finalizers = finalizers
				Expect(k8sClient.Update(ctx, live)).To(Succeed())
			}))

			updates := cleanupWatchRequest(fixture, func() {
				result, err := cleanupPass(peer, fixture)
				Expect(err).NotTo(HaveOccurred())
				Expect(result.RequeueAfter).To(BeNumerically(">", 0),
					"a conflicted publication requeues a fresh pass, not a retry")
			})

			// No observed version ever carried a terminal result.
			for _, update := range updates {
				Expect(update.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)).
					To(BeNil(), "no stale success may appear")
			}
			cleanupRequireNoTerminal(fixture)
			// The competing change landed during the publication write,
			// which the server then rejected: the stored request carries no
			// SBR finalizer and no result.
			Expect(envClaimLiveRequest(fixture.request).Finalizers).
				NotTo(ContainElement(SBRRemediationFinalizer),
					"the mutation raced the publication, not the first read")

			// The fresh pass sees the lost finalizer and recovers it first,
			// exactly as the claim path does: without the finalizer the
			// cleanup gate would hold the request forever, and a later
			// deletion would release nothing. No result is written.
			result, err := cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0),
				"the recovery requeues before the cleanup runs")
			Expect(envClaimLiveRequest(fixture.request).Finalizers).
				To(ContainElement(SBRRemediationFinalizer),
					"an accepted peer request recovers its lost finalizer")
			cleanupRequireNoTerminal(fixture)
		})
	})

	Describe("the deadline result", func() {
		It("completes at the deadline with remaining objects, reading no workloads", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, confirmedAgo: 4 * time.Minute,
			})
			cleanupPod(fixture, "remaining-workload")
			cleanupVolumeAttachment(fixture, envClaimName("va"), envClaimName("pv"))
			stored := *envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt

			transport := &cleanupTransport{}
			peer, _ := cleanupControlledReconciler(fixture, transport)
			_, err := cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred())
			cleanupRequireResult(fixture, ReasonOutOfServiceWaitCompleted)

			// The expired window skips every workload read.
			Expect(transport.cleanupCount("GET", "/api/v1/pods")).
				To(BeZero(), "an expired window reads no workloads")
			Expect(transport.cleanupCount("GET", "/apis/storage.k8s.io/v1/volumeattachments")).
				To(BeZero(), "an expired window reads no attachments")
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt.Time).
				To(Equal(stored.Time), "the saved time never moves")
		})
	})

	Describe("identities that change before an attempt", func() {
		It("holds the request while the bound Node is replaced", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			Expect(k8sClient.Delete(ctx, envClaimLiveNode(fixture.node.Name))).To(Succeed())
			replacement := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: fixture.node.Name}}
			Eventually(func() error {
				return k8sClient.Create(ctx, replacement)
			}, 20*time.Second, 100*time.Millisecond).Should(Succeed())
			before := envClaimLiveNode(fixture.node.Name)
			Expect(before.UID).NotTo(Equal(fixture.node.UID))

			result, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0))
			after := envClaimLiveNode(fixture.node.Name)
			Expect(after.ResourceVersion).To(Equal(before.ResourceVersion),
				"a replacement Node is never touched for the replaced request")
			Expect(cleanupExactTaint(after)).To(BeNil())
			cleanupRequireNoResult(fixture)
		})

		It("holds the request while the bound configuration is replaced", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Second, oosDelay: time.Millisecond})
			Expect(k8sClient.Delete(ctx, fixture.config)).To(Succeed())
			replacement := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: envClaimName("cfg"), Namespace: fixture.namespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageVolumeMode: &[]medik8sv1alpha1.SharedStorageVolumeModeType{
						medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode}[0],
					SharedStorageClass: "cleanup-sc",
				},
			}
			Expect(k8sClient.Create(ctx, replacement)).To(Succeed())
			envClaimAssign(envClaimLiveNode(fixture.node.Name), replacement, blockpernode.Active)
			before := envClaimLiveNode(fixture.node.Name)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)

			Expect(err).NotTo(HaveOccurred())
			after := envClaimLiveNode(fixture.node.Name)
			Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
			Expect(cleanupExactTaint(after)).To(BeNil())
			cleanupRequireNoResult(fixture)
			Expect(envClaimLiveRequest(fixture.request).Status.ConfigUID).
				To(Equal(fixture.config.UID), "the request stays bound to its saved configuration")
		})

		It("never writes a result for a request that was replaced under its name", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, confirmedAgo: 2 * time.Second,
			})
			// The bound request goes away; a new request takes its name.
			holder := envClaimLiveRequest(fixture.request)
			holder.Finalizers = nil
			Expect(k8sClient.Update(ctx, holder)).To(Succeed())
			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(fixture.request))).To(Succeed())
			Eventually(func() bool {
				err := k8sClient.Get(ctx, client.ObjectKeyFromObject(fixture.request),
					&medik8sv1alpha1.StorageBasedRemediation{})
				return apierrors.IsNotFound(err)
			}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())

			replacement := &medik8sv1alpha1.StorageBasedRemediation{
				ObjectMeta: metav1.ObjectMeta{Name: fixture.request.Name, Namespace: fixture.namespace},
			}
			Eventually(func() error {
				return k8sClient.Create(ctx, replacement)
			}, 20*time.Second, 100*time.Millisecond).Should(Succeed())

			// The reconcile of the name now finds the replacement: it has no
			// acceptance, so it gains no OOS and no stale result.
			result, err := cleanupPass(cleanupPeer(fixture), &cleanupFixture{
				node: fixture.node, config: fixture.config,
				namespace: fixture.namespace, request: replacement,
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0))
			Expect(cleanupExactTaint(envClaimLiveNode(fixture.node.Name))).To(BeNil())
			live := envClaimLiveRequest(replacement)
			Expect(live.UID).NotTo(Equal(fixture.request.UID))
			Expect(live.Status.OOSConfirmedAt).To(BeNil())
			for _, conditionType := range []medik8sv1alpha1.SBRRemediationConditionType{
				medik8sv1alpha1.SBRRemediationConditionSucceeded,
				medik8sv1alpha1.SBRRemediationConditionFencingSucceeded,
			} {
				Expect(live.GetCondition(conditionType)).To(BeNil(),
					"a replacement gains no stale success")
			}
		})
	})

	Describe("a taint that disappears before publication", func() {
		It("restores the taint first and then publishes, keeping the saved time", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond,
				confirmedAgo: 2 * time.Second, cordoned: true,
			})
			stored := *envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt

			// The saved time exists, but the live Node lost its taint.
			start := envClaimLiveNode(fixture.node.Name).ResourceVersion
			updates := envClaimWatchNode(fixture.node.Name, start, func() {
				result, err := cleanupPass(cleanupPeer(fixture), fixture)
				Expect(err).NotTo(HaveOccurred())
				Expect(result.RequeueAfter).To(Equal(cordonRepairRecheck))
			})

			// The restoration is the only Node write: it precedes the
			// terminal publication, and the saved time never moves.
			Expect(updates).To(Equal(1), "the restoration is the only Node write")
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).NotTo(BeNil())
			Expect(envClaimOwnerRecord(node).OOSOwnerUID).To(Equal(envClaimLiveRequest(fixture.request).UID))
			cleanupRequireResult(fixture, ReasonWorkloadCleanupObserved)
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt.Time).
				To(Equal(stored.Time), "the restoration starts no new window")
		})
	})
})
