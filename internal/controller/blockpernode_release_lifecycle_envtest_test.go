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

// The lifecycle specs of the "BlockPerNode release and access" group: cases
// A01 through A06 and A42, A44 through A46 at the approved API boundary.
// They preserve the deletion priority, cancellation, timers, repair, and
// terminal maintenance while the new Node route operates. Case A03 reuses
// the existing blocked-observation spec and case A43 the existing recorded
// result spec of the bounded-cleanup group, whose evidence already matches:
// deletion during a blocked scan and Node-triggered post-success repair are
// asserted there against a real manager.

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

var _ = Describe("BlockPerNode release and access: lifecycle", func() {
	lifecycleHoldAndDelete := func(request *medik8sv1alpha1.StorageBasedRemediation) {
		live := envClaimLiveRequest(request)
		live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
		Expect(k8sClient.Update(ctx, live)).To(Succeed())
		Expect(k8sClient.Delete(ctx, envClaimLiveRequest(request))).To(Succeed())
	}

	lifecycleHasSbrFinalizer := func(request *medik8sv1alpha1.StorageBasedRemediation) bool {
		for _, finalizer := range envClaimLiveRequest(request).Finalizers {
			if finalizer == SBRRemediationFinalizer {
				return true
			}
		}
		return false
	}

	Describe("deletion priority", func() {
		It("A01: acquires no restriction and publishes no new success for a request deleted before acceptance", func() {
			fixture := cleanupSetup(cleanupOptions{unaccepted: true})
			nodeBefore := envClaimLiveNode(fixture.node.Name)
			lifecycleHoldAndDelete(fixture.request)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			Expect(lifecycleHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"the deletion finishes")
			Expect(envClaimLiveNode(fixture.node.Name).ResourceVersion).
				To(Equal(nodeBefore.ResourceVersion),
					"release acquires no restriction and writes nothing")
			live := envClaimLiveRequest(fixture.request)
			Expect(live.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)).To(BeNil(),
				"a deleting request gains no new success")
			Expect(live.Status.OOSConfirmedAt).To(BeNil(),
				"no confirmation time appears")
			cleanupRequireNoTerminal(fixture)
		})

		It("A02: releases during the OutOfService delay without a new taint, a scan, or a wait for the delay", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: 10 * time.Minute, cordoned: true,
			})
			lifecycleHoldAndDelete(fixture.request)
			transport := &cleanupTransport{}
			peer, _ := cleanupControlledReconciler(fixture, transport)

			result, err := cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeZero(),
				"release does not wait out the delay")

			Expect(lifecycleHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"the deletion finishes inside the delay")
			node := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(node)).To(BeNil(), "no new OutOfService taint began")
			Expect(transport.cleanupCount("GET", "/api/v1/pods")).To(BeZero(),
				"no workload scan began")
			Expect(node.Spec.Unschedulable).To(BeFalse(), "the owned cordon is released")
		})

		It("A04: preserves the stored result after terminal success and scans no workloads", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond,
				confirmedAgo: 4 * time.Minute, terminal: ReasonWorkloadCleanupObserved,
				cordoned: true, tainted: true,
			})
			recorded := envClaimLiveRequest(fixture.request)
			recordedSucceeded := *recorded.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)
			recordedConfirmed := *recorded.Status.OOSConfirmedAt
			lifecycleHoldAndDelete(fixture.request)
			transport := &cleanupTransport{}
			peer, _ := cleanupControlledReconciler(fixture, transport)

			_, err := cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred())

			Expect(lifecycleHasSbrFinalizer(fixture.request)).To(BeFalse())
			Expect(transport.cleanupCount("GET", "/api/v1/pods")).To(BeZero(),
				"deletion after the terminal result scans no workloads")
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse(), "the owned cordon is released")
			Expect(cleanupExactTaint(node)).To(BeNil(), "the owned taint is released")

			preserved := envClaimLiveRequest(fixture.request)
			succeeded := preserved.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)
			Expect(succeeded.Reason).To(Equal(recordedSucceeded.Reason),
				"the stored result is preserved, not rewritten")
			Expect(succeeded.Message).To(Equal(recordedSucceeded.Message))
			Expect(succeeded.LastTransitionTime).To(Equal(recordedSucceeded.LastTransitionTime))
			Expect(preserved.Status.OOSConfirmedAt.Time).To(Equal(recordedConfirmed.Time))
		})

		It("A05: lets no workload or open window delay the release, while an unconfirmed required Node write still holds the finalizer", func() {
			By("workloads remain and the window is open")
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, confirmedAgo: time.Second,
				cordoned: true,
			})
			cleanupPod(fixture, "remaining-workload")
			lifecycleHoldAndDelete(fixture.request)
			transport := &cleanupTransport{}
			peer, _ := cleanupControlledReconciler(fixture, transport)

			_, err := cleanupPass(peer, fixture)
			Expect(err).NotTo(HaveOccurred(),
				"remaining workloads and an open observation window never delay the release")
			Expect(lifecycleHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"the release completes in the same pass")
			Expect(transport.cleanupCount("GET", "/api/v1/pods")).To(BeZero(),
				"the deletion pass runs no workload read")

			By("a required Node write fails without confirmation")
			blocked := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, confirmedAgo: time.Second,
				cordoned: true,
			})
			cleanupPod(blocked, "remaining-workload")
			lifecycleHoldAndDelete(blocked.request)
			blockedTransport := &cleanupTransport{}
			blockedTransport.cleanupAddFilter(releaseFailNodeWrite(blocked.node.Name, false))
			blockedPeer, _ := cleanupControlledReconciler(blocked, blockedTransport)

			_, err = cleanupPass(blockedPeer, blocked)
			Expect(err).To(HaveOccurred(), "the unconfirmed write stops the release")
			Expect(lifecycleHasSbrFinalizer(blocked.request)).To(BeTrue(),
				"the finalizer remains while the required release write is unconfirmed")
		})

		It("A06: releases the owned restrictions of a detect-only configuration without enabling new remediation", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, detectOnly: true,
				cordoned: true, tainted: true,
			})
			lifecycleHoldAndDelete(fixture.request)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse(), "the owned cordon is released")
			Expect(cleanupExactTaint(node)).To(BeNil(), "the owned taint is released")
			Expect(envClaimOwnerRecord(node)).To(Equal(noderestrictions.Record{}))
			Expect(lifecycleHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"detect-only mode holds new remediation, not the release")
			cleanupRequireNoTerminal(fixture,
				"the release of the deleting request writes no new success")
			Expect(envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt).To(BeNil())
		})
	})

	Describe("repair through the Node watch", func() {
		It("A42: restores a removed permitted restriction in one conditional Node change with its ownership", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Minute, oosDelay: time.Hour, cordoned: true,
			})
			harness := startCleanupManager(fixture, false)
			defer harness.Stop()
			fromVersion := envClaimLiveNode(fixture.node.Name).ResourceVersion

			updates := releaseWatchedSuiteNodeObjects(fixture.node.Name, fromVersion, func() {
				// Someone removes the cordon: the Node watch schedules the
				// request, and the repair restores it.
				node := envClaimLiveNode(fixture.node.Name)
				node.Spec.Unschedulable = false
				Expect(k8sClient.Update(ctx, node)).To(Succeed())
				Eventually(func() bool {
					return envClaimLiveNode(fixture.node.Name).Spec.Unschedulable
				}, 20*time.Second, 50*time.Millisecond).Should(BeTrue())
			})

			Expect(updates).To(HaveLen(2), "the admin removal and one repair write")
			repair := updates[len(updates)-1]
			Expect(repair.Spec.Unschedulable).To(BeTrue(),
				"the permitted restriction is restored")
			Expect(envClaimOwnerRecord(&repair).CordonOwnerUID).
				To(Equal(envClaimLiveRequest(fixture.request).UID),
					"the restoration carries its ownership in the same conditional change")

			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(live).CordonOwnerUID).
				To(Equal(envClaimLiveRequest(fixture.request).UID))
		})

		It("A44: lets detect-only mode prevent the repair while the deletion selects release", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, detectOnly: true,
				cordoned: true, tainted: true,
			})
			harness := startCleanupManager(fixture, false)
			defer harness.Stop()

			node := envClaimLiveNode(fixture.node.Name)
			node.Spec.Unschedulable = false
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			Consistently(func() bool {
				return !envClaimLiveNode(fixture.node.Name).Spec.Unschedulable
			}, 3*time.Second, 200*time.Millisecond).Should(BeTrue(),
				"detect-only mode restores no restriction")

			lifecycleHoldAndDelete(fixture.request)
			Eventually(func() bool {
				return !lifecycleHasSbrFinalizer(fixture.request)
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
				"the observed deletion selects release")

			final := envClaimLiveNode(fixture.node.Name)
			Expect(final.Spec.Unschedulable).To(BeFalse(),
				"no new restriction appears")
			Expect(cleanupExactTaint(final)).To(BeNil(), "the owned taint is released")
			kept := envClaimOwnerRecord(final)
			Expect(kept.CordonOwnerUID).To(BeEmpty(),
				"the stale cordon owner leaves with no restriction to restore")
			Expect(kept.OOSOwnerUID).To(BeEmpty(),
				"the stale taint owner leaves with the released restriction")
		})

		It("A45: keeps cross-namespace requests and workloads visible to the production watches, the ordering, and the scan", func() {
			scope := startReleaseScope()
			scope.startManager(false)

			// Everything outside the configuration namespace, created after
			// the manager started: the workload first, so the scan can never
			// finish empty before it reads, and the request in its own
			// namespace.
			node := scope.releaseNode(releaseName("node"))
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: releaseName("pod"), Namespace: scope.workloadNS},
				Spec: corev1.PodSpec{
					NodeName: node.Name,
					Containers: []corev1.Container{{
						Name:  "workload",
						Image: "example.test/workload",
					}},
				},
			}
			Expect(scope.admin.Create(scope.ctx, pod)).To(Succeed())
			request := &medik8sv1alpha1.StorageBasedRemediation{
				ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: scope.requestNS},
			}
			Expect(scope.admin.Create(scope.ctx, request)).To(Succeed())

			Eventually(func() bool {
				live := scope.releaseLiveRequest(request)
				accepted := live.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)
				return accepted != nil && accepted.Status == metav1.ConditionTrue &&
					scope.releaseLiveNode(node.Name).Spec.Unschedulable
			}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
				"a request outside the configuration namespace is claimed through the real watches")

			claimed := scope.releaseLiveRequest(request)
			Expect(scope.releaseRecord(node.Name).CordonOwnerUID).To(Equal(claimed.UID),
				"the ownership check runs against the cross-namespace request")

			Eventually(func() bool {
				return cleanupExactTaint(scope.releaseLiveNode(node.Name)) != nil &&
					scope.releaseLiveRequest(request).Status.OOSConfirmedAt != nil
			}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
				"the cleanup phase runs outside the configuration namespace")

			// The scan reads the workload of the third namespace and reports
			// it: the stored Event is the observable read.
			Eventually(func() bool {
				events := &corev1.EventList{}
				if err := scope.admin.List(scope.ctx, events,
					client.InNamespace(scope.requestNS)); err != nil {
					return false
				}
				for i := range events.Items {
					event := &events.Items[i]
					if event.InvolvedObject.UID == claimed.UID &&
						event.Reason == ReasonWorkloadsRemain {
						return true
					}
				}
				return false
			}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
				"the cross-namespace workload is read and reported")

			// A later request in another namespace stays waiting: the live
			// ordering covers namespaces outside the configuration one.
			time.Sleep(1100 * time.Millisecond)
			later := &medik8sv1alpha1.StorageBasedRemediation{
				ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: scope.workloadNS},
			}
			Expect(scope.admin.Create(scope.ctx, later)).To(Succeed())
			Consistently(func() bool {
				live := scope.releaseLiveRequest(later)
				accepted := live.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)
				return accepted == nil &&
					scope.releaseRecord(node.Name).CordonOwnerUID == claimed.UID
			}, 3*time.Second, 300*time.Millisecond).Should(BeTrue(),
				"the later cross-namespace request keeps waiting behind the active one")
		})

		It("A46: completes a manager stop during a blocked scan without waiting for the scan or the observation deadline", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Second, oosDelay: time.Millisecond, confirmedAgo: 2 * time.Second,
			})
			cleanupPod(fixture, "observed-workload")
			harness := startCleanupManager(fixture, true)

			// A Node change schedules the request, and the observation blocks
			// on the workload list while the window has minutes left.
			harness.transport.cleanupAddFilter(cleanupBlockRequest("GET", "/api/v1/pods"))
			node := envClaimLiveNode(fixture.node.Name)
			node.Annotations["test.medik8s.io/trigger"] = "1"
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			Eventually(func() int {
				return harness.transport.cleanupCount("GET", "/api/v1/pods")
			}, 20*time.Second, 100*time.Millisecond).Should(BeNumerically(">=", 1),
				"the manager's reconcile reached the blocked observation")

			stopped := make(chan time.Duration, 1)
			go func() {
				defer GinkgoRecover()
				start := time.Now()
				harness.Stop()
				stopped <- time.Since(start)
			}()
			Eventually(stopped, 15*time.Second).Should(Receive(BeNumerically("<", 10*time.Second)),
				"the stop does not wait for the scan or the observation deadline")
		})
	})
})
