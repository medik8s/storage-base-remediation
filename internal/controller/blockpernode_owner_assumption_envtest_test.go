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

// The assumed-ownership specs of the "BlockPerNode release and access"
// group: the current-episode assumption of cases A32 and A60 through A67 at
// the approved API boundary. An episode write that meets an unreadable
// ownership record replaces it with the current episode's readable record;
// the specs observe the replacement and the surviving restrictions through
// the API, the best-effort assumption Events through the stored Events, and
// never assert on logs or private helpers.

import (
	"net/http"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// assumptionGarbage is an ownership record no build of this code can decode.
const assumptionGarbage = `{"cordonOwnerUID":  `

var _ = Describe("BlockPerNode release and access: assumed ownership", func() {
	// assumptionSeedUnreadable replaces the ownership record or removes it.
	assumptionSeedUnreadable := func(fixture *cleanupFixture, cordon bool) {
		node := envClaimLiveNode(fixture.node.Name)
		node.Spec.Unschedulable = cordon
		if node.Annotations == nil {
			node.Annotations = map[string]string{}
		}
		node.Annotations[noderestrictions.AnnotationKey] = assumptionGarbage
		Expect(k8sClient.Update(ctx, node)).To(Succeed())
	}

	assumptionSeedTaints := func(fixture *cleanupFixture, taints []corev1.Taint) {
		node := envClaimLiveNode(fixture.node.Name)
		node.Spec.Taints = taints
		Expect(k8sClient.Update(ctx, node)).To(Succeed())
	}

	// assumptionDeleting puts the fixture's request into deletion, held for
	// observation.
	assumptionDeleting := func(fixture *cleanupFixture) *cleanupFixture {
		live := envClaimLiveRequest(fixture.request)
		live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
		Expect(k8sClient.Update(ctx, live)).To(Succeed())
		Expect(k8sClient.Delete(ctx, envClaimLiveRequest(fixture.request))).To(Succeed())
		return fixture
	}

	assumptionHasSbrFinalizer := func(request *medik8sv1alpha1.StorageBasedRemediation) bool {
		for _, finalizer := range envClaimLiveRequest(request).Finalizers {
			if finalizer == SBRRemediationFinalizer {
				return true
			}
		}
		return false
	}

	// assumptionPeer builds a controlled peer whose Event recorder reports
	// through the controlled clientset, so Event delivery can succeed or
	// fail through the transport.
	assumptionPeer := func(fixture *cleanupFixture, transport *cleanupTransport,
		recorder record.EventRecorder,
	) (*SBRRemediationReconciler, *kubernetes.Clientset) {
		wrapped := transport.cleanupConfig()
		controlledClient, err := client.New(wrapped, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		clientset, err := kubernetes.NewForConfig(wrapped)
		Expect(err).NotTo(HaveOccurred())
		r := &SBRRemediationReconciler{
			Gate:     testBoundaryGate(GinkgoT(), fixture.config.Namespace, controlledClient, SBRRemediationFinalizer),
			Client:   controlledClient,
			Scheme:   k8sClient.Scheme(),
			Recorder: recorder,
		}
		r.SetOwnNodeInfo(1, "assumption-peer-node")
		r.SetSBRConfigRef(fixture.config.Name, fixture.config.Namespace)
		r.SetSBRDevices(nil, nil)
		r.SetBlockPerNode(controlledClient, noderestrictions.Writer{
			Nodes: clientset.CoreV1().Nodes(),
			Retry: noderestrictions.Retry{Attempts: 3, Delay: 10 * time.Millisecond, CallTimeout: 10 * time.Second},
		})
		return r, clientset
	}

	assumptionExactTaint := func() []corev1.Taint {
		return []corev1.Taint{{
			Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown", Effect: corev1.TaintEffectNoExecute,
		}}
	}

	Describe("the replacing writes of an episode", func() {
		It("A32: removes the unreadable record, cordon, and exact OutOfService taint in one conditional write", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
			assumptionSeedTaints(fixture, assumptionExactTaint())
			assumptionSeedUnreadable(fixture, true)
			node := envClaimLiveNode(fixture.node.Name)
			node.Annotations["example.test/keep"] = "value"
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			assumptionDeleting(fixture)
			fromVersion := envClaimLiveNode(fixture.node.Name).ResourceVersion

			updates := releaseWatchedSuiteNodeObjects(fixture.node.Name, fromVersion, func() {
				_, err := cleanupPass(cleanupPeer(fixture), fixture)
				Expect(err).NotTo(HaveOccurred())
			})

			Expect(updates).To(HaveLen(1), "the assumption releases in one conditional write")
			Expect(updates[0].Spec.Unschedulable).To(BeFalse())
			Expect(cleanupExactTaint(&updates[0])).To(BeNil(), "the exact taint leaves")
			_, recorded := updates[0].Annotations[noderestrictions.AnnotationKey]
			Expect(recorded).To(BeFalse(), "the unreadable record leaves")

			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.Annotations).To(HaveKeyWithValue("example.test/keep", "value"),
				"unrelated fields remain")
			Expect(assumptionHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"the finalizer goes only after the release is confirmed")
		})

		It("A60: replaces the unreadable record with the current episode's record during a permitted claim", func() {
			claimFixture := envClaimSetup(time.Millisecond, false)
			node := envClaimLiveNode(claimFixture.node.Name)
			if node.Annotations == nil {
				node.Annotations = map[string]string{}
			}
			node.Annotations[noderestrictions.AnnotationKey] = assumptionGarbage
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			request := envClaimRequest(claimFixture, claimFixture.namespace)
			envClaimPrepare(request, claimFixture.node.UID, claimFixture.config.UID)
			peer := envClaimReconciler(claimFixture, "assumption-peer-node")
			Expect(envClaimDrive(peer, request)).To(Succeed())

			Expect(envClaimAccepted(request)).NotTo(BeNil(), "the claim proceeds under the assumption")
			live := envClaimLiveNode(claimFixture.node.Name)
			Expect(live.Spec.Unschedulable).To(BeTrue(), "the permitted claim cordons")
			record := envClaimOwnerRecord(live)
			Expect(record.CordonOwnerUID).To(Equal(envClaimLiveRequest(request).UID),
				"the readable record replaces the unreadable one and names the claiming request")
		})

		It("A61: applies the exact OutOfService taint under the assumption without the former decode halt", func() {
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour, oosDelay: time.Millisecond})
			assumptionSeedTaints(fixture, nil)
			assumptionSeedUnreadable(fixture, true)
			// The removed assignment must not hold the application: deleting
			// it keeps the cordon-repair step from replacing the record
			// first, so the OOS write itself meets the unreadable record.
			node := envClaimLiveNode(fixture.node.Name)
			delete(node.Annotations, blockpernode.OwnerAnnotation)
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			peer := cleanupPeer(fixture)
			Eventually(func() bool {
				_, err := cleanupPass(peer, fixture)
				if err != nil {
					return false
				}
				return envClaimLiveRequest(fixture.request).Status.OOSConfirmedAt != nil
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
				"the OOS policy continued past the unreadable record")

			confirmed := envClaimLiveNode(fixture.node.Name)
			Expect(cleanupExactTaint(confirmed)).NotTo(BeNil(),
				"the exact taint is applied under the assumption")
			record := envClaimOwnerRecord(confirmed)
			Expect(record.OOSOwnerUID).To(Equal(fixture.request.UID),
				"the readable record replaces the unreadable one and names the applying request")
			Expect(record.CordonOwnerUID).To(Equal(fixture.request.UID),
				"a present cordon joins the current episode")
		})

		It("A62: restores a missing restriction under the assumption while the terminal result and first timestamps hold", func() {
			fixture := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond,
				confirmedAgo: 4 * time.Minute, terminal: ReasonOutOfServiceWaitCompleted,
				tainted: true,
			})
			recorded := envClaimLiveRequest(fixture.request)
			recordedSucceeded := *recorded.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)
			recordedConfirmed := *recorded.Status.OOSConfirmedAt
			recordedAccepted := *recorded.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)

			// The stored exact taint keeps its effect; the cordon disappeared
			// and the record went unreadable.
			assumptionSeedTaints(fixture, assumptionExactTaint())
			assumptionSeedUnreadable(fixture, false)

			_, err := cleanupPass(cleanupPeer(fixture), fixture)
			Expect(err).NotTo(HaveOccurred())

			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.Spec.Unschedulable).To(BeTrue(),
				"the assumed repair restores the missing restriction")
			record := envClaimOwnerRecord(live)
			Expect(record.CordonOwnerUID).To(Equal(fixture.request.UID))
			Expect(record.OOSOwnerUID).To(Equal(fixture.request.UID))
			Expect(cleanupExactTaint(live)).NotTo(BeNil())

			preserved := envClaimLiveRequest(fixture.request)
			succeeded := preserved.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)
			Expect(succeeded.Reason).To(Equal(recordedSucceeded.Reason))
			Expect(succeeded.Status).To(Equal(recordedSucceeded.Status))
			Expect(succeeded.LastTransitionTime).To(Equal(recordedSucceeded.LastTransitionTime))
			Expect(preserved.Status.OOSConfirmedAt.Time).To(Equal(recordedConfirmed.Time))
			accepted := preserved.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)
			Expect(accepted.LastTransitionTime).To(Equal(recordedAccepted.LastTransitionTime))
		})

		It("A63: preserves a nonmatching OutOfService value and effect while removing the unreadable record and cordon", func() {
			for name, taint := range map[string]corev1.Taint{
				"a changed value": {
					Key: corev1.TaintNodeOutOfService, Value: "storage-recovering",
					Effect: corev1.TaintEffectNoExecute,
				},
				"a changed effect": {
					Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown",
					Effect: corev1.TaintEffectNoSchedule,
				},
			} {
				fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
				assumptionSeedTaints(fixture, []corev1.Taint{taint})
				assumptionSeedUnreadable(fixture, true)
				assumptionDeleting(fixture)

				_, err := cleanupPass(cleanupPeer(fixture), fixture)
				Expect(err).NotTo(HaveOccurred())

				live := envClaimLiveNode(fixture.node.Name)
				Expect(live.Spec.Unschedulable).To(BeFalse(),
					"the assumed release removes the cordon (%s)", name)
				Expect(live.Spec.Taints).To(ContainElement(taint),
					"the nonmatching taint remains unchanged (%s)", name)
				_, recorded := live.Annotations[noderestrictions.AnnotationKey]
				Expect(recorded).To(BeFalse(), "the unreadable record leaves (%s)", name)
				Expect(assumptionHasSbrFinalizer(fixture.request)).To(BeFalse())
			}
		})
	})

	Describe("the reporting of an assumption", func() {
		failingEventsRecorder := func(clientset *kubernetes.Clientset) record.EventRecorder {
			return cleanupEventRecorderOnClientset(clientset)
		}

		// rejectingPeer wires a peer whose recorder reports through the
		// controlled transport: both the reconciler's writes and the
		// recorder's Event requests reach the transport, which rejects every
		// Event request.
		rejectingPeer := func(fixture *cleanupFixture) (
			*SBRRemediationReconciler, *kubernetes.Clientset, *cleanupTransport,
		) {
			transport := &cleanupTransport{}
			transport.cleanupAddFilter(cleanupFailWith(http.MethodPost, "/events", http.StatusInternalServerError))
			peer, clientset := assumptionPeer(fixture, transport, nil)
			peer.Recorder = failingEventsRecorder(clientset)
			return peer, clientset, transport
		}

		// observedRejection waits until the asynchronous Event request of a
		// completed episode operation reached the rejecting transport: the
		// rejection, not just the operation, is the observable.
		observedRejection := func(transport *cleanupTransport, atLeast int) {
			Eventually(func() int {
				return transport.cleanupCount(http.MethodPost, "/events")
			}, 10*time.Second, 200*time.Millisecond).Should(BeNumerically(">=", atLeast),
				"the episode operation's assumption Event request reached the rejecting transport")
		}

		It("A64: blocks neither the four episode operations nor the finalizer removal after a confirmed release", func() {
			By("a first claim with every Event request rejected")
			claim := cleanupSetup(cleanupOptions{unaccepted: true})
			assumptionSeedTaints(claim, nil)
			assumptionSeedUnreadable(claim, false)
			claimPeer, _, claimTransport := rejectingPeer(claim)
			Eventually(func() bool {
				_, err := cleanupPass(claimPeer, claim)
				return err == nil && envClaimAccepted(claim.request) != nil
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
				"the first claim proceeded under the assumption despite the rejected Event")
			claimed := envClaimLiveNode(claim.node.Name)
			Expect(claimed.Spec.Unschedulable).To(BeTrue(), "the assumed claim cordoned")
			Expect(envClaimOwnerRecord(claimed).CordonOwnerUID).To(Equal(claim.request.UID),
				"the assumed claim replaced the record")
			observedRejection(claimTransport, 1)

			By("a permitted OutOfService application with every Event request rejected")
			oosFixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour, oosDelay: time.Millisecond})
			assumptionSeedTaints(oosFixture, nil)
			assumptionSeedUnreadable(oosFixture, true)
			// Without the assignment the cordon maintenance cannot run first:
			// the OutOfService write itself meets the unreadable record.
			oosNode := envClaimLiveNode(oosFixture.node.Name)
			delete(oosNode.Annotations, blockpernode.OwnerAnnotation)
			Expect(k8sClient.Update(ctx, oosNode)).To(Succeed())
			oosPeer, _, oosTransport := rejectingPeer(oosFixture)
			Eventually(func() bool {
				_, err := cleanupPass(oosPeer, oosFixture)
				if err != nil {
					return false
				}
				return envClaimLiveRequest(oosFixture.request).Status.OOSConfirmedAt != nil
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
				"the OutOfService application proceeded under the assumption despite the rejected Event")
			applied := envClaimLiveNode(oosFixture.node.Name)
			Expect(cleanupExactTaint(applied)).NotTo(BeNil(), "the exact taint was applied")
			oosRecord := envClaimOwnerRecord(applied)
			Expect(oosRecord.OOSOwnerUID).To(Equal(oosFixture.request.UID),
				"the assumed OutOfService write replaced the record")
			observedRejection(oosTransport, 1)

			By("a repair with every Event request rejected")
			repaired := cleanupSetup(cleanupOptions{
				acceptedAgo:  time.Hour,
				oosDelay:     time.Millisecond,
				confirmedAgo: 4 * time.Minute,
				terminal:     ReasonOutOfServiceWaitCompleted,
				tainted:      true,
			})
			assumptionSeedTaints(repaired, assumptionExactTaint())
			// The cordon disappeared and the record went unreadable: the
			// maintenance restores the restriction through the assumption.
			assumptionSeedUnreadable(repaired, false)
			repairPeer, _, repairTransport := rejectingPeer(repaired)
			_, passErr := cleanupPass(repairPeer, repaired)
			Expect(passErr).NotTo(HaveOccurred())
			Eventually(func() bool {
				return envClaimLiveNode(repaired.node.Name).Spec.Unschedulable
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
				"the repair restored the restriction under the assumption despite the rejected Event")
			restored := envClaimOwnerRecord(envClaimLiveNode(repaired.node.Name))
			Expect(restored.CordonOwnerUID).To(Equal(repaired.request.UID),
				"the assumed repair replaced the record")
			Expect(restored.OOSOwnerUID).To(Equal(repaired.request.UID),
				"the present exact taint joined the episode")
			observedRejection(repairTransport, 1)

			By("a deleting release with every Event request rejected")
			fixture := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour, oosDelay: time.Hour})
			assumptionSeedTaints(fixture, assumptionExactTaint())
			assumptionSeedUnreadable(fixture, true)
			assumptionDeleting(fixture)
			releasePeer, _, releaseTransport := rejectingPeer(fixture)
			_, releaseErr := cleanupPass(releasePeer, fixture)
			Expect(releaseErr).NotTo(HaveOccurred(),
				"the rejected assumption Event blocks neither the episode operation nor the finalizer removal")
			live := envClaimLiveNode(fixture.node.Name)
			Expect(live.Spec.Unschedulable).To(BeFalse(), "the assumed release completed")
			Expect(cleanupExactTaint(live)).To(BeNil(), "only the exact taint was removed")
			_, recorded := live.Annotations[noderestrictions.AnnotationKey]
			Expect(recorded).To(BeFalse(), "the unreadable record is gone")
			Expect(assumptionHasSbrFinalizer(fixture.request)).To(BeFalse(),
				"the finalizer removal completed after the confirmed release")
			observedRejection(releaseTransport, 1)
		})

		It("A65: reports the assumption without a fencing claim and creates neither another Event nor another count on unchanged findings", func() {
			claimFixture := envClaimSetup(time.Millisecond, false)
			node := envClaimLiveNode(claimFixture.node.Name)
			if node.Annotations == nil {
				node.Annotations = map[string]string{}
			}
			node.Annotations[noderestrictions.AnnotationKey] = assumptionGarbage
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			request := envClaimRequest(claimFixture, claimFixture.namespace)
			envClaimPrepare(request, claimFixture.node.UID, claimFixture.config.UID)
			live := envClaimLiveRequest(request)
			live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			eventsClientset, err := kubernetes.NewForConfig(cfg)
			Expect(err).NotTo(HaveOccurred())
			peer := &SBRRemediationReconciler{
				Gate:     testBoundaryGate(GinkgoT(), claimFixture.config.Namespace, k8sClient, SBRRemediationFinalizer),
				Client:   k8sClient,
				Scheme:   k8sClient.Scheme(),
				Recorder: cleanupEventRecorderOnClientset(eventsClientset),
			}
			peer.SetOwnNodeInfo(1, "assumption-peer-node")
			peer.SetSBRConfigRef(claimFixture.config.Name, claimFixture.config.Namespace)
			peer.SetSBRDevices(nil, nil)
			apiReader, err := client.New(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			clientset, err := kubernetes.NewForConfig(cfg)
			Expect(err).NotTo(HaveOccurred())
			peer.SetBlockPerNode(apiReader, noderestrictions.Writer{
				Nodes: clientset.CoreV1().Nodes(),
				Retry: noderestrictions.Retry{Attempts: 3, Delay: 10 * time.Millisecond, CallTimeout: 10 * time.Second},
			})

			Expect(envClaimDrive(peer, request)).To(Succeed())

			fixture := &cleanupFixture{node: claimFixture.node, config: claimFixture.config,
				namespace: claimFixture.namespace, request: request}
			Eventually(func() int {
				return len(cleanupStoredEvents(fixture))
			}, 10*time.Second, 200*time.Millisecond).Should(BeNumerically(">=", 1),
				"the best-effort Event is stored")

			events := cleanupStoredEvents(fixture)
			Expect(events).NotTo(BeEmpty())
			assumptions := []*corev1.Event{}
			for i := range events {
				if events[i].Reason == ReasonRemediationOwnerAssumed {
					assumptions = append(assumptions, &events[i])
				}
			}
			Expect(assumptions).To(HaveLen(1), "exactly one assumption Event per replacing write")
			event := assumptions[0]
			Expect(event.InvolvedObject.UID).To(Equal(envClaimLiveRequest(request).UID),
				"the Event names the request that acted under the assumption")
			Expect(event.Message).To(ContainSubstring("assumed"))
			Expect(event.Message).To(ContainSubstring("does not prove fencing"),
				"the Event makes no fencing claim")

			// Both suppression baselines are captured BEFORE the unchanged
			// reconciliations run, so the assertions compare every state the
			// operations produced - and everything after - against the
			// pre-operation value.
			assumptionCount := func() int32 {
				var total int32
				for _, stored := range cleanupStoredEvents(fixture) {
					if stored.Reason == ReasonRemediationOwnerAssumed {
						total += stored.Count
					}
				}
				return total
			}
			count := len(cleanupStoredEvents(fixture))
			countTotal := assumptionCount()
			for pass := 0; pass < 2; pass++ {
				_, err := peer.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
					Namespace: request.Namespace, Name: request.Name,
				}})
				Expect(err).NotTo(HaveOccurred())
			}
			Consistently(func() int {
				return len(cleanupStoredEvents(fixture))
			}, 2*time.Second, 200*time.Millisecond).Should(Equal(count),
				"unchanged findings create no new Event object")
			Consistently(assumptionCount, 2*time.Second, 200*time.Millisecond).
				Should(Equal(countTotal),
					"unchanged findings grow no assumption Event's count")
		})
	})

	Describe("the strict rules after a replacing write", func() {
		// assumedClaim drives the fixture's own unaccepted request through a
		// claim under the assumption, so the record becomes readable and
		// names the request.
		assumedClaim := func(fixture *cleanupFixture) {
			peer := cleanupPeer(fixture)
			Eventually(func() bool {
				_, err := cleanupPass(peer, fixture)
				return err == nil && envClaimAccepted(fixture.request) != nil
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
				"the claim proceeds under the assumption")
			record := envClaimOwnerRecord(envClaimLiveNode(fixture.node.Name))
			Expect(record.CordonOwnerUID).To(Equal(envClaimLiveRequest(fixture.request).UID),
				"the assumed write replaced the unreadable record")
		}

		It("A66: protect a readable owner and keep missing ownership on its unchanged behavior", func() {
			By("a readable owner installed after an assumed write")
			other := types.UID("50000000-0000-4000-8000-000000000012")
			guarded := cleanupSetup(cleanupOptions{unaccepted: true})
			assumptionSeedTaints(guarded, nil)
			assumptionSeedUnreadable(guarded, true)
			assumedClaim(guarded)

			// Another readable owner takes the cordon while the deleting
			// request keeps the exact taint: the next episode write - its
			// release - must follow strict rules again.
			node := envClaimLiveNode(guarded.node.Name)
			node.Spec.Taints = assumptionExactTaint()
			encoded, err := (&noderestrictions.Record{
				CordonOwnerUID: other, OOSOwnerUID: envClaimLiveRequest(guarded.request).UID,
			}).Encode()
			Expect(err).NotTo(HaveOccurred())
			node.Annotations[noderestrictions.AnnotationKey] = encoded
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			liveRequest := envClaimLiveRequest(guarded.request)
			liveRequest.Finalizers = append(liveRequest.Finalizers, "test.medik8s.io/hold")
			Expect(k8sClient.Update(ctx, liveRequest)).To(Succeed())
			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(guarded.request))).To(Succeed())

			_, err = cleanupPass(cleanupPeer(guarded), guarded)
			Expect(err).NotTo(HaveOccurred())

			kept := envClaimLiveNode(guarded.node.Name)
			Expect(kept.Spec.Unschedulable).To(BeTrue(),
				"a readable owner after an assumed write regains strict protection")
			Expect(envClaimOwnerRecord(kept).CordonOwnerUID).To(Equal(other),
				"the readable owner keeps its record entry")
			Expect(cleanupExactTaint(kept)).To(BeNil(),
				"the deleting request still releases only its own restriction")
			Expect(assumptionHasSbrFinalizer(guarded.request)).To(BeFalse())

			By("missing ownership after an assumed write")
			missing := cleanupSetup(cleanupOptions{unaccepted: true})
			assumptionSeedTaints(missing, nil)
			assumptionSeedUnreadable(missing, true)
			assumedClaim(missing)

			node = envClaimLiveNode(missing.node.Name)
			delete(node.Annotations, noderestrictions.AnnotationKey)
			Expect(k8sClient.Update(ctx, node)).To(Succeed())
			unheld := envClaimLiveRequest(missing.request)
			unheld.Finalizers = append(unheld.Finalizers, "test.medik8s.io/hold")
			Expect(k8sClient.Update(ctx, unheld)).To(Succeed())
			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(missing.request))).To(Succeed())

			_, err = cleanupPass(cleanupPeer(missing), missing)
			Expect(err).NotTo(HaveOccurred())

			preserved := envClaimLiveNode(missing.node.Name)
			Expect(preserved.Spec.Unschedulable).To(BeTrue(),
				"missing ownership still preserves the unowned cordon")
			_, recorded := preserved.Annotations[noderestrictions.AnnotationKey]
			Expect(recorded).To(BeFalse())
			Expect(assumptionHasSbrFinalizer(missing.request)).To(BeFalse())
		})
	})

	Describe("the fresh checks around an assumed write", func() {
		It("A67: control the next attempt after conflicts, lost responses, and Node replacement", func() {
			By("a conflict during the assumed write")
			conflicted := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
			assumptionSeedTaints(conflicted, assumptionExactTaint())
			assumptionSeedUnreadable(conflicted, true)
			assumptionDeleting(conflicted)
			transport := &cleanupTransport{}
			transport.cleanupAddFilter(releaseMutateOnNodePatch(conflicted.node.Name, func() {
				defer GinkgoRecover()
				node := envClaimLiveNode(conflicted.node.Name)
				node.Labels = map[string]string{"example.test/competing": "write"}
				Expect(k8sClient.Update(ctx, node)).To(Succeed())
			}))
			peer, _ := assumptionPeer(conflicted, transport, nil)
			_, err := cleanupPass(peer, conflicted)
			Expect(err).NotTo(HaveOccurred(),
				"the conflict retry re-decodes the unreadable record and writes fresh")
			live := envClaimLiveNode(conflicted.node.Name)
			Expect(live.Spec.Unschedulable).To(BeFalse(), "the assumed release completed")
			_, recorded := live.Annotations[noderestrictions.AnnotationKey]
			Expect(recorded).To(BeFalse())

			By("a lost response during the assumed write")
			lost := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
			assumptionSeedTaints(lost, assumptionExactTaint())
			assumptionSeedUnreadable(lost, true)
			assumptionDeleting(lost)
			lostTransport := &cleanupTransport{}
			lostTransport.cleanupAddFilter(cleanupLoseResponse(http.MethodPatch,
				"/api/v1/nodes/"+lost.node.Name))
			lostPeer, _ := assumptionPeer(lost, lostTransport, nil)
			_, err = cleanupPass(lostPeer, lost)
			Expect(err).To(HaveOccurred(), "the lost response leaves the write unconfirmed")
			Expect(assumptionHasSbrFinalizer(lost.request)).To(BeTrue(),
				"the finalizer waits for the fresh checks")
			committed := envClaimLiveNode(lost.node.Name)
			Expect(committed.Spec.Unschedulable).To(BeFalse(),
				"the assumed write committed despite the lost response")
			_, err = cleanupPass(cleanupPeer(lost), lost)
			Expect(err).NotTo(HaveOccurred())
			Expect(assumptionHasSbrFinalizer(lost.request)).To(BeFalse())
			Expect(envClaimLiveNode(lost.node.Name).ResourceVersion).
				To(Equal(committed.ResourceVersion),
					"the fresh checks recognize the stored result without another mutation")

			By("a replacement Node under the saved name")
			replaced := cleanupSetup(cleanupOptions{acceptedAgo: time.Hour})
			assumptionSeedUnreadable(replaced, false)
			boundUID := replaced.node.UID
			Expect(k8sClient.Delete(ctx, envClaimLiveNode(replaced.node.Name))).To(Succeed())
			Eventually(func() bool {
				err := k8sClient.Get(ctx, clientObjectKey(replaced.node.Name), &corev1.Node{})
				return apierrors.IsNotFound(err)
			}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
			replacement := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: replaced.node.Name}}
			Expect(k8sClient.Create(ctx, replacement)).To(Succeed())
			replacementBefore := envClaimLiveNode(replaced.node.Name)
			Expect(replacementBefore.UID).NotTo(Equal(boundUID))

			assumptionDeleting(replaced)
			_, err = cleanupPass(cleanupPeer(replaced), replaced)
			Expect(err).NotTo(HaveOccurred())

			Expect(assumptionHasSbrFinalizer(replaced.request)).To(BeFalse(),
				"the live re-resolution permits the finalizer removal")
			liveReplacement := envClaimLiveNode(replaced.node.Name)
			Expect(liveReplacement.ResourceVersion).To(Equal(replacementBefore.ResourceVersion),
				"the replacement Node receives no change from the assumption")
			if liveReplacement.Annotations != nil {
				_, corrupt := liveReplacement.Annotations[noderestrictions.AnnotationKey]
				Expect(corrupt).To(BeFalse(), "the replacement keeps no unreadable record")
			}
		})
	})
})
