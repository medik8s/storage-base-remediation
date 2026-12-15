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

// The compatibility specs of the "BlockPerNode release and access" group:
// cases A50 and A58 at the approved API boundary. One audited sequence
// covers the cleanup scan, the release, the repair, and the orphan route
// with their retries, and the local no-CR rejoin release keeps its race
// window while the active reconciler confirms the cordon that appeared in
// it at the API boundary.

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

var _ = Describe("BlockPerNode release and access: compatibility", func() {
	It("A50: sends no protected-kind delete operation across the cleanup, release, repair, and orphan scenarios", func() {
		transport := &cleanupTransport{}

		// The audited cleanup scan, its retries included: the workload
		// observation reads the Pod and the VolumeAttachment of the target.
		scanFixture := cleanupSetup(cleanupOptions{
			acceptedAgo: time.Hour, oosDelay: time.Millisecond, confirmedAgo: time.Second,
			cordoned: true, tainted: true,
		})
		cleanupPod(scanFixture, "audited-workload")
		cleanupVolumeAttachment(scanFixture, "audited-attachment", "audited-volume")
		scanPeer, _ := cleanupControlledReconciler(scanFixture, transport)
		for pass := 0; pass < 2; pass++ {
			_, err := cleanupPass(scanPeer, scanFixture)
			Expect(err).NotTo(HaveOccurred())
		}

		// The audited repair, its conflict retry included: a competing
		// change lands while the repair write is in flight, the server
		// rejects the stale write, and the writer's fresh re-read repeats
		// every check before it writes again.
		node := envClaimLiveNode(scanFixture.node.Name)
		node.Spec.Unschedulable = false
		Expect(k8sClient.Update(ctx, node)).To(Succeed())
		transport.cleanupAddFilter(cleanupOnce(releaseMutateOnNodePatch(scanFixture.node.Name, func() {
			defer GinkgoRecover()
			fresh := envClaimLiveNode(scanFixture.node.Name)
			fresh.Annotations["example.test/repair-conflict"] = "1"
			Expect(k8sClient.Update(ctx, fresh)).To(Succeed())
		})))
		Eventually(func() bool {
			if _, err := cleanupPass(scanPeer, scanFixture); err != nil {
				return false
			}
			return envClaimLiveNode(scanFixture.node.Name).Spec.Unschedulable
		}, 30*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the audited repair restored the cordon through its conflict retry")

		// The audited release, its lost-response retry included: the first
		// Node-release write commits but its response drops, and a fresh
		// release attempt - rereading live state - completes the release.
		live := envClaimLiveRequest(scanFixture.request)
		live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
		Expect(k8sClient.Update(ctx, live)).To(Succeed())
		Expect(k8sClient.Delete(ctx, envClaimLiveRequest(scanFixture.request))).To(Succeed())
		transport.cleanupAddFilter(cleanupOnce(cleanupLoseResponse(http.MethodPatch,
			"/api/v1/nodes/"+scanFixture.node.Name)))
		_, err := cleanupPass(scanPeer, scanFixture)
		Expect(err).To(HaveOccurred(),
			"the lost release response returns the release to a fresh attempt")
		Expect(envClaimLiveNode(scanFixture.node.Name).Spec.Unschedulable).To(BeFalse(),
			"the release write actually committed despite the lost response")
		_, err = cleanupPass(scanPeer, scanFixture)
		Expect(err).NotTo(HaveOccurred())
		Expect(envClaimLiveRequest(scanFixture.request).Finalizers).
			NotTo(ContainElement(SBRRemediationFinalizer))

		// The audited orphan route: the node-level key releases the cordon
		// of an owner that is gone.
		orphanNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: envClaimName("orphan")}}
		Expect(k8sClient.Create(ctx, orphanNode)).To(Succeed())
		absent := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: envClaimName("gone"), Namespace: envClaimNamespace()},
		}
		Expect(k8sClient.Create(ctx, absent)).To(Succeed())
		seedNode := envClaimLiveNode(orphanNode.Name)
		seedNode.Spec.Unschedulable = true
		encoded, err := (&noderestrictions.Record{CordonOwnerUID: absent.UID}).Encode()
		Expect(err).NotTo(HaveOccurred())
		if seedNode.Annotations == nil {
			seedNode.Annotations = map[string]string{}
		}
		seedNode.Annotations[noderestrictions.AnnotationKey] = encoded
		Expect(k8sClient.Update(ctx, seedNode)).To(Succeed())
		Expect(k8sClient.Delete(ctx, absent)).To(Succeed())
		Eventually(func() bool {
			err := k8sClient.Get(ctx, types.NamespacedName{
				Namespace: absent.Namespace, Name: absent.Name,
			}, &medik8sv1alpha1.StorageBasedRemediation{})
			return err != nil
		}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())

		// The audited orphan route, its conflict retry included: a competing
		// Node change lands while the orphan release write is in flight, and
		// the writer's fresh re-read repeats the complete check before the
		// retry writes.
		orphanPeer, _ := cleanupControlledReconciler(&cleanupFixture{
			node: orphanNode, config: scanFixture.config,
			namespace: scanFixture.namespace,
		}, transport)
		transport.cleanupAddFilter(cleanupOnce(releaseMutateOnNodePatch(orphanNode.Name, func() {
			defer GinkgoRecover()
			fresh := envClaimLiveNode(orphanNode.Name)
			fresh.Annotations["example.test/orphan-conflict"] = "1"
			Expect(k8sClient.Update(ctx, fresh)).To(Succeed())
		})))
		_, err = orphanPeer.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
			Name: orphanNode.Name,
		}})
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() bool {
			return !envClaimLiveNode(orphanNode.Name).Spec.Unschedulable
		}, 10*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the audited orphan route released the absent owner's cordon through its conflict retry")

		// The one shared audit covers every scenario and every injected
		// retry above: no protected workload or storage kind received a
		// delete operation.
		for _, path := range []string{
			"/pods", "/volumeattachments", "/persistentvolumeclaims", "/persistentvolumes",
			"/virtualmachineinstances", "kubevirt.io",
		} {
			Expect(transport.cleanupHasDeleteOn(path)).To(BeZero(),
				"no scenario sent a delete for %s", path)
		}
		for _, entry := range transport.cleanupEntries() {
			Expect(entry.path).NotTo(ContainSubstring("kubevirt"),
				"no scenario discovered a KubeVirt API")
		}

		// The published permissions hold no delete verb for those kinds
		// either: the effective permissions grant none.
		raw, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "sbr_agent_generated_role.yaml"))
		Expect(err).NotTo(HaveOccurred())
		role := &rbacv1.ClusterRole{}
		Expect(yaml.Unmarshal(raw, role)).To(Succeed())
		for _, rule := range role.Rules {
			Expect(rule.Verbs).NotTo(ContainElement("delete"),
				"the effective permissions contain no delete verb")
			Expect(rule.Verbs).NotTo(ContainElement("*"),
				"the effective permissions contain no wildcard")
			for _, resource := range rule.Resources {
				Expect(resource).NotTo(ContainSubstring("virtualmachine"),
					"the effective permissions grant no VMI access")
			}
		}
	})

	It("A58: lets the active reconciler confirm the cordon of a request that appeared after the local release's last claim check", func() {
		claimFixture := envClaimSetup(time.Millisecond, false)
		node := envClaimLiveNode(claimFixture.node.Name)
		node.Spec.Unschedulable = true
		if node.Annotations == nil {
			node.Annotations = map[string]string{}
		}
		node.Annotations[bootunit.RejoinCordonAnnotation] = "incident-local"
		Expect(k8sClient.Update(ctx, node)).To(Succeed())
		condition := envClaimLiveNode(claimFixture.node.Name)
		condition.Status.Conditions = append(condition.Status.Conditions, corev1.NodeCondition{
			Type:   bootunit.RejoinConditionType,
			Status: corev1.ConditionTrue,
			Reason: "BootUnit",
		})
		Expect(k8sClient.Status().Update(ctx, condition)).To(Succeed())

		// The manager that owns the claim policy for the Node. Its cache
		// covers the fixture namespace, and no request exists yet.
		managerHarness := startCleanupManager(&cleanupFixture{
			node: claimFixture.node, config: claimFixture.config,
			namespace: claimFixture.namespace,
		}, false)
		defer managerHarness.Stop()

		// The releaser's client answers through the controlled transport:
		// the request appears at the API boundary immediately after the
		// releaser's LAST claim-list response, inside the window the
		// release's checks cannot close.
		racingRequest := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{
				Name: claimFixture.node.Name, Namespace: claimFixture.namespace,
			},
		}
		transport := &cleanupTransport{}
		var lists atomic.Int64
		transport.cleanupAddFilter(func(request *http.Request, base http.RoundTripper) (*http.Response, error, bool) {
			if request.Method != http.MethodGet ||
				!strings.HasSuffix(request.URL.Path, "/storagebasedremediations") {
				return nil, nil, false
			}
			if lists.Add(1) != 2 {
				return nil, nil, false
			}
			response, err := base.RoundTrip(request)
			// The list response is already computed: a request created now
			// is invisible to the claim check that caused this list.
			if err == nil {
				Expect(k8sClient.Create(ctx, racingRequest)).To(Succeed())
			}
			return response, err, true
		})
		releaserClient, err := client.New(transport.cleanupConfig(),
			client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())

		releaser := &blockpernode.RejoinReleaser{
			Trust:  testBoundaryGate(GinkgoT(), claimFixture.config.Namespace, releaserClient, SBRRemediationFinalizer).Trust(),
			Client: releaserClient, NodeName: claimFixture.node.Name,
			NodeUID: string(claimFixture.node.UID), Journal: &rejoinTestJournal{},
			RecoveryPeriod: time.Minute,
			HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
			BootID:         func() string { return "current-boot" },
			Log:            logr.Discard(),
		}
		released, releaseErr := releaser.Release(ctx)
		Expect(releaseErr).NotTo(HaveOccurred())
		Expect(released).To(BeTrue(),
			"the raced request slipped past the last claim list and the release completed")

		releasedNode := envClaimLiveNode(claimFixture.node.Name)
		Expect(releasedNode.Spec.Unschedulable).To(BeFalse(), "the local release uncordoned")
		_, keyed := releasedNode.Annotations[bootunit.RejoinCordonAnnotation]
		Expect(keyed).To(BeFalse(), "the local release removed the boot key")
		for _, nodeCondition := range releasedNode.Status.Conditions {
			Expect(nodeCondition.Type).NotTo(Equal(bootunit.RejoinConditionType),
				"the local release removed the rejoin condition")
		}

		// The real manager then observes the raced request and confirms the
		// permitted cordon with its own ownership: the claim policy, not the
		// local release, owns the Node from the moment the request exists.
		Eventually(func() bool {
			return envClaimLiveNode(claimFixture.node.Name).Spec.Unschedulable
		}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
			"the active reconciler confirmed the cordon of the raced request")
		claimed := envClaimLiveNode(claimFixture.node.Name)
		racingLive := envClaimLiveRequest(racingRequest)
		Expect(envClaimOwnerRecord(claimed).CordonOwnerUID).To(Equal(racingLive.UID),
			"the confirmed cordon carries the raced request's ownership, not a guess")
		Eventually(func() bool {
			racingLive = envClaimLiveRequest(racingRequest)
			return racingLive.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted) != nil
		}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
			"the active reconciler accepts the raced request through the real watches")
	})
})

// rejoinTestJournal clears whatever arming state it is asked for: the local
// race window does not depend on the journal's decision.
type rejoinTestJournal struct{}

func (j *rejoinTestJournal) ClearArmingState(context.Context) error { return nil }
