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
	"context"
	"fmt"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// These specs drive the claim sequence against a real API server, so that
// finalizers, the status subresource and optimistic concurrency behave as they
// do in a cluster. They reuse ctx, cfg and k8sClient from the suite.

const (
	envClaimTargetReason = "TargetConfirmedCordon"
	envClaimPeerReason   = "PeerConfirmedCordon"
	// envClaimPasses bounds how many times a spec drives one reconcile loop.
	envClaimPasses = 10
)

// envClaimUnique numbers the objects of each spec so that specs cannot see
// each other's cluster-scoped Nodes.
var envClaimUnique int

func envClaimName(kind string) string {
	envClaimUnique++
	return fmt.Sprintf("claim-%s-%d", kind, envClaimUnique)
}

// envClaimFixture is the cluster state one spec works on.
type envClaimFixture struct {
	node      *corev1.Node
	config    *medik8sv1alpha1.StorageBasedRemediationConfig
	namespace string
}

// envClaimNamespace creates a namespace and returns its name.
func envClaimNamespace() string {
	name := "openshift-workload-availability-" + envClaimName("ns")
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
	Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
	return name
}

// envClaimSetup creates a namespace, a BlockPerNode configuration with the
// given peer cordon delay, and a Node actively assigned to that configuration.
func envClaimSetup(peerCordonDelay time.Duration, detectOnly bool) *envClaimFixture {
	namespace := envClaimNamespace()
	mode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode

	config := &medik8sv1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: envClaimName("cfg"), Namespace: namespace},
		Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
			SharedStorageVolumeMode: &mode,
			SharedStorageClass:      "example-block",
			PeerCordonDelay:         &metav1.Duration{Duration: peerCordonDelay},
		},
	}
	if detectOnly {
		detect := medik8sv1alpha1.DetectOnlyModeEnabled
		config.Spec.DetectOnlyMode = &detect
	}
	Expect(k8sClient.Create(ctx, config)).To(Succeed())

	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: envClaimName("node")}}
	Expect(k8sClient.Create(ctx, node)).To(Succeed())

	envClaimAssign(node, config, blockpernode.Active)

	return &envClaimFixture{node: node, config: config, namespace: namespace}
}

// envClaimAssign writes the configuration-owner annotation on the Node.
func envClaimAssign(
	node *corev1.Node, config *medik8sv1alpha1.StorageBasedRemediationConfig, phase string,
) {
	owner := blockpernode.ConfigurationOwner{
		Version:             1,
		NodeUID:             node.UID,
		ConfigUID:           config.UID,
		OwnershipGeneration: "1",
		Phase:               phase,
	}
	envClaimSetOwner(node.Name, claimOwnerValue(owner))
}

func envClaimSetOwner(nodeName, value string) {
	Eventually(func() error {
		live := &corev1.Node{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: nodeName}, live); err != nil {
			return err
		}
		if live.Annotations == nil {
			live.Annotations = map[string]string{}
		}
		live.Annotations[blockpernode.OwnerAnnotation] = value
		return k8sClient.Update(ctx, live)
	}, time.Second*10, time.Millisecond*100).Should(Succeed())
}

// envClaimRequest creates a remediation request for the Node.
func envClaimRequest(fixture *envClaimFixture, namespace string) *medik8sv1alpha1.StorageBasedRemediation {
	remediation := &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{Name: fixture.node.Name, Namespace: namespace},
	}
	Expect(k8sClient.Create(ctx, remediation)).To(Succeed())
	return remediation
}

// uncordonAfterWrite wraps the typed Node client for one spec: after a
// successful conditional write it makes the Node schedulable again, so the
// reconciler's confirmation read happens while the write is already undone.
type uncordonAfterWrite struct {
	noderestrictions.NodeClient
}

func (u uncordonAfterWrite) Patch(ctx context.Context, name string, pt types.PatchType, data []byte,
	opts metav1.PatchOptions, subresources ...string,
) (*corev1.Node, error) {
	node, err := u.NodeClient.Patch(ctx, name, pt, data, opts, subresources...)
	if err != nil {
		return node, err
	}
	if _, err := u.NodeClient.Patch(ctx, name, types.StrategicMergePatchType,
		[]byte(`{"spec":{"unschedulable":false}}`), opts); err != nil {
		return node, err
	}
	return node, nil
}

// envClaimReconcilerWithNodes is envClaimReconciler with an injected Node
// client, for wrappers that change how writes land.
func envClaimReconcilerWithNodes(
	fixture *envClaimFixture, ownNodeName string, nodes noderestrictions.NodeClient,
) *SBRRemediationReconciler {
	reconciler := &SBRRemediationReconciler{
		Gate:     testBoundaryGate(GinkgoT(), fixture.config.Namespace, k8sClient, SBRRemediationFinalizer),
		Client:   k8sClient,
		Scheme:   k8sClient.Scheme(),
		Recorder: record.NewFakeRecorder(64),
	}
	reconciler.SetOwnNodeInfo(1, ownNodeName)
	reconciler.SetSBRConfigRef(fixture.config.Name, fixture.config.Namespace)
	reconciler.SetSBRDevices(nil, nil)
	apiReader, err := client.New(cfg, client.Options{Scheme: k8sClient.Scheme()})
	Expect(err).NotTo(HaveOccurred())
	reconciler.SetBlockPerNode(apiReader, noderestrictions.Writer{
		Nodes: nodes,
		Retry: noderestrictions.Retry{Attempts: 5, Delay: 20 * time.Millisecond, CallTimeout: time.Second * 5},
	})
	return reconciler
}

// envClaimReconciler returns a reconciler that believes it runs on ownNodeName.
// Passing the target Node's name makes it the target; any other name makes it
// a peer.
func envClaimReconciler(fixture *envClaimFixture, ownNodeName string) *SBRRemediationReconciler {
	reconciler := &SBRRemediationReconciler{
		Gate:     testBoundaryGate(GinkgoT(), fixture.config.Namespace, k8sClient, SBRRemediationFinalizer),
		Client:   k8sClient,
		Scheme:   k8sClient.Scheme(),
		Recorder: record.NewFakeRecorder(64),
	}
	reconciler.SetOwnNodeInfo(1, ownNodeName)
	reconciler.SetSBRConfigRef(fixture.config.Name, fixture.config.Namespace)
	reconciler.SetSBRDevices(nil, nil)

	clientset, err := kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())
	apiReader, err := client.New(cfg, client.Options{Scheme: k8sClient.Scheme()})
	Expect(err).NotTo(HaveOccurred())
	reconciler.SetBlockPerNode(apiReader, noderestrictions.Writer{
		Nodes: clientset.CoreV1().Nodes(),
		Retry: noderestrictions.Retry{Attempts: 5, Delay: 20 * time.Millisecond, CallTimeout: 5 * time.Second * 5},
	})
	return reconciler
}

// envClaimDrive runs the claim until the request is Accepted, or until the
// pass budget runs out. It returns the result of the last pass.
func envClaimDrive(
	reconciler *SBRRemediationReconciler, remediation *medik8sv1alpha1.StorageBasedRemediation,
) error {
	for pass := 0; pass < envClaimPasses; pass++ {
		live := envClaimLiveRequest(remediation)
		if _, err := reconciler.reconcileBlockPerNode(ctx, live); err != nil {
			return err
		}
		if envClaimAccepted(remediation) != nil {
			return nil
		}
	}
	return nil
}

// envClaimPrepare puts the request in the state the cordon step expects: the
// finalizer in place, and the identities already bound.
func envClaimPrepare(remediation *medik8sv1alpha1.StorageBasedRemediation, nodeUID, configUID types.UID) {
	live := envClaimLiveRequest(remediation)
	live.Finalizers = append(live.Finalizers, SBRRemediationFinalizer)
	Expect(k8sClient.Update(ctx, live)).To(Succeed())

	live = envClaimLiveRequest(remediation)
	live.Status.NodeUID = nodeUID
	live.Status.ConfigUID = configUID
	Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
}

func envClaimLiveRequest(
	remediation *medik8sv1alpha1.StorageBasedRemediation,
) *medik8sv1alpha1.StorageBasedRemediation {
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(remediation), live)).To(Succeed())
	return live
}

func envClaimAccepted(remediation *medik8sv1alpha1.StorageBasedRemediation) *metav1.Condition {
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(remediation), live); err != nil {
		return nil
	}
	condition := live.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)
	if condition == nil || condition.Status != metav1.ConditionTrue {
		return nil
	}
	return condition
}

func envClaimLiveNode(name string) *corev1.Node {
	live := &corev1.Node{}
	Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, live)).To(Succeed())
	return live
}

func envClaimOwnerRecord(node *corev1.Node) noderestrictions.Record {
	value, found := node.Annotations[noderestrictions.AnnotationKey]
	if !found {
		return noderestrictions.Record{}
	}
	decoded, err := noderestrictions.Decode(value)
	Expect(err).NotTo(HaveOccurred())
	return *decoded
}

// envClaimWatchNode counts the updates the API server reports for the Node
// from the given resourceVersion, while body runs.
func envClaimWatchNode(nodeName, fromResourceVersion string, body func()) int {
	clientset, err := kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())

	watcher, err := clientset.CoreV1().Nodes().Watch(ctx, metav1.ListOptions{
		FieldSelector:   "metadata.name=" + nodeName,
		ResourceVersion: fromResourceVersion,
	})
	Expect(err).NotTo(HaveOccurred())
	defer watcher.Stop()

	updates := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for event := range watcher.ResultChan() {
			if event.Type == watch.Modified {
				updates++
			}
		}
	}()

	body()
	// Give the watch time to deliver every update the body caused.
	time.Sleep(500 * time.Millisecond)
	watcher.Stop()
	<-done

	return updates
}

var _ = Describe("BlockPerNode claim sequence against the API server", Ordered, func() {
	Describe("a single request", func() {
		It("lets the target claim its own Node in one Node write", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			reconciler := envClaimReconciler(fixture, fixture.node.Name)

			start := envClaimLiveNode(fixture.node.Name).ResourceVersion
			updates := envClaimWatchNode(fixture.node.Name, start, func() {
				Expect(envClaimDrive(reconciler, remediation)).To(Succeed())
			})

			condition := envClaimAccepted(remediation)
			Expect(condition).NotTo(BeNil())
			Expect(condition.Reason).To(Equal(envClaimTargetReason))

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(envClaimLiveRequest(remediation).UID))
			Expect(updates).To(Equal(1), "the cordon and its owner must be one Node write")
		})

		It("binds the request to the live Node and configuration", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			reconciler := envClaimReconciler(fixture, fixture.node.Name)

			Expect(envClaimDrive(reconciler, remediation)).To(Succeed())

			live := envClaimLiveRequest(remediation)
			Expect(live.Status.NodeUID).To(Equal(fixture.node.UID))
			Expect(live.Status.ConfigUID).To(Equal(fixture.config.UID))
		})

		It("carries the finalizer before it changes the Node", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			reconciler := envClaimReconciler(fixture, fixture.node.Name)

			// Drive single passes and check the invariant after each one.
			for pass := 0; pass < envClaimPasses; pass++ {
				_, err := reconciler.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
				Expect(err).NotTo(HaveOccurred())

				node := envClaimLiveNode(fixture.node.Name)
				if node.Spec.Unschedulable {
					Expect(envClaimLiveRequest(remediation).Finalizers).To(ContainElement(SBRRemediationFinalizer))
					return
				}
			}
			Fail("the claim did not reach the Node")
		})
	})

	Describe("the peer delay", func() {
		It("writes nothing and asks to be woken while the delay has not elapsed", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			peer := envClaimReconciler(fixture, "some-other-node")
			// Prepare the request so the first reconcile pass skips the
			// identity and finalizer steps and reaches the peer-delay branch
			// itself; otherwise the loop would stop on the one-second
			// finalizer requeue and never test the delay.
			envClaimPrepare(remediation, fixture.node.UID, fixture.config.UID)

			before := envClaimLiveNode(fixture.node.Name)

			result, err := peer.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))

			Expect(err).NotTo(HaveOccurred())
			// The requeue must carry the remaining delay, down to a
			// tolerance for the time the setup spent.
			Expect(result.RequeueAfter).To(BeNumerically(">", 30*time.Minute))
			Expect(result.RequeueAfter).To(BeNumerically("<=", time.Hour))

			after := envClaimLiveNode(fixture.node.Name)
			Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
			Expect(after.Spec.Unschedulable).To(BeFalse())
			Expect(envClaimAccepted(remediation)).To(BeNil())
		})

		It("does not hold an accepted request behind the peer delay", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)

			// The target accepts at once; the cordon delay never applies to it.
			target := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(target, remediation)).To(Succeed())
			Expect(envClaimAccepted(remediation)).NotTo(BeNil())

			// The target goes away: a peer repairing the established cordon
			// runs the accepted-peer cleanup path, so the one-hour peer
			// cordon delay never holds it again.
			Expect(envClaimLiveNode(fixture.node.Name).Spec.Unschedulable).To(BeTrue())
			live := envClaimLiveNode(fixture.node.Name)
			live.Spec.Unschedulable = false
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			peer := envClaimReconciler(fixture, "some-other-node")
			result, err := peer.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))

			Expect(err).NotTo(HaveOccurred())
			// The acceptance happened moments ago and the fixture leaves
			// peerOOSDelay at the 60-second default, so the cleanup pass
			// schedules at the remaining OutOfService delay: almost the
			// full minute, and never the one-hour peer cordon delay.
			Expect(result.RequeueAfter).To(BeNumerically(">", 50*time.Second),
				"an accepted-peer pass schedules at the remaining OOS delay")
			Expect(result.RequeueAfter).To(BeNumerically("<=", time.Minute),
				"the remaining OOS delay never exceeds the effective delay")
			Expect(result.RequeueAfter).To(BeNumerically("<", time.Hour),
				"a repair pass must not wait out the peer cordon delay")
			accepted := envClaimAccepted(remediation)
			Expect(accepted).NotTo(BeNil())
			Expect(accepted.Reason).To(Equal(envClaimTargetReason), "the repair keeps the existing acceptance")
			Eventually(func() bool {
				return envClaimLiveNode(fixture.node.Name).Spec.Unschedulable
			}, time.Second*10, time.Millisecond*100).Should(BeTrue(), "the peer restores the cordon")
		})

		It("lets the peer claim once the delay has elapsed", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			peer := envClaimReconciler(fixture, "some-other-node")

			Eventually(func() *metav1.Condition {
				_, err := peer.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
				Expect(err).NotTo(HaveOccurred())
				return envClaimAccepted(remediation)
			}, time.Second*20, time.Millisecond*100).ShouldNot(BeNil())

			Expect(envClaimAccepted(remediation).Reason).To(Equal(envClaimPeerReason))
			Expect(envClaimLiveNode(fixture.node.Name).Spec.Unschedulable).To(BeTrue())
		})

		It("reports the time left and writes nothing from peerCordonAndAccept", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			peer := envClaimReconciler(fixture, "some-other-node")

			before := envClaimLiveNode(fixture.node.Name)

			remaining, err := peer.peerCordonAndAccept(ctx, envClaimLiveRequest(remediation), fixture.config)

			Expect(err).NotTo(HaveOccurred())
			Expect(remaining).To(BeNumerically(">", 0))
			Expect(envClaimLiveNode(fixture.node.Name).ResourceVersion).To(Equal(before.ResourceVersion))
			Expect(envClaimAccepted(remediation)).To(BeNil())
		})
	})

	Describe("an acceptance that already exists", func() {
		It("is left untouched when a peer runs after the target accepted", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			target := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(target, remediation)).To(Succeed())

			first := envClaimAccepted(remediation)
			Expect(first).NotTo(BeNil())
			Expect(first.Reason).To(Equal(envClaimTargetReason))
			nodeBefore := envClaimLiveNode(fixture.node.Name)

			peer := envClaimReconciler(fixture, "some-other-node")
			Expect(envClaimDrive(peer, remediation)).To(Succeed())

			second := envClaimAccepted(remediation)
			Expect(second.Reason).To(Equal(first.Reason))
			Expect(second.LastTransitionTime).To(Equal(first.LastTransitionTime))
			Expect(envClaimLiveNode(fixture.node.Name).ResourceVersion).To(Equal(nodeBefore.ResourceVersion))
		})

		It("is left untouched when the target runs after a peer accepted", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			peer := envClaimReconciler(fixture, "some-other-node")

			Eventually(func() *metav1.Condition {
				_, err := peer.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
				Expect(err).NotTo(HaveOccurred())
				return envClaimAccepted(remediation)
			}, time.Second*20, time.Millisecond*100).ShouldNot(BeNil())

			first := envClaimAccepted(remediation)
			Expect(first.Reason).To(Equal(envClaimPeerReason))

			target := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(target, remediation)).To(Succeed())

			second := envClaimAccepted(remediation)
			Expect(second.Reason).To(Equal(envClaimPeerReason))
			Expect(second.LastTransitionTime).To(Equal(first.LastTransitionTime))
		})
	})

	Describe("several requests for one Node", func() {
		It("lets only the older request claim, and makes the newer one wait on a timer", func() {
			fixture := envClaimSetup(time.Hour, false)
			older := envClaimRequest(fixture, fixture.namespace)

			// A second apart, so that the creation times order the two.
			time.Sleep(1100 * time.Millisecond)
			newerNamespace := envClaimNamespace()
			newer := envClaimRequest(fixture, newerNamespace)

			target := envClaimReconciler(fixture, fixture.node.Name)
			nodeBefore := envClaimLiveNode(fixture.node.Name)

			result, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(newer))

			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0))
			Expect(envClaimLiveRequest(newer).Finalizers).NotTo(ContainElement(SBRRemediationFinalizer))
			Expect(envClaimAccepted(newer)).To(BeNil())
			Expect(envClaimLiveNode(fixture.node.Name).ResourceVersion).To(Equal(nodeBefore.ResourceVersion))

			Expect(envClaimDrive(target, older)).To(Succeed())
			Expect(envClaimAccepted(older)).NotTo(BeNil())
		})

		It("breaks an equal creation time the same way on every pass", func() {
			fixture := envClaimSetup(time.Hour, false)
			first := envClaimRequest(fixture, fixture.namespace)
			second := envClaimRequest(fixture, envClaimNamespace())

			firstLive := envClaimLiveRequest(first)
			secondLive := envClaimLiveRequest(second)
			if !firstLive.CreationTimestamp.Equal(&secondLive.CreationTimestamp) {
				Skip("the two requests did not land in the same second")
			}

			target := envClaimReconciler(fixture, fixture.node.Name)
			expected := isOlderRequest(firstLive, secondLive)

			for pass := 0; pass < 3; pass++ {
				Expect(isOlderRequest(envClaimLiveRequest(first), envClaimLiveRequest(second))).To(Equal(expected))
			}

			winner, loser := first, second
			if !expected {
				winner, loser = second, first
			}
			Expect(envClaimDrive(target, winner)).To(Succeed())
			Expect(envClaimAccepted(winner)).NotTo(BeNil())
			Expect(envClaimAccepted(loser)).To(BeNil())
		})

		It("keeps the newer request waiting while the older one is being deleted", func() {
			fixture := envClaimSetup(time.Hour, false)
			older := envClaimRequest(fixture, fixture.namespace)
			time.Sleep(1100 * time.Millisecond)
			newer := envClaimRequest(fixture, envClaimNamespace())

			target := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(target, older)).To(Succeed())
			Expect(envClaimLiveRequest(older).Finalizers).To(ContainElement(SBRRemediationFinalizer))

			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(older))).To(Succeed())
			Expect(envClaimLiveRequest(older).DeletionTimestamp).NotTo(BeNil())

			_, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(newer))

			Expect(err).NotTo(HaveOccurred())
			Expect(envClaimLiveRequest(newer).Finalizers).NotTo(ContainElement(SBRRemediationFinalizer))
			Expect(envClaimAccepted(newer)).To(BeNil())
			Expect(envClaimLiveRequest(newer).Status.BeforeBootID).To(BeEmpty())
		})

		It("lets the remaining request claim once the older one is gone", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			older := envClaimRequest(fixture, fixture.namespace)
			time.Sleep(1100 * time.Millisecond)
			newer := envClaimRequest(fixture, envClaimNamespace())

			target := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(target, older)).To(Succeed())

			live := envClaimLiveRequest(older)
			Expect(k8sClient.Delete(ctx, live)).To(Succeed())
			live = envClaimLiveRequest(older)
			live.Finalizers = nil
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
			Eventually(func() bool {
				err := k8sClient.Get(ctx, client.ObjectKeyFromObject(older),
					&medik8sv1alpha1.StorageBasedRemediation{})
				return apierrors.IsNotFound(err)
			}, time.Second*10, time.Millisecond*100).Should(BeTrue())

			// The peer delay runs from the newer request's own creation time,
			// which is already well past with a one-millisecond delay.
			peer := envClaimReconciler(fixture, "some-other-node")
			Eventually(func() *metav1.Condition {
				_, err := peer.reconcileBlockPerNode(ctx, envClaimLiveRequest(newer))
				Expect(err).NotTo(HaveOccurred())
				return envClaimAccepted(newer)
			}, time.Second*20, time.Millisecond*100).ShouldNot(BeNil())

			Expect(envClaimAccepted(newer).Reason).To(Equal(envClaimPeerReason))
		})
	})

	Describe("a Node that is already unschedulable", func() {
		It("accepts without claiming ownership of another actor's cordon", func() {
			fixture := envClaimSetup(time.Hour, false)

			live := envClaimLiveNode(fixture.node.Name)
			live.Spec.Unschedulable = true
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			remediation := envClaimRequest(fixture, fixture.namespace)
			target := envClaimReconciler(fixture, fixture.node.Name)

			Expect(envClaimDrive(target, remediation)).To(Succeed())

			Expect(envClaimAccepted(remediation)).NotTo(BeNil())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(BeEmpty())
		})
	})

	Describe("a request that stops being eligible", func() {
		It("does nothing for a request that is being deleted", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)

			live := envClaimLiveRequest(remediation)
			live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(remediation))).To(Succeed())

			nodeBefore := envClaimLiveNode(fixture.node.Name)
			target := envClaimReconciler(fixture, fixture.node.Name)

			_, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))

			Expect(err).NotTo(HaveOccurred())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.ResourceVersion).To(Equal(nodeBefore.ResourceVersion))
			Expect(node.Spec.Unschedulable).To(BeFalse())
			Expect(envClaimAccepted(remediation)).To(BeNil())
			Expect(envClaimLiveRequest(remediation).Finalizers).NotTo(ContainElement(SBRRemediationFinalizer))

			// Release the hold so the object can go.
			live = envClaimLiveRequest(remediation)
			live.Finalizers = nil
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
		})

		It("does nothing while the configuration is in detect-only mode", func() {
			fixture := envClaimSetup(time.Millisecond, true)
			remediation := envClaimRequest(fixture, fixture.namespace)
			nodeBefore := envClaimLiveNode(fixture.node.Name)

			target := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(target, remediation)).To(Succeed())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.ResourceVersion).To(Equal(nodeBefore.ResourceVersion))
			Expect(node.Spec.Unschedulable).To(BeFalse())
			Expect(envClaimAccepted(remediation)).To(BeNil())
		})

		It("does nothing while the assignment is retiring", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			envClaimAssign(envClaimLiveNode(fixture.node.Name), fixture.config, blockpernode.Retiring)

			remediation := envClaimRequest(fixture, fixture.namespace)
			nodeBefore := envClaimLiveNode(fixture.node.Name)

			target := envClaimReconciler(fixture, fixture.node.Name)
			for pass := 0; pass < envClaimPasses; pass++ {
				_, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
				Expect(err).NotTo(HaveOccurred(), "a held request must not escape as a retry")
			}

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.ResourceVersion).To(Equal(nodeBefore.ResourceVersion))
			Expect(envClaimAccepted(remediation)).To(BeNil())
		})

		It("does nothing after the Node is replaced by one of the same name", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			target := envClaimReconciler(fixture, fixture.node.Name)

			// One pass binds the request to the Node that exists now.
			_, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
			Expect(err).NotTo(HaveOccurred())
			boundUID := envClaimLiveRequest(remediation).Status.NodeUID
			Expect(boundUID).To(Equal(fixture.node.UID))

			Expect(k8sClient.Delete(ctx, envClaimLiveNode(fixture.node.Name))).To(Succeed())
			replacement := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: fixture.node.Name}}
			Eventually(func() error {
				return k8sClient.Create(ctx, replacement)
			}, time.Second*20, time.Millisecond*100).Should(Succeed())
			envClaimAssign(replacement, fixture.config, blockpernode.Active)

			nodeBefore := envClaimLiveNode(fixture.node.Name)
			Expect(nodeBefore.UID).NotTo(Equal(boundUID))

			for pass := 0; pass < envClaimPasses; pass++ {
				_, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
				Expect(err).NotTo(HaveOccurred())
			}

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse())
			Expect(node.ResourceVersion).To(Equal(nodeBefore.ResourceVersion))
			Expect(envClaimAccepted(remediation)).To(BeNil())
			Expect(envClaimLiveRequest(remediation).Status.NodeUID).To(Equal(boundUID))
		})

		It("does nothing after the configuration is replaced, and stays bound to the old one", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			target := envClaimReconciler(fixture, fixture.node.Name)

			_, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
			Expect(err).NotTo(HaveOccurred())
			boundConfigUID := envClaimLiveRequest(remediation).Status.ConfigUID
			Expect(boundConfigUID).To(Equal(fixture.config.UID))

			Expect(k8sClient.Delete(ctx, fixture.config)).To(Succeed())
			mode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode
			replacement := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: envClaimName("cfg"), Namespace: fixture.namespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageVolumeMode: &mode,
					SharedStorageClass:      "example-block",
					PeerCordonDelay:         &metav1.Duration{Duration: time.Millisecond},
				},
			}
			Expect(k8sClient.Create(ctx, replacement)).To(Succeed())
			envClaimAssign(envClaimLiveNode(fixture.node.Name), replacement, blockpernode.Active)

			nodeBefore := envClaimLiveNode(fixture.node.Name)
			for pass := 0; pass < envClaimPasses; pass++ {
				_, err := target.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
				Expect(err).NotTo(HaveOccurred())
			}

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse())
			Expect(node.ResourceVersion).To(Equal(nodeBefore.ResourceVersion))
			Expect(envClaimAccepted(remediation)).To(BeNil())
			Expect(envClaimLiveRequest(remediation).Status.ConfigUID).To(Equal(boundConfigUID))
		})
	})

	Describe("two actors on one Node", func() {
		It("lets one win, and the loser re-reads and never writes stale state", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			remediation := envClaimRequest(fixture, fixture.namespace)

			target := envClaimReconciler(fixture, fixture.node.Name)
			peer := envClaimReconciler(fixture, "some-other-node")

			var group sync.WaitGroup
			errs := make([]error, 2)
			for index, reconciler := range []*SBRRemediationReconciler{target, peer} {
				group.Add(1)
				go func(index int, reconciler *SBRRemediationReconciler) {
					defer GinkgoRecover()
					defer group.Done()
					errs[index] = envClaimDrive(reconciler, remediation)
				}(index, reconciler)
			}
			group.Wait()

			for index, err := range errs {
				Expect(err).NotTo(HaveOccurred(), "actor %d failed", index)
			}

			condition := envClaimAccepted(remediation)
			Expect(condition).NotTo(BeNil())
			Expect(condition.Reason).To(BeElementOf(envClaimTargetReason, envClaimPeerReason))

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(envClaimLiveRequest(remediation).UID))

			// One acceptance only: driving both again changes nothing.
			Expect(envClaimDrive(target, remediation)).To(Succeed())
			Expect(envClaimDrive(peer, remediation)).To(Succeed())
			Expect(envClaimAccepted(remediation).LastTransitionTime).To(Equal(condition.LastTransitionTime))
		})
	})

	Describe("cordoning and accepting directly", func() {
		It("lets the target cordon its own Node and accept with the target reason", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			envClaimPrepare(remediation, fixture.node.UID, fixture.config.UID)
			target := envClaimReconciler(fixture, fixture.node.Name)

			Expect(target.selfCordonAndAccept(ctx, envClaimLiveRequest(remediation))).To(Succeed())

			condition := envClaimAccepted(remediation)
			Expect(condition).NotTo(BeNil())
			Expect(condition.Reason).To(Equal(envClaimTargetReason))

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(envClaimLiveRequest(remediation).UID))
		})

		It("records the reason and the message it was given", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			envClaimPrepare(remediation, fixture.node.UID, fixture.config.UID)
			target := envClaimReconciler(fixture, fixture.node.Name)

			Expect(target.cordonAndAccept(
				ctx, envClaimLiveRequest(remediation), envClaimPeerReason, "cordon confirmed by a peer", true,
			)).To(Succeed())

			condition := envClaimAccepted(remediation)
			Expect(condition).NotTo(BeNil())
			Expect(condition.Reason).To(Equal(envClaimPeerReason))
			Expect(condition.Message).To(Equal("cordon confirmed by a peer"))
			Expect(envClaimLiveNode(fixture.node.Name).Spec.Unschedulable).To(BeTrue())
		})

		It("accepts a Node that another actor already cordoned, without taking it over", func() {
			fixture := envClaimSetup(time.Hour, false)

			live := envClaimLiveNode(fixture.node.Name)
			live.Spec.Unschedulable = true
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			remediation := envClaimRequest(fixture, fixture.namespace)
			envClaimPrepare(remediation, fixture.node.UID, fixture.config.UID)
			target := envClaimReconciler(fixture, fixture.node.Name)

			Expect(target.selfCordonAndAccept(ctx, envClaimLiveRequest(remediation))).To(Succeed())

			Expect(envClaimAccepted(remediation)).NotTo(BeNil())
			Expect(envClaimOwnerRecord(envClaimLiveNode(fixture.node.Name)).CordonOwnerUID).To(BeEmpty())
		})

		It("leaves no acceptance behind when it fails", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			// Bound to a Node identity that no live Node has.
			envClaimPrepare(remediation, types.UID("00000000-0000-4000-8000-000000000000"), fixture.config.UID)
			target := envClaimReconciler(fixture, fixture.node.Name)

			nodeBefore := envClaimLiveNode(fixture.node.Name)

			Expect(target.selfCordonAndAccept(ctx, envClaimLiveRequest(remediation))).NotTo(Succeed())

			Expect(envClaimAccepted(remediation)).To(BeNil())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.ResourceVersion).To(Equal(nodeBefore.ResourceVersion))
			Expect(node.Spec.Unschedulable).To(BeFalse())
		})

		It("never accepts when the cordon is undone before the confirmation read", func() {
			fixture := envClaimSetup(time.Hour, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			// The real Node identity, so the Writer's cordon write succeeds
			// and the flow reaches the confirmation read.
			envClaimPrepare(remediation, fixture.node.UID, fixture.config.UID)

			clientset, err := kubernetes.NewForConfig(cfg)
			Expect(err).NotTo(HaveOccurred())
			target := envClaimReconcilerWithNodes(fixture, fixture.node.Name,
				uncordonAfterWrite{NodeClient: clientset.CoreV1().Nodes()})

			// The wrapper commits the cordon write and immediately undoes
			// it; without the confirmation check the acceptance would land.
			Expect(target.cordonAndAccept(ctx, envClaimLiveRequest(remediation), envClaimTargetReason, "", false)).
				NotTo(Succeed())

			Expect(envClaimLiveNode(fixture.node.Name).Spec.Unschedulable).To(BeFalse())
			Expect(envClaimAccepted(remediation)).To(BeNil())
		})
	})

	Describe("a request that owns its Node's cordon", func() {
		// envClaimOwned drives one request to acceptance, so its cordon is
		// owned and recorded, and holds the request with a test finalizer so
		// deletion can be observed before the object goes.
		envClaimOwned := func(delay time.Duration) (
			*envClaimFixture, *medik8sv1alpha1.StorageBasedRemediation, *SBRRemediationReconciler,
		) {
			fixture := envClaimSetup(delay, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			reconciler := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(reconciler, remediation)).To(Succeed())
			Expect(envClaimAccepted(remediation)).NotTo(BeNil())
			Expect(envClaimLiveNode(fixture.node.Name).Spec.Unschedulable).To(BeTrue())

			live := envClaimLiveRequest(remediation)
			live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
			return fixture, remediation, reconciler
		}

		envClaimReleaseHold := func(remediation *medik8sv1alpha1.StorageBasedRemediation) {
			live := envClaimLiveRequest(remediation)
			live.Finalizers = nil
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
		}

		It("releases the cordon it owns and removes its finalizer when deleted", func() {
			_, remediation, reconciler := envClaimOwned(time.Millisecond)

			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(remediation))).To(Succeed())

			_, err := reconciler.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
			Expect(err).NotTo(HaveOccurred())

			// The SBR finalizer is gone, so the deletion can finish once the
			// test hold is released; the cordon the request owned is gone.
			Expect(envClaimLiveRequest(remediation).Finalizers).NotTo(ContainElement(SBRRemediationFinalizer))
			node := envClaimLiveNode(remediation.Name)
			Expect(node.Spec.Unschedulable).To(BeFalse())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(BeEmpty())

			envClaimReleaseHold(remediation)
			Eventually(func() bool {
				err := k8sClient.Get(ctx, client.ObjectKeyFromObject(remediation),
					&medik8sv1alpha1.StorageBasedRemediation{})
				return apierrors.IsNotFound(err)
			}, time.Second*10, time.Millisecond*100).Should(BeTrue())
		})

		It("leaves a cordon owned by another request in place", func() {
			fixture, remediation, reconciler := envClaimOwned(time.Millisecond)

			// Another request owns the cordon now.
			node := envClaimLiveNode(fixture.node.Name)
			record := envClaimOwnerRecord(node)
			record.CordonOwnerUID = types.UID("00000000-0000-4000-8000-000000000000")
			encoded, err := record.Encode()
			Expect(err).NotTo(HaveOccurred())
			node.Annotations[noderestrictions.AnnotationKey] = encoded
			Expect(k8sClient.Update(ctx, node)).To(Succeed())

			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(remediation))).To(Succeed())
			_, err = reconciler.reconcileBlockPerNode(ctx, envClaimLiveRequest(remediation))
			Expect(err).NotTo(HaveOccurred())

			Expect(envClaimLiveRequest(remediation).Finalizers).NotTo(ContainElement(SBRRemediationFinalizer))
			node = envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue(), "a cordon owned by another request must stay")
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(types.UID("00000000-0000-4000-8000-000000000000")))

			envClaimReleaseHold(remediation)
		})

		It("unblocks a newer request that waited behind the deleting one", func() {
			fixture, older, olderReconciler := envClaimOwned(time.Millisecond)

			time.Sleep(1100 * time.Millisecond)
			newer := envClaimRequest(fixture, envClaimNamespace())
			newerReconciler := envClaimReconciler(fixture, fixture.node.Name)

			_, err := newerReconciler.reconcileBlockPerNode(ctx, envClaimLiveRequest(newer))
			Expect(err).NotTo(HaveOccurred())
			Expect(envClaimLiveRequest(newer).Finalizers).NotTo(ContainElement(SBRRemediationFinalizer))

			// The older request is deleted and releases its cordon, so its
			// deletion finishes and the newer request can claim.
			Expect(k8sClient.Delete(ctx, envClaimLiveRequest(older))).To(Succeed())
			_, err = olderReconciler.reconcileBlockPerNode(ctx, envClaimLiveRequest(older))
			Expect(err).NotTo(HaveOccurred())
			envClaimReleaseHold(older)
			Eventually(func() bool {
				err := k8sClient.Get(ctx, client.ObjectKeyFromObject(older),
					&medik8sv1alpha1.StorageBasedRemediation{})
				return apierrors.IsNotFound(err)
			}, time.Second*10, time.Millisecond*100).Should(BeTrue())

			Expect(envClaimDrive(newerReconciler, newer)).To(Succeed())
			Expect(envClaimAccepted(newer)).NotTo(BeNil())
			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue())
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(envClaimLiveRequest(newer).UID))
		})
	})

	Describe("a cordon that was removed after acceptance", func() {
		It("is restored without touching the existing acceptance", func() {
			fixture := envClaimSetup(time.Millisecond, false)
			remediation := envClaimRequest(fixture, fixture.namespace)
			reconciler := envClaimReconciler(fixture, fixture.node.Name)
			Expect(envClaimDrive(reconciler, remediation)).To(Succeed())

			accepted := envClaimAccepted(remediation)
			Expect(accepted).NotTo(BeNil())

			// Someone removes the cordon while the request is active.
			live := envClaimLiveNode(fixture.node.Name)
			live.Spec.Unschedulable = false
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			Expect(envClaimDrive(reconciler, remediation)).To(Succeed())

			node := envClaimLiveNode(fixture.node.Name)
			Expect(node.Spec.Unschedulable).To(BeTrue(), "an active request must restore its cordon")
			Expect(envClaimOwnerRecord(node).CordonOwnerUID).To(Equal(envClaimLiveRequest(remediation).UID))
			restored := envClaimAccepted(remediation)
			Expect(restored.Reason).To(Equal(accepted.Reason))
			Expect(restored.LastTransitionTime).To(Equal(accepted.LastTransitionTime))
		})
	})

})
