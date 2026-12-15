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
	"encoding/json"
	"errors"
	"time"

	commonannotations "github.com/medik8s/common/pkg/annotations"
	"github.com/medik8s/common/pkg/boundary"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// The specs below cover the parts of the SAF-02 claim sequence that need no
// API server: the pure helpers and the eligibility gate. Races, optimistic
// concurrency and finalizers are covered by the envtest specs.

const (
	claimNodeName      = "worker-1"
	claimOtherNodeName = "worker-2"
	claimNodeUID       = types.UID("11111111-1111-4111-8111-111111111111")
	claimOtherNodeUID  = types.UID("22222222-2222-4222-8222-222222222222")
	claimConfigUID     = types.UID("33333333-3333-4333-8333-333333333333")
	claimOtherCfgUID   = types.UID("44444444-4444-4444-8444-444444444444")
	claimConfigName    = "sbr-block-per-node"
	claimConfigNS      = "sbr-system"
)

func newClaimScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	Expect(clientgoscheme.AddToScheme(scheme)).To(Succeed())
	Expect(medik8sv1alpha1.AddToScheme(scheme)).To(Succeed())
	return scheme
}

// claimOwnerValue returns the encoded configuration-owner annotation value.
func claimOwnerValue(owner blockpernode.ConfigurationOwner) string {
	encoded, err := json.Marshal(owner)
	Expect(err).NotTo(HaveOccurred())
	return string(encoded)
}

// claimNode builds a Node carrying an active assignment to claimConfigUID.
func claimNode() *corev1.Node {
	return claimNodeWithOwner(blockpernode.ConfigurationOwner{
		Version:             1,
		NodeUID:             claimNodeUID,
		ConfigUID:           claimConfigUID,
		OwnershipGeneration: "1",
		Phase:               blockpernode.Active,
	})
}

func claimNodeWithOwner(owner blockpernode.ConfigurationOwner) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        claimNodeName,
			UID:         claimNodeUID,
			Annotations: map[string]string{blockpernode.OwnerAnnotation: claimOwnerValue(owner)},
		},
	}
}

func claimNodeWithoutOwner() *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: claimNodeName, UID: claimNodeUID}}
}

func claimConfig(uid types.UID, detectOnly bool) *medik8sv1alpha1.StorageBasedRemediationConfig {
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: claimConfigName, Namespace: claimConfigNS, UID: uid},
	}
	if detectOnly {
		mode := medik8sv1alpha1.DetectOnlyModeEnabled
		config.Spec.DetectOnlyMode = &mode
	}
	return config
}

// claimRequest builds a request for claimNodeName. created orders it against
// its siblings; uid breaks ties.
func claimRequest(
	name, namespace string, uid types.UID, created time.Time,
) *medik8sv1alpha1.StorageBasedRemediation {
	return &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         namespace,
			UID:               uid,
			CreationTimestamp: metav1.NewTime(created),
		},
	}
}

// claimBoundRequest is a request already bound to the live Node and config,
// carrying the finalizer, as it is when the gate runs.
func claimBoundRequest(uid types.UID) *medik8sv1alpha1.StorageBasedRemediation {
	remediation := claimRequest(claimNodeName, claimConfigNS, uid, time.Now().Add(-time.Minute))
	remediation.Finalizers = []string{SBRRemediationFinalizer}
	remediation.Status.NodeUID = claimNodeUID
	remediation.Status.ConfigUID = claimConfigUID
	return remediation
}

// newClaimReconciler returns a reconciler with BlockPerNode switched on, over
// the given objects. The returned client is the same one the reconciler reads.
func newClaimReconciler(objects ...client.Object) (*SBRRemediationReconciler, client.Client) {
	scheme := newClaimScheme()
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(&medik8sv1alpha1.StorageBasedRemediation{}).
		Build()

	reconciler := &SBRRemediationReconciler{
		Client:   fakeClient,
		Scheme:   scheme,
		Recorder: record.NewFakeRecorder(64),
	}
	trust, _ := boundary.NewTrust(claimConfigNS)
	reconciler.Gate, _ = boundary.NewGate(trust, boundary.WithClient(fakeClient), boundary.WithOwnedFinalizers(SBRRemediationFinalizer))
	reconciler.SetOwnNodeInfo(1, claimNodeName)
	reconciler.SetSBRConfigRef(claimConfigName, claimConfigNS)
	reconciler.SetSBRDevices(nil, nil)
	reconciler.SetBlockPerNode(fakeClient, noderestrictions.Writer{})

	return reconciler, fakeClient
}

var _ = Describe("BlockPerNode claim: target identity", func() {
	It("uses the node-name annotation when it carries a value", func() {
		remediation := claimRequest("request-a", claimConfigNS, "a", time.Now())
		remediation.Annotations = map[string]string{commonannotations.NodeNameAnnotation: claimOtherNodeName}

		Expect(targetNodeName(remediation)).To(Equal(claimOtherNodeName))
	})

	It("falls back to the request name when the annotation is absent", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "a", time.Now())

		Expect(targetNodeName(remediation)).To(Equal(claimNodeName))
	})

	It("falls back to the request name when the annotation is empty", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "a", time.Now())
		remediation.Annotations = map[string]string{commonannotations.NodeNameAnnotation: ""}

		Expect(targetNodeName(remediation)).To(Equal(claimNodeName))
	})
})

var _ = Describe("BlockPerNode claim: ordering", func() {
	var (
		earlier = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		later   = earlier.Add(time.Minute)
	)

	It("orders by creation time, oldest first", func() {
		older := claimRequest("older", "ns-a", "b", earlier)
		newer := claimRequest("newer", "ns-b", "a", later)

		Expect(isOlderRequest(older, newer)).To(BeTrue())
		Expect(isOlderRequest(newer, older)).To(BeFalse())
	})

	It("breaks an equal creation time by resource identity, smallest first", func() {
		// The names and namespaces sort against the UIDs, so only the UID
		// tie-break can produce the expected order.
		small := claimRequest("zzz-last-name", "ns-z", "aaaa", earlier)
		large := claimRequest("aaa-first-name", "ns-a", "bbbb", earlier)

		Expect(isOlderRequest(small, large)).To(BeTrue())
		Expect(isOlderRequest(large, small)).To(BeFalse())
	})

	It("is a strict order: no request is older than itself", func() {
		remediation := claimRequest("one", "ns-a", "aaaa", earlier)

		Expect(isOlderRequest(remediation, remediation)).To(BeFalse())
	})

	It("is a strict order: exactly one direction holds for two requests", func() {
		first := claimRequest("one", "ns-a", "aaaa", earlier)
		second := claimRequest("two", "ns-b", "bbbb", earlier)

		Expect(isOlderRequest(first, second)).NotTo(Equal(isOlderRequest(second, first)))
	})
})

var _ = Describe("BlockPerNode claim: the active request", func() {
	var (
		earlier = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		later   = earlier.Add(time.Minute)
	)

	It("reports true for the only request of the Node", func() {
		only := claimRequest(claimNodeName, claimConfigNS, "aaaa", earlier)
		reconciler, _ := newClaimReconciler(only)

		Expect(reconciler.isActiveRequest(context.Background(), only)).To(BeTrue())
	})

	It("reports true only for the older of two requests in different namespaces", func() {
		older := claimRequest(claimNodeName, claimConfigNS, "aaaa", earlier)
		newer := claimRequest(claimNodeName, "openshift-workload-availability-eu", "bbbb", later)
		reconciler, _ := newClaimReconciler(older, newer)

		Expect(reconciler.isActiveRequest(context.Background(), older)).To(BeTrue())
		Expect(reconciler.isActiveRequest(context.Background(), newer)).To(BeFalse())
	})

	It("ignores requests that target another Node", func() {
		mine := claimRequest(claimNodeName, claimConfigNS, "bbbb", later)
		other := claimRequest(claimOtherNodeName, "openshift-workload-availability-eu", "aaaa", earlier)
		reconciler, _ := newClaimReconciler(mine, other)

		Expect(reconciler.isActiveRequest(context.Background(), mine)).To(BeTrue())
	})

	It("counts an older request that is being deleted as still existing", func() {
		deleting := claimRequest(claimNodeName, claimConfigNS, "aaaa", earlier)
		deleting.Finalizers = []string{SBRRemediationFinalizer}
		deletionTime := metav1.NewTime(later)
		deleting.DeletionTimestamp = &deletionTime

		newer := claimRequest(claimNodeName, "openshift-workload-availability-eu", "bbbb", later)
		reconciler, _ := newClaimReconciler(deleting, newer)

		Expect(reconciler.isActiveRequest(context.Background(), newer)).To(BeFalse())
	})

	It("follows the node-name annotation rather than the request name", func() {
		mine := claimRequest("request-a", claimConfigNS, "bbbb", later)
		mine.Annotations = map[string]string{commonannotations.NodeNameAnnotation: claimNodeName}
		other := claimRequest(claimNodeName, "openshift-workload-availability-eu", "aaaa", earlier)
		reconciler, _ := newClaimReconciler(mine, other)

		Expect(reconciler.isActiveRequest(context.Background(), mine)).To(BeFalse())
	})
})

var _ = Describe("BlockPerNode claim: the active assignment", func() {
	It("returns the live Node and the configuration it is assigned to", func() {
		reconciler, _ := newClaimReconciler(claimNode(), claimConfig(claimConfigUID, false))

		node, err := reconciler.liveNode(context.Background(), claimNodeName)
		Expect(err).NotTo(HaveOccurred())
		config, err := reconciler.assignedConfig(context.Background(), node)

		Expect(err).NotTo(HaveOccurred())
		Expect(node.UID).To(Equal(claimNodeUID))
		Expect(config.UID).To(Equal(claimConfigUID))
	})

	It("reports no active assignment when the Node carries no owner annotation", func() {
		reconciler, _ := newClaimReconciler(claimNodeWithoutOwner(), claimConfig(claimConfigUID, false))

		node, err := reconciler.liveNode(context.Background(), claimNodeName)
		Expect(err).NotTo(HaveOccurred())
		config, err := reconciler.assignedConfig(context.Background(), node)

		Expect(err).To(MatchError(errNoActiveAssignment))
		Expect(config).To(BeNil())
	})

	DescribeTable("reports no active assignment for a phase that is not Active",
		func(phase string) {
			node := claimNodeWithOwner(blockpernode.ConfigurationOwner{
				Version:             1,
				NodeUID:             claimNodeUID,
				ConfigUID:           claimConfigUID,
				OwnershipGeneration: "1",
				Phase:               phase,
			})
			reconciler, _ := newClaimReconciler(node, claimConfig(claimConfigUID, false))

			live, err := reconciler.liveNode(context.Background(), claimNodeName)
			Expect(err).NotTo(HaveOccurred())
			config, err := reconciler.assignedConfig(context.Background(), live)

			Expect(err).To(MatchError(errNoActiveAssignment))
			Expect(config).To(BeNil())
		},
		Entry("retiring", blockpernode.Retiring),
		Entry("shutdown", blockpernode.Shutdown),
		Entry("released", blockpernode.Released),
	)

	It("reports no active assignment when the record names another Node", func() {
		node := claimNodeWithOwner(blockpernode.ConfigurationOwner{
			Version:             1,
			NodeUID:             claimOtherNodeUID,
			ConfigUID:           claimConfigUID,
			OwnershipGeneration: "1",
			Phase:               blockpernode.Active,
		})
		reconciler, _ := newClaimReconciler(node, claimConfig(claimConfigUID, false))

		live, err := reconciler.liveNode(context.Background(), claimNodeName)
		Expect(err).NotTo(HaveOccurred())
		config, err := reconciler.assignedConfig(context.Background(), live)

		Expect(err).To(MatchError(errNoActiveAssignment))
		Expect(config).To(BeNil())
	})

	It("reports no active assignment when the configuration is being deleted", func() {
		config := claimConfig(claimConfigUID, false)
		deletionTime := metav1.Now()
		config.DeletionTimestamp = &deletionTime
		config.Finalizers = []string{"test.medik8s.io/hold"}
		reconciler, _ := newClaimReconciler(claimNode(), config)

		node, err := reconciler.liveNode(context.Background(), claimNodeName)
		Expect(err).NotTo(HaveOccurred())

		_, err = reconciler.assignedConfig(context.Background(), node)

		Expect(err).To(MatchError(errNoActiveAssignment))
	})

	It("reports that the request cannot act when the Node does not exist", func() {
		reconciler, _ := newClaimReconciler(claimConfig(claimConfigUID, false))

		_, err := reconciler.liveNode(context.Background(), claimNodeName)

		Expect(err).To(MatchError(errCannotAct))
	})
})

var _ = Describe("BlockPerNode claim: binding", func() {
	It("writes both identities the first time", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		reconciler, fakeClient := newClaimReconciler(remediation)

		Expect(reconciler.bindRequest(context.Background(), remediation, claimNodeUID, claimConfigUID)).To(Succeed())

		stored := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), stored)).To(Succeed())
		Expect(stored.Status.NodeUID).To(Equal(claimNodeUID))
		Expect(stored.Status.ConfigUID).To(Equal(claimConfigUID))
	})

	It("writes nothing when the saved identities already match", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		remediation.Status.NodeUID = claimNodeUID
		remediation.Status.ConfigUID = claimConfigUID
		reconciler, fakeClient := newClaimReconciler(remediation)

		before := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), before)).To(Succeed())
		// The version is saved before the call: the object passed to
		// bindRequest is also the object its status patch can update.
		beforeVersion := before.ResourceVersion

		Expect(reconciler.bindRequest(context.Background(), before, claimNodeUID, claimConfigUID)).To(Succeed())

		after := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), after)).To(Succeed())
		Expect(after.ResourceVersion).To(Equal(beforeVersion))
	})

	It("reports a mismatch and keeps the saved Node identity", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		remediation.Status.NodeUID = claimNodeUID
		remediation.Status.ConfigUID = claimConfigUID
		reconciler, fakeClient := newClaimReconciler(remediation)

		stored := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), stored)).To(Succeed())

		err := reconciler.bindRequest(context.Background(), stored, claimOtherNodeUID, claimConfigUID)

		Expect(err).To(MatchError(errBindingMismatch))

		after := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), after)).To(Succeed())
		Expect(after.Status.NodeUID).To(Equal(claimNodeUID))
		Expect(after.Status.ConfigUID).To(Equal(claimConfigUID))
		Expect(after.ResourceVersion).To(Equal(stored.ResourceVersion))
	})

	It("reports a mismatch and keeps the saved configuration identity", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		remediation.Status.NodeUID = claimNodeUID
		remediation.Status.ConfigUID = claimConfigUID
		reconciler, fakeClient := newClaimReconciler(remediation)

		stored := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), stored)).To(Succeed())

		err := reconciler.bindRequest(context.Background(), stored, claimNodeUID, claimOtherCfgUID)

		Expect(err).To(MatchError(errBindingMismatch))

		after := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), after)).To(Succeed())
		Expect(after.Status.ConfigUID).To(Equal(claimConfigUID))
		Expect(after.ResourceVersion).To(Equal(stored.ResourceVersion))
	})
})

var _ = Describe("BlockPerNode claim: the configuration by identity", func() {
	It("finds the configuration that has the identity", func() {
		reconciler, _ := newClaimReconciler(claimConfig(claimConfigUID, false))

		config, err := reconciler.configByUID(context.Background(), claimConfigUID)

		Expect(err).NotTo(HaveOccurred())
		Expect(config.UID).To(Equal(claimConfigUID))
	})

	It("reports that the request cannot act when no configuration has the identity", func() {
		reconciler, _ := newClaimReconciler(claimConfig(claimConfigUID, false))

		config, err := reconciler.configByUID(context.Background(), claimOtherCfgUID)

		Expect(err).To(MatchError(errCannotAct))
		Expect(config).To(BeNil())
	})
})

var _ = Describe("BlockPerNode claim: the eligibility gate", func() {
	var emptyRecord noderestrictions.Record

	runGate := func(
		reconciler *SBRRemediationReconciler,
		remediation *medik8sv1alpha1.StorageBasedRemediation,
		node *corev1.Node,
	) error {
		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), remediation.UID, false)
		return gate(context.Background(), node, emptyRecord)
	}

	It("allows a bound, finalized, active request on its own Node", func() {
		remediation := claimBoundRequest("aaaa")
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, claimNode())).To(Succeed())
	})

	It("refuses when the request no longer exists", func() {
		remediation := claimBoundRequest("aaaa")
		reconciler, _ := newClaimReconciler(claimNode(), claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, claimNode())).To(MatchError(errCannotAct))
	})

	It("refuses when the live request is a different object", func() {
		remediation := claimBoundRequest("aaaa")
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), "a-different-uid", false)

		Expect(gate(context.Background(), claimNode(), emptyRecord)).To(MatchError(errCannotAct))
	})

	It("refuses when the request is being deleted", func() {
		remediation := claimBoundRequest("aaaa")
		deletionTime := metav1.Now()
		remediation.DeletionTimestamp = &deletionTime
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, claimNode())).To(MatchError(errCannotAct))
	})

	It("refuses when the request lost its finalizer", func() {
		remediation := claimBoundRequest("aaaa")
		remediation.Finalizers = nil
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, claimNode())).To(MatchError(errCannotAct))
	})

	It("refuses when the live Node has another identity", func() {
		remediation := claimBoundRequest("aaaa")
		remediation.Status.NodeUID = claimOtherNodeUID
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, claimNode())).To(MatchError(errCannotAct))
	})

	It("refuses when the Node has no active assignment", func() {
		remediation := claimBoundRequest("aaaa")
		node := claimNodeWithoutOwner()
		reconciler, _ := newClaimReconciler(remediation, node, claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, node)).NotTo(Succeed())
	})

	It("refuses when the assignment is retiring", func() {
		remediation := claimBoundRequest("aaaa")
		node := claimNodeWithOwner(blockpernode.ConfigurationOwner{
			Version:             1,
			NodeUID:             claimNodeUID,
			ConfigUID:           claimConfigUID,
			OwnershipGeneration: "1",
			Phase:               blockpernode.Retiring,
		})
		reconciler, _ := newClaimReconciler(remediation, node, claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, node)).NotTo(Succeed())
	})

	It("refuses when the Node is assigned to another configuration", func() {
		remediation := claimBoundRequest("aaaa")
		node := claimNodeWithOwner(blockpernode.ConfigurationOwner{
			Version:             1,
			NodeUID:             claimNodeUID,
			ConfigUID:           claimOtherCfgUID,
			OwnershipGeneration: "1",
			Phase:               blockpernode.Active,
		})
		otherConfig := claimConfig(claimOtherCfgUID, false)
		otherConfig.Name = claimConfigName + "-other"
		reconciler, _ := newClaimReconciler(remediation, node, claimConfig(claimConfigUID, false), otherConfig)

		Expect(runGate(reconciler, remediation, node)).To(MatchError(errCannotAct))
	})

	It("refuses when the bound configuration is in detect-only mode", func() {
		remediation := claimBoundRequest("aaaa")
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, true))

		Expect(runGate(reconciler, remediation, claimNode())).To(MatchError(errCannotAct))
	})

	It("refuses when an older request for the same Node exists", func() {
		remediation := claimBoundRequest("bbbb")
		older := claimRequest(claimNodeName, "openshift-workload-availability-eu", "aaaa", remediation.CreationTimestamp.Add(-time.Minute))
		reconciler, _ := newClaimReconciler(remediation, older, claimNode(), claimConfig(claimConfigUID, false))

		Expect(runGate(reconciler, remediation, claimNode())).To(MatchError(errCannotAct))
	})

	It("gives the same verdict twice and leaves its inputs unmodified", func() {
		remediation := claimBoundRequest("aaaa")
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		node := claimNode()
		before := node.DeepCopy()
		record := noderestrictions.Record{CordonOwnerUID: "someone-else"}
		recordBefore := record

		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), remediation.UID, false)

		first := gate(context.Background(), node, record)
		second := gate(context.Background(), node, record)

		Expect(errors.Is(first, errCannotAct)).To(Equal(errors.Is(second, errCannotAct)))
		Expect(first == nil).To(Equal(second == nil))
		Expect(node).To(Equal(before))
		Expect(record).To(Equal(recordBefore))
	})
})

var _ = Describe("BlockPerNode claim: the node identity before the assignment", func() {
	It("saves the live Node UID when the Node has no assignment yet", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		reconciler, fakeClient := newClaimReconciler(remediation, claimNodeWithoutOwner())

		Expect(reconciler.ensureNodeUIDBound(context.Background(), remediation, claimNodeUID)).To(Succeed())

		stored := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), stored)).To(Succeed())
		Expect(stored.Status.NodeUID).To(Equal(claimNodeUID))
	})

	It("writes nothing when the saved Node UID already matches", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		remediation.Status.NodeUID = claimNodeUID
		reconciler, fakeClient := newClaimReconciler(remediation)

		before := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), before)).To(Succeed())
		beforeVersion := before.ResourceVersion

		Expect(reconciler.ensureNodeUIDBound(context.Background(), before, claimNodeUID)).To(Succeed())

		after := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClient.Get(context.Background(), client.ObjectKeyFromObject(remediation), after)).To(Succeed())
		Expect(after.ResourceVersion).To(Equal(beforeVersion))
	})

	It("reports a permanent mismatch when the saved Node UID names another Node", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		remediation.Status.NodeUID = claimNodeUID
		reconciler, _ := newClaimReconciler(remediation)

		stored := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClientGet(reconciler, stored, remediation)).To(Succeed())

		err := reconciler.ensureNodeUIDBound(context.Background(), stored, claimOtherNodeUID)
		Expect(err).To(MatchError(errBindingMismatch))
	})
})

var _ = Describe("BlockPerNode claim: holds and requeues", func() {
	It("requeues a request whose Node has no assignment yet", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		reconciler, _ := newClaimReconciler(remediation, claimNodeWithoutOwner(), claimConfig(claimConfigUID, false))

		result, err := reconciler.reconcileBlockPerNode(context.Background(), remediation)

		Expect(err).NotTo(HaveOccurred())
		Expect(result.RequeueAfter).To(Equal(pendingRequestRecheck))
		// The Node UID is bound even while the request is held.
		Expect(remediation.Status.NodeUID).To(Equal(claimNodeUID))
	})

	It("holds a request quietly that is bound to another Node", func() {
		remediation := claimRequest(claimNodeName, claimConfigNS, "aaaa", time.Now())
		remediation.Status.NodeUID = claimOtherNodeUID
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		result, err := reconciler.reconcileBlockPerNode(context.Background(), remediation)

		Expect(err).NotTo(HaveOccurred())
		Expect(result).To(Equal(ctrl.Result{}))
	})
})

var _ = Describe("BlockPerNode claim: the gate under a live configuration", func() {
	It("refuses a peer whose cordon delay has not passed under the live configuration", func() {
		remediation := claimBoundRequest("aaaa")
		config := claimConfig(claimConfigUID, false)
		delay := metav1.Duration{Duration: time.Hour}
		config.Spec.PeerCordonDelay = &delay
		reconciler, _ := newClaimReconciler(remediation, claimNode(), config)

		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), remediation.UID, true)

		Expect(gate(context.Background(), claimNode(), noderestrictions.Record{})).To(MatchError(errPeerNotYetDue))
	})

	It("lets a peer through a pending delay when the request is already accepted", func() {
		remediation := claimBoundRequest("aaaa")
		remediation.Status.Conditions = append(remediation.Status.Conditions, metav1.Condition{
			Type:               string(medik8sv1alpha1.SBRRemediationConditionAccepted),
			Status:             metav1.ConditionTrue,
			Reason:             reasonTargetConfirmedCordon,
			LastTransitionTime: metav1.Now(),
		})
		config := claimConfig(claimConfigUID, false)
		delay := metav1.Duration{Duration: time.Hour}
		config.Spec.PeerCordonDelay = &delay
		reconciler, _ := newClaimReconciler(remediation, claimNode(), config)

		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), remediation.UID, true)

		Expect(gate(context.Background(), claimNode(), noderestrictions.Record{})).To(Succeed())
	})

	It("lets the target act without a peer cordon delay", func() {
		remediation := claimBoundRequest("aaaa")
		config := claimConfig(claimConfigUID, false)
		delay := metav1.Duration{Duration: time.Hour}
		config.Spec.PeerCordonDelay = &delay
		reconciler, _ := newClaimReconciler(remediation, claimNode(), config)

		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), remediation.UID, false)

		Expect(gate(context.Background(), claimNode(), noderestrictions.Record{})).To(Succeed())
	})

	It("refuses when the live configuration is being deleted", func() {
		remediation := claimBoundRequest("aaaa")
		config := claimConfig(claimConfigUID, false)
		deletionTime := metav1.Now()
		config.DeletionTimestamp = &deletionTime
		config.Finalizers = []string{"test.medik8s.io/hold"}
		reconciler, _ := newClaimReconciler(remediation, claimNode(), config)

		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), remediation.UID, false)

		Expect(gate(context.Background(), claimNode(), noderestrictions.Record{})).To(MatchError(errCannotAct))
	})

	It("refuses when the live request now targets another Node", func() {
		remediation := claimBoundRequest("aaaa")
		reconciler, _ := newClaimReconciler(remediation, claimNode(), claimConfig(claimConfigUID, false))

		// The gate reads the request live; change its target annotation
		// behind the reconciler's back.
		stored := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(fakeClientGet(reconciler, stored, remediation)).To(Succeed())
		stored.Annotations = map[string]string{commonannotations.NodeNameAnnotation: claimOtherNodeName}
		Expect(reconciler.Client.Update(context.Background(), stored)).To(Succeed())

		gate := reconciler.canAct(client.ObjectKeyFromObject(remediation), remediation.UID, false)

		Expect(gate(context.Background(), claimNode(), noderestrictions.Record{})).To(MatchError(errCannotAct))
	})
})

// fakeClientGet reads an object through the reconciler's client.
func fakeClientGet(
	reconciler *SBRRemediationReconciler, into client.Object, of client.Object,
) error {
	return reconciler.Get(context.Background(), client.ObjectKeyFromObject(of), into)
}
