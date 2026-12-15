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
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// The requested-reboot specs compose request reconciliation's target phase
// with the actual host-owned requested executor: live readers come from a
// populated API fixture, the executor is the production one, and the host
// callbacks record what the cluster could observe.

const (
	requestedSpecCRUID      = "cr-uid-0001"
	requestedSpecNodeUID    = types.UID("55555555-5555-4555-8555-555555555555")
	requestedSpecConfigUID  = types.UID("66666666-6666-4666-8666-666666666666")
	requestedSpecBootID     = "77777777-7777-4777-8777-777777777777"
	requestedSpecEarlierID  = "88888888-8888-4888-8888-888888888888"
	requestedSpecOtherID    = "99999999-9999-4999-8999-999999999999"
	requestedPeerReasonText = "PeerConfirmedCordon"
)

// requestedSpecHistory fakes the retained requested record storage.
type requestedSpecHistory struct {
	mu      sync.Mutex
	records map[string]bootunit.ArmingState
	readErr error
	saveErr error
	saves   int
}

func newRequestedSpecHistory() *requestedSpecHistory {
	return &requestedSpecHistory{records: make(map[string]bootunit.ArmingState)}
}

func (h *requestedSpecHistory) ReadRequestedHistory(
	_ context.Context, crUID, nodeUID, configUID string,
) (*bootunit.ArmingState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.readErr != nil {
		return nil, h.readErr
	}
	chosen, ok := h.records[crUID]
	if !ok {
		return nil, nil
	}
	if chosen.NodeUID != nodeUID || chosen.ConfigUID != configUID {
		return nil, errors.New("foreign identities")
	}
	arming := chosen
	return &arming, nil
}

func (h *requestedSpecHistory) SaveRequestedDecision(_ context.Context, chosen bootunit.ArmingState) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.saves++
	if h.saveErr != nil {
		return h.saveErr
	}
	h.records[chosen.IncidentID] = chosen
	return nil
}

// requestedSpecHost records what the host owner did.
type requestedSpecHost struct {
	mu       sync.Mutex
	stopFeed int
	reboots  []string
	resumed  []*bootunit.ArmingState
}

func (h *requestedSpecHost) rebootCalls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.reboots...)
}

// requestedSpecEnv is one composed test environment: the cluster fixture,
// the reconciler, the executor, and the recorded host behavior.
type requestedSpecEnv struct {
	reconciler  *SBRRemediationReconciler
	executor    *blockpernode.RequestedExecutor
	history     *requestedSpecHistory
	host        *requestedSpecHost
	client      client.Client
	remediation *medik8sv1alpha1.StorageBasedRemediation
}

// requestedSpecState builds one accepted, bound, cordoned request for the
// target Node with an active BlockPerNode configuration.
func requestedSpecState(mutate ...func(*medik8sv1alpha1.StorageBasedRemediation, *corev1.Node,
	*medik8sv1alpha1.StorageBasedRemediationConfig)) *requestedSpecEnv {
	scheme := newClaimScheme()
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        claimNodeName,
			UID:         requestedSpecNodeUID,
			Annotations: map[string]string{blockpernode.OwnerAnnotation: claimOwnerValue(blockpernode.ConfigurationOwner{Version: 1, NodeUID: requestedSpecNodeUID, ConfigUID: requestedSpecConfigUID, OwnershipGeneration: "1", Phase: blockpernode.Active})},
		},
		Spec: corev1.NodeSpec{Unschedulable: true},
	}
	blockPerNodeMode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: claimConfigName, Namespace: claimConfigNS, UID: requestedSpecConfigUID},
		Spec:       medik8sv1alpha1.StorageBasedRemediationConfigSpec{SharedStorageVolumeMode: &blockPerNodeMode},
	}
	remediation := &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:              claimNodeName,
			Namespace:         claimConfigNS,
			UID:               requestedSpecCRUID,
			Finalizers:        []string{SBRRemediationFinalizer},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Minute)),
		},
		Status: medik8sv1alpha1.StorageBasedRemediationStatus{
			NodeUID:   requestedSpecNodeUID,
			ConfigUID: requestedSpecConfigUID,
		},
	}
	meta := metav1.Condition{
		Type: string(medik8sv1alpha1.SBRRemediationConditionAccepted), Status: metav1.ConditionTrue,
		Reason: reasonTargetConfirmedCordon, Message: "The target confirmed the cordon of its own Node",
		LastTransitionTime: metav1.NewTime(time.Now().Add(-30 * time.Second)),
	}
	remediation.Status.Conditions = []metav1.Condition{meta}
	for _, m := range mutate {
		m(remediation, node, config)
	}
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(node, config, remediation).
		WithStatusSubresource(&medik8sv1alpha1.StorageBasedRemediation{}).
		Build()
	reconciler := &SBRRemediationReconciler{
		Gate:     testBoundaryGate(GinkgoT(), claimConfigNS, fakeClient, SBRRemediationFinalizer),
		Client:   fakeClient,
		Scheme:   scheme,
		Recorder: record.NewFakeRecorder(64),
	}
	reconciler.SetOwnNodeInfo(1, claimNodeName)
	reconciler.SetSBRConfigRef(claimConfigName, claimConfigNS)
	reconciler.SetSBRDevices(nil, nil)
	// A minimal typed Node client backs the restriction writer for the
	// specs that drive the FULL reconcile route: the writer reads the
	// Node before its eligibility gate, so a zero-value writer cannot
	// serve routing-level tests (the eligibility gate fires inside the
	// write; the read must succeed first).
	reconciler.SetBlockPerNode(fakeClient, noderestrictions.Writer{
		Nodes: &requestedSpecNodeClient{nodes: fakeClient},
		Retry: noderestrictions.Retry{
			Attempts:    3,
			Delay:       time.Millisecond,
			CallTimeout: time.Second,
		},
	})

	history := newRequestedSpecHistory()
	host := &requestedSpecHost{}
	executor := &blockpernode.RequestedExecutor{
		History:     history,
		BootID:      func() string { return requestedSpecBootID },
		NewEpoch:    func() (string, error) { return "local-epoch", nil },
		StopFeeding: func() { host.mu.Lock(); host.stopFeed++; host.mu.Unlock() },
		Reboot:      func(reason string) { host.mu.Lock(); host.reboots = append(host.reboots, reason); host.mu.Unlock() },
		OnCommitted: nil,
		OnResumed: func(arming *bootunit.ArmingState) {
			host.mu.Lock()
			host.resumed = append(host.resumed, arming)
			host.mu.Unlock()
		},
	}
	reconciler.SetRequestedExecutor(executor)
	return &requestedSpecEnv{
		reconciler: reconciler, executor: executor, history: history, host: host,
		client: fakeClient, remediation: remediation,
	}
}

// drive runs the target phase of reconciliation for the request, exactly as
// reconcileBlockPerNode dispatches it after cordon and acceptance.
func (e *requestedSpecEnv) drive() error {
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := e.client.Get(context.Background(), client.ObjectKeyFromObject(e.remediation), live); err != nil {
		return err
	}
	_, err := e.reconciler.runRequestedExecution(context.Background(), live)
	return err
}

// requestedSpecRetained plants a retained chosen record in journal history.
func requestedSpecRetained(env *requestedSpecEnv, beforeBootID string) {
	env.history.mu.Lock()
	defer env.history.mu.Unlock()
	env.history.records[requestedSpecCRUID] = bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
		IncidentID: requestedSpecCRUID, NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
		BeforeBootID: beforeBootID,
	}
}

var _ = Describe("BlockPerNode requested reboot: live permission", func() {
	It("executes a manually created request with no NHC owner or template evidence", func() {
		// The fixture carries no owner references, no NHC annotations,
		// and no template identity: only the live gates decide.
		env := requestedSpecState()
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(HaveLen(1))
	})

	It("holds execution while the connection is inactive, leaving the host untouched", func() {
		env := requestedSpecState()
		env.reconciler.SetRequestedExecutor(nil)
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
	})

	DescribeTable("a failed identity gate suppresses the new choice",
		func(name string, mutate func(*medik8sv1alpha1.StorageBasedRemediation, *corev1.Node,
			*medik8sv1alpha1.StorageBasedRemediationConfig)) {
			env := requestedSpecState(mutate)
			err := env.drive()
			Expect(err).NotTo(HaveOccurred())
			Expect(env.host.rebootCalls()).To(BeEmpty())
			// No original boot ID was recorded either.
			live := &medik8sv1alpha1.StorageBasedRemediation{}
			Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
			Expect(live.Status.BeforeBootID).To(BeEmpty())
		},
		Entry("the request is being deleted", "deleting request", func(
			r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			now := metav1.Now()
			r.DeletionTimestamp = &now
		}),
	)

	It("holds the choice when the live request is missing", func() {
		env := requestedSpecState()
		Expect(env.client.Delete(context.Background(), env.remediation)).To(Succeed())
		_ = env.drive()
		Expect(env.host.rebootCalls()).To(BeEmpty())
	})

	It("holds the choice when the request was replaced under its name", func() {
		env := requestedSpecState()
		// The reconcile arrives with the old request's identity; the
		// live object carries a different UID.
		replaced := env.remediation.DeepCopy()
		replaced.UID = "replacement-cr-uid"
		_, err := env.reconciler.runRequestedExecution(context.Background(), replaced)
		Expect(err).To(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
	})

	It("holds the choice when the live Node is missing or replaced", func() {
		env := requestedSpecState()
		Expect(env.client.Delete(context.Background(), &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: claimNodeName},
		})).To(Succeed())
		err := env.drive()
		Expect(err).To(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())

		env = requestedSpecState(func(_ *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			node.UID = "replacement-node-uid"
		})
		err = env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
	})

	DescribeTable("a missing, conflicting, or retiring assignment suppresses execution despite the peer-only exception",
		func(name string, mutate func(*medik8sv1alpha1.StorageBasedRemediation, *corev1.Node,
			*medik8sv1alpha1.StorageBasedRemediationConfig)) {
			env := requestedSpecState(mutate)
			err := env.drive()
			Expect(err).NotTo(HaveOccurred())
			Expect(env.host.rebootCalls()).To(BeEmpty())
		},
		Entry("no assignment annotation", "absent assignment", func(
			_ *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			delete(node.Annotations, blockpernode.OwnerAnnotation)
		}),
		Entry("malformed assignment annotation", "malformed assignment", func(
			_ *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			node.Annotations[blockpernode.OwnerAnnotation] = "{not json"
		}),
		Entry("retiring assignment", "retiring assignment", func(
			_ *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			node.Annotations[blockpernode.OwnerAnnotation] = claimOwnerValue(blockpernode.ConfigurationOwner{
				NodeUID: requestedSpecNodeUID, ConfigUID: requestedSpecConfigUID, Phase: blockpernode.Retiring,
			})
		}),
		Entry("assignment names another configuration", "conflicting assignment", func(
			_ *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			node.Annotations[blockpernode.OwnerAnnotation] = claimOwnerValue(blockpernode.ConfigurationOwner{
				NodeUID: requestedSpecNodeUID, ConfigUID: "other-config-uid", Phase: blockpernode.Active,
			})
		}),
		Entry("the configuration is being deleted", "deleting configuration", func(
			r *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			config *medik8sv1alpha1.StorageBasedRemediationConfig) {
			now := metav1.Now()
			config.DeletionTimestamp = &now
			config.Finalizers = []string{"keep"}
		}),
		Entry("the configuration left BlockPerNode mode", "non-block-per-node configuration", func(
			r *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			config *medik8sv1alpha1.StorageBasedRemediationConfig) {
			mode := medik8sv1alpha1.SharedStorageVolumeModeFilesystem
			config.Spec.SharedStorageVolumeMode = &mode
		}),
	)

	DescribeTable("an unconfirmed prerequisite suppresses the new choice",
		func(name string, mutate func(*medik8sv1alpha1.StorageBasedRemediation, *corev1.Node,
			*medik8sv1alpha1.StorageBasedRemediationConfig)) {
			env := requestedSpecState(mutate)
			err := env.drive()
			Expect(err).NotTo(HaveOccurred())
			Expect(env.host.rebootCalls()).To(BeEmpty())
		},
		Entry("no SBR finalizer", "missing finalizer", func(
			r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Finalizers = nil
		}),
		Entry("the cordon was removed", "uncordoned node", func(
			_ *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			node.Spec.Unschedulable = false
		}),
		Entry("the acceptance is withheld", "withheld acceptance", func(
			r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.Conditions = nil
		}),
	)

	It("detect-only mode observed before the choice defers it; disabling re-enables execution", func() {
		detect := medik8sv1alpha1.DetectOnlyModeEnabled
		env := requestedSpecState(func(_ *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			config *medik8sv1alpha1.StorageBasedRemediationConfig) {
			config.Spec.DetectOnlyMode = &detect
		})
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())

		// Disabling the mode requires renewed live checks - which the
		// next drive re-runs entirely.
		live := &medik8sv1alpha1.StorageBasedRemediationConfig{}
		Expect(env.client.Get(context.Background(), types.NamespacedName{
			Name: claimConfigName, Namespace: claimConfigNS}, live)).To(Succeed())
		disabled := medik8sv1alpha1.DetectOnlyModeDisabled
		live.Spec.DetectOnlyMode = &disabled
		Expect(env.client.Update(context.Background(), live)).To(Succeed())
		err = env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(HaveLen(1))
	})

	It("a proven same-boot choice recovers through actual reconciliation before the hold gates", func() {
		// F23, review round 2: normal target reconciliation holds a
		// detect-only request at the cordon action gate. The strict
		// same-boot choice must still surface and stop feeds - through
		// reconcileBlockPerNode itself, not a direct Execute call.
		detect := medik8sv1alpha1.DetectOnlyModeEnabled
		env := requestedSpecState(func(_ *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			config *medik8sv1alpha1.StorageBasedRemediationConfig) {
			config.Spec.DetectOnlyMode = &detect
		})
		requestedSpecRetained(env, requestedSpecBootID)

		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		_, err := env.reconciler.reconcileBlockPerNode(context.Background(), live)
		Expect(err).NotTo(HaveOccurred())

		Expect(env.host.stopFeed).To(Equal(1), "the proven same-boot choice must stop feeds before the detect-only hold")
		Expect(env.host.rebootCalls()).To(BeEmpty(), "the recovery must invoke zero software callbacks")
		// The recording writer obeys its own gates: detect-only is a
		// known failed gate for the CR write, so the field stays empty -
		// but a failed recording never reverses the proven continuation.
		after := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), after)).To(Succeed())
		Expect(after.Status.BeforeBootID).To(BeEmpty(), "a detect-only gate stops the CR recording; the resume survives it")

		// Without a retained record, the held request recovers nothing:
		// the gates stay intact for new choices.
		env2 := requestedSpecState(func(_ *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			config *medik8sv1alpha1.StorageBasedRemediationConfig) {
			config.Spec.DetectOnlyMode = &detect
		})
		live2 := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env2.client.Get(context.Background(), client.ObjectKeyFromObject(env2.remediation), live2)).To(Succeed())
		_, err = env2.reconciler.reconcileBlockPerNode(context.Background(), live2)
		Expect(err).NotTo(HaveOccurred())
		Expect(env2.host.stopFeed).To(Equal(0), "no record means no recovery")
		Expect(env2.host.rebootCalls()).To(BeEmpty())
	})

	It("a proven same-boot choice recovers through the deletion branch before the release", func() {
		// F23 remainder, review round 3: a DELETING target request must
		// still establish its saved same-boot continuation BEFORE the
		// deletion dispatch releases it (RR-10: an established choice
		// survives a deletion observed after the saved choice). The
		// recovery invokes zero software callbacks; the release then
		// proceeds and the deletion finishes.
		deleting := metav1.Now()
		env := requestedSpecState(func(remediation *medik8sv1alpha1.StorageBasedRemediation,
			_ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			remediation.DeletionTimestamp = &deleting
			controllerutil.AddFinalizer(remediation, SBRRemediationFinalizer)
		})
		requestedSpecRetained(env, requestedSpecBootID)

		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		_, err := env.reconciler.reconcileBlockPerNode(context.Background(), live)
		Expect(err).NotTo(HaveOccurred())

		Expect(env.host.stopFeed).To(Equal(1), "the deleting request's proven same-boot choice must stop feeds before the release")
		Expect(env.host.rebootCalls()).To(BeEmpty(), "the deletion-branch recovery must invoke zero software callbacks")

		// The release itself stays intact: the finalizer is gone and the
		// deleting request finished.
		after := &medik8sv1alpha1.StorageBasedRemediation{}
		err = env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), after)
		if err == nil {
			Expect(controllerutil.ContainsFinalizer(after, SBRRemediationFinalizer)).To(BeFalse(),
				"the finalizer survived the deletion dispatch")
		} else {
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the deletion must finish for the released request")
		}

		// A deleting request WITHOUT a proven record releases without any
		// recovery side effect: the gates below stay intact.
		env2 := requestedSpecState(func(remediation *medik8sv1alpha1.StorageBasedRemediation,
			_ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			remediation.DeletionTimestamp = &deleting
			controllerutil.AddFinalizer(remediation, SBRRemediationFinalizer)
		})
		live2 := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env2.client.Get(context.Background(), client.ObjectKeyFromObject(env2.remediation), live2)).To(Succeed())
		_, err = env2.reconciler.reconcileBlockPerNode(context.Background(), live2)
		Expect(err).NotTo(HaveOccurred())
		Expect(env2.host.stopFeed).To(Equal(0), "no record means no recovery in the deletion branch")
		Expect(env2.host.rebootCalls()).To(BeEmpty())
	})

	It("selects the oldest request across namespaces; equal timestamps select the smallest UID", func() {
		older := requestedSpecState()
		olderNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "openshift-workload-availability-older"}}
		Expect(older.client.Create(context.Background(), olderNS)).To(Succeed())
		olderCR := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{
				Name: claimNodeName, Namespace: "openshift-workload-availability-older", UID: "older-cr-uid",
				Finalizers:        []string{SBRRemediationFinalizer},
				CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Hour)),
			},
			Status: medik8sv1alpha1.StorageBasedRemediationStatus{
				NodeUID: requestedSpecNodeUID, ConfigUID: requestedSpecConfigUID,
			},
		}
		Expect(older.client.Create(context.Background(), olderCR)).To(Succeed())
		err := older.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(older.host.rebootCalls()).To(BeEmpty(), "a queued request must not reach execution")

		// The queued request recorded no original boot ID while the older
		// request existed.
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(older.client.Get(context.Background(), client.ObjectKeyFromObject(older.remediation), live)).To(Succeed())
		Expect(live.Status.BeforeBootID).To(BeEmpty())
	})

	It("a queued request records no original while the older deleting request exists", func() {
		env := requestedSpecState()
		olderNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "openshift-workload-availability-releasing"}}
		Expect(env.client.Create(context.Background(), olderNS)).To(Succeed())
		now := metav1.Now()
		deleting := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{
				Name: claimNodeName, Namespace: "openshift-workload-availability-releasing", UID: "deleting-older-uid",
				Finalizers:        []string{SBRRemediationFinalizer},
				CreationTimestamp: metav1.NewTime(time.Now().Add(-2 * time.Hour)),
				DeletionTimestamp: &now,
			},
			Status: medik8sv1alpha1.StorageBasedRemediationStatus{
				NodeUID: requestedSpecNodeUID, ConfigUID: requestedSpecConfigUID,
			},
		}
		Expect(env.client.Create(context.Background(), deleting)).To(Succeed())
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		Expect(live.Status.BeforeBootID).To(BeEmpty())
	})

	It("an invalid or missing current boot ID causes no new choice", func() {
		env := requestedSpecState()
		env.executor.BootID = func() string { return "garbage" }
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
	})

	It("a journal record without live permission causes no new choice", func() {
		// The retained record exists, but the live request is deleting:
		// no origin of permission comes from history.
		now := metav1.Now()
		env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.DeletionTimestamp = &now
		})
		requestedSpecRetained(env, requestedSpecBootID)
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
	})
})

var _ = Describe("BlockPerNode requested reboot: originals", func() {
	It("records the current target ID for a peer-accepted request with an empty original", func() {
		env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.Conditions[0].Reason = requestedPeerReasonText
		})
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(HaveLen(1))
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		Expect(live.Status.BeforeBootID).To(Equal(requestedSpecBootID))
	})

	It("continues the same attempt when the CR already holds the current boot", func() {
		env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.BeforeBootID = requestedSpecBootID
		})
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(HaveLen(1))
	})

	DescribeTable("either surviving earlier-boot original suppresses execution",
		func(name string, crValue string, journal string) {
			env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
				_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
				r.Status.BeforeBootID = crValue
			})
			requestedSpecRetained(env, journal)
			err := env.drive()
			Expect(err).NotTo(HaveOccurred())
			Expect(env.host.rebootCalls()).To(BeEmpty())
		},
		Entry("CR-only earlier original", "CR-only", requestedSpecEarlierID, ""),
		Entry("journal-only earlier original", "journal-only", "", requestedSpecEarlierID),
		Entry("both originals agree on the earlier boot", "both-survive", requestedSpecEarlierID, requestedSpecEarlierID),
	)

	It("restores the journal's earlier original to the empty CR field, never the current boot", func() {
		env := requestedSpecState()
		requestedSpecRetained(env, requestedSpecEarlierID)
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		Expect(live.Status.BeforeBootID).To(Equal(requestedSpecEarlierID))
	})

	It("failed restoration still suppresses the reboot while the earlier record remains", func() {
		env := requestedSpecState()
		requestedSpecRetained(env, requestedSpecEarlierID)
		// The status write fails: the writer reports failure, and the
		// journal's earlier original still suppresses execution.
		newWriter := &beforeBootIDWriter{
			apiReader: env.client,
			status:    failingStatusWriter{},
			wait:      func(time.Duration) {},
		}
		env.reconciler.requestedWriter = newWriter
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		Expect(live.Status.BeforeBootID).To(BeEmpty())
	})

	It("conflicting originals are preserved and reported without a reboot", func() {
		env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.BeforeBootID = requestedSpecEarlierID
		})
		requestedSpecRetained(env, requestedSpecOtherID)
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		Expect(live.Status.BeforeBootID).To(Equal(requestedSpecEarlierID), "the CR value stays preserved")
		// The conflict report names the request and both originals.
		var conflictSeen bool
		deadline := time.Now().Add(5 * time.Second)
		recorder := env.reconciler.Recorder.(*record.FakeRecorder)
		for time.Now().Before(deadline) && !conflictSeen {
			select {
			case event := <-recorder.Events:
				if containsReason(event, "RequestedBootRecordsConflict") &&
					containsReason(event, requestedSpecEarlierID) &&
					containsReason(event, requestedSpecOtherID) &&
					containsReason(event, requestedSpecCRUID) {
					conflictSeen = true
				}
			default:
				time.Sleep(10 * time.Millisecond)
			}
		}
		Expect(conflictSeen).To(BeTrue(), "the conflict report must carry the request and both original IDs")
	})

	It("a failed live CR read retries reconciliation without a write attempt", func() {
		env := requestedSpecState()
		// The live reader fails: the fresh gates cannot establish the
		// request, no write runs, and no empty original is inferred.
		env.reconciler.apiReader = failingReader{}
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		_, err := env.reconciler.runRequestedExecution(context.Background(), live)
		Expect(err).To(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
		fresh := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), fresh)).To(Succeed())
		Expect(fresh.Status.BeforeBootID).To(BeEmpty(), "a failed read must not infer an empty field")
	})

	It("a malformed nonempty CR value is preserved, reported, and deferred without repair", func() {
		env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.BeforeBootID = "nonsense-but-nonempty"
		})
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(BeEmpty())
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live)).To(Succeed())
		Expect(live.Status.BeforeBootID).To(Equal("nonsense-but-nonempty"))

		// With earlier-boot journal evidence the repetition is still
		// prevented.
		env2 := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node,
			_ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.BeforeBootID = "nonsense-but-nonempty"
		})
		requestedSpecRetained(env2, requestedSpecEarlierID)
		err = env2.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env2.host.rebootCalls()).To(BeEmpty())
	})

	It("an earlier-boot journal record with a different CR identity never participates", func() {
		env := requestedSpecState()
		env.history.mu.Lock()
		env.history.records["foreign-cr-uid"] = bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
			IncidentID: "foreign-cr-uid", NodeUID: string(requestedSpecNodeUID),
			ConfigUID: string(requestedSpecConfigUID), BeforeBootID: requestedSpecEarlierID,
		}
		env.history.mu.Unlock()
		err := env.drive()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.host.rebootCalls()).To(HaveLen(1))
	})
})

// failingReader fails every read, simulating an unreachable API server.
type failingReader struct{}

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("the live read failed")
}

func (failingReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("the live list failed")
}

// deadlineRecorderReader records the remaining context deadline of every
// Get and List it forwards, so a controlled adapter can prove each read
// respected its bound (round 2: List calls record too).
type deadlineRecorderReader struct {
	inner     client.Reader
	mu        sync.Mutex
	remaining []time.Duration
}

func (d *deadlineRecorderReader) Get(
	ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
) error {
	if deadline, ok := ctx.Deadline(); ok {
		d.mu.Lock()
		d.remaining = append(d.remaining, time.Until(deadline))
		d.mu.Unlock()
	}
	return d.inner.Get(ctx, key, obj, opts...)
}

func (d *deadlineRecorderReader) List(
	ctx context.Context, list client.ObjectList, opts ...client.ListOption,
) error {
	if deadline, ok := ctx.Deadline(); ok {
		d.mu.Lock()
		d.remaining = append(d.remaining, time.Until(deadline))
		d.mu.Unlock()
	}
	return d.inner.List(ctx, list, opts...)
}

func (d *deadlineRecorderReader) recorded() []time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]time.Duration(nil), d.remaining...)
}

var _ = Describe("BlockPerNode requested reboot: recording deadlines", func() {
	It("bounds every update, follow-up read, revalidation call, and status patch at two seconds and delays retries by one second", func() {
		env := requestedSpecState()
		reader := &deadlineRecorderReader{inner: env.client}
		// The revalidation closure reads through the reconciler's live
		// reader: routing it through the recorder observes those calls'
		// deadlines too (F11, review round 1). Recorder coverage after
		// the round-2 correction: every Get AND every List through the
		// apiReader records its remaining deadline, and the status
		// writer's Patch calls record theirs below - the three call
		// shapes the requested path can issue.
		env.reconciler.apiReader = reader
		var waits []time.Duration
		status := &deadlineRecorderStatus{inner: failingStatusWriter{}}
		env.reconciler.requestedWriter = &beforeBootIDWriter{
			apiReader: reader,
			status:    status,
			wait: func(d time.Duration) {
				waits = append(waits, d)
			},
		}
		Expect(env.drive()).To(Succeed())

		// Each recorded read - the writer's own preparation and
		// confirmation reads and the revalidation callback's reads -
		// carried its own two-second deadline. An unbounded
		// revalidation would not appear here at all: the recorder only
		// records calls with a deadline, so more records than the
		// writer's own reads prove the revalidation is bounded.
		recorded := reader.recorded()
		Expect(recorded).NotTo(BeEmpty())
		writerOwnReadsPerRound := 2 // preparation read + confirm read
		Expect(len(recorded) > beforeBootIDWriteAttempts*writerOwnReadsPerRound).To(BeTrue(),
			"the revalidation reads must be bounded and observable through the recorder")
		for _, remaining := range recorded {
			if remaining > beforeBootIDCallTimeout+50*time.Millisecond {
				Fail(fmt.Sprintf("a read exceeded its two-second limit: %s", remaining))
			}
		}
		// The actual conditional status patches carried their own
		// two-second write budget (F11, round 2): one bounded patch
		// context per consumed attempt, never an inherited context.
		patchDeadlines := status.recorded()
		Expect(patchDeadlines).To(HaveLen(beforeBootIDWriteAttempts),
			"exactly one bounded patch context per consumed attempt")
		for _, remaining := range patchDeadlines {
			if remaining > beforeBootIDCallTimeout+50*time.Millisecond {
				Fail(fmt.Sprintf("a status patch exceeded its two-second limit: %s", remaining))
			}
		}
		// The only permitted pause between unsuccessful attempts is one
		// second per attempt: exactly two pauses precede the third
		// attempt of the bounded budget.
		Expect(waits).To(Equal([]time.Duration{beforeBootIDRetryDelay, beforeBootIDRetryDelay}))
	})
})

// deadlineRecorderStatus records the remaining context deadline of every
// status subresource call it forwards, so the recording-deadlines spec can
// prove the conditional status patches carry their own two-second budget.
type deadlineRecorderStatus struct {
	inner     client.StatusWriter
	mu        sync.Mutex
	remaining []time.Duration
}

func (d *deadlineRecorderStatus) Create(
	ctx context.Context, obj client.Object, sub client.Object, opts ...client.SubResourceCreateOption,
) error {
	d.record(ctx)
	return d.inner.Create(ctx, obj, sub, opts...)
}

func (d *deadlineRecorderStatus) Update(
	ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption,
) error {
	d.record(ctx)
	return d.inner.Update(ctx, obj, opts...)
}

func (d *deadlineRecorderStatus) Patch(
	ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption,
) error {
	d.record(ctx)
	return d.inner.Patch(ctx, obj, patch, opts...)
}

func (d *deadlineRecorderStatus) Apply(
	ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption,
) error {
	d.record(ctx)
	return d.inner.Apply(ctx, obj, opts...)
}

func (d *deadlineRecorderStatus) record(ctx context.Context) {
	if deadline, ok := ctx.Deadline(); ok {
		d.mu.Lock()
		d.remaining = append(d.remaining, time.Until(deadline))
		d.mu.Unlock()
	}
}

func (d *deadlineRecorderStatus) recorded() []time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]time.Duration(nil), d.remaining...)
}

// failingStatusWriter fails every patch, simulating a broken status write.
type failingStatusWriter struct{}

func (failingStatusWriter) Create(_ context.Context, _ client.Object, _ client.Object, _ ...client.SubResourceCreateOption) error {
	return errors.New("status write failed")
}

func (failingStatusWriter) Update(_ context.Context, _ client.Object, _ ...client.SubResourceUpdateOption) error {
	return errors.New("status write failed")
}

func (failingStatusWriter) Patch(context.Context, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
	return errors.New("status write failed")
}

func (failingStatusWriter) Apply(_ context.Context, _ runtime.ApplyConfiguration, _ ...client.SubResourceApplyOption) error {
	return errors.New("status apply failed")
}

// patchStatusWriter adapts a SubResourceWriter-shaped patcher; the writer
// above is used through Patch only.
var _ client.StatusWriter = failingStatusWriter{}

func containsReason(event, needle string) bool {
	return strings.Contains(event, needle)
}

// requestedSpecNodeClient adapts the controller-runtime fake client to the
// typed NodeClient the restriction writer needs: Get through the live
// reader, Patch through a merge-style update on the same client. It serves
// the routing-level specs whose writer path reads and patches the Node.
type requestedSpecNodeClient struct {
	nodes client.Client
}

func (c *requestedSpecNodeClient) Get(
	ctx context.Context, name string, opts metav1.GetOptions,
) (*corev1.Node, error) {
	node := &corev1.Node{}
	if err := c.nodes.Get(ctx, client.ObjectKey{Name: name}, node); err != nil {
		return nil, err
	}
	return node, nil
}

func (c *requestedSpecNodeClient) Patch(
	ctx context.Context, name string, pt types.PatchType, data []byte, opts metav1.PatchOptions,
	subresources ...string,
) (*corev1.Node, error) {
	current := &corev1.Node{}
	if err := c.nodes.Get(ctx, client.ObjectKey{Name: name}, current); err != nil {
		return nil, err
	}
	if err := c.nodes.Patch(ctx, current, client.RawPatch(pt, data)); err != nil {
		return nil, err
	}
	return current, nil
}

// recordedRequestEvent captures one Event's object identity next to its
// message, so a cross-request report cannot hide: an exhaustion delivered
// through another request's reporter names a different object than the
// remediation inside the message.
type recordedRequestEvent struct {
	objectUID types.UID
	reason    string
	message   string
}

// requestEventRecorder is a request-aware record.EventRecorder for the
// retained-writer specs.
type requestEventRecorder struct {
	mu     sync.Mutex
	events []recordedRequestEvent
}

func (r *requestEventRecorder) Event(object runtime.Object, _, reason, message string) {
	if remediation, ok := object.(*medik8sv1alpha1.StorageBasedRemediation); ok {
		r.mu.Lock()
		r.events = append(r.events, recordedRequestEvent{
			objectUID: remediation.UID, reason: reason, message: message,
		})
		r.mu.Unlock()
	}
}

func (r *requestEventRecorder) Eventf(
	object runtime.Object, eventtype, reason, messageFmt string, args ...interface{},
) {
	r.Event(object, eventtype, reason, fmt.Sprintf(messageFmt, args...))
}

func (r *requestEventRecorder) AnnotatedEventf(
	object runtime.Object, _ map[string]string, eventtype, reason, messageFmt string, args ...interface{},
) {
	r.Event(object, eventtype, reason, fmt.Sprintf(messageFmt, args...))
}

func (r *requestEventRecorder) exhausted() []recordedRequestEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []recordedRequestEvent
	for _, e := range r.events {
		if e.reason == reasonBootIDRecordingExhausted {
			out = append(out, e)
		}
	}
	return out
}

// secondRequestedSpecRemediation clones the fixture request under a new
// name and identity, so two distinct target requests share one reconciler.
func secondRequestedSpecRemediation(name string, uid types.UID) *medik8sv1alpha1.StorageBasedRemediation {
	second := &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         claimConfigNS,
			UID:               uid,
			Finalizers:        []string{SBRRemediationFinalizer},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Minute)),
		},
		Status: medik8sv1alpha1.StorageBasedRemediationStatus{
			NodeUID:   requestedSpecNodeUID,
			ConfigUID: requestedSpecConfigUID,
		},
	}
	meta := metav1.Condition{
		Type: string(medik8sv1alpha1.SBRRemediationConditionAccepted), Status: metav1.ConditionTrue,
		Reason: reasonTargetConfirmedCordon, Message: "The target confirmed the cordon of its own Node",
		LastTransitionTime: metav1.NewTime(time.Now().Add(-30 * time.Second)),
	}
	second.Status.Conditions = []metav1.Condition{meta}
	return second
}

// TestRetainedWriterInitializationIsProcessScoped covers the F38 rules:
// the reconciler's four workers share ONE counter owner through the
// one-time initialization, and no request's exhausted-recording report can
// fire on another request's Event object, because the reporting callback is
// request-local execution state, never shared writer state.
func TestRetainedWriterInitializationIsProcessScoped(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so
	// this plain test registers one before Ginkgo's suite runs.
	RegisterFailHandler(Fail)
	t.Run("concurrent workers share one counter owner", func(t *testing.T) {
		env := requestedSpecState()
		if env.reconciler.requestedWriter != nil {
			t.Fatal("the fixture pre-installed a writer, so the race under test cannot run")
		}
		var wg sync.WaitGroup
		for worker := 0; worker < 8; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for round := 0; round < 3; round++ {
					live := &medik8sv1alpha1.StorageBasedRemediation{}
					key := client.ObjectKeyFromObject(env.remediation)
					if err := env.client.Get(context.Background(), key, live); err != nil {
						t.Error(err)
						return
					}
					if _, err := env.reconciler.runRequestedExecution(context.Background(), live); err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
		wg.Wait()
		if env.reconciler.requestedWriter == nil {
			t.Fatal("the concurrent workers never installed the retained writer")
		}
		installed := env.reconciler.requestedWriter
		// One later round must observe the SAME owner: no reconciliation
		// replaced the process counter owner (F38).
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live); err != nil {
			t.Fatal(err)
		}
		if _, err := env.reconciler.runRequestedExecution(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		if env.reconciler.requestedWriter != installed {
			t.Fatal("a later reconciliation replaced the process counter owner (F38)")
		}
	})

	t.Run("concurrent requests never report through each other's events", func(t *testing.T) {
		env := requestedSpecState()
		// The writer-level surface of F38: two requests share ONE
		// writer, and each request passes its OWN reporter into the
		// call. The failing status writer exhausts every recording.
		second := secondRequestedSpecRemediation(claimNodeName, "cr-uid-worker-b")
		second.Namespace = "sbr-peers"
		if err := env.client.Create(context.Background(), second); err != nil {
			t.Fatal(err)
		}
		recorder := &requestEventRecorder{}
		env.reconciler.Recorder = recorder
		env.reconciler.requestedWriter = &beforeBootIDWriter{
			apiReader: env.client,
			status:    failingStatusWriter{},
			wait:      func(time.Duration) {},
		}
		permitted := func(crUID string) func(context.Context) (blockpernode.RequestedLiveFacts, error) {
			return func(context.Context) (blockpernode.RequestedLiveFacts, error) {
				return blockpernode.RequestedLiveFacts{
					CRUID: crUID, NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
					Permitted: true,
				}, nil
			}
		}
		liveA := &medik8sv1alpha1.StorageBasedRemediation{}
		if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), liveA); err != nil {
			t.Fatal(err)
		}
		liveB := &medik8sv1alpha1.StorageBasedRemediation{}
		if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(second), liveB); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		requests := []*medik8sv1alpha1.StorageBasedRemediation{liveA, liveB}
		for _, request := range requests {
			go func() {
				defer wg.Done()
				report := env.reconciler.requestedStatusReporter(request)
				for round := 0; round < 4; round++ {
					_ = env.reconciler.requestedWriter.write(context.Background(), request, report,
						requestedSpecBootID, requestedSpecBootID, permitted(string(request.UID)))
				}
			}()
		}
		wg.Wait()
		exhaustions := recorder.exhausted()
		if len(exhaustions) == 0 {
			t.Fatal("no exhausted-recording report ever fired")
		}
		seen := map[types.UID]bool{}
		for _, event := range exhaustions {
			// The object the Event names must be the remediation the
			// message names: a report that crossed requests names one
			// request's object and the other request's message (F38).
			if !strings.Contains(event.message, string(event.objectUID)) {
				t.Fatalf("a cross-request exhaustion report: object %s, message %q", event.objectUID, event.message)
			}
			seen[event.objectUID] = true
		}
		if !seen[env.remediation.UID] || !seen[second.UID] {
			t.Fatalf("both requests must report their own exhaustion, saw %v", seen)
		}
	})
}

// notFoundStatusWriter succeeds every read through the apiReader but fails
// the status patch with NotFound: the request's absence is PROVEN by the
// patch response, and the writer must classify it as a failed gate rather
// than an uncertain outcome.
type notFoundStatusWriter struct{}

func (notFoundStatusWriter) Create(_ context.Context, _ client.Object, _ client.Object, _ ...client.SubResourceCreateOption) error {
	return apierrors.NewNotFound(medik8sv1alpha1.GroupVersion.WithResource("storagebasedremediations").GroupResource(), "request")
}

func (notFoundStatusWriter) Update(_ context.Context, _ client.Object, _ ...client.SubResourceUpdateOption) error {
	return apierrors.NewNotFound(medik8sv1alpha1.GroupVersion.WithResource("storagebasedremediations").GroupResource(), "request")
}

func (notFoundStatusWriter) Patch(context.Context, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
	return apierrors.NewNotFound(medik8sv1alpha1.GroupVersion.WithResource("storagebasedremediations").GroupResource(), "request")
}

func (notFoundStatusWriter) Apply(_ context.Context, _ runtime.ApplyConfiguration, _ ...client.SubResourceApplyOption) error {
	return apierrors.NewNotFound(medik8sv1alpha1.GroupVersion.WithResource("storagebasedremediations").GroupResource(), "request")
}

var _ client.StatusWriter = notFoundStatusWriter{}

// A patch NotFound proves the request is absent: the writer reports a failed
// gate, never an uncertain recording that could free the executor to retain
// a choice for the absent request.
func TestBeforeBootIDWriterPatchNotFoundIsAGateFailure(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)
	env := requestedSpecState()
	recorder := &requestEventRecorder{}
	env.reconciler.requestedWriter = &beforeBootIDWriter{
		apiReader: env.client,
		status:    notFoundStatusWriter{},
		wait:      func(time.Duration) {},
	}
	request := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), request); err != nil {
		t.Fatal(err)
	}
	permitted := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		return blockpernode.RequestedLiveFacts{
			CRUID: string(request.UID), NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
			BeforeBootID: "", Permitted: true,
		}, nil
	}
	report := env.reconciler.requestedStatusReporter(request)
	result := env.reconciler.requestedWriter.write(context.Background(), request, report,
		requestedSpecBootID, requestedSpecBootID, permitted)
	if result != blockpernode.BootIDWriteGateFailed {
		t.Fatalf("result=%v; want a failed gate for the proven-absent request", result)
	}
	if exhaustions := recorder.exhausted(); len(exhaustions) != 0 {
		t.Fatalf("a gate failure reported exhausted recordings: %v", exhaustions)
	}
	if spent := env.reconciler.requestedWriter.attemptCount(string(request.UID), requestedSpecBootID); spent != 1 {
		t.Fatalf("the NotFound patch consumed %d attempts; the gate must still count the real patch once", spent)
	}
}

// A recording whose bounded reads all failed transiently while NO update was
// ever sent is retryable: the whole update budget remains, and zero recorded
// writes is not the design's three-write exception that lets a request
// proceed.
func TestBeforeBootIDWriterUnattemptedReadFailureIsRetryable(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)
	env := requestedSpecState()
	recorder := &requestEventRecorder{}
	env.reconciler.Recorder = recorder
	env.reconciler.requestedWriter = &beforeBootIDWriter{
		apiReader: env.client,
		status:    failingStatusWriter{},
		wait:      func(time.Duration) {},
	}
	request := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), request); err != nil {
		t.Fatal(err)
	}
	transient := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		return blockpernode.RequestedLiveFacts{}, errors.New("the live checks could not run")
	}
	report := env.reconciler.requestedStatusReporter(request)
	result := env.reconciler.requestedWriter.write(context.Background(), request, report,
		requestedSpecBootID, requestedSpecBootID, transient)
	if result != blockpernode.BootIDWriteRetry {
		t.Fatalf("result=%v; want a retryable recording", result)
	}
	if spent := env.reconciler.requestedWriter.attemptCount(string(request.UID), requestedSpecBootID); spent != 0 {
		t.Fatalf("a failed read spent %d update attempts; the budget must be untouched", spent)
	}
	if exhaustions := recorder.exhausted(); len(exhaustions) != 0 {
		t.Fatalf("a retried recording already reported exhaustion: %v", exhaustions)
	}
}

// The acceptance survives to the writer's own read: a status writer that
// removed Acceptance between the revalidation and the writer's second GET
// cannot make the patch succeed on the newer, unaccepted request. The live
// gate in the writer's own read closes the write-time gap a carried
// resourceVersion precondition alone would leave.
func TestBeforeBootIDWriterGatesOnAcceptanceAtPatchTime(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)
	env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
		r.Status.Conditions = nil // acceptance was removed after the revalidation passed
	})
	recorder := &requestEventRecorder{}
	env.reconciler.Recorder = recorder
	env.reconciler.requestedWriter = &beforeBootIDWriter{
		apiReader: env.client,
		status:    failingStatusWriter{},
		wait:      func(time.Duration) {},
	}
	request := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), request); err != nil {
		t.Fatal(err)
	}
	permitted := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		// The revalidation just passed on the older, accepted version.
		return blockpernode.RequestedLiveFacts{
			CRUID: string(request.UID), NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
			BeforeBootID: "", Permitted: true,
		}, nil
	}
	report := env.reconciler.requestedStatusReporter(request)
	result := env.reconciler.requestedWriter.write(context.Background(), request, report,
		requestedSpecBootID, requestedSpecBootID, permitted)
	if result != blockpernode.BootIDWriteGateFailed {
		t.Fatalf("result=%v; want the unaccepted live state to fail the gate", result)
	}
	if spent := env.reconciler.requestedWriter.attemptCount(string(request.UID), requestedSpecBootID); spent != 0 {
		t.Fatalf("an unaccepted request consumed %d update attempts", spent)
	}
}

// The pre-dispatch recovery entry suppresses the unknown-history warning for
// requests that have not been accepted yet: a fresh request on a node whose
// journal is absent or busy would otherwise warn before it is even
// actionable. The accepted Execute path keeps reporting the same fact once.
func TestRecoveryEntrySuppressesUnknownHistoryForUnacceptedRequests(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)

	t.Run("unaccepted request stays quiet", func(t *testing.T) {
		env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.Conditions = nil // never accepted
		})
		env.history.readErr = errors.New("no journal document exists")
		recorder := &requestEventRecorder{}
		env.reconciler.Recorder = recorder
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live); err != nil {
			t.Fatal(err)
		}
		env.reconciler.recoverRequestedChoice(context.Background(), live)
		for _, e := range recorder.events {
			if strings.Contains(e.reason+e.message, reasonRequestedJournalHistoryUnknown) {
				t.Fatalf("an unaccepted request reported unknown history: %+v", e)
			}
		}
	})

	t.Run("a request accepted after suppression still reports once", func(t *testing.T) {
		// Ran's exact scenario: the pre-dispatch recovery entry reads an
		// unavailable journal while the request is unaccepted - the report
		// is held. The request is then accepted, and the accepted Execute
		// pass must still deliver the unknown-history fact exactly once:
		// the held report must not have consumed the executor's
		// once-per-request dedup slot.
		env := requestedSpecState(func(r *medik8sv1alpha1.StorageBasedRemediation, _ *corev1.Node, _ *medik8sv1alpha1.StorageBasedRemediationConfig) {
			r.Status.Conditions = nil // unaccepted at the recovery pass
		})
		env.history.readErr = errors.New("no journal document exists")
		recorder := &requestEventRecorder{}
		env.reconciler.Recorder = recorder

		// The unaccepted recovery pass: quiet.
		live := &medik8sv1alpha1.StorageBasedRemediation{}
		if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live); err != nil {
			t.Fatal(err)
		}
		env.reconciler.recoverRequestedChoice(context.Background(), live)
		for _, e := range recorder.events {
			if e.reason == reasonRequestedJournalHistoryUnknown {
				t.Fatalf("the unaccepted pass reported unknown history: %+v", e)
			}
		}

		// The request is accepted, and the accepted path delivers the fact
		// exactly once despite the earlier suppressed read of the same
		// unavailable journal.
		live.Status.Conditions = []metav1.Condition{{
			Type: string(medik8sv1alpha1.SBRRemediationConditionAccepted), Status: metav1.ConditionTrue,
			Reason: reasonTargetConfirmedCordon, Message: "The target confirmed the cordon of its own Node",
		}}
		if err := env.client.Status().Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		before := len(recorder.events)
		if err := env.drive(); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, e := range recorder.events[before:] {
			if e.reason == reasonRequestedJournalHistoryUnknown {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("unknown-history reports after acceptance = %d, want exactly one - the suppressed pass consumed the dedup slot", count)
		}
	})

	t.Run("accepted request reports the unknown history once", func(t *testing.T) {
		env := requestedSpecState()
		env.history.readErr = errors.New("no journal document exists")
		recorder := &requestEventRecorder{}
		env.reconciler.Recorder = recorder
		if err := env.drive(); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, e := range recorder.events {
			if e.reason == reasonRequestedJournalHistoryUnknown {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("unknown-history reports = %d, want exactly one on the accepted path", count)
		}
		if reboots := env.host.rebootCalls(); len(reboots) != 1 {
			t.Fatalf("reboots = %v, the unknown history must still let a permitted choice execute", reboots)
		}
	})
}

// failingGetReader fails every read with a transient (non-NotFound,
// non-hold) error, simulating an API that cannot answer the writer's own
// bounded reads.
type failingGetReader struct {
	client.Reader
}

func (failingGetReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("the live reads could not run")
}

// updateOnce's own preparation reads are bounded and best-effort, but they
// are NOT patch attempts: when every round fails inside the writer's own
// GET, the whole budget remains untouched and the recording stays
// retryable - it must never reach the design's three-write exception with
// zero patches sent.
func TestBeforeBootIDWriterReadOnlyFailuresStayRetryable(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)
	env := requestedSpecState()
	recorder := &requestEventRecorder{}
	env.reconciler.Recorder = recorder
	env.reconciler.requestedWriter = &beforeBootIDWriter{
		apiReader: failingGetReader{Reader: env.client},
		status:    failingStatusWriter{},
		wait:      func(time.Duration) {},
	}
	request := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), request); err != nil {
		t.Fatal(err)
	}
	permitted := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		return blockpernode.RequestedLiveFacts{
			CRUID: string(request.UID), NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
			BeforeBootID: "", Permitted: true,
		}, nil
	}
	result := env.reconciler.requestedWriter.write(context.Background(), request,
		env.reconciler.requestedStatusReporter(request),
		requestedSpecBootID, requestedSpecBootID, permitted)
	if result != blockpernode.BootIDWriteRetry {
		t.Fatalf("result=%v; a read-only failure round must stay retryable", result)
	}
	if spent := env.reconciler.requestedWriter.attemptCount(string(request.UID), requestedSpecBootID); spent != 0 {
		t.Fatalf("read-only rounds spent %d patch attempts", spent)
	}
	if exhaustions := recorder.exhausted(); len(exhaustions) != 0 {
		t.Fatalf("a budgetless recording reported exhaustion: %v", exhaustions)
	}
}

// A transient revalidation failure after a genuinely failed PATCH retries
// while rounds and budget remain instead of abandoning the attempts: the
// design's exception covers three SPENT writes, not one spent and two
// abandoned.
func TestBeforeBootIDWriterRetriesAfterSpentFailures(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)
	env := requestedSpecState()
	recorder := &requestEventRecorder{}
	env.reconciler.Recorder = recorder
	env.reconciler.requestedWriter = &beforeBootIDWriter{
		apiReader: env.client,
		status:    failingStatusWriter{},
		wait:      func(time.Duration) {},
	}
	request := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), request); err != nil {
		t.Fatal(err)
	}
	round := 0
	permitted := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		round++
		if round == 2 {
			// The transient read failure arrives with a spent budget and
			// a remaining round: the writer retries instead of returning.
			return blockpernode.RequestedLiveFacts{}, errors.New("the live checks could not run")
		}
		return blockpernode.RequestedLiveFacts{
			CRUID: string(request.UID), NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
			BeforeBootID: "", Permitted: true,
		}, nil
	}
	result := env.reconciler.requestedWriter.write(context.Background(), request,
		env.reconciler.requestedStatusReporter(request),
		requestedSpecBootID, requestedSpecBootID, permitted)
	if spent := env.reconciler.requestedWriter.attemptCount(string(request.UID), requestedSpecBootID); spent != 3 {
		t.Fatalf("spent %d patch attempts; the retry must keep spending them until the budget runs out", spent)
	}
	// A fully spent budget settles on its last result: the exception's
	// terminal classification is failed or unconfirmed - both stand, and
	// the exhaustion report fired exactly once above.
	if result != blockpernode.BootIDWriteFailed &&
		result != blockpernode.BootIDWriteUnconfirmed {
		t.Fatalf("result=%v; the fully spent budget must settle past retryable", result)
	}
	if exhaustions := recorder.exhausted(); len(exhaustions) != 1 {
		t.Fatalf("exhaustion reports = %d, want exactly one", len(exhaustions))
	}
}

// A request retargeted between the revalidation and the writer's own read
// fails the writer's gate: the original-ID write is bound to the CR version
// whose target passed the full eligibility checks, and any change requeues
// through fresh gates instead of patching the new target.
func TestBeforeBootIDWriterGatesOnTargetChanges(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)
	env := requestedSpecState()
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live); err != nil {
		t.Fatal(err)
	}
	// The revalidation checks target A; the CR is then retargeted to B.
	// The stale request object still speaks for target A.
	annotationsCopy := map[string]string{}
	for k, v := range live.Annotations {
		annotationsCopy[k] = v
	}
	annotationsCopy["remediation.medik8s.io/node-name"] = "retargeted-node"
	live.Annotations = annotationsCopy
	if err := env.client.Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	stale := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), stale); err != nil {
		t.Fatal(err)
	}
	stale.Annotations = map[string]string{"remediation.medik8s.io/node-name": claimNodeName}
	recorder := &requestEventRecorder{}
	env.reconciler.Recorder = recorder
	env.reconciler.requestedWriter = &beforeBootIDWriter{
		apiReader: env.client,
		status:    failingStatusWriter{},
		wait:      func(time.Duration) {},
	}
	permitted := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		return blockpernode.RequestedLiveFacts{
			CRUID: string(stale.UID), NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
			BeforeBootID: "", Permitted: true,
		}, nil
	}
	result := env.reconciler.requestedWriter.write(context.Background(), stale,
		env.reconciler.requestedStatusReporter(stale),
		requestedSpecBootID, requestedSpecBootID, permitted)
	if result != blockpernode.BootIDWriteGateFailed {
		t.Fatalf("result=%v; the retargeted request must fail the writer's gate", result)
	}
	if spent := env.reconciler.requestedWriter.attemptCount(string(stale.UID), requestedSpecBootID); spent != 0 {
		t.Fatalf("a retargeted request consumed %d patch attempts", spent)
	}
}

// The design's three-write exception opens only when the whole budget was
// SPENT on patches. A single spent-but-failed PATCH whose read retries
// then exhaust stays retryable with its two remaining patches: the
// executor holds the request instead of proceeding on a partially spent
// recording.
func TestBeforeBootIDWriterPartialBudgetStaysRetryable(t *testing.T) {
	// The fixture builder asserts through the global Gomega handler, so a
	// plain test registers the fail handler first.
	RegisterFailHandler(Fail)
	env := requestedSpecState()
	recorder := &requestEventRecorder{}
	env.reconciler.Recorder = recorder
	env.reconciler.requestedWriter = &beforeBootIDWriter{
		apiReader: env.client,
		status:    failingStatusWriter{},
		wait:      func(time.Duration) {},
	}
	request := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), request); err != nil {
		t.Fatal(err)
	}
	round := 0
	permitted := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		round++
		if round > 1 {
			// The revalidation reads keep failing transiently after the
			// one spent patch until their allowance is exhausted.
			return blockpernode.RequestedLiveFacts{}, errors.New("the live checks could not run")
		}
		return blockpernode.RequestedLiveFacts{
			CRUID: string(request.UID), NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
			BeforeBootID: "", Permitted: true,
		}, nil
	}
	result := env.reconciler.requestedWriter.write(context.Background(), request,
		env.reconciler.requestedStatusReporter(request),
		requestedSpecBootID, requestedSpecBootID, permitted)
	if spent := env.reconciler.requestedWriter.attemptCount(string(request.UID), requestedSpecBootID); spent != 1 {
		t.Fatalf("spent %d patch attempts; want exactly the one spent patch", spent)
	}
	if result != blockpernode.BootIDWriteRetry {
		t.Fatalf("result=%v; a partially spent budget must stay retryable", result)
	}
	if exhaustions := recorder.exhausted(); len(exhaustions) != 0 {
		t.Fatalf("a partially spent budget reported exhaustion: %v", exhaustions)
	}

	// The next reconciliation continues on the same shared budget: with a
	// working status writer it spends the two remaining patches and
	// confirms through the real conditional write.
	env.reconciler.requestedWriter.status = env.client.Status()
	okPermitted := func(context.Context) (blockpernode.RequestedLiveFacts, error) {
		return blockpernode.RequestedLiveFacts{
			CRUID: string(request.UID), NodeUID: string(requestedSpecNodeUID), ConfigUID: string(requestedSpecConfigUID),
			BeforeBootID: "", Permitted: true,
		}, nil
	}
	result = env.reconciler.requestedWriter.write(context.Background(), request,
		env.reconciler.requestedStatusReporter(request),
		requestedSpecBootID, requestedSpecBootID, okPermitted)
	if result != blockpernode.BootIDWriteConfirmed {
		t.Fatalf("retry result=%v; want the confirmed recording on the remaining budget", result)
	}
	if spent := env.reconciler.requestedWriter.attemptCount(string(request.UID), requestedSpecBootID); spent > beforeBootIDWriteAttempts {
		t.Fatalf("spent %d patch attempts; the shared budget must cap the total at three", spent)
	}
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	if err := env.client.Get(context.Background(), client.ObjectKeyFromObject(env.remediation), live); err != nil {
		t.Fatal(err)
	}
	if live.Status.BeforeBootID != requestedSpecBootID {
		t.Fatalf("recorded boot ID = %q, want the intended value", live.Status.BeforeBootID)
	}
}
