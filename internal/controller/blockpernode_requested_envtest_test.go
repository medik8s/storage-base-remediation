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
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// These specs drive the requested-reboot protocol against a real API server:
// requested acceptance composed with the actual host-owned requested
// executor, and the bounded original-ID writer's conditional writes, real
// conflicts, and the immutability validation.

const (
	requestedEnvBootID   = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	requestedEnvEarlier  = "11111111-2222-4333-8444-555555555555"
	requestedEnvTaintKey = "node.kubernetes.io/out-of-service"
)

// requestedEnvHistory records the executor's journal interactions.
type requestedEnvHistory struct {
	mu      sync.Mutex
	records map[string]bootunit.ArmingState
	saves   int
}

func newRequestedEnvHistory() *requestedEnvHistory {
	return &requestedEnvHistory{records: make(map[string]bootunit.ArmingState)}
}

func (h *requestedEnvHistory) ReadRequestedHistory(
	_ context.Context, crUID, nodeUID, configUID string,
) (*bootunit.ArmingState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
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

func (h *requestedEnvHistory) SaveRequestedDecision(_ context.Context, chosen bootunit.ArmingState) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.saves++
	h.records[chosen.IncidentID] = chosen
	return nil
}

func (h *requestedEnvHistory) savedFor(crUID string) *bootunit.ArmingState {
	h.mu.Lock()
	defer h.mu.Unlock()
	if chosen, ok := h.records[crUID]; ok {
		arming := chosen
		return &arming
	}
	return nil
}

// requestedEnvHost records the host owner's observable actions.
type requestedEnvHost struct {
	mu       sync.Mutex
	stopFeed int
	reboots  int
}

// requestedEnvHistoryInterface is the requested-history interface the
// executor consumes; both the recording history and its strict-wrappers
// implement it.
type requestedEnvHistoryInterface interface {
	ReadRequestedHistory(context.Context, string, string, string) (*bootunit.ArmingState, error)
	SaveRequestedDecision(context.Context, bootunit.ArmingState) error
}

// requestedEnvExecutor builds the production executor over recording host
// callbacks and the recording history.
func requestedEnvExecutor(history requestedEnvHistoryInterface, host *requestedEnvHost) *blockpernode.RequestedExecutor {
	return &blockpernode.RequestedExecutor{
		History:  history,
		BootID:   func() string { return requestedEnvBootID },
		NewEpoch: func() (string, error) { return "local-epoch", nil },
		StopFeeding: func() {
			host.mu.Lock()
			host.stopFeed++
			host.mu.Unlock()
		},
		Reboot: func(string) {
			host.mu.Lock()
			host.reboots++
			host.mu.Unlock()
		},
		OnResumed: func(*bootunit.ArmingState) {},
	}
}

// requestedEnvReconciler builds a target reconciler over the real API with
// the requested executor connected, the way the agent's host owner does.
func requestedEnvReconciler(
	fixture *envClaimFixture, executor *blockpernode.RequestedExecutor,
) *SBRRemediationReconciler {
	reconciler := &SBRRemediationReconciler{
		Gate:     testBoundaryGate(GinkgoT(), fixture.config.Namespace, k8sClient, SBRRemediationFinalizer),
		Client:   k8sClient,
		Scheme:   k8sClient.Scheme(),
		Recorder: record.NewFakeRecorder(64),
	}
	reconciler.SetOwnNodeInfo(1, fixture.node.Name)
	reconciler.SetSBRConfigRef(fixture.config.Name, fixture.config.Namespace)
	reconciler.SetSBRDevices(nil, nil)
	clientset, err := kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())
	apiReader, err := client.New(cfg, client.Options{Scheme: k8sClient.Scheme()})
	Expect(err).NotTo(HaveOccurred())
	reconciler.SetBlockPerNode(apiReader, noderestrictions.Writer{
		Nodes: clientset.CoreV1().Nodes(),
		Retry: noderestrictions.Retry{Attempts: 5, Delay: 20 * time.Millisecond, CallTimeout: 5 * time.Second},
	})
	if executor != nil {
		reconciler.SetRequestedExecutor(executor)
	}
	return reconciler
}

// requestedEnvDrive reconciles until the host executed the request or the
// pass budget runs out. The drives start with an unaccepted request, exactly
// as normal target reconciliation does.
func requestedEnvDrive(
	reconciler *SBRRemediationReconciler, remediation *medik8sv1alpha1.StorageBasedRemediation, host *requestedEnvHost,
) error {
	for pass := 0; pass < envClaimPasses; pass++ {
		live := envClaimLiveRequest(remediation)
		if _, err := reconciler.reconcileBlockPerNode(ctx, live); err != nil {
			return err
		}
		host.mu.Lock()
		executed := host.reboots > 0
		host.mu.Unlock()
		if executed {
			return nil
		}
	}
	return nil
}

// countingStatusWriter wraps the real status writer: it can fail, apply the
// patch while reporting a lost response, or inject concurrent changes that
// force a real conflict. It records every patch's data for precondition
// assertions.
type countingStatusWriter struct {
	inner                client.StatusWriter
	mu                   sync.Mutex
	patches              int
	patchData            []client.Patch
	failFirst            int
	applyButLoseResponse bool
}

func (w *countingStatusWriter) Create(c context.Context, obj client.Object, sub client.Object, opts ...client.SubResourceCreateOption) error {
	return w.inner.Create(c, obj, sub, opts...)
}

func (w *countingStatusWriter) Update(c context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	return w.inner.Update(c, obj, opts...)
}

func (w *countingStatusWriter) Apply(c context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	return w.inner.Apply(c, obj, opts...)
}

func (w *countingStatusWriter) recordedPatches() []client.Patch {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]client.Patch(nil), w.patchData...)
}

func (w *countingStatusWriter) Patch(c context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	w.mu.Lock()
	w.patches++
	w.patchData = append(w.patchData, patch)
	fail := w.failFirst > 0
	if fail {
		w.failFirst--
	}
	lose := w.applyButLoseResponse
	w.mu.Unlock()
	if lose {
		// The response is lost but the API applied the change.
		_ = w.inner.Patch(c, obj, patch, opts...)
		return errors.New("the response was lost")
	}
	if fail {
		return apierrors.NewConflict(
			corev1.Resource("storagebasedremediation"), obj.(interface{ GetName() string }).GetName(), errors.New("someone else wrote"))
	}
	return w.inner.Patch(c, obj, patch, opts...)
}

var _ = Describe("BlockPerNode requested reboot: accepted path against the API server", Ordered, func() {
	It("takes a target-first request from an unaccepted CR to host execution", func() {
		fixture := envClaimSetup(time.Hour, false)
		remediation := envClaimRequest(fixture, fixture.namespace)
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		executor := requestedEnvExecutor(history, host)
		reconciler := requestedEnvReconciler(fixture, executor)

		Expect(requestedEnvDrive(reconciler, remediation, host)).To(Succeed())
		host.mu.Lock()
		executed, feeds := host.reboots, host.stopFeed
		host.mu.Unlock()
		Expect(executed).To(Equal(1), "the accepted CR must reach exactly one host execution")
		Expect(feeds).To(Equal(1), "the chosen reboot must stop the watchdog feeds")

		// Live cordon, stored acceptance, and the recorded original are
		// visible through the API before the callback completed.
		node := envClaimLiveNode(fixture.node.Name)
		Expect(node.Spec.Unschedulable).To(BeTrue(), "the target must observe the live cordon")
		accepted := envClaimAccepted(remediation)
		Expect(accepted).NotTo(BeNil())
		Expect(accepted.Reason).To(Equal(envClaimTargetReason))
		live := envClaimLiveRequest(remediation)
		Expect(live.Status.BeforeBootID).To(Equal(requestedEnvBootID))

		// The journal save carried the exact requested identity.
		saved := history.savedFor(string(remediation.UID))
		Expect(saved).NotTo(BeNil())
		Expect(saved.Source).To(Equal(bootunit.SourceRequested))
		Expect(saved.Phase).To(Equal(bootunit.PhaseArmed))
		Expect(saved.IncidentID).To(Equal(string(remediation.UID)))
		Expect(saved.NodeUID).To(Equal(string(fixture.node.UID)))
		Expect(saved.ConfigUID).To(Equal(string(fixture.config.UID)))
		Expect(saved.BeforeBootID).To(Equal(requestedEnvBootID))
	})

	It("takes a peer-first accepted request to the same target execution preserving the first acceptance", func() {
		fixture := envClaimSetup(time.Millisecond, false)
		remediation := envClaimRequest(fixture, fixture.namespace)
		// A peer accepts first: the delay passes almost immediately, and
		// the reconciler reconciles as another Node.
		peer := requestedEnvReconciler(fixture, nil)
		peer.SetOwnNodeInfo(1, "someone-else")
		for pass := 0; pass < envClaimPasses; pass++ {
			time.Sleep(5 * time.Millisecond)
			live := envClaimLiveRequest(remediation)
			if _, err := peer.reconcileBlockPerNode(ctx, live); err != nil {
				Expect(err).NotTo(HaveOccurred())
			}
			if envClaimAccepted(remediation) != nil {
				break
			}
		}
		peerAccepted := envClaimAccepted(remediation)
		Expect(peerAccepted).NotTo(BeNil())
		Expect(peerAccepted.Reason).To(Equal(envClaimPeerReason))
		firstTime := peerAccepted.LastTransitionTime

		// The target then continues through its actual requested entry.
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		executor := requestedEnvExecutor(history, host)
		reconciler := requestedEnvReconciler(fixture, executor)
		Expect(requestedEnvDrive(reconciler, remediation, host)).To(Succeed())
		host.mu.Lock()
		executed := host.reboots
		host.mu.Unlock()
		Expect(executed).To(Equal(1))

		// The first acceptance reason and transition time survive the
		// target's execution.
		after := envClaimAccepted(remediation)
		Expect(after.Reason).To(Equal(envClaimPeerReason), "the peer's acceptance reason must survive")
		Expect(after.LastTransitionTime.Equal(&firstTime)).To(BeTrue(),
			"the first acceptance time must not restart")
	})
})

var _ = Describe("BlockPerNode requested reboot: recording against the API server", Ordered, func() {
	// recordingFixture is an accepted, cordoned, bound request on a real
	// API, ready for recording tests. The acceptance drive runs with the
	// requested connection inactive, so the request reaches the stable
	// accepted state without executing.
	recordingFixture := func() (*SBRRemediationReconciler, client.Client, *medik8sv1alpha1.StorageBasedRemediation, *envClaimFixture) {
		fixture := envClaimSetup(time.Hour, false)
		remediation := envClaimRequest(fixture, fixture.namespace)
		reconciler := requestedEnvReconciler(fixture, nil)
		for pass := 0; pass < envClaimPasses; pass++ {
			live := envClaimLiveRequest(remediation)
			if _, err := reconciler.reconcileBlockPerNode(ctx, live); err != nil {
				Expect(err).NotTo(HaveOccurred())
			}
			if envClaimAccepted(remediation) != nil {
				break
			}
		}
		Expect(envClaimAccepted(remediation)).NotTo(BeNil(), "the request must reach acceptance")
		apiReader, err := client.New(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		reconciler.SetBlockPerNode(apiReader, noderestrictions.Writer{})
		// The tests reconnect a fresh executor and their own writer.
		return reconciler, k8sClient, remediation, fixture
	}

	// runRecording performs one target-phase run with the executor and an
	// injected status writer.
	runRecording := func(
		reconciler *SBRRemediationReconciler, executor *blockpernode.RequestedExecutor,
		status client.StatusWriter, remediation *medik8sv1alpha1.StorageBasedRemediation,
	) error {
		reconciler.SetRequestedExecutor(executor)
		if status != nil {
			reconciler.requestedWriter = &beforeBootIDWriter{status: status, wait: func(time.Duration) {}}
		}
		live := envClaimLiveRequest(remediation)
		_, err := reconciler.runRequestedExecution(ctx, live)
		return err
	}

	It("records the current boot ID through real conditional writes", func() {
		reconciler, _, remediation, _ := recordingFixture()
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		Expect(runRecording(reconciler, requestedEnvExecutor(history, host), nil, remediation)).To(Succeed())
		live := envClaimLiveRequest(remediation)
		Expect(live.Status.BeforeBootID).To(Equal(requestedEnvBootID))
	})

	It("a lost successful response is confirmed by the intended live value without a second update", func() {
		reconciler, _, remediation, _ := recordingFixture()
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		counter := &countingStatusWriter{inner: k8sClient.Status()}
		counter.mu.Lock()
		counter.applyButLoseResponse = true
		counter.mu.Unlock()
		Expect(runRecording(reconciler, requestedEnvExecutor(history, host), counter, remediation)).To(Succeed())
		counter.mu.Lock()
		patches := counter.patches
		counter.mu.Unlock()
		Expect(patches).To(Equal(1), "a lost response confirmed by the live read must end the retries")
		live := envClaimLiveRequest(remediation)
		Expect(live.Status.BeforeBootID).To(Equal(requestedEnvBootID))
	})

	It("three failed or unconfirmed updates permit the chosen request without a fourth update", func() {
		reconciler, _, remediation, _ := recordingFixture()
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		counter := &countingStatusWriter{inner: k8sClient.Status()}
		counter.mu.Lock()
		counter.failFirst = 3
		counter.mu.Unlock()
		Expect(runRecording(reconciler, requestedEnvExecutor(history, host), counter, remediation)).To(Succeed())
		counter.mu.Lock()
		patches := counter.patches
		counter.mu.Unlock()
		Expect(patches).To(Equal(3), "exactly three updates may run for one process, request, and boot")
		host.mu.Lock()
		executed := host.reboots
		host.mu.Unlock()
		Expect(executed).To(Equal(1), "the bounded recording failures must not block the chosen request")
		// A second reconciliation adds no fourth update: the same
		// retained writer keeps the process-scoped count.
		history2 := newRequestedEnvHistory()
		host2 := &requestedEnvHost{}
		Expect(runRecording(reconciler, requestedEnvExecutor(history2, host2), nil, remediation)).To(Succeed())
		counter.mu.Lock()
		after := counter.patches
		counter.mu.Unlock()
		Expect(after).To(Equal(3), "the process-scoped count must hold across reconciliations")
	})

	It("repeats real conflicts only after fresh identity, eligibility, and saved-value checks", func() {
		reconciler, _, remediation, _ := recordingFixture()
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		counter := &countingStatusWriter{inner: k8sClient.Status()}
		counter.mu.Lock()
		counter.failFirst = 1
		counter.mu.Unlock()
		Expect(runRecording(reconciler, requestedEnvExecutor(history, host), counter, remediation)).To(Succeed())
		counter.mu.Lock()
		patches := counter.patches
		counter.mu.Unlock()
		Expect(patches).To(Equal(2), "one conflict, one fresh revalidated retry")
		live := envClaimLiveRequest(remediation)
		Expect(live.Status.BeforeBootID).To(Equal(requestedEnvBootID))
	})

	It("carries an explicit UID precondition next to the object version", func() {
		reconciler, _, remediation, _ := recordingFixture()
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		counter := &countingStatusWriter{inner: k8sClient.Status()}
		Expect(runRecording(reconciler, requestedEnvExecutor(history, host), counter, remediation)).To(Succeed())
		recorded := counter.recordedPatches()
		Expect(recorded).To(HaveLen(1))
		data, err := recorded[0].Data(remediation)
		Expect(err).NotTo(HaveOccurred())
		var body map[string]any
		Expect(json.Unmarshal(data, &body)).To(Succeed())
		Expect(body["metadata"]).To(HaveKeyWithValue("uid", string(remediation.UID)), "the patch must carry the UID precondition")
		metadata := body["metadata"].(map[string]any)
		Expect(metadata).To(HaveKey("resourceVersion"), "the object-version precondition stays")
		status := body["status"].(map[string]any)
		Expect(status).To(HaveLen(1), "only beforeBootID changes")
		Expect(status).To(HaveKey("beforeBootID"))
	})

	It("a deleting request observed during recording faults stops the new choice", func() {
		reconciler, _, remediation, _ := recordingFixture()
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		// The first patch conflicts; during the retry pause the request
		// is deleted (finalizer first, then removal). The revalidation
		// reads a missing request: a known failed gate, not a recording
		// failure, and no new choice follows.
		counter := &countingStatusWriter{inner: k8sClient.Status()}
		counter.mu.Lock()
		counter.failFirst = 1
		counter.mu.Unlock()
		executor := requestedEnvExecutor(history, host)
		reconciler.SetRequestedExecutor(executor)
		gateObserved := false
		reconciler.requestedWriter = &beforeBootIDWriter{
			status: counter,
			wait: func(time.Duration) {
				if gateObserved {
					return
				}
				gateObserved = true
				live := envClaimLiveRequest(remediation)
				live.Finalizers = nil
				Expect(k8sClient.Update(ctx, live)).To(Succeed())
				// The controller's known-hold handling keeps recording
				// outcomes distinguishable; the writer must classify the
				// now-missing finalizer or deleted request as a failed
				// gate.
				live = envClaimLiveRequest(remediation)
				Expect(k8sClient.Delete(ctx, live)).To(Succeed())
			},
		}
		live := envClaimLiveRequest(remediation)
		_, err := reconciler.runRequestedExecution(ctx, live)
		Expect(err).NotTo(HaveOccurred())
		host.mu.Lock()
		executed := host.reboots
		host.mu.Unlock()
		Expect(gateObserved).To(BeTrue())
		Expect(executed).To(Equal(0), "a deleted request must stop the recording and the new choice (F09)")
	})

	It("concurrent peer status survives the original-ID update", func() {
		reconciler, _, remediation, _ := recordingFixture()
		// A peer writes its own status first: the record and acceptance
		// must survive the target's conditional patch.
		live := envClaimLiveRequest(remediation)
		now := metav1.Now()
		live.Status.OOSConfirmedAt = &now
		Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
		acceptedBefore := envClaimAccepted(remediation)

		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		Expect(runRecording(reconciler, requestedEnvExecutor(history, host), nil, remediation)).To(Succeed())
		live = envClaimLiveRequest(remediation)
		Expect(live.Status.BeforeBootID).To(Equal(requestedEnvBootID))
		Expect(live.Status.OOSConfirmedAt).NotTo(BeNil())
		Expect(envClaimAccepted(remediation).Reason).To(Equal(acceptedBefore.Reason))
	})

	It("the recorded original is immutable through the real API validation", func() {
		reconciler, _, remediation, _ := recordingFixture()
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		Expect(runRecording(reconciler, requestedEnvExecutor(history, host), nil, remediation)).To(Succeed())

		live := envClaimLiveRequest(remediation)
		live.Status.BeforeBootID = requestedEnvEarlier
		err := k8sClient.Status().Update(ctx, live)
		Expect(err).To(HaveOccurred(), "a change must be rejected")

		live = envClaimLiveRequest(remediation)
		live.Status.BeforeBootID = ""
		err = k8sClient.Status().Update(ctx, live)
		Expect(err).To(HaveOccurred(), "a removal must be rejected")

		fresh := envClaimLiveRequest(remediation)
		Expect(fresh.Status.BeforeBootID).To(Equal(requestedEnvBootID))
	})

	It("an invalid journal original never reaches the CR field", func() {
		reconciler, _, remediation, fixture := recordingFixture()
		// A journal record with an invalid original reads as unknown
		// history; the recorded value is the validated current boot.
		invalid := newRequestedEnvHistory()
		invalid.mu.Lock()
		invalid.records[string(remediation.UID)] = bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, Source: bootunit.SourceRequested,
			IncidentID: string(remediation.UID), NodeUID: string(fixture.node.UID),
			ConfigUID:    string(fixture.config.UID),
			BeforeBootID: "not-a-boot-id",
		}
		invalid.mu.Unlock()
		strictlyInvalid := &strictReadHistory{inner: invalid}
		host := &requestedEnvHost{}
		executor := requestedEnvExecutor(strictlyInvalid, host)
		Expect(runRecording(reconciler, executor, nil, remediation)).To(Succeed())
		live := envClaimLiveRequest(remediation)
		Expect(live.Status.BeforeBootID).To(Equal(requestedEnvBootID),
			"the invalid journal original must stay unknown and never enter the CR field")
	})

	It("a known failed gate during recording faults stops the new choice", func() {
		reconciler, _, remediation, _ := recordingFixture()
		// The recording faults: the first update conflicts, and before
		// the retry the request loses its finalizer, so the fresh
		// revalidation must observe the failed gate.
		history := newRequestedEnvHistory()
		host := &requestedEnvHost{}
		counter := &countingStatusWriter{inner: k8sClient.Status()}
		counter.mu.Lock()
		counter.failFirst = 1
		counter.mu.Unlock()
		executor := requestedEnvExecutor(history, host)
		reconciler.SetRequestedExecutor(executor)
		gateClosed := false
		reconciler.requestedWriter = &beforeBootIDWriter{
			status: counter,
			wait: func(time.Duration) {
				if gateClosed {
					return
				}
				gateClosed = true
				live := envClaimLiveRequest(remediation)
				live.Finalizers = nil
				Expect(k8sClient.Update(ctx, live)).To(Succeed())
			},
		}
		live := envClaimLiveRequest(remediation)
		_, _ = reconciler.runRequestedExecution(ctx, live)
		host.mu.Lock()
		executed := host.reboots
		host.mu.Unlock()
		Expect(gateClosed).To(BeTrue(), "the retry ran after a conflict")
		Expect(executed).To(Equal(0), "a known failed gate must stop the new choice despite recording faults")
	})
})

// strictReadHistory turns its inner record's invalid boot ID into an unknown
// read, the way the real strict journal reader does.
type strictReadHistory struct {
	inner *requestedEnvHistory
}

func (h *strictReadHistory) ReadRequestedHistory(
	c context.Context, crUID, nodeUID, configUID string,
) (*bootunit.ArmingState, error) {
	arming, err := h.inner.ReadRequestedHistory(c, crUID, nodeUID, configUID)
	if err != nil || arming == nil {
		return nil, err
	}
	if !bootunit.ValidBootID(arming.BeforeBootID) {
		return nil, errors.New("the journal original is invalid: unknown history")
	}
	return arming, nil
}

func (h *strictReadHistory) SaveRequestedDecision(c context.Context, chosen bootunit.ArmingState) error {
	return h.inner.SaveRequestedDecision(c, chosen)
}
