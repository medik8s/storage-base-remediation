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

// Shared helpers of the "BlockPerNode bounded cleanup" Ginkgo groups. The
// specs drive SBRRemediationReconciler.Reconcile (or a real manager around
// it) and assert only Events, stored CR status, Node state, and API-visible
// operations.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	rest "k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
	k8sptr "k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// cleanupFixture is the cluster state of one bounded-cleanup spec: an
// accepted, bound remediation request whose target Node is assigned to a
// BlockPerNode configuration.
type cleanupFixture struct {
	node      *corev1.Node
	config    *medik8sv1alpha1.StorageBasedRemediationConfig
	namespace string
	request   *medik8sv1alpha1.StorageBasedRemediation
}

// cleanupOptions seed the saved state of the request.
type cleanupOptions struct {
	// acceptedAgo seeds Accepted=True with the transition time ago. Zero
	// accepts now.
	acceptedAgo time.Duration
	// oosDelay sets spec.peerOOSDelay of the configuration.
	oosDelay time.Duration
	// confirmedAgo seeds status.oosConfirmedAt with the time ago. The zero
	// value seeds no confirmation time.
	confirmedAgo time.Duration
	// detectOnly enables detect-only mode on the configuration.
	detectOnly bool
	// terminal seeds the five terminal conditions with the reason.
	terminal string
	// unaccepted seeds no acceptance condition.
	unaccepted bool
	// cordoned leaves the Node unschedulable with this CR as the cordon
	// owner.
	cordoned bool
	// tainted seeds the exact OutOfService taint with this CR as its owner.
	tainted bool
}

// cleanupSetup creates the fixture of one spec: a BlockPerNode configuration,
// a Node actively assigned to it, a Node-named request with the finalizer,
// saved identities, an acceptance, and the optional saved state.
func cleanupSetup(options cleanupOptions) *cleanupFixture {
	namespace := envClaimNamespace()
	mode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode
	configure := func(spec *medik8sv1alpha1.StorageBasedRemediationConfigSpec) *medik8sv1alpha1.StorageBasedRemediationConfigSpec {
		spec.PeerCordonDelay = &metav1.Duration{Duration: time.Millisecond}
		// A zero peerOosDelay leaves the field unset: the API rejects a
		// non-positive delay, and the specs that exercise the OOS phase
		// always pass their own value.
		if options.oosDelay != 0 {
			spec.PeerOOSDelay = &metav1.Duration{Duration: options.oosDelay}
		}
		return spec
	}
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: envClaimName("cfg"), Namespace: namespace},
		Spec: *configure(&medik8sv1alpha1.StorageBasedRemediationConfigSpec{
			SharedStorageVolumeMode: &mode,
			SharedStorageClass:      "cleanup-sc",
		}),
	}
	if options.detectOnly {
		detect := medik8sv1alpha1.DetectOnlyModeEnabled
		config.Spec.DetectOnlyMode = &detect
	}
	Expect(k8sClient.Create(ctx, config)).To(Succeed())

	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: envClaimName("node")}}
	Expect(k8sClient.Create(ctx, node)).To(Succeed())
	envClaimAssign(node, config, blockpernode.Active)

	fixture := &cleanupFixture{node: node, config: config, namespace: namespace}
	request := &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: namespace},
	}
	Expect(k8sClient.Create(ctx, request)).To(Succeed())
	fixture.request = request

	// The finalizer precedes every Node change.
	live := envClaimLiveRequest(request)
	live.Finalizers = append(live.Finalizers, SBRRemediationFinalizer)
	Expect(k8sClient.Update(ctx, live)).To(Succeed())

	if options.cordoned || options.tainted {
		liveNode := envClaimLiveNode(node.Name)
		record := noderestrictions.Record{}
		if options.cordoned {
			liveNode.Spec.Unschedulable = true
			record.CordonOwnerUID = request.UID
		}
		if options.tainted {
			liveNode.Spec.Taints = append(liveNode.Spec.Taints, corev1.Taint{
				Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown", Effect: corev1.TaintEffectNoExecute,
			})
			record.OOSOwnerUID = request.UID
		}
		encoded, err := record.Encode()
		Expect(err).NotTo(HaveOccurred())
		if liveNode.Annotations == nil {
			liveNode.Annotations = map[string]string{}
		}
		liveNode.Annotations[noderestrictions.AnnotationKey] = encoded
		Expect(k8sClient.Update(ctx, liveNode)).To(Succeed())
	}

	// Seed the saved identities, the acceptance, and the optional state in
	// one status write, at the required policy boundaries.
	live = envClaimLiveRequest(request)
	live.Status.NodeUID = node.UID
	live.Status.ConfigUID = config.UID
	if !options.unaccepted {
		transition := metav1.Time{Time: time.Now().Add(-options.acceptedAgo)}
		live.Status.Conditions = append(live.Status.Conditions, metav1.Condition{
			Type:               string(medik8sv1alpha1.SBRRemediationConditionAccepted),
			Status:             metav1.ConditionTrue,
			Reason:             reasonPeerConfirmedCordon,
			Message:            "A peer confirmed the cordon of the target Node",
			LastTransitionTime: transition,
			ObservedGeneration: live.Generation,
		})
	}
	if options.confirmedAgo != 0 {
		live.Status.OOSConfirmedAt = &metav1.Time{Time: time.Now().Add(-options.confirmedAgo)}
	}
	if options.terminal != "" {
		cleanupSeedTerminal(live, options.terminal, "seeded terminal result")
	}
	Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
	return fixture
}

// cleanupSeedTerminal writes the five terminal conditions on the request.
func cleanupSeedTerminal(request *medik8sv1alpha1.StorageBasedRemediation, reason, message string) {
	for _, terminal := range []struct {
		conditionType medik8sv1alpha1.SBRRemediationConditionType
		status        metav1.ConditionStatus
	}{
		{medik8sv1alpha1.SBRRemediationConditionFencingSucceeded, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionSucceeded, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionReady, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionProcessing, metav1.ConditionFalse},
		{medik8sv1alpha1.SBRRemediationConditionFencingInProgress, metav1.ConditionFalse},
	} {
		request.Status.Conditions = append(request.Status.Conditions, metav1.Condition{
			Type:               string(terminal.conditionType),
			Status:             terminal.status,
			Reason:             reason,
			Message:            message,
			LastTransitionTime: metav1.Time{Time: time.Now()},
			ObservedGeneration: request.Generation,
		})
	}
}

// cleanupPeer builds a peer reconciler for the fixture, the same way the
// claim specs build theirs.
func cleanupPeer(fixture *cleanupFixture) *SBRRemediationReconciler {
	return cleanupReconcilerFor(fixture, "cleanup-peer-node")
}

// cleanupReconcilerFor builds a reconciler that believes it runs on the
// given Node, against an uncontrolled live API.
func cleanupReconcilerFor(fixture *cleanupFixture, ownNodeName string) *SBRRemediationReconciler {
	claimFixture := &envClaimFixture{
		node:   fixture.node,
		config: fixture.config,
	}
	return envClaimReconciler(claimFixture, ownNodeName)
}

// cleanupPass drives the reconciler once through Reconcile, the public
// entry of the controller.
func cleanupPass(
	r *SBRRemediationReconciler, fixture *cleanupFixture,
) (ctrl.Result, error) {
	return r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
		Namespace: fixture.namespace, Name: fixture.request.Name,
	}})
}

// cleanupRequireNoResult asserts that the stored request carries no
// terminal result and no confirmation time.
func cleanupRequireNoResult(fixture *cleanupFixture, messages ...interface{}) {
	live := envClaimLiveRequest(fixture.request)
	Expect(live.Status.OOSConfirmedAt).To(BeNil())
	cleanupRequireNoTerminal(fixture, messages...)
}

// cleanupRequireNoTerminal asserts that the stored request carries no
// terminal result, whatever its saved confirmation time is.
func cleanupRequireNoTerminal(fixture *cleanupFixture, messages ...interface{}) {
	live := envClaimLiveRequest(fixture.request)
	for _, conditionType := range []medik8sv1alpha1.SBRRemediationConditionType{
		medik8sv1alpha1.SBRRemediationConditionSucceeded,
		medik8sv1alpha1.SBRRemediationConditionFencingSucceeded} {
		ExpectWithOffset(1, live.GetCondition(conditionType)).To(BeNil(),
			append(messages, fmt.Sprintf("no terminal condition %s may exist", conditionType))...)
	}
}

// cleanupRequireResult asserts the five terminal conditions with the reason
// exist together on the stored request.
func cleanupRequireResult(fixture *cleanupFixture, reason string) {
	live := envClaimLiveRequest(fixture.request)
	for _, expected := range []struct {
		conditionType medik8sv1alpha1.SBRRemediationConditionType
		status        metav1.ConditionStatus
	}{
		{medik8sv1alpha1.SBRRemediationConditionFencingSucceeded, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionSucceeded, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionReady, metav1.ConditionTrue},
		{medik8sv1alpha1.SBRRemediationConditionProcessing, metav1.ConditionFalse},
		{medik8sv1alpha1.SBRRemediationConditionFencingInProgress, metav1.ConditionFalse},
	} {
		condition := live.GetCondition(expected.conditionType)
		Expect(condition).NotTo(BeNil(), "condition %s must exist",
			expected.conditionType)
		Expect(condition.Status).To(Equal(expected.status))
		Expect(condition.Reason).To(Equal(reason))
		Expect(condition.ObservedGeneration).To(Equal(live.Generation))
	}
	// The saved identities, the acceptance, and the confirmation time
	// survive the terminal write.
	Expect(live.Status.NodeUID).To(Equal(fixture.node.UID))
	Expect(live.Status.ConfigUID).To(Equal(fixture.config.UID))
	Expect(live.Status.OOSConfirmedAt).NotTo(BeNil())
}

// cleanupExactTaint returns the exact OutOfService taint of the Node.
func cleanupExactTaint(node *corev1.Node) *corev1.Taint {
	for i := range node.Spec.Taints {
		taint := node.Spec.Taints[i]
		if taint.Key == corev1.TaintNodeOutOfService &&
			taint.Effect == corev1.TaintEffectNoExecute {
			return &node.Spec.Taints[i]
		}
	}
	return nil
}

// cleanupPod creates a Pod assigned to the Node for the scan to observe.
func cleanupPod(fixture *cleanupFixture, name string, options ...func(*corev1.Pod)) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: fixture.namespace},
		Spec: corev1.PodSpec{
			NodeName: fixture.node.Name,
			Containers: []corev1.Container{{
				Name:  "workload",
				Image: "example.test/workload",
			}},
		},
	}
	for _, option := range options {
		option(pod)
	}
	Expect(k8sClient.Create(ctx, pod)).To(Succeed())
	return pod
}

// cleanupTerminating keeps a created object present while it deletes.
func cleanupTerminating(object client.Object) {
	object.SetFinalizers(append(object.GetFinalizers(), "test.medik8s.io/hold"))
	Expect(k8sClient.Update(ctx, object)).To(Succeed())
	Expect(k8sClient.Delete(ctx, object)).To(Succeed())
}

// cleanupVolumeAttachment creates a VolumeAttachment for the Node that uses
// a distinct volume. An empty volume name attaches inline.
func cleanupVolumeAttachment(fixture *cleanupFixture, name, volumeName string) *storagev1.VolumeAttachment {
	attachment := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: storagev1.VolumeAttachmentSpec{
			NodeName: fixture.node.Name,
			Attacher: "csi.cleanup.example.test",
		},
	}
	if volumeName != "" {
		attachment.Spec.Source.PersistentVolumeName = &volumeName
	} else {
		attachment.Spec.Source.InlineVolumeSpec = &corev1.PersistentVolumeSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
		}
	}
	Expect(k8sClient.Create(ctx, attachment)).To(Succeed())
	return attachment
}

// cleanupPersistentVolume creates a CSI volume the probe chain can use.
func cleanupPersistentVolume(name, driver string, claim *corev1.PersistentVolumeClaim) *corev1.PersistentVolume {
	volume := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.PersistentVolumeSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
			VolumeMode:  &[]corev1.PersistentVolumeMode{corev1.PersistentVolumeBlock}[0],
			Capacity: corev1.ResourceList{
				corev1.ResourceStorage: resource.MustParse("1Gi"),
			},
			PersistentVolumeSource: corev1.PersistentVolumeSource{
				CSI: &corev1.CSIPersistentVolumeSource{Driver: driver, VolumeHandle: name},
			},
		},
	}
	if claim != nil {
		volume.Spec.ClaimRef = &corev1.ObjectReference{
			Kind:      "PersistentVolumeClaim",
			Namespace: claim.Namespace,
			Name:      claim.Name,
			UID:       claim.UID,
		}
	}
	Expect(k8sClient.Create(ctx, volume)).To(Succeed())
	return volume
}

// cleanupProbeChain creates the managed agent DaemonSet, its agent Pod, the
// ephemeral probe claim, the probe volume, and the probe attachment for the
// fixture's configuration and Node. The returned function breaks one link
// per call argument.
type cleanupProbeChain struct {
	daemonSet  *appsv1.DaemonSet
	agentPod   *corev1.Pod
	claim      *corev1.PersistentVolumeClaim
	volume     *corev1.PersistentVolume
	attachment *storagev1.VolumeAttachment
}

func cleanupCreateProbeChain(
	fixture *cleanupFixture, driver string, mutateAttachment ...func(*storagev1.VolumeAttachment),
) *cleanupProbeChain {
	chain := &cleanupProbeChain{}
	configurationUID := string(fixture.config.UID)

	claimTemplate := func() *corev1.PersistentVolumeClaimTemplate {
		return &corev1.PersistentVolumeClaimTemplate{
			ObjectMeta: metav1.ObjectMeta{},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
				Resources: corev1.VolumeResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
				},
			},
		}
	}
	chain.daemonSet = &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sbr-agent-" + fixture.config.Name,
			Namespace: fixture.config.Namespace,
			Labels:    map[string]string{blockpernode.ConfigurationUIDLabel: configurationUID},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "storage-based-remediation.medik8s.io/v1alpha1",
				Kind:       "StorageBasedRemediationConfig",
				Name:       fixture.config.Name,
				UID:        fixture.config.UID,
				Controller: k8sptr.To(true),
			}},
		},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "sbr-agent"},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"app":                              "sbr-agent",
						blockpernode.ConfigurationUIDLabel: configurationUID,
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "sbr-agent",
						Image: "example.test/sbr-agent:test",
					}},
					Volumes: []corev1.Volume{{
						Name: blockpernode.ProbeVolume,
						VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{
							VolumeClaimTemplate: claimTemplate(),
						}},
					}},
				},
			},
		},
	}
	Expect(k8sClient.Create(ctx, chain.daemonSet)).To(Succeed())

	claimName := "sbr-agent-" + fixture.config.Name + "-storage-probe"
	chain.agentPod = cleanupPod(fixture, "sbr-agent-"+fixture.config.Name, func(pod *corev1.Pod) {
		pod.Labels = map[string]string{
			"app":                              "sbr-agent",
			blockpernode.ConfigurationUIDLabel: configurationUID,
		}
		pod.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       "DaemonSet",
			Name:       chain.daemonSet.Name,
			UID:        chain.daemonSet.UID,
			Controller: k8sptr.To(true),
		}}
		pod.Spec.Volumes = []corev1.Volume{{
			Name: blockpernode.ProbeVolume,
			VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{
				VolumeClaimTemplate: claimTemplate(),
			}},
		}}
	})

	chain.claim = &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      claimName,
			Namespace: fixture.namespace,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1",
				Kind:       "Pod",
				Name:       chain.agentPod.Name,
				UID:        chain.agentPod.UID,
				Controller: k8sptr.To(true),
			}},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
			VolumeMode:  &[]corev1.PersistentVolumeMode{corev1.PersistentVolumeBlock}[0],
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
			},
		},
	}
	Expect(k8sClient.Create(ctx, chain.claim)).To(Succeed())

	chain.volume = cleanupPersistentVolume("cleanup-probe-"+fixture.node.Name, driver, chain.claim)
	update := &corev1.PersistentVolumeClaim{}
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(chain.claim), update)).To(Succeed())
	update.Spec.VolumeName = chain.volume.Name
	Expect(k8sClient.Update(ctx, update)).To(Succeed())
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(chain.claim), chain.claim)).To(Succeed())

	attachment := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "cleanup-probe-" + fixture.node.Name},
		Spec: storagev1.VolumeAttachmentSpec{
			NodeName: fixture.node.Name,
			Attacher: driver,
			Source: storagev1.VolumeAttachmentSource{
				PersistentVolumeName: &chain.volume.Name,
			},
		},
	}
	for _, mutate := range mutateAttachment {
		mutate(attachment)
	}
	Expect(k8sClient.Create(ctx, attachment)).To(Succeed())
	chain.attachment = attachment
	return chain
}

// cleanupSecondRequest seeds another accepted, bound request for the same
// target Node, in its own namespace, created after the fixture's request.
func cleanupSecondRequest(fixture *cleanupFixture, acceptedAgo time.Duration) *medik8sv1alpha1.StorageBasedRemediation {
	time.Sleep(1100 * time.Millisecond) // one tick of the creation-timestamp clock
	namespace := envClaimNamespace()
	request := &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{Name: fixture.node.Name, Namespace: namespace},
	}
	Expect(k8sClient.Create(ctx, request)).To(Succeed())
	live := envClaimLiveRequest(request)
	live.Finalizers = append(live.Finalizers, SBRRemediationFinalizer)
	Expect(k8sClient.Update(ctx, live)).To(Succeed())
	live = envClaimLiveRequest(request)
	live.Status.NodeUID = fixture.node.UID
	live.Status.ConfigUID = fixture.config.UID
	live.Status.Conditions = append(live.Status.Conditions, metav1.Condition{
		Type:               string(medik8sv1alpha1.SBRRemediationConditionAccepted),
		Status:             metav1.ConditionTrue,
		Reason:             reasonPeerConfirmedCordon,
		Message:            "Another peer confirmed the cordon of the target Node",
		LastTransitionTime: metav1.Time{Time: time.Now().Add(-acceptedAgo)},
		ObservedGeneration: live.Generation,
	})
	Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
	return request
}

// cleanupOnce wraps a filter so it handles only its first matching request.
func cleanupOnce(filter cleanupFilter) cleanupFilter {
	var (
		mu     sync.Mutex
		armed  = true
		result *http.Response
		failed error
	)
	return func(request *http.Request, base http.RoundTripper) (*http.Response, error, bool) {
		mu.Lock()
		defer mu.Unlock()
		if !armed {
			return nil, nil, false
		}
		result, failed, _ = filter(request, base)
		response, err, handled := result, failed, result != nil || failed != nil
		if handled {
			armed = false
		}
		return response, err, handled
	}
}

// ---------------------------------------------------------------------------
// Controlled HTTP transport: the specs inject permission failures, blocked
// lists, competing writes, and lost responses at the client boundary, and
// record every attempted operation.

// cleanupFilter is one rule of a controlled transport. A rule that reports
// handled ends the request with its response or error.
type cleanupFilter func(*http.Request, http.RoundTripper) (*http.Response, error, bool)

// cleanupTransport wraps a configured transport and audits the requests.
type cleanupTransport struct {
	mu      sync.Mutex
	base    http.RoundTripper
	filters []cleanupFilter
	audit   []cleanupAuditEntry
}

// cleanupAuditEntry is one attempted API operation.
type cleanupAuditEntry struct {
	method string
	path   string
	query  string
}

func (t *cleanupTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	t.mu.Lock()
	filters := slices.Clone(t.filters)
	t.mu.Unlock()

	t.mu.Lock()
	t.audit = append(t.audit, cleanupAuditEntry{
		method: request.Method, path: request.URL.Path, query: request.URL.RawQuery,
	})
	t.mu.Unlock()

	for _, filter := range filters {
		response, err, handled := filter(request, t.base)
		if handled {
			return response, err
		}
	}
	return t.base.RoundTrip(request)
}

// cleanupAddFilter appends a rule.
func (t *cleanupTransport) cleanupAddFilter(filter cleanupFilter) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.filters = append(t.filters, filter)
}

// cleanupEntries returns the audited operations, for debugging and for
// assertions that need the full picture.
func (t *cleanupTransport) cleanupEntries() []cleanupAuditEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.audit)
}

// cleanupCount counts the audited operations that match.
func (t *cleanupTransport) cleanupCount(method, pathContains string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	count := 0
	for _, entry := range t.audit {
		if entry.method == method && strings.Contains(entry.path, pathContains) {
			count++
		}
	}
	return count
}

// cleanupHasDeleteOn reports how many delete operations targeted the path.
func (t *cleanupTransport) cleanupHasDeleteOn(pathContains string) int {
	return t.cleanupCount(http.MethodDelete, pathContains)
}

// cleanupConfig returns a rest config whose transport the spec controls.
func (t *cleanupTransport) cleanupConfig() *rest.Config {
	return t.cleanupConfigFor(cfg)
}

// cleanupConfigFor returns a rest config for the given API whose transport
// the spec controls. The dedicated production-scope fixture passes its own
// API server here, so its controlled clients never read or write the shared
// suite API.
func (t *cleanupTransport) cleanupConfigFor(base *rest.Config) *rest.Config {
	wrapped := rest.CopyConfig(base)
	// The rewrites and the audit work on JSON bodies: protobuf negotiation
	// would defeat both.
	wrapped.ContentType = "application/json"
	wrapped.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		t.mu.Lock()
		t.base = rt
		t.mu.Unlock()
		return t
	}
	return wrapped
}

// cleanupControlledReconciler builds a peer reconciler whose every API
// operation runs through the controlled transport: the uncached reader, the
// client that writes the request status, and the typed Node writer.
func cleanupControlledReconciler(
	fixture *cleanupFixture, transport *cleanupTransport,
) (*SBRRemediationReconciler, *kubernetes.Clientset) {
	wrapped := transport.cleanupConfig()
	controlledClient, err := client.New(wrapped, client.Options{Scheme: k8sClient.Scheme()})
	Expect(err).NotTo(HaveOccurred())
	clientset, err := kubernetes.NewForConfig(wrapped)
	Expect(err).NotTo(HaveOccurred())

	r := &SBRRemediationReconciler{
		Gate:     testBoundaryGate(ginkgo.GinkgoT(), fixture.config.Namespace, controlledClient, SBRRemediationFinalizer),
		Client:   controlledClient,
		Scheme:   k8sClient.Scheme(),
		Recorder: record.NewFakeRecorder(64),
	}
	r.SetOwnNodeInfo(1, "cleanup-peer-node")
	r.SetSBRConfigRef(fixture.config.Name, fixture.config.Namespace)
	r.SetSBRDevices(nil, nil)
	r.SetBlockPerNode(controlledClient, noderestrictions.Writer{
		Nodes: clientset.CoreV1().Nodes(),
		Retry: noderestrictions.Retry{Attempts: 3, Delay: 10 * time.Millisecond, CallTimeout: 10 * time.Second},
	})
	return r, clientset
}

// cleanupFailWith answers matching requests with a Kubernetes API error.
func cleanupFailWith(method, pathContains string, code int) cleanupFilter {
	return func(request *http.Request, _ http.RoundTripper) (*http.Response, error, bool) {
		if request.Method != method || !strings.Contains(request.URL.Path, pathContains) {
			return nil, nil, false
		}
		body, err := json.Marshal(&metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    int32(code),
			Reason:  metav1.StatusReasonForbidden,
			Message: "injected by the controlled transport",
		})
		Expect(err).NotTo(HaveOccurred())
		return &http.Response{
			StatusCode: code,
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
		}, nil, true
	}
}

// cleanupBlockRequest holds the matching request until its context ends, as
// a stalled API read would.
func cleanupBlockRequest(method, pathContains string) cleanupFilter {
	block := func(request *http.Request, _ http.RoundTripper) (*http.Response, error, bool) {
		if request.Method != method || !strings.Contains(request.URL.Path, pathContains) {
			return nil, nil, false
		}
		<-request.Context().Done()
		return nil, request.Context().Err(), true
	}
	return block
}

// cleanupMutateOnStatusPatch runs the mutation once, before the first
// matching status write of the request continues to the API server: the
// competing change lands while that status patch is in flight, so the
// server rejects the patch against its stale resource version. The mutation
// fires on no other request, and it disarms after one use.
func cleanupMutateOnStatusPatch(mutate func()) cleanupFilter {
	var (
		mu    sync.Mutex
		armed = true
	)
	return func(request *http.Request, _ http.RoundTripper) (*http.Response, error, bool) {
		mu.Lock()
		defer mu.Unlock()
		if !armed {
			return nil, nil, false
		}
		if request.Method != http.MethodPatch ||
			!strings.Contains(request.URL.Path, "/storagebasedremediations/") ||
			!strings.HasSuffix(request.URL.Path, "/status") {
			return nil, nil, false
		}
		mutate()
		armed = false
		// The request continues to the server, whose version precondition
		// now produces the real conflict.
		return nil, nil, false
	}
}

// cleanupLoseResponse commits the request and then drops the response, so
// the write may have landed but the caller cannot know.
func cleanupLoseResponse(method, pathContains string) cleanupFilter {
	return func(request *http.Request, base http.RoundTripper) (*http.Response, error, bool) {
		if request.Method != method || !strings.Contains(request.URL.Path, pathContains) {
			return nil, nil, false
		}
		response, err := base.RoundTrip(request)
		if response != nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		}
		if err != nil {
			return response, err, true
		}
		return nil, io.ErrUnexpectedEOF, true
	}
}

// cleanupStallPodListAfter lets the matching request through, then rewrites
// the list to one item and an unshifting continuation token: the next page
// repeats the same token, and the repeated token itself is answered through
// a synthetic successful page, so the scanner abandons the read on its own
// repeated-token guard, through two accepted pages - never on an API error
// that would end the list for a different reason.
func cleanupStallPodList(nodeName string) cleanupFilter {
	const stuckToken = "cleanup-stuck-token"
	page := func(request *http.Request, base http.RoundTripper, token string) (*http.Response, error, bool) {
		if request.Method != http.MethodGet || !strings.Contains(request.URL.Path, "/api/v1/pods") ||
			!strings.Contains(request.URL.RawQuery, "fieldSelector=spec.nodeName%3D"+nodeName) {
			return nil, nil, false
		}
		response, err := base.RoundTrip(request)
		if err != nil {
			return response, err, true
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			return nil, err, true
		}
		list := &corev1.PodList{}
		if err := json.Unmarshal(body, list); err != nil {
			return nil, err, true
		}
		if len(list.Items) > 1 {
			list.Items = list.Items[:1]
		}
		list.Continue = token
		list.ResourceVersion = ""
		rewritten, err := json.Marshal(list)
		Expect(err).NotTo(HaveOccurred())
		return &http.Response{
			StatusCode: response.StatusCode,
			Body:       io.NopCloser(strings.NewReader(string(rewritten))),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
		}, nil, true
	}
	repeated := func() (*http.Response, error, bool) {
		// A synthetic successful page that carries the same token again:
		// the repeated-token guard must abandon the list here.
		list := &corev1.PodList{}
		list.Continue = stuckToken
		rewritten, err := json.Marshal(list)
		Expect(err).NotTo(HaveOccurred())
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(string(rewritten))),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
		}, nil, true
	}
	return func(request *http.Request, base http.RoundTripper) (*http.Response, error, bool) {
		if strings.Contains(request.URL.RawQuery, "continue="+stuckToken) {
			return repeated()
		}
		return page(request, base, stuckToken)
	}
}

// ---------------------------------------------------------------------------
// Manager harness: the watch and reporting specs run a real manager against
// the suite API and change API objects only.

// cleanupManager is one isolated manager with the BlockPerNode watches and
// the reporting worker of one reconciler.
type cleanupManager struct {
	manager    ctrl.Manager
	reconciler *SBRRemediationReconciler
	cancel     context.CancelFunc
	done       chan struct{}
	transport  *cleanupTransport
}

// startCleanupManager starts an isolated manager for the fixture: the cache
// is restricted to the fixture namespace, the listener ports are disabled,
// and the reconciler wires the BlockPerNode watches and the reporting
// worker. Decorators configure the controlled transport before the manager
// starts, so the first reconcile the informer schedules cannot slip past a
// filter the spec installs. The Drive helper still calls Reconcile directly,
// which the queue never sees. Every manager uses a unique controller name:
// the controller-runtime name registry is process-wide.
func startCleanupManager(
	fixture *cleanupFixture, controlled bool, decorate ...func(*cleanupTransport),
) *cleanupManager {
	cleanupManagerCount.Add(1)
	options := ctrl.Options{
		Scheme:  k8sClient.Scheme(),
		Metrics: server.Options{BindAddress: "0"},
		Cache: cache.Options{DefaultNamespaces: map[string]cache.Config{
			fixture.namespace: {},
		}},
	}
	mgr, err := ctrl.NewManager(cfg, options)
	Expect(err).NotTo(HaveOccurred())

	harness := &cleanupManager{manager: mgr}
	var nodeClient kubernetes.Interface
	if controlled {
		harness.transport = &cleanupTransport{}
		for _, decorateTransport := range decorate {
			decorateTransport(harness.transport)
		}
		wrapped := harness.transport.cleanupConfig()
		clientset, err := kubernetes.NewForConfig(wrapped)
		Expect(err).NotTo(HaveOccurred())
		nodeClient = clientset
	} else {
		clientset, err := kubernetes.NewForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		nodeClient = clientset
	}

	harness.reconciler = &SBRRemediationReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: record.NewFakeRecorder(256),
	}
	harness.reconciler.SetOwnNodeInfo(1, "cleanup-peer-node")
	harness.reconciler.SetSBRConfigRef(fixture.config.Name, fixture.config.Namespace)
	harness.reconciler.SetSBRDevices(nil, nil)
	if controlled {
		// The live reader of the reconciler runs through the controlled
		// transport, so the specs can block and audit every live read. The
		// queue side keeps the manager's cache: cached reads only select
		// the phases, and every decision reads live.
		controlledClient, err := client.New(harness.transport.cleanupConfig(),
			client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		harness.reconciler.SetBlockPerNode(controlledClient, noderestrictions.Writer{
			Nodes: nodeClient.CoreV1().Nodes(),
			Retry: noderestrictions.Retry{Attempts: 3, Delay: 10 * time.Millisecond, CallTimeout: 10 * time.Second},
		})
	} else {
		harness.reconciler.SetBlockPerNode(mgr.GetAPIReader(), noderestrictions.Writer{
			Nodes: nodeClient.CoreV1().Nodes(),
			Retry: noderestrictions.Retry{Attempts: 3, Delay: 10 * time.Millisecond, CallTimeout: 10 * time.Second},
		})
	}
	harness.reconciler.Gate = testBoundaryGate(ginkgo.GinkgoT(), fixture.config.Namespace, mgr.GetClient(), SBRRemediationFinalizer)
	Expect(harness.reconciler.SetupWithManager(mgr,
		fmt.Sprintf("cleanup-%d", cleanupManagerCount.Load()))).To(Succeed())

	managerCtx, cancel := context.WithCancel(ctx)
	harness.cancel = cancel
	harness.done = make(chan struct{})
	go func() {
		defer close(harness.done)
		_ = mgr.Start(managerCtx)
	}()
	Eventually(func() bool {
		return mgr.GetCache().WaitForCacheSync(managerCtx)
	}, 20*time.Second, 100*time.Millisecond).Should(BeTrue())
	return harness
}

// cleanupManagerNameCounter keeps the controller names of the isolated test
// managers unique: the controller-runtime registry is process-wide.
var cleanupManagerCount atomic.Int64

// startCleanupReportingWorker hosts one reporter's worker under an isolated
// manager, so the reporting specs exercise the real delivery path.
func startCleanupReportingWorker(r *SBRRemediationReconciler) (stop func()) {
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:  k8sClient.Scheme(),
		Metrics: server.Options{BindAddress: "0"},
	})
	Expect(err).NotTo(HaveOccurred())
	Expect(r.cleanupReports).NotTo(BeNil())
	Expect(mgr.Add(r.cleanupReports)).To(Succeed())
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.Start(workerCtx)
	}()
	return func() {
		cancel()
		<-done
	}
}

func (m *cleanupManager) Stop() {
	m.cancel()
	<-m.done
}

// cleanupEventRecorder returns a recorder whose Events the API server
// stores, on a clientset the spec may control, together with the shutdown
// of the recorder's broadcaster: the harness stops it after the reporting
// worker stops, so no spec leaks a sink watcher.
func cleanupEventRecorder(clientset *kubernetes.Clientset) (record.EventRecorder, func()) {
	broadcaster := record.NewBroadcaster()
	broadcaster.StartRecordingToSink(&cleanupEventSink{clientset: clientset})
	recorder := broadcaster.NewRecorder(k8sClient.Scheme(), corev1.EventSource{Component: "cleanup-test"})
	return recorder, broadcaster.Shutdown
}

// cleanupEventSink adapts the typed Event client to the recorder's sink, in
// the namespace of each Event.
type cleanupEventSink struct {
	clientset *kubernetes.Clientset
}

func (s *cleanupEventSink) Create(event *corev1.Event) (*corev1.Event, error) {
	return s.clientset.CoreV1().Events(event.Namespace).
		Create(context.Background(), event, metav1.CreateOptions{})
}

func (s *cleanupEventSink) Update(event *corev1.Event) (*corev1.Event, error) {
	return s.clientset.CoreV1().Events(event.Namespace).
		Update(context.Background(), event, metav1.UpdateOptions{})
}

func (s *cleanupEventSink) Patch(oldEvent *corev1.Event, data []byte) (*corev1.Event, error) {
	return s.clientset.CoreV1().Events(oldEvent.Namespace).
		Patch(context.Background(), oldEvent.Name, types.StrategicMergePatchType,
			data, metav1.PatchOptions{})
}

// cleanupStoredEvents lists the API-stored Events of the request.
func cleanupStoredEvents(fixture *cleanupFixture) []corev1.Event {
	live := envClaimLiveRequest(fixture.request)
	var events corev1.EventList
	Expect(k8sClient.List(ctx, &events,
		client.InNamespace(fixture.namespace),
		client.MatchingFields{"involvedObject.uid": string(live.UID)})).To(Succeed())
	matching := []corev1.Event{}
	for i := range events.Items {
		if events.Items[i].InvolvedObject.UID == live.UID {
			matching = append(matching, events.Items[i])
		}
	}
	return matching
}

// cleanupWatchRequest watches the request while body runs, and returns
// every modified version it observed.
func cleanupWatchRequest(fixture *cleanupFixture, body func()) []medik8sv1alpha1.StorageBasedRemediation {
	watchClient, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
	Expect(err).NotTo(HaveOccurred())
	live := envClaimLiveRequest(fixture.request)
	watcher, err := watchClient.Watch(ctx, &medik8sv1alpha1.StorageBasedRemediationList{},
		client.InNamespace(fixture.namespace),
		client.MatchingFields{"metadata.name": live.Name})
	Expect(err).NotTo(HaveOccurred())
	defer watcher.Stop()

	updates := []medik8sv1alpha1.StorageBasedRemediation{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for event := range watcher.ResultChan() {
			if event.Type == watch.Modified {
				if sbr, ok := event.Object.(*medik8sv1alpha1.StorageBasedRemediation); ok &&
					sbr.Name == live.Name {
					updates = append(updates, *sbr.DeepCopy())
				}
			}
		}
	}()

	body()
	time.Sleep(500 * time.Millisecond)
	watcher.Stop()
	<-done
	return updates
}

// cleanupRequireAtomicResult checks the five-condition contract in the
// watched version stream: the first observed version with any terminal
// condition contains all five values, and no observed version carries a
// partial set - whichever condition the publication wrote first.
func cleanupRequireAtomicResult(updates []medik8sv1alpha1.StorageBasedRemediation, reason string) {
	observedResults := 0
	for _, update := range updates {
		terminal := []struct {
			conditionType medik8sv1alpha1.SBRRemediationConditionType
			status        metav1.ConditionStatus
		}{
			{medik8sv1alpha1.SBRRemediationConditionFencingSucceeded, metav1.ConditionTrue},
			{medik8sv1alpha1.SBRRemediationConditionSucceeded, metav1.ConditionTrue},
			{medik8sv1alpha1.SBRRemediationConditionReady, metav1.ConditionTrue},
			{medik8sv1alpha1.SBRRemediationConditionProcessing, metav1.ConditionFalse},
			{medik8sv1alpha1.SBRRemediationConditionFencingInProgress, metav1.ConditionFalse},
		}
		present := 0
		for _, entry := range terminal {
			if update.GetCondition(entry.conditionType) != nil {
				present++
			}
		}
		if present == 0 {
			continue
		}
		observedResults++
		// From the first version that reports a result, all five conditions
		// must be present, with the reason and the expected status.
		Expect(present).To(Equal(len(terminal)),
			"the terminal result is one update: no partial set may appear")
		for _, entry := range terminal {
			condition := update.GetCondition(entry.conditionType)
			Expect(condition).NotTo(BeNil())
			Expect(condition.Status).To(Equal(entry.status))
			Expect(condition.Reason).To(Equal(reason))
		}
	}
	Expect(observedResults).To(BeNumerically(">", 0), "a terminal result must have been observed")
}
