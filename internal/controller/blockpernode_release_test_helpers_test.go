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

// Shared helpers of the "BlockPerNode release and access" Ginkgo groups. The
// releaseScope fixture gives the specs that need production watch scope a
// dedicated API server with its own objects: a cluster-wide orphan route must
// not process the unrelated fixtures that the shared suite API accumulates.
// The manager it starts uses the same default cluster-wide cache scope as
// the production peer manager: no DefaultNamespaces, no namespace selectors.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	rest "k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// releaseUnique keeps the object names of the release and orphan specs
// unique: the cluster-scoped Node names and the informer labels are
// process-wide.
var releaseUnique int

func releaseName(kind string) string {
	releaseUnique++
	return fmt.Sprintf("release-%s-%d", kind, releaseUnique)
}

// releaseScope is one dedicated API server with a BlockPerNode configuration
// in its own configuration namespace, and two more namespaces for requests
// and workloads outside it.
type releaseScope struct {
	environment *envtest.Environment
	restConfig  *rest.Config
	admin       client.Client
	clientset   *kubernetes.Clientset
	ctx         context.Context
	cancel      context.CancelFunc
	configNS    string
	requestNS   string
	workloadNS  string
	config      *medik8sv1alpha1.StorageBasedRemediationConfig
	managers    []*releaseManager
}

// startReleaseScope creates the dedicated API server and its namespaces. It
// registers its cleanup before anything starts, so a failing spec still
// tears the API server down.
func startReleaseScope() *releaseScope {
	environment := &envtest.Environment{
		CRDDirectoryPaths:     []string{"../../config/crd/bases"},
		ErrorIfCRDPathMissing: true,
	}
	if getFirstFoundEnvTestBinaryDir() != "" {
		environment.BinaryAssetsDirectory = getFirstFoundEnvTestBinaryDir()
	}
	restConfig, err := environment.Start()
	Expect(err).NotTo(HaveOccurred())
	scope := &releaseScope{environment: environment, restConfig: restConfig}
	DeferCleanup(scope.Stop)

	scope.ctx, scope.cancel = context.WithCancel(ctx)

	scheme := k8sruntime.NewScheme()
	for _, add := range []func(*k8sruntime.Scheme) error{
		medik8sv1alpha1.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme,
		batchv1.AddToScheme, storagev1.AddToScheme, rbacv1.AddToScheme,
	} {
		Expect(add(scheme)).To(Succeed())
	}
	admin, err := client.New(restConfig, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
	scope.admin = admin
	clientset, err := kubernetes.NewForConfig(restConfig)
	Expect(err).NotTo(HaveOccurred())
	scope.clientset = clientset

	for _, name := range []string{"cfg", "req", "work"} {
		namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: releaseName(name + "-ns")}}
		switch name {
		case "cfg":
			scope.configNS = namespace.Name
		case "req":
			namespace.Name = "openshift-workload-availability-" + namespace.Name
			scope.requestNS = namespace.Name
		case "work":
			scope.workloadNS = namespace.Name
		}
		Expect(admin.Create(scope.ctx, namespace)).To(Succeed())
	}

	mode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: releaseName("cfg"), Namespace: scope.configNS},
		Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
			SharedStorageVolumeMode: &mode,
			SharedStorageClass:      "release-sc",
			PeerCordonDelay:         &metav1.Duration{Duration: time.Millisecond},
			PeerOOSDelay:            &metav1.Duration{Duration: time.Millisecond},
		},
	}
	Expect(admin.Create(scope.ctx, config)).To(Succeed())
	scope.config = config
	return scope
}

// Stop cancels every manager the scope started, awaits each exit, removes
// the finalizers it seeded, and stops the API server. Canceling the managers
// first, and awaiting their exit before the API stops, keeps shutdowns
// clean; the finalizer pass keeps deleting objects from blocking the API
// server's own stop.
func (s *releaseScope) Stop() {
	for _, harness := range s.managers {
		harness.Stop()
	}
	if s.cancel != nil {
		s.cancel()
	}
	requests := &medik8sv1alpha1.StorageBasedRemediationList{}
	if err := s.admin.List(context.Background(), requests); err == nil {
		for i := range requests.Items {
			live := &requests.Items[i]
			kept := []string{}
			for _, finalizer := range live.Finalizers {
				if finalizer != SBRRemediationFinalizer && finalizer != "test.medik8s.io/hold" {
					kept = append(kept, finalizer)
				}
			}
			if len(kept) != len(live.Finalizers) {
				live.Finalizers = kept
				_ = s.admin.Update(context.Background(), live)
			}
		}
	}
	Expect(s.environment.Stop()).To(Succeed())
}

// releaseNode creates a Node in the scope, actively assigned to the
// configuration.
func (s *releaseScope) releaseNode(name string) *corev1.Node {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
	Expect(s.admin.Create(s.ctx, node)).To(Succeed())
	owner, err := json.Marshal(blockpernode.ConfigurationOwner{
		Version: 1, NodeUID: node.UID, ConfigUID: s.config.UID,
		OwnershipGeneration: "1", Phase: blockpernode.Active,
	})
	Expect(err).NotTo(HaveOccurred())
	live := s.releaseLiveNode(node.Name)
	if live.Annotations == nil {
		live.Annotations = map[string]string{}
	}
	live.Annotations[blockpernode.OwnerAnnotation] = string(owner)
	Expect(s.admin.Update(s.ctx, live)).To(Succeed())
	return s.releaseLiveNode(node.Name)
}

// releaseLiveNode reads the live Node of the scope.
func (s *releaseScope) releaseLiveNode(name string) *corev1.Node {
	node := &corev1.Node{}
	Expect(s.admin.Get(s.ctx, client.ObjectKey{Name: name}, node)).To(Succeed())
	return node
}

// releaseRequest creates a request for the Node in the given namespace of
// the scope, with the SBR finalizer and the saved bindings. A positive
// acceptedAgo seeds an acceptance with that age in seconds.
func (s *releaseScope) releaseRequest(node *corev1.Node, namespace string, acceptedAgo int64) *medik8sv1alpha1.StorageBasedRemediation {
	request := &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: namespace},
	}
	Expect(s.admin.Create(s.ctx, request)).To(Succeed())
	live := s.releaseLiveRequest(request)
	live.Finalizers = append(live.Finalizers, SBRRemediationFinalizer)
	Expect(s.admin.Update(s.ctx, live)).To(Succeed())
	live = s.releaseLiveRequest(request)
	live.Status.NodeUID = node.UID
	live.Status.ConfigUID = s.config.UID
	if acceptedAgo > 0 {
		live.Status.Conditions = append(live.Status.Conditions, metav1.Condition{
			Type:               string(medik8sv1alpha1.SBRRemediationConditionAccepted),
			Status:             metav1.ConditionTrue,
			Reason:             reasonPeerConfirmedCordon,
			Message:            "A peer confirmed the cordon of the target Node",
			LastTransitionTime: metav1.Time{Time: time.Now().Add(-time.Duration(acceptedAgo) * time.Second)},
			ObservedGeneration: live.Generation,
		})
	}
	Expect(s.admin.Status().Update(s.ctx, live)).To(Succeed())
	return s.releaseLiveRequest(request)
}

// releaseLiveRequest reads the live request of the scope.
func (s *releaseScope) releaseLiveRequest(request *medik8sv1alpha1.StorageBasedRemediation) *medik8sv1alpha1.StorageBasedRemediation {
	live := &medik8sv1alpha1.StorageBasedRemediation{}
	Expect(s.admin.Get(s.ctx, client.ObjectKeyFromObject(request), live)).To(Succeed())
	return live
}

// releaseDeleteRequest puts the scope's request into deletion and keeps the
// object observable with a test finalizer.
func (s *releaseScope) releaseDeleteRequest(request *medik8sv1alpha1.StorageBasedRemediation) {
	live := s.releaseLiveRequest(request)
	live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
	Expect(s.admin.Update(s.ctx, live)).To(Succeed())
	Expect(s.admin.Delete(s.ctx, s.releaseLiveRequest(request))).To(Succeed())
}

// releaseSeedRestrictions writes the restrictions and their owners on the
// Node in one update. An empty record with a Node that carries none leaves
// no annotation.
func (s *releaseScope) releaseSeedRestrictions(nodeName string, record noderestrictions.Record, cordoned bool, taints []corev1.Taint) {
	live := s.releaseLiveNode(nodeName)
	live.Spec.Unschedulable = cordoned
	if taints == nil {
		live.Spec.Taints = nil
	} else {
		live.Spec.Taints = append(live.Spec.Taints, taints...)
	}
	if record != (noderestrictions.Record{}) {
		encoded, err := record.Encode()
		Expect(err).NotTo(HaveOccurred())
		if live.Annotations == nil {
			live.Annotations = map[string]string{}
		}
		live.Annotations[noderestrictions.AnnotationKey] = encoded
	} else {
		delete(live.Annotations, noderestrictions.AnnotationKey)
	}
	Expect(s.admin.Update(s.ctx, live)).To(Succeed())
}

// releaseSeedAnnotation writes one annotation value on the live Node.
func (s *releaseScope) releaseSeedAnnotation(nodeName, key, value string) {
	live := s.releaseLiveNode(nodeName)
	if live.Annotations == nil {
		live.Annotations = map[string]string{}
	}
	if value == "" {
		delete(live.Annotations, key)
	} else {
		live.Annotations[key] = value
	}
	Expect(s.admin.Update(s.ctx, live)).To(Succeed())
}

// releaseSeedBoot seeds the boot unit's keyed cordon and its rejoin
// condition. An empty keyValue still sets the key: presence carries
// ownership, not the value.
func (s *releaseScope) releaseSeedBoot(nodeName, keyValue string, condition bool) {
	live := s.releaseLiveNode(nodeName)
	if live.Annotations == nil {
		live.Annotations = map[string]string{}
	}
	if _, keyed := live.Annotations[bootunit.RejoinCordonAnnotation]; keyed || keyValue != "" {
		live.Annotations[bootunit.RejoinCordonAnnotation] = keyValue
	}
	Expect(s.admin.Update(s.ctx, live)).To(Succeed())
	if condition {
		live = s.releaseLiveNode(nodeName)
		live.Status.Conditions = append(live.Status.Conditions, corev1.NodeCondition{
			Type:   bootunit.RejoinConditionType,
			Status: corev1.ConditionTrue,
			Reason: "BootUnit",
		})
		Expect(s.admin.Status().Update(s.ctx, live)).To(Succeed())
	}
}

// releaseRecord returns the decoded ownership record of the scope's Node.
func (s *releaseScope) releaseRecord(nodeName string) noderestrictions.Record {
	live := s.releaseLiveNode(nodeName)
	value, found := live.Annotations[noderestrictions.AnnotationKey]
	if !found {
		return noderestrictions.Record{}
	}
	record, err := noderestrictions.Decode(value)
	Expect(err).NotTo(HaveOccurred())
	return *record
}

// releaseHasCondition reports whether the scope's Node carries the condition.
func (s *releaseScope) releaseHasCondition(nodeName string, conditionType corev1.NodeConditionType) bool {
	live := s.releaseLiveNode(nodeName)
	for _, condition := range live.Status.Conditions {
		if condition.Type == conditionType {
			return true
		}
	}
	return false
}

// releaseManager is one manager of a release scope, started with the
// production cluster-wide cache scope and the BlockPerNode watches.
type releaseManager struct {
	manager    ctrl.Manager
	reconciler *SBRRemediationReconciler
	cancel     context.CancelFunc
	done       chan struct{}
	transport  *cleanupTransport
	nodes      noderestrictions.NodeClient
}

// startManager starts a manager with the production cache scope against the
// scope's API server. Controlled=true wires the live reader, the request
// writer, and the typed Node client through a controlled transport, so specs
// can audit and inject on every live API operation; the manager's cache
// keeps the direct configuration, like the production peer manager.
func (s *releaseScope) startManager(controlled bool) *releaseManager {
	return s.startManagerWithConfig(s.restConfig, controlled)
}

// startManagerWithConfig starts a manager against the scope's API server
// with the given REST configuration and the production cluster-wide cache
// scope: no DefaultNamespaces, no namespace selectors. The access specs
// pass the non-administrator configuration here.
func (s *releaseScope) startManagerWithConfig(base *rest.Config, controlled bool) *releaseManager {
	// The default cache is cluster-wide: DefaultNamespaces stays unset, the
	// same scope as the production peer manager.
	wrapped := rest.CopyConfig(base)
	mgr, err := ctrl.NewManager(wrapped, ctrl.Options{
		Scheme:  s.admin.Scheme(),
		Metrics: server.Options{BindAddress: "0"},
	})
	Expect(err).NotTo(HaveOccurred())

	harness := &releaseManager{manager: mgr}
	var nodeClient kubernetes.Interface
	if controlled {
		harness.transport = &cleanupTransport{}
		auditedConfig := harness.transport.cleanupConfigFor(wrapped)
		clientset, err := kubernetes.NewForConfig(auditedConfig)
		Expect(err).NotTo(HaveOccurred())
		nodeClient = clientset
	} else {
		clientset, err := kubernetes.NewForConfig(wrapped)
		Expect(err).NotTo(HaveOccurred())
		nodeClient = clientset
	}

	harness.reconciler = &SBRRemediationReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: cleanupEventRecorderFor(wrapped),
	}
	harness.reconciler.SetOwnNodeInfo(1, releaseName("peer-node"))
	harness.reconciler.SetSBRConfigRef(s.config.Name, s.configNS)
	harness.reconciler.SetSBRDevices(nil, nil)
	if controlled {
		controlledClient, err := client.New(harness.transport.cleanupConfigFor(wrapped),
			client.Options{Scheme: s.admin.Scheme()})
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
	harness.reconciler.Gate = testBoundaryGate(GinkgoT(), s.configNS, mgr.GetClient(), SBRRemediationFinalizer)
	Expect(harness.reconciler.SetupWithManager(mgr, releaseName("controller"))).To(Succeed())

	managerCtx, cancel := context.WithCancel(s.ctx)
	harness.cancel = cancel
	harness.done = make(chan struct{})
	go func() {
		defer close(harness.done)
		_ = mgr.Start(managerCtx)
	}()
	Eventually(func() bool {
		return mgr.GetCache().WaitForCacheSync(managerCtx)
	}, 20*time.Second, 100*time.Millisecond).Should(BeTrue())
	s.managers = append(s.managers, harness)
	return harness
}

// Stop cancels the manager and waits until it left.
func (m *releaseManager) Stop() {
	if m.cancel == nil {
		return
	}
	m.cancel()
	<-m.done
	m.cancel = nil
}

// cleanupEventRecorderFor returns a recorder whose Events the given API
// stores. The sink uses the scope's API server, never the shared suite API.
func cleanupEventRecorderFor(restConfig *rest.Config) record.EventRecorder {
	clientset, err := kubernetes.NewForConfig(restConfig)
	Expect(err).NotTo(HaveOccurred())
	broadcaster := record.NewBroadcaster()
	broadcaster.StartRecordingToSink(&cleanupEventSink{clientset: clientset})
	return broadcaster.NewRecorder(medik8sSchemeForEvents(), corev1.EventSource{Component: "release-test"})
}

// cleanupEventRecorderOnClientset is cleanupEventRecorder for a spec that
// supplies its own controlled clientset, so Event requests can fail through
// the transport.
func cleanupEventRecorderOnClientset(clientset *kubernetes.Clientset) record.EventRecorder {
	broadcaster := record.NewBroadcaster()
	broadcaster.StartRecordingToSink(&cleanupEventSink{clientset: clientset})
	return broadcaster.NewRecorder(medik8sSchemeForEvents(), corev1.EventSource{Component: "release-test"})
}

// medik8sSchemeForEvents registers the types the Event recorder needs.
func medik8sSchemeForEvents() *k8sruntime.Scheme {
	scheme := k8sruntime.NewScheme()
	Expect(corev1.AddToScheme(scheme)).To(Succeed())
	Expect(medik8sv1alpha1.AddToScheme(scheme)).To(Succeed())
	return scheme
}

// releaseFailNodeWrite answers matching Node writes with an API error:
// statusOnly selects the status-subresource write, and the default the
// main-resource write.
func releaseFailNodeWrite(nodeName string, statusOnly bool) cleanupFilter {
	return func(request *http.Request, _ http.RoundTripper) (*http.Response, error, bool) {
		isStatus := strings.HasSuffix(request.URL.Path, "/status")
		if request.Method != http.MethodPatch ||
			!strings.Contains(request.URL.Path, "/api/v1/nodes/"+nodeName) ||
			isStatus != statusOnly {
			return nil, nil, false
		}
		body, err := json.Marshal(&metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    http.StatusInternalServerError,
			Reason:  metav1.StatusReasonInternalError,
			Message: "injected by the release spec",
		})
		Expect(err).NotTo(HaveOccurred())
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Body:       io.NopCloser(strings.NewReader(string(body))),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
		}, nil, true
	}
}

// releaseMutateOnNodePatch runs the mutation once, before the first matching
// main-resource Node write continues to the API server: the competing change
// lands while that write is in flight, so the server rejects it against its
// stale resource version. The mutation fires on no other request, and it
// disarms after one use.
func releaseMutateOnNodePatch(nodeName string, mutate func()) cleanupFilter {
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
		if request.Method != http.MethodPatch || !strings.Contains(request.URL.Path, "/api/v1/nodes/"+nodeName) ||
			strings.Contains(request.URL.Path, "/status") {
			return nil, nil, false
		}
		mutate()
		armed = false
		return nil, nil, false
	}
}

// releaseMutateOnRequestPatch runs the mutation once, before the first
// matching main-resource request write continues to the API server: the
// competing change lands while that write is in flight, so the server
// rejects it against its stale resource version. Status-subresource writes
// never match.
func releaseMutateOnRequestPatch(mutate func()) cleanupFilter {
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
			strings.HasSuffix(request.URL.Path, "/status") {
			return nil, nil, false
		}
		mutate()
		armed = false
		return nil, nil, false
	}
}

// releaseWatchNodeObjects returns every modified Node version the API server
// reports while body runs, starting at fromResourceVersion. Each returned
// version is one committed write, so the count of versions is the count of
// writes the body caused.
func releaseWatchNodeObjects(clientset *kubernetes.Clientset, nodeName, fromResourceVersion string, body func()) []corev1.Node {
	watcher, err := clientset.CoreV1().Nodes().Watch(context.Background(), metav1.ListOptions{
		FieldSelector:   "metadata.name=" + nodeName,
		ResourceVersion: fromResourceVersion,
	})
	Expect(err).NotTo(HaveOccurred())
	defer watcher.Stop()

	updates := []corev1.Node{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for event := range watcher.ResultChan() {
			if event.Type != watch.Modified {
				continue
			}
			if node, ok := event.Object.(*corev1.Node); ok && node.Name == nodeName {
				updates = append(updates, *node.DeepCopy())
			}
		}
	}()
	body()
	time.Sleep(500 * time.Millisecond)
	watcher.Stop()
	<-done
	return updates
}

// releaseCountNodeWrites returns how many modified versions the body caused
// on the suite API's Node, from the given resourceVersion.
func releaseCountSuiteNodeWrites(nodeName, fromResourceVersion string, body func()) int {
	clientset, err := kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())
	return len(releaseWatchNodeObjects(clientset, nodeName, fromResourceVersion, body))
}

// releaseWatchedNodeObjects returns the suite API's modified Node versions,
// so specs can assert what a single committed write carried.
func releaseWatchedSuiteNodeObjects(nodeName, fromResourceVersion string, body func()) []corev1.Node {
	clientset, err := kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())
	return releaseWatchNodeObjects(clientset, nodeName, fromResourceVersion, body)
}
