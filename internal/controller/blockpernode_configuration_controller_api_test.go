package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

type storageAPIReader struct {
	client.Reader
	classFailure    bool
	beforeClassRead func()
}

func (r *storageAPIReader) Get(ctx context.Context, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
	if _, ok := object.(*storagev1.StorageClass); ok {
		if r.beforeClassRead != nil {
			r.beforeClassRead()
		}
		if r.classFailure {
			return apierrors.NewForbidden(storagev1.Resource("storageclasses"), key.Name, fmt.Errorf("injected class read failure"))
		}
	}
	return r.Reader.Get(ctx, key, object, options...)
}

type filteredPodClient struct {
	client.Client
	pods client.Reader
}

func (c *filteredPodClient) Get(ctx context.Context, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
	if _, ok := object.(*corev1.Pod); ok {
		return c.pods.Get(ctx, key, object, options...)
	}
	return c.Client.Get(ctx, key, object, options...)
}
func (c *filteredPodClient) List(ctx context.Context, list client.ObjectList, options ...client.ListOption) error {
	if _, ok := list.(*corev1.PodList); ok {
		return c.pods.List(ctx, list, options...)
	}
	return c.Client.List(ctx, list, options...)
}

type reportConflictClient struct {
	client.Client
	beforeReport func(context.Context)
}

func (c *reportConflictClient) Status() client.SubResourceWriter {
	return &reportConflictWriter{SubResourceWriter: c.Client.Status(), owner: c}
}

type reportConflictWriter struct {
	client.SubResourceWriter
	owner *reportConflictClient
}

func (w *reportConflictWriter) Update(ctx context.Context, object client.Object, options ...client.SubResourceUpdateOption) error {
	config, ok := object.(*api.StorageBasedRemediationConfig)
	if ok && config.Status.StorageValidation != nil && w.owner.beforeReport != nil {
		callback := w.owner.beforeReport
		w.owner.beforeReport = nil
		callback(ctx)
		return apierrors.NewConflict(schema.GroupResource{Group: api.GroupVersion.Group, Resource: "storagebasedremediationconfigs"}, config.Name, fmt.Errorf("injected status conflict"))
	}
	return w.SubResourceWriter.Update(ctx, object, options...)
}

type storageAPIFixture struct {
	t      *testing.T
	ctx    context.Context
	c      client.Client
	r      *StorageBasedRemediationConfigReconciler
	reader *storageAPIReader
	config *api.StorageBasedRemediationConfig
	class  *storagev1.StorageClass
	logs   *bytes.Buffer
}

func (f *storageAPIFixture) create(object client.Object) {
	f.t.Helper()
	if err := f.c.Create(f.ctx, object); err != nil {
		f.t.Fatalf("create %T: %v", object, err)
	}
}
func (f *storageAPIFixture) reconcile() {
	f.t.Helper()
	if _, err := f.r.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(f.config)}); err != nil {
		f.t.Fatalf("reconcile configuration: %v", err)
	}
	if err := f.c.Get(f.ctx, client.ObjectKeyFromObject(f.config), f.config); err != nil {
		f.t.Fatal(err)
	}
}
func (f *storageAPIFixture) saveSpec() {
	f.t.Helper()
	if err := f.c.Update(f.ctx, f.config); err != nil {
		f.t.Fatal(err)
	}
}
func (f *storageAPIFixture) condition(kind api.SBRConfigConditionType, status metav1.ConditionStatus, reason string) {
	f.t.Helper()
	got := f.config.GetCondition(kind)
	if got == nil || got.Status != status || got.Reason != reason {
		f.t.Fatalf("%s=%+v, want %s/%s", kind, got, status, reason)
	}
}
func (f *storageAPIFixture) expectLog(message string) {
	f.t.Helper()
	if !strings.Contains(f.logs.String(), message) {
		f.t.Fatalf("missing log %q in %s", message, f.logs)
	}
}
func (f *storageAPIFixture) target(name string) *corev1.Node {
	node := watcherNode(f.config.Namespace + "-" + name)
	node.UID = ""
	node.Labels["configuration"] = f.config.Namespace
	f.create(&node)
	return &node
}
func (f *storageAPIFixture) producer(node *corev1.Node) (*appsv1.DaemonSet, *corev1.Pod, *corev1.PersistentVolumeClaim, *corev1.PersistentVolume) {
	f.t.Helper()
	daemon := f.r.buildDaemonSet(f.config, "agent:test")
	setProbeClassMarker(daemon, f.class.UID)
	daemon.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(f.config, api.GroupVersion.WithKind("StorageBasedRemediationConfig"))}
	f.create(daemon)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-" + f.config.Namespace, Namespace: f.config.Namespace, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(daemon, appsv1.SchemeGroupVersion.WithKind("DaemonSet"))}}, Spec: *daemon.Spec.Template.Spec.DeepCopy()}
	pod.Spec.NodeName = node.Name
	f.create(pod)
	var template *corev1.PersistentVolumeClaimTemplate
	for _, volume := range pod.Spec.Volumes {
		if volume.Name == blockpernode.ProbeVolume {
			template = volume.Ephemeral.VolumeClaimTemplate
		}
	}
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: pod.Name + "-" + blockpernode.ProbeVolume, Namespace: pod.Namespace, Annotations: map[string]string{probeClassUIDMarker: string(f.class.UID)}, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(pod, corev1.SchemeGroupVersion.WithKind("Pod"))}}, Spec: *template.Spec.DeepCopy()}
	claim.Spec.VolumeName = "pv-" + f.config.Namespace
	f.create(claim)
	claim.Status.Phase = corev1.ClaimBound
	if err := f.c.Status().Update(f.ctx, claim); err != nil {
		f.t.Fatal(err)
	}
	pv := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: claim.Spec.VolumeName}, Spec: corev1.PersistentVolumeSpec{Capacity: claim.Spec.Resources.Requests, AccessModes: claim.Spec.AccessModes, VolumeMode: claim.Spec.VolumeMode, StorageClassName: f.class.Name, ClaimRef: &corev1.ObjectReference{Namespace: claim.Namespace, Name: claim.Name, UID: claim.UID}, PersistentVolumeSource: corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "driver.example.test", VolumeHandle: claim.Name}}}}
	f.create(pv)
	return daemon, pod, claim, pv
}
func (f *storageAPIFixture) receipt(node, host *corev1.Node, agent *corev1.Pod, claim *corev1.PersistentVolumeClaim, success bool) *corev1.Pod {
	f.t.Helper()
	groups, _ := watcherGroups(f.config, []corev1.Node{*node})
	assignment := blockpernode.WatcherTargets{Version: 1, ConfigUID: f.config.UID, Group: groups[0].ID, Targets: []blockpernode.WatcherTarget{{Name: node.Name, UID: node.UID, OwnershipGeneration: "earlier-generation", Probe: &blockpernode.ProbeMapping{AgentPodUID: agent.UID, ClaimName: claim.Name, ClaimUID: claim.UID, DevicePath: blockpernode.DevicePath(0)}}}}
	deployment, err := buildWatcherDeployment(f.config, assignment, []string{host.Name}, "watcher:test")
	if err != nil {
		f.t.Fatal(err)
	}
	deployment.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(f.config, api.GroupVersion.WithKind("StorageBasedRemediationConfig"))}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(deployment.Spec.Template.Spec.Containers[0].Env[0].Value), &metadata); err != nil {
		f.t.Fatal(err)
	}
	probe := metadata["targets"].([]any)[0].(map[string]any)["probe"].(map[string]any)
	probe["storageClassName"], probe["storageClassUID"] = f.class.Name, string(f.class.UID)
	encoded, _ := json.Marshal(metadata)
	deployment.Spec.Template.Spec.Containers[0].Env[0].Value = string(encoded)
	f.create(deployment)
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "receipt", Namespace: f.config.Namespace, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))}}, Spec: appsv1.ReplicaSetSpec{Selector: deployment.Spec.Selector.DeepCopy(), Template: *deployment.Spec.Template.DeepCopy()}}
	f.create(rs)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "watcher-receipt", Namespace: f.config.Namespace, Labels: deployment.Spec.Template.Labels, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}}, Spec: *rs.Spec.Template.Spec.DeepCopy()}
	pod.Spec.NodeName = host.Name
	f.create(pod)
	receipt := blockpernode.RawReadReceipt{ConfigurationUID: f.config.UID, StorageClassName: f.class.Name, StorageClassUID: f.class.UID, TargetNodeName: node.Name, TargetNodeUID: node.UID, ClaimName: claim.Name, ClaimUID: claim.UID}
	encoded, _ = json.Marshal(receipt)
	condition := corev1.PodCondition{Type: blockpernode.StorageReadValidated, Status: corev1.ConditionFalse, Reason: blockpernode.RawReadFailed, Message: string(encoded), LastProbeTime: metav1.Now(), LastTransitionTime: metav1.Now()}
	if success {
		condition.Status = corev1.ConditionTrue
		condition.Reason = "RawReadSucceeded"
	}
	pod.Status.Conditions = []corev1.PodCondition{condition}
	if err := f.c.Status().Update(f.ctx, pod); err != nil {
		f.t.Fatal(err)
	}
	return pod
}

func TestBlockPerNodeConfigurationControllerAPI(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is required for API checks")
	}
	environment := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	restConfig, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	}()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{api.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme, batchv1.AddToScheme, storagev1.AddToScheme, rbacv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	c, err := client.New(restConfig, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	serial := 0
	fixture := func(t *testing.T) *storageAPIFixture {
		serial++
		namespace := fmt.Sprintf("storage-report-%d", serial)
		config := watcherConfig()
		config.UID, config.Generation = "", 0
		config.Namespace = namespace
		config.Spec.SharedStorageClass = "class-" + namespace
		config.Spec.NodeSelector = map[string]string{"configuration": namespace}
		reader := &storageAPIReader{Reader: c}
		recorder := record.NewFakeRecorder(100)
		logs := &bytes.Buffer{}
		ctx := ctrl.LoggerInto(context.Background(), zap.New(zap.WriteTo(logs), zap.UseDevMode(true)))
		f := &storageAPIFixture{t: t, ctx: ctx, c: c, reader: reader, config: config, logs: logs}
		f.r = &StorageBasedRemediationConfigReconciler{Client: c, APIReader: reader, Scheme: scheme, Recorder: recorder, isOpenShift: ptr.To(false)}
		f.r.Gate = testBoundaryGate(t, namespace, c, StorageBasedRemediationConfigFinalizerName)
		f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})
		f.class = &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: config.Spec.SharedStorageClass}, Provisioner: "driver.example.test"}
		f.create(f.class)
		f.create(config)
		t.Cleanup(func() {
			var bindings rbacv1.ClusterRoleBindingList
			if err := c.List(context.Background(), &bindings, client.MatchingLabels{blockpernode.ConfigurationUIDLabel: string(config.UID)}); err != nil {
				t.Error(err)
			}
			for i := range bindings.Items {
				if err := c.Delete(context.Background(), &bindings.Items[i]); client.IgnoreNotFound(err) != nil {
					t.Error(err)
				}
			}
			current := &api.StorageBasedRemediationConfig{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(config), current); err == nil {
				current.Finalizers = nil
				if err := c.Update(context.Background(), current); err != nil {
					t.Error(err)
				}
				if err := c.Delete(context.Background(), current); client.IgnoreNotFound(err) != nil {
					t.Error(err)
				}
			}
		})
		t.Setenv(api.RelatedImageAgent, "agent:test")
		return f
	}
	t.Run("StorageGateRetiresExistingProducer", func(t *testing.T) {
		testStorageGateProducerRetirement(t, fixture)
	})
	t.Run("StorageGatePreservesRetirementEvidence", func(t *testing.T) {
		testStorageGateRetirementEvidence(t, fixture)
	})
	t.Run("StorageGatePreservesProducerGuards", func(t *testing.T) {
		testStorageGateProducerGuards(t, fixture)
	})
	t.Run("SetupReuseDuringStorageClassReadFailure", func(t *testing.T) {
		testStorageGateWatcherStatus(t, fixture)
	})
	t.Run("StorageGateRetainsSeveralProducers", func(t *testing.T) {
		testStorageGateSeveralProducers(t, fixture)
	})
	t.Run("StorageGatePrunesSharedWatcher", func(t *testing.T) {
		testStorageGateSharedWatcher(t, fixture)
	})
	t.Run("StorageMissingClassAndAPIError", func(t *testing.T) {
		f := fixture(t)
		f.config.Spec.SharedStorageClass = "absent"
		f.saveSpec()
		f.reconcile()
		f.expectLog("selected StorageClass does not exist")
		f.condition(api.SBRConfigConditionWatcherResourcesReady, metav1.ConditionUnknown, "StateUnavailable")
		if len(f.config.Status.Conditions) != 1 {
			t.Fatalf("unexpected configuration conditions: %+v", f.config.Status.Conditions)
		}
		if err := c.Get(f.ctx, client.ObjectKey{Namespace: f.config.Namespace, Name: "sbr-agent-" + f.config.Name}, &appsv1.DaemonSet{}); !apierrors.IsNotFound(err) {
			t.Fatalf("producer exists: %v", err)
		}
		f.reader.classFailure = true
		f.reconcile()
		f.expectLog("cannot read the selected StorageClass")
	})
	t.Run("StorageNoDynamicProvisioner", func(t *testing.T) {
		f := fixture(t)
		class := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: f.class.Name + "-static"}, Provisioner: "kubernetes.io/no-provisioner"}
		f.create(class)
		f.config.Spec.SharedStorageClass = class.Name
		f.saveSpec()
		f.reconcile()
		f.expectLog("BlockPerNode requires dynamic provisioning")
		if result := f.config.Status.StorageValidation; result == nil || result.StorageClassUID != "" {
			t.Fatalf("rejected class has a validated binding: %+v", result)
		}
	})
	t.Run("TopologyAndStoredTemplate", func(t *testing.T) {
		for index, mode := range []*storagev1.VolumeBindingMode{nil, ptr.To(storagev1.VolumeBindingImmediate), ptr.To(storagev1.VolumeBindingWaitForFirstConsumer)} {
			t.Run(fmt.Sprintf("binding-%d", index), func(t *testing.T) {
				f := fixture(t)
				class := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: f.class.Name + "-topology"}, Provisioner: "driver.example.test", VolumeBindingMode: mode, AllowedTopologies: []corev1.TopologySelectorTerm{{MatchLabelExpressions: []corev1.TopologySelectorLabelRequirement{{Key: corev1.LabelTopologyZone, Values: []string{"a"}}}}}}
				f.create(class)
				f.class = class
				f.config.Spec.SharedStorageClass = class.Name
				f.saveSpec()
				f.reconcile()
				daemon := &appsv1.DaemonSet{}
				if err := c.Get(f.ctx, client.ObjectKey{Namespace: f.config.Namespace, Name: "sbr-agent-" + f.config.Name}, daemon); err != nil {
					t.Fatal(err)
				}
				before := daemon.DeepCopy()
				f.reconcile()
				if err := c.Get(f.ctx, client.ObjectKeyFromObject(daemon), daemon); err != nil || !reflect.DeepEqual(before.Spec, daemon.Spec) || before.Generation != daemon.Generation {
					t.Fatalf("stored template changed: %v", err)
				}
				warnings := strings.Count(f.logs.String(), "Immediate binding with allowedTopologies can limit BlockPerNode probe placement")
				wanted := 0
				if mode == nil || *mode == storagev1.VolumeBindingImmediate {
					wanted = 1
				}
				if warnings != wanted {
					t.Fatalf("topology warnings=%d mode=%v, want %d", warnings, mode, wanted)
				}
				actual := &storagev1.StorageClass{}
				if err := c.Get(f.ctx, client.ObjectKeyFromObject(class), actual); err != nil || !reflect.DeepEqual(class, actual) {
					t.Fatalf("class changed: %v", err)
				}
			})
		}
	})
	t.Run("RunningAgentDoesNotEstablishRemoteRead", func(t *testing.T) {
		f := fixture(t)
		node := f.target("target")
		_, pod, claim, _ := f.producer(node)
		event := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Name: "current-agent", Namespace: pod.Namespace},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID},
			Reason:         "FailedMapVolume",
			Message:        "device mapping failed for the current agent",
			Type:           corev1.EventTypeWarning,
		}
		stale := event.DeepCopy()
		stale.Name = "previous-agent"
		stale.InvolvedObject.UID = "previous-agent"
		stale.Message = "device mapping failed for a previous agent"
		f.create(event)
		f.create(stale)
		f.reconcile()
		f.expectLog(event.Message)
		if strings.Contains(f.logs.String(), stale.Message) {
			t.Fatal("logged an attachment Event for a replaced agent Pod")
		}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "sbr-agent", Image: "agent:test", ImageID: "image", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.Now()}}}}
		if err := c.Status().Update(f.ctx, pod); err != nil {
			t.Fatal(err)
		}
		f.reconcile()
		f.expectLog("Agent container is running with the BlockPerNode probe device")
		if f.config.Status.StorageValidation.ConcurrentReadable != nil {
			t.Fatal("running container established remote reads")
		}
		claim.Status.Phase = corev1.ClaimLost
		if err := c.Status().Update(f.ctx, claim); err != nil {
			t.Fatal(err)
		}
		f.reconcile()
		f.expectLog("BlockPerNode probe claim is not usable")
	})
	t.Run("ReadableRetainedAcrossReplacementOutageAndClassUncertainty", func(t *testing.T) {
		f := fixture(t)
		node := f.target("target")
		host := f.target("host")
		delete(host.Labels, "configuration")
		if err := c.Update(f.ctx, host); err != nil {
			t.Fatal(err)
		}
		daemon, agent, claim, _ := f.producer(node)
		watcher := f.receipt(node, host, agent, claim, true)
		f.reconcile()
		accepted := f.config.Status.StorageValidation.DeepCopy()
		if !ptr.Deref(accepted.ConcurrentReadable, false) || accepted.ProbedNodeCount != 1 || accepted.StorageClassUID != f.class.UID {
			t.Fatalf("read receipt not accepted: %+v", accepted)
		}
		// A different current assignment does not invalidate the historical raw read.
		if err := c.Delete(f.ctx, watcher); err != nil {
			t.Fatal(err)
		}
		f.target("new-target")
		f.config.Spec.WatchdogPath = "/dev/watchdog8"
		f.saveSpec()
		f.r = &StorageBasedRemediationConfigReconciler{Client: c, APIReader: f.reader, Scheme: scheme, isOpenShift: ptr.To(false)}
		f.r.Gate = testBoundaryGate(t, f.config.Namespace, c, StorageBasedRemediationConfigFinalizerName)
		f.reconcile()
		if !reflect.DeepEqual(accepted, f.config.Status.StorageValidation) {
			t.Fatalf("replacement or restart changed accepted read: %+v", f.config.Status.StorageValidation)
		}
		f.reader.classFailure = true
		f.reconcile()
		f.expectLog("cannot read the selected StorageClass")
		if !reflect.DeepEqual(accepted, f.config.Status.StorageValidation) {
			t.Fatal("failed class read removed historical success")
		}
		f.reader.classFailure = false
		if err := c.Delete(f.ctx, f.class); err != nil {
			t.Fatal(err)
		}
		f.reconcile()
		f.expectLog("selected StorageClass does not exist")
		if !reflect.DeepEqual(accepted, f.config.Status.StorageValidation) {
			t.Fatal("missing class removed historical success")
		}
		replacement := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: f.class.Name}, Provisioner: f.class.Provisioner}
		f.create(replacement)
		f.reconcile()
		if f.config.Status.StorageValidation.ConcurrentReadable != nil || f.config.Status.StorageValidation.StorageClassUID != replacement.UID || f.config.Status.StorageValidation.LastProbeTime != nil {
			t.Fatalf("class replacement reused success: %+v", f.config.Status.StorageValidation)
		}
		if err := c.Get(f.ctx, client.ObjectKeyFromObject(daemon), daemon); err != nil {
			t.Fatal(err)
		}
		if template := probeClaimTemplate(daemon); template == nil || template.Annotations[probeClassUIDMarker] != string(replacement.UID) {
			t.Fatalf("agent DaemonSet has no probe marker for replacement class %s", replacement.UID)
		}
	})
	t.Run("ReadableFailedAttemptThenSuccessfulRead", func(t *testing.T) {
		f := fixture(t)
		node := f.target("target")
		host := f.target("host")
		delete(host.Labels, "configuration")
		if err := c.Update(f.ctx, host); err != nil {
			t.Fatal(err)
		}
		_, agent, claim, _ := f.producer(node)
		watcher := f.receipt(node, host, agent, claim, false)
		f.reconcile()
		if value := f.config.Status.StorageValidation.ConcurrentReadable; value == nil || *value {
			t.Fatalf("actual failed read=%v", value)
		}
		watcher.Status.Conditions[0].Status = corev1.ConditionTrue
		watcher.Status.Conditions[0].Reason = "RawReadSucceeded"
		watcher.Status.Conditions[0].LastProbeTime = metav1.Now()
		if err := c.Status().Update(f.ctx, watcher); err != nil {
			t.Fatal(err)
		}
		f.reconcile()
		if !ptr.Deref(f.config.Status.StorageValidation.ConcurrentReadable, false) {
			t.Fatal("successful raw read did not replace failure")
		}
	})
	t.Run("DispatchNeverCreatesSharedStorage", func(t *testing.T) {
		f := fixture(t)
		f.reconcile()
		var claims corev1.PersistentVolumeClaimList
		if err := c.List(f.ctx, &claims, client.InNamespace(f.config.Namespace)); err != nil || len(claims.Items) != 0 {
			t.Fatalf("controller created shared claim: %v", err)
		}
		var jobs batchv1.JobList
		if err := c.List(f.ctx, &jobs, client.InNamespace(f.config.Namespace)); err != nil || len(jobs.Items) != 0 {
			t.Fatalf("controller created initializer: %v", err)
		}
		daemon := &appsv1.DaemonSet{}
		if err := c.Get(f.ctx, client.ObjectKey{Namespace: f.config.Namespace, Name: "sbr-agent-" + f.config.Name}, daemon); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, arg := range daemon.Spec.Template.Spec.Containers[0].Args {
			if arg == "--block-per-node=true" {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("BlockPerNode argument count=%d", count)
		}
	})
	t.Run("ReadableRejectsIncompleteProof", func(t *testing.T) {
		for _, scenario := range []string{"legacy marker", "same Node", "foreign class", "wrong claim UID", "ordinary Ready", "wrong configuration"} {
			t.Run(scenario, func(t *testing.T) {
				f := fixture(t)
				node := f.target("target")
				host := f.target("host")
				delete(host.Labels, "configuration")
				if err := c.Update(f.ctx, host); err != nil {
					t.Fatal(err)
				}
				_, agent, claim, _ := f.producer(node)
				if scenario == "same Node" {
					host = node
				}
				watcher := f.receipt(node, host, agent, claim, true)
				if scenario == "legacy marker" {
					delete(claim.Annotations, probeClassUIDMarker)
					if err := c.Update(f.ctx, claim); err != nil {
						t.Fatal(err)
					}
				}
				if scenario == "ordinary Ready" {
					watcher.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
				} else if scenario != "legacy marker" && scenario != "same Node" {
					var receipt blockpernode.RawReadReceipt
					if err := json.Unmarshal([]byte(watcher.Status.Conditions[0].Message), &receipt); err != nil {
						t.Fatal(err)
					}
					switch scenario {
					case "foreign class":
						receipt.StorageClassUID = "old-class"
					case "wrong claim UID":
						receipt.ClaimUID = "old-claim"
					case "wrong configuration":
						receipt.ConfigurationUID = "old-configuration"
					}
					encoded, _ := json.Marshal(receipt)
					watcher.Status.Conditions[0].Message = string(encoded)
				}
				if err := c.Status().Update(f.ctx, watcher); err != nil {
					t.Fatal(err)
				}
				f.reconcile()
				if f.config.Status.StorageValidation.ConcurrentReadable != nil {
					t.Fatalf("%s established a raw read", scenario)
				}
				if scenario == "legacy marker" {
					observed := &corev1.PersistentVolumeClaim{}
					if err := c.Get(f.ctx, client.ObjectKeyFromObject(claim), observed); err != nil {
						t.Fatal(err)
					}
					if observed.Annotations[probeClassUIDMarker] != "" {
						t.Fatal("controller added a marker to an existing claim")
					}
				}
			})
		}
	})
	t.Run("StorageRetirementRunsBeforeMissingClassGate", func(t *testing.T) {
		f := fixture(t)
		node := f.target("target")
		ownerFor(f.config, node, "earlier-group")
		if err := c.Update(f.ctx, node); err != nil {
			t.Fatal(err)
		}
		daemon := f.r.buildDaemonSet(f.config, "agent:held")
		daemon.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(f.config, api.GroupVersion.WithKind("StorageBasedRemediationConfig"))}
		f.create(daemon)
		f.config.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Retiring, InventoryComplete: true, ReleaseChecks: []api.RetirementReleaseCheck{{NodeName: node.Name, NodeUID: string(node.UID), OwnershipGeneration: "generation"}}}
		if err := c.Status().Update(f.ctx, f.config); err != nil {
			t.Fatal(err)
		}
		delete(node.Labels, "configuration")
		if err := c.Update(f.ctx, node); err != nil {
			t.Fatal(err)
		}
		f.config.Spec.SharedStorageClass = "missing-after-deselection"
		f.saveSpec()
		f.reader.beforeClassRead = func() {
			f.reader.beforeClassRead = nil
			current := &corev1.Node{}
			if err := c.Get(f.ctx, client.ObjectKeyFromObject(node), current); err != nil {
				t.Fatal(err)
			}
			owner, err := blockpernode.DecodeOwner(current.Annotations[blockpernode.OwnerAnnotation])
			if err != nil || owner.Phase == blockpernode.Active {
				t.Fatalf("StorageClass lookup preceded Node retirement: %+v %v", owner, err)
			}
		}
		f.reconcile()
		if err := c.Get(f.ctx, client.ObjectKeyFromObject(node), node); err != nil {
			t.Fatal(err)
		}
		owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
		if err != nil || owner.Phase == blockpernode.Active {
			t.Fatalf("retirement did not start: %+v %v", owner, err)
		}
		observed := &appsv1.DaemonSet{}
		if err := c.Get(f.ctx, client.ObjectKeyFromObject(daemon), observed); err != nil || !reflect.DeepEqual(daemon.Spec, observed.Spec) {
			t.Fatalf("storage gate changed producer: %v", err)
		}
		f.expectLog("selected StorageClass does not exist")
	})
	t.Run("ReadableNameChangeAndLegacyUnboundValue", func(t *testing.T) {
		for _, scenario := range []string{"different name", "unbound value"} {
			t.Run(scenario, func(t *testing.T) {
				f := fixture(t)
				f.config.Status.StorageValidation = &api.StorageValidationStatus{ConcurrentReadable: ptr.To(true), StorageClassName: f.class.Name, StorageClassUID: f.class.UID, ProbedNodeCount: 1, LastProbeTime: ptr.To(metav1.Now()), Message: "earlier success"}
				if scenario == "unbound value" {
					f.config.Status.StorageValidation.StorageClassUID = ""
				}
				if err := c.Status().Update(f.ctx, f.config); err != nil {
					t.Fatal(err)
				}
				if scenario == "different name" {
					f.config.Spec.SharedStorageClass = "another-unresolved-class"
					f.saveSpec()
				}
				f.reconcile()
				value := f.config.Status.StorageValidation
				if value.ConcurrentReadable != nil || value.LastProbeTime != nil || value.ProbedNodeCount != 0 {
					t.Fatalf("known change or unbound value retained success: %+v", value)
				}
			})
		}
	})
	t.Run("ReadableOneReceiptSufficesForSeveralTargets", func(t *testing.T) {
		f := fixture(t)
		node := f.target("target")
		other := f.target("zz-second-target")
		host := f.target("host")
		delete(host.Labels, "configuration")
		if err := c.Update(f.ctx, host); err != nil {
			t.Fatal(err)
		}
		_, agent, claim, _ := f.producer(node)
		// Keep the earlier group until the report is stored. It need not match the current assignment.
		f.config.Spec.WatcherGroupSize = ptr.To[int32](1)
		f.saveSpec()
		f.receipt(node, host, agent, claim, true)
		f.reconcile()
		if !ptr.Deref(f.config.Status.StorageValidation.ConcurrentReadable, false) {
			t.Fatalf("one successful receipt did not validate the class while %s lacks a probe", other.Name)
		}
	})

	t.Run("StorageStatusConflictPreservesSiblingFields", func(t *testing.T) {
		f := fixture(t)
		conflict := &reportConflictClient{Client: c}
		conflict.beforeReport = func(ctx context.Context) {
			current := &api.StorageBasedRemediationConfig{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(f.config), current); err != nil {
				t.Fatal(err)
			}
			current.SetCondition(api.SBRConfigConditionType("SiblingCondition"), metav1.ConditionTrue, "SiblingReport", "The sibling controller owns this condition")
			current.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Released, InventoryComplete: true}
			if err := c.Status().Update(ctx, current); err != nil {
				t.Fatal(err)
			}
		}
		f.r.Client = conflict
		f.reconcile()
		if status := f.config.Status.StorageValidation; status == nil || status.StorageClassUID != f.class.UID {
			t.Fatalf("report retry did not bind the StorageClass: %+v", status)
		}
		if f.config.GetCondition(api.SBRConfigConditionType("SiblingCondition")) == nil || f.config.Status.Retirement == nil || f.config.Status.Retirement.Phase != blockpernode.Released {
			t.Fatal("report retry removed sibling status")
		}
	})
	t.Run("StorageStatusConflictRejectsChangedConfiguration", func(t *testing.T) {
		f := fixture(t)
		conflict := &reportConflictClient{Client: c}
		conflict.beforeReport = func(ctx context.Context) {
			current := &api.StorageBasedRemediationConfig{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(f.config), current); err != nil {
				t.Fatal(err)
			}
			current.Spec.SharedStorageClass = "class-changed-during-status-write"
			if err := c.Update(ctx, current); err != nil {
				t.Fatal(err)
			}
		}
		f.r.Client = conflict
		_, err := f.r.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(f.config)})
		if !apierrors.IsConflict(err) {
			t.Fatalf("configuration change did not return a conflict: %v", err)
		}
		if err := c.Get(f.ctx, client.ObjectKeyFromObject(f.config), f.config); err != nil {
			t.Fatal(err)
		}
		if f.config.Status.StorageValidation != nil {
			t.Fatal("stale report reached status after class selection changed")
		}
		f.reconcile()
		f.expectLog("selected StorageClass does not exist")
		if f.config.Status.StorageValidation.StorageClassName != "class-changed-during-status-write" {
			t.Fatal("retry did not bind the new class selection")
		}
	})
	t.Run("MissingClassMarkerDoesNotReplaceExistingProducer", func(t *testing.T) {
		f := fixture(t)
		f.reconcile()
		daemon := &appsv1.DaemonSet{}
		key := client.ObjectKey{Namespace: f.config.Namespace, Name: "sbr-agent-" + f.config.Name}
		if err := c.Get(f.ctx, key, daemon); err != nil {
			t.Fatal(err)
		}
		setProbeClassMarker(daemon, "")
		if err := c.Update(f.ctx, daemon); err != nil {
			t.Fatal(err)
		}
		before := daemon.DeepCopy()
		f.reconcile()
		if err := c.Get(f.ctx, key, daemon); err != nil || !reflect.DeepEqual(before.Spec, daemon.Spec) || before.Generation != daemon.Generation {
			t.Fatalf("controller replaced producer solely for marker: %v", err)
		}
	})

	t.Run("ProbeDiscoveryFindsUnlabeledPodOutsideCache", func(t *testing.T) {
		f := fixture(t)
		node := f.target("target")
		_, pod, _, _ := f.producer(node)
		if len(pod.Labels) != 0 {
			t.Fatal("legacy Pod fixture must have no labels")
		}
		selector, err := labels.Parse(blockpernode.ConfigurationUIDLabel)
		if err != nil {
			t.Fatal(err)
		}
		podCache, err := cache.New(restConfig, cache.Options{Scheme: scheme, ByObject: map[client.Object]cache.ByObject{&corev1.Pod{}: {Label: selector}}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- podCache.Start(ctx) }()
		if _, err := podCache.GetInformer(ctx, &corev1.Pod{}); err != nil {
			t.Fatal(err)
		}
		if !podCache.WaitForCacheSync(ctx) {
			t.Fatal("Pod cache did not synchronize")
		}
		filtered := &filteredPodClient{Client: c, pods: podCache}
		var cached corev1.PodList
		if err := filtered.List(ctx, &cached, client.InNamespace(f.config.Namespace)); err != nil || len(cached.Items) != 0 {
			t.Fatalf("production filter did not exclude unlabeled Pod: %v", err)
		}
		f.r.Client = filtered
		f.reconcile()
		f.expectLog("BlockPerNode probe claim is bound")
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

}
