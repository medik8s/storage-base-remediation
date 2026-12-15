package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	controllerconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

type cacheAPIRecord struct {
	At                   time.Time `json:"at"`
	Method               string    `json:"method"`
	Path                 string    `json:"path"`
	Labels               string    `json:"labels,omitempty"`
	Fields               string    `json:"fields,omitempty"`
	Watch                bool      `json:"watch,omitempty"`
	InitialEvents        bool      `json:"initialEvents,omitempty"`
	ResourceVersionMatch string    `json:"resourceVersionMatch,omitempty"`
	Type                 string    `json:"type,omitempty"`
	UID                  types.UID `json:"uid,omitempty"`
	RV                   string    `json:"rv,omitempty"`
}

type cacheAPITrace struct {
	sync.Mutex
	records    []cacheAPIRecord
	failEvents bool
}

func (tr *cacheAPITrace) add(record cacheAPIRecord) {
	tr.Lock()
	defer tr.Unlock()
	tr.records = append(tr.records, record)
}

func (tr *cacheAPITrace) snapshot() []cacheAPIRecord {
	tr.Lock()
	defer tr.Unlock()
	return append([]cacheAPIRecord(nil), tr.records...)
}

type cacheTraceTransport struct {
	base  http.RoundTripper
	trace *cacheAPITrace
}

func (rt *cacheTraceTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	q := request.URL.Query()
	record := cacheAPIRecord{At: time.Now(), Method: request.Method, Path: request.URL.Path, Labels: q.Get("labelSelector"), Fields: q.Get("fieldSelector"), Watch: q.Get("watch") == "true", InitialEvents: q.Get("sendInitialEvents") == "true", ResourceVersionMatch: q.Get("resourceVersionMatch")}
	rt.trace.add(record)
	rt.trace.Lock()
	fail := rt.trace.failEvents && strings.HasSuffix(record.Path, "/events") && request.Method == http.MethodGet && !record.Watch
	rt.trace.Unlock()
	if fail {
		return &http.Response{StatusCode: 503, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"injected Event read error","reason":"ServiceUnavailable","code":503}`)), Request: request}, nil
	}
	response, err := rt.base.RoundTrip(request)
	if err == nil && record.Watch && response.StatusCode == http.StatusOK {
		response.Body = &cacheWatchBody{ReadCloser: response.Body, trace: rt.trace, record: record}
	}
	return response, err
}

type cacheWatchBody struct {
	io.ReadCloser
	trace   *cacheAPITrace
	record  cacheAPIRecord
	pending []byte
}

func (body *cacheWatchBody) Read(p []byte) (int, error) {
	n, err := body.ReadCloser.Read(p)
	body.pending = append(body.pending, p[:n]...)
	for {
		end := bytes.IndexByte(body.pending, '\n')
		if end < 0 {
			break
		}
		line := body.pending[:end]
		var event struct {
			Type   string `json:"type"`
			Object struct {
				Metadata metav1.ObjectMeta `json:"metadata"`
			} `json:"object"`
		}
		if json.Unmarshal(line, &event) == nil && event.Object.Metadata.UID != "" {
			record := body.record
			record.At, record.Type, record.UID, record.RV = time.Now(), event.Type, event.Object.Metadata.UID, event.Object.Metadata.ResourceVersion
			body.trace.add(record)
		}
		body.pending = body.pending[end+1:]
	}
	return n, err
}

type operatorCacheFixture struct {
	operatorNamespace string
	t                 *testing.T
	ctx               context.Context
	client            client.Client
	manager           ctrl.Manager
	trace             *cacheAPITrace
	config            *rest.Config
	scheme            *runtime.Scheme
	stopped           chan struct{}
	runError          error
	initialRetries    float64
	initialDepth      float64
	started           time.Time
}

func newOperatorCacheFixture(t *testing.T) *operatorCacheFixture {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is required for real cache checks")
	}
	environment := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	configuration, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme, batchv1.AddToScheme, networkingv1.AddToScheme, rbacv1.AddToScheme, storagev1.AddToScheme, api.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	configuration.ContentType, configuration.AcceptContentTypes = "application/json", "application/json"
	configuration.QPS, configuration.Burst = 100, 200
	direct, err := client.New(configuration, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	return &operatorCacheFixture{operatorNamespace: "ns", t: t, ctx: ctx, client: direct, config: configuration, scheme: scheme, trace: &cacheAPITrace{}}
}

func (f *operatorCacheFixture) create(objects ...client.Object) {
	f.t.Helper()
	for _, object := range objects {
		if err := f.client.Create(f.ctx, object); err != nil {
			f.t.Fatalf("create %T %s: %v", object, object.GetName(), err)
		}
	}
}

func (f *operatorCacheFixture) start(registered bool) {
	f.t.Helper()
	configuration := rest.CopyConfig(f.config)
	configuration.WrapTransport = func(base http.RoundTripper) http.RoundTripper {
		return &cacheTraceTransport{base: base, trace: f.trace}
	}
	options := ctrl.Options{Scheme: f.scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0", Logger: zap.New(zap.WriteTo(os.Stdout), zap.UseDevMode(true)), Controller: controllerconfig.Controller{SkipNameValidation: ptr.To(true)}}
	ConfigureOperatorCache(&options)
	manager, err := ctrl.NewManager(configuration, options)
	if err != nil {
		f.t.Fatal(err)
	}
	f.manager = manager
	if registered {
		f.t.Setenv(api.RelatedImageAgent, "example.test/sbr:cache")
		r := &StorageBasedRemediationConfigReconciler{Client: manager.GetClient(), Scheme: f.scheme, Recorder: manager.GetEventRecorderFor("sbrconfig"), isOpenShift: ptr.To(false)}
		trust, err := boundary.NewTrust(f.operatorNamespace)
		if err != nil {
			f.t.Fatal(err)
		}
		r.Gate, err = boundary.NewGate(trust, boundary.WithClient(manager.GetClient()),
			boundary.WithRecorder(r.Recorder), boundary.WithKind("StorageBasedRemediationConfig"),
			boundary.WithOwnedFinalizers(StorageBasedRemediationConfigFinalizerName))
		if err != nil {
			f.t.Fatal(err)
		}
		if err := r.SetupWithManager(manager); err != nil {
			f.t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	f.stopped = done
	_, f.initialRetries = cacheReconcileTotals()
	// Stopped queues retain their depth in the process-wide metric series.
	_, f.initialDepth = cacheControllerState()
	f.t.Logf("stopped-manager queue depth baseline=%.0f", f.initialDepth)
	f.started = time.Now()
	go func() { f.runError = manager.Start(ctx); close(done) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case <-done:
			if f.runError != nil {
				f.t.Error(f.runError)
			}
		case <-time.After(15 * time.Second):
			f.t.Error("manager did not stop")
		}
		cacheEventually(f.t, time.Now().Add(5*time.Second), func() bool {
			var goroutines bytes.Buffer
			if err := pprof.Lookup("goroutine").WriteTo(&goroutines, 2); err != nil {
				f.t.Fatal(err)
			}
			return !bytes.Contains(goroutines.Bytes(), []byte("sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue.(*priorityqueue"))
		}, "stopped manager still has priority queue goroutines")
	})
	if !manager.GetCache().WaitForCacheSync(ctx) {
		f.t.Fatal("cache did not synchronize")
	}
}

func (f *operatorCacheFixture) checkRunning() {
	f.t.Helper()
	select {
	case <-f.stopped:
		f.t.Fatalf("manager stopped before the assertion: %v", f.runError)
	default:
	}
}

func cacheEventually(t *testing.T, deadline time.Time, check func() bool, detail string) {
	t.Helper()
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(detail)
}

func cacheReconcileTotals() (total, retries float64) {
	families, _ := metrics.Registry.Gather()
	for _, family := range families {
		if family.GetName() != "controller_runtime_reconcile_total" {
			continue
		}
		for _, metric := range family.Metric {
			controller, result := "", ""
			for _, label := range metric.Label {
				if label.GetName() == "controller" {
					controller = label.GetValue()
				}
				if label.GetName() == "result" {
					result = label.GetValue()
				}
			}
			if controller == "sbrconfig" {
				count := metric.GetCounter().GetValue()
				total += count
				if result == "error" || result == "requeue" {
					retries += count
				}
			}
		}
	}
	return total, retries
}

func cacheReconcileCount() float64 {
	total, _ := cacheReconcileTotals()
	return total
}

func cacheRetryDelay(retries float64) time.Duration {
	limiter := workqueue.DefaultTypedControllerRateLimiter[ctrl.Request]()
	var delay time.Duration
	for i := 0; i < int(retries); i++ {
		delay = max(delay, limiter.When(ctrl.Request{}))
	}
	return delay
}

func cacheControllerState() (workers, depth float64) {
	families, _ := metrics.Registry.Gather()
	for _, family := range families {
		if family.GetName() != "controller_runtime_active_workers" && family.GetName() != "workqueue_depth" {
			continue
		}
		for _, metric := range family.Metric {
			for _, label := range metric.Label {
				if (label.GetName() == "controller" || label.GetName() == "name") && label.GetValue() == "sbrconfig" {
					if family.GetName() == "controller_runtime_active_workers" {
						workers += metric.GetGauge().GetValue()
					} else {
						depth += metric.GetGauge().GetValue()
					}
					break
				}
			}
		}
	}
	return workers, depth
}

func (f *operatorCacheFixture) controllerBusy() bool {
	workers, depth := cacheControllerState()
	return workers > 0 || depth > f.initialDepth
}

func (f *operatorCacheFixture) quiet(deadline time.Time) time.Time {
	f.t.Helper()
	f.checkRunning()
	last, count, n := time.Now(), cacheReconcileCount(), len(f.trace.snapshot())
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		f.checkRunning()
		records := f.trace.snapshot()
		changed := false
		for _, record := range records[n:] {
			if record.Type != "" || record.Method != "GET" {
				changed = true
			}
		}
		n = len(records)
		next, retries := cacheReconcileTotals()
		retryDelay := cacheRetryDelay(retries - f.initialRetries)
		if changed || next != count || f.controllerBusy() {
			last = time.Now()
			count = next
		}
		if time.Since(last) >= max(2*time.Second, retryDelay+100*time.Millisecond) {
			f.t.Logf("quiet interval=%s completed retries=%.0f default retry delay=%s", time.Since(last), retries-f.initialRetries, retryDelay)
			return time.Now()
		}
	}
	workers, depth := cacheControllerState()
	f.t.Fatalf("fixture has no quiet interval before the periodic boundary: workers=%.0f depth=%.0f stopped-manager baseline=%.0f", workers, depth, f.initialDepth)
	return time.Time{}
}

func (f *operatorCacheFixture) deletePod(pod *corev1.Pod) {
	f.t.Helper()
	if err := f.client.Delete(f.ctx, pod, client.GracePeriodSeconds(0), client.Preconditions{UID: &pod.UID, ResourceVersion: &pod.ResourceVersion}); err != nil {
		f.t.Fatal(err)
	}
	cacheEventually(f.t, time.Now().Add(5*time.Second), func() bool {
		return apierrors.IsNotFound(f.client.Get(f.ctx, client.ObjectKeyFromObject(pod), &corev1.Pod{}))
	}, "Pod remains after zero-grace deletion")
}

type cacheWorkload struct {
	config       *api.StorageBasedRemediationConfig
	target, host *corev1.Node
	daemon       *appsv1.DaemonSet
	producer     *corev1.Pod
	claim        *corev1.PersistentVolumeClaim
	volume       *corev1.PersistentVolume
	deployment   *appsv1.Deployment
	replica      *appsv1.ReplicaSet
	watcher      *corev1.Pod
}

func (f *operatorCacheFixture) seedBinding(config *api.StorageBasedRemediationConfig) *rbacv1.ClusterRoleBinding {
	binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + config.Namespace + "-" + config.Name, Labels: map[string]string{blockpernode.ConfigurationUIDLabel: string(config.UID), "sbrconfig": config.Name, "sbrconfig-namespace": config.Namespace}}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "sbr-operator-sbr-agent-role"}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "sbr-agent", Namespace: config.Namespace}}}
	f.create(binding)
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(binding), binding); err != nil {
		f.t.Fatal(err)
	}
	return binding
}

func (f *operatorCacheFixture) seedWorkload(unlabeled bool) *cacheWorkload {
	config := watcherConfig()
	config.UID, config.Generation = "", 0
	config.Spec.NodeSelector = map[string]string{"selected": "true"}
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: config.Namespace}}, config)
	f.create(&storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: config.Spec.SharedStorageClass}, Provisioner: "csi.test"})
	f.seedBinding(config)
	target, host := watcherNode("target"), watcherNode("host")
	target.UID, host.UID = "", ""
	target.Labels["selected"] = "true"
	f.create(&target, &host)
	for _, node := range []*corev1.Node{&target, &host} {
		node.Spec.Taints = nil
		if err := f.client.Update(f.ctx, node); err != nil {
			f.t.Fatal(err)
		}
	}
	groups, _ := watcherGroups(config, []corev1.Node{target})
	ownerFor(config, &target, groups[0].ID)
	owner, _ := blockpernode.DecodeOwner(target.Annotations[blockpernode.OwnerAnnotation])
	owner.Version = 2
	encoded, _ := json.Marshal(owner)
	target.Annotations[blockpernode.OwnerAnnotation] = string(encoded)
	target.Labels[blockpernode.GroupAnnotation] = groups[0].ID
	if err := f.client.Update(f.ctx, &target); err != nil {
		f.t.Fatal(err)
	}
	r := &StorageBasedRemediationConfigReconciler{Scheme: f.scheme, Gate: testBoundaryGate(f.t, "ns", f.client, StorageBasedRemediationConfigFinalizerName)}
	daemon := r.buildDaemonSet(config, "example.test/sbr:cache")
	daemon.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(config, api.GroupVersion.WithKind("StorageBasedRemediationConfig"))}
	f.create(daemon)
	producer := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-target", Namespace: config.Namespace, Labels: map[string]string{blockpernode.ConfigurationUIDLabel: string(config.UID)}, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(daemon, appsv1.SchemeGroupVersion.WithKind("DaemonSet"))}}, Spec: *daemon.Spec.Template.Spec.DeepCopy()}
	producer.Spec.NodeName = target.Name
	if unlabeled {
		producer.Labels = nil
	}
	f.create(producer)
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: producer.Name + "-" + blockpernode.ProbeVolume, Namespace: config.Namespace, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(producer, corev1.SchemeGroupVersion.WithKind("Pod"))}}, Spec: corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To(config.Spec.SharedStorageClass), VolumeMode: ptr.To(corev1.PersistentVolumeBlock), VolumeName: "probe-target", AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany}, Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Mi")}}}}
	f.create(claim)
	volume := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: claim.Spec.VolumeName}, Spec: corev1.PersistentVolumeSpec{StorageClassName: config.Spec.SharedStorageClass, VolumeMode: ptr.To(corev1.PersistentVolumeBlock), AccessModes: claim.Spec.AccessModes, Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Mi")}, PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimDelete, ClaimRef: &corev1.ObjectReference{Namespace: claim.Namespace, Name: claim.Name, UID: claim.UID}, PersistentVolumeSource: corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "csi.test", VolumeHandle: "probe-target"}}}}
	f.create(volume)
	claim.Status.Phase = corev1.ClaimBound
	if err := f.client.Status().Update(f.ctx, claim); err != nil {
		f.t.Fatal(err)
	}
	csi := &storagev1.CSINode{ObjectMeta: metav1.ObjectMeta{Name: host.Name, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&host, corev1.SchemeGroupVersion.WithKind("Node"))}}, Spec: storagev1.CSINodeSpec{Drivers: []storagev1.CSINodeDriver{{Name: "csi.test", NodeID: host.Name}}}}
	f.create(csi)
	mapping, timing, _, err := (&StorageBasedRemediationConfigReconciler{Client: f.client, APIReader: f.client}).discoverProbe(f.ctx, config, daemon, &target, 0)
	if err != nil || mapping == nil || timing == nil {
		f.t.Fatalf("seed probe mapping=%+v timing=%+v error=%v", mapping, timing, err)
	}
	assignment := blockpernode.WatcherTargets{Version: 1, ConfigUID: config.UID, Group: groups[0].ID, Targets: []blockpernode.WatcherTarget{{Name: target.Name, UID: target.UID, OwnershipGeneration: owner.OwnershipGeneration, Probe: mapping, Timing: timing}}}
	deployment, err := buildWatcherDeployment(config, assignment, []string{host.Name}, "example.test/sbr:cache")
	if err != nil {
		f.t.Fatal(err)
	}
	deployment.Spec.Template.Spec.Containers[0].Env = append(deployment.Spec.Template.Spec.Containers[0].Env,
		corev1.EnvVar{Name: "DEPLOYMENT_NAMESPACE", Value: r.Gate.Trust().OperatorNamespace()})
	deployment.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(config, api.GroupVersion.WithKind("StorageBasedRemediationConfig"))}
	f.create(deployment)
	replica := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "watcher-current", Namespace: config.Namespace, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))}}, Spec: appsv1.ReplicaSetSpec{Replicas: ptr.To[int32](1), Selector: deployment.Spec.Selector.DeepCopy(), Template: *deployment.Spec.Template.DeepCopy()}}
	f.create(replica)
	watcher := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "sbr-watcher-current", Namespace: config.Namespace, Labels: deployment.Spec.Template.Labels, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(replica, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}}, Spec: *deployment.Spec.Template.Spec.DeepCopy()}
	watcher.Spec.NodeName = host.Name
	f.create(watcher)
	before := watcher.DeepCopy()
	watcher.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
	if err := f.client.Status().Patch(f.ctx, watcher, client.MergeFrom(before)); err != nil {
		f.t.Fatal(err)
	}
	return &cacheWorkload{config: config, target: &target, host: &host, daemon: daemon, producer: producer, claim: claim, volume: volume, deployment: deployment, replica: replica, watcher: watcher}
}

func (f *operatorCacheFixture) assignment(node *corev1.Node) blockpernode.HeartbeatAssignment {
	f.t.Helper()
	f.checkRunning()
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(node), node); err != nil {
		f.t.Fatal(err)
	}
	return blockpernode.AssignedProbe(node)
}

func (f *operatorCacheFixture) checkEventRequests(uid types.UID) {
	f.t.Helper()
	found := false
	for _, record := range f.trace.snapshot() {
		if !strings.HasSuffix(record.Path, "/events") || record.Method != "GET" {
			continue
		}
		if record.Watch || record.Fields == "" {
			f.t.Fatalf("unexpected Event informer request: %+v", record)
		}
		if record.Fields == "involvedObject.uid="+string(uid) && record.Path == "/api/v1/namespaces/ns/events" {
			found = true
		}
	}
	if !found {
		f.t.Fatalf("no namespaced Event query for Pod %s", uid)
	}
}

func (f *operatorCacheFixture) logTrace() {
	data, _ := json.Marshal(f.trace.snapshot())
	f.t.Logf("API trace: %s", data)
}

func (f *operatorCacheFixture) waitForPeriodicCleanup(quiet time.Time, pod *corev1.Pod, done func() bool, writes map[types.UID]string) {
	f.t.Helper()
	before, retries := cacheReconcileTotals()
	boundary := f.started.Add(30 * time.Second)
	f.deletePod(pod)
	var output time.Time
	cacheEventually(f.t, time.Now().Add(65*time.Second), func() bool {
		f.checkRunning()
		count, currentRetries := cacheReconcileTotals()
		if currentRetries != retries {
			f.t.Fatal("a retry contaminated the periodic cleanup interval")
		}
		if time.Now().Before(boundary) && count != before {
			f.t.Fatal("controller work occurred before the first possible periodic check")
		}
		if done() {
			output = time.Now()
			return true
		}
		return false
	}, "periodic cleanup did not complete after the excluded Pod disappeared")
	if output.Before(boundary) {
		f.t.Fatal("cleanup completed before the first possible periodic check")
	}
	cacheEventually(f.t, time.Now().Add(5*time.Second), func() bool {
		count, currentRetries := cacheReconcileTotals()
		if currentRetries != retries {
			f.t.Fatal("cleanup returned a retry")
		}
		return count > before && !f.controllerBusy()
	}, "cleanup output has no completed controller execution")
	issued := map[string]time.Time{}
	var firstRequest time.Time
	for _, record := range f.trace.snapshot() {
		if record.At.Before(quiet) || record.At.After(output) {
			continue
		}
		if record.Type == "" {
			if record.Watch {
				f.t.Fatalf("a new watch contaminated the periodic interval: %+v", record)
			}
			if record.At.Before(boundary) {
				f.t.Fatalf("a controller request preceded the periodic boundary: %+v", record)
			}
			if firstRequest.IsZero() {
				firstRequest = record.At
			}
			if record.Method != "GET" {
				issued[record.Path] = record.At
			}
			continue
		}
		if record.UID == pod.UID {
			f.t.Fatalf("the excluded Pod reached the production watch: %+v", record)
		}
		path := writes[record.UID]
		caused := false
		for _, candidate := range []string{path, path + "/status"} {
			if at, exists := issued[candidate]; path != "" && exists && record.At.After(at) {
				caused = true
			}
		}
		if !caused {
			f.t.Fatalf("an independent watch change contaminated periodic cleanup: %+v", record)
		}
	}
	if firstRequest.IsZero() {
		f.t.Fatal("periodic cleanup has no production API request")
	}
	f.t.Logf("excluded Pod UID=%s periodic boundary=%s first request=%s cleanup output=%s", pod.UID, boundary, firstRequest, output)
}
