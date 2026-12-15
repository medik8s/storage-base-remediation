package controller

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

func cachePlainPod(name string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", Labels: labels}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "test", Image: "example.test/test:cache"}}}}
}

func TestOperatorCachePolicy(t *testing.T) {
	f := newOperatorCacheFixture(t)
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns"}})
	included := cachePlainPod("agent", map[string]string{blockpernode.ConfigurationUIDLabel: "config"})
	empty := cachePlainPod("watcher", map[string]string{blockpernode.ConfigurationUIDLabel: ""})
	excluded := cachePlainPod("unrelated", nil)
	f.create(included, empty, excluded)
	f.start(false)
	defer f.logTrace()
	contains := func(name string) bool {
		f.checkRunning()
		var pods corev1.PodList
		if err := f.manager.GetClient().List(f.ctx, &pods, client.InNamespace("ns")); err != nil {
			t.Fatal(err)
		}
		for _, pod := range pods.Items {
			if pod.Name == name {
				return true
			}
		}
		return false
	}
	cacheEventually(t, time.Now().Add(5*time.Second), func() bool { return contains(included.Name) && contains(empty.Name) }, "labeled Pods are absent from cache")
	if contains(excluded.Name) {
		t.Fatal("unlabeled Pod entered cache")
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(excluded), excluded); err != nil {
		t.Fatal(err)
	}
	excluded.Labels = map[string]string{blockpernode.ConfigurationUIDLabel: ""}
	if err := f.client.Update(f.ctx, excluded); err != nil {
		t.Fatal(err)
	}
	cacheEventually(t, time.Now().Add(5*time.Second), func() bool { return contains(excluded.Name) }, "adding the label did not add the Pod")
	delete(excluded.Labels, blockpernode.ConfigurationUIDLabel)
	if err := f.client.Update(f.ctx, excluded); err != nil {
		t.Fatal(err)
	}
	cacheEventually(t, time.Now().Add(5*time.Second), func() bool { return !contains(excluded.Name) }, "removing the label did not remove the Pod")
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(excluded), excluded); err != nil {
		t.Fatal("cache removal concealed a live Pod:", err)
	}
	lists, watches := 0, 0
	initialWatch := false
	for _, record := range f.trace.snapshot() {
		if strings.HasSuffix(record.Path, "/pods") && record.Method == "GET" && record.Type == "" {
			if record.Labels != blockpernode.ConfigurationUIDLabel {
				t.Fatalf("Pod request has wrong selector: %+v", record)
			}
			if record.Watch {
				watches++
				initialWatch = initialWatch || record.InitialEvents
			} else {
				lists++
			}
		}
	}
	if watches == 0 || lists == 0 && !initialWatch {
		t.Fatalf("Pod lists=%d watches=%d", lists, watches)
	}
}

func TestOperatorCacheRuntime(t *testing.T) {
	t.Run("MatchingPodReadyWatch", testOperatorCacheMatchingPod)
	t.Run("UnrelatedAndLabelChanges", testOperatorCacheUnrelated)
	t.Run("PeriodicEventDiagnostics", testOperatorCacheEvents)
	t.Run("DirectDiscoveryAndReplacement", testOperatorCacheDiscovery)
	t.Run("LegacyPodRetainsDeletion", testOperatorCacheLegacyDeletion)
	t.Run("NodeRetiringAndReleased", testOperatorCacheNodeRetirement)
}

func testOperatorCacheMatchingPod(t *testing.T) {
	f := newOperatorCacheFixture(t)
	w := f.seedWorkload(false)
	f.start(true)
	defer f.logTrace()
	boundary := f.started.Add(30 * time.Second)
	cacheEventually(t, boundary.Add(-3*time.Second), func() bool {
		a := f.assignment(w.target)
		return a.AgentPodUID == w.producer.UID && a.ClaimUID == w.claim.UID && a.WatcherPodUID == ""
	}, "initial assignment is absent")
	quiet := f.quiet(boundary.Add(-time.Second))
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.watcher), w.watcher); err != nil {
		t.Fatal(err)
	}
	if podIsReady(w.watcher) {
		t.Fatal("watcher was Ready before the external status write")
	}
	if a := f.assignment(w.target); a.WatcherPodUID != "" {
		t.Fatal("watcher UID exists before the Ready transition")
	}
	before := w.watcher.DeepCopy()
	w.watcher.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	changed := time.Now()
	counter := cacheReconcileCount()
	if err := f.client.Status().Patch(f.ctx, w.watcher, client.MergeFrom(before)); err != nil {
		t.Fatal(err)
	}
	uid, rv := w.watcher.UID, w.watcher.ResourceVersion
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.watcher), w.watcher); err != nil || !podIsReady(w.watcher) {
		t.Fatalf("status write did not set Ready: %v", err)
	}
	var output time.Time
	cacheEventually(t, boundary, func() bool {
		a := f.assignment(w.target)
		if a.WatcherPodUID == uid && a.AgentPodUID == w.producer.UID && a.ClaimUID == w.claim.UID {
			output = time.Now()
			return true
		}
		return false
	}, "matching Ready transition produced no assignment before the periodic boundary")
	cacheEventually(t, boundary, func() bool {
		return cacheReconcileCount() > counter
	}, "watch-driven reconciliation did not finish before the periodic boundary")
	var delivered, write time.Time
	controllerWrites := map[string]time.Time{}
	for _, record := range f.trace.snapshot() {
		if record.At.Before(quiet) || record.At.After(output) {
			continue
		}
		if strings.HasSuffix(record.Path, "/pods") && record.Type == "MODIFIED" && record.UID == uid && record.RV == rv {
			delivered = record.At
		}
		if record.Method != "GET" {
			controllerWrites[record.Path] = record.At
			if strings.HasSuffix(record.Path, "/nodes/"+w.target.Name) && write.IsZero() {
				write = record.At
			}
		}
		if record.Type != "" && record.Type != "BOOKMARK" && !(record.UID == uid && record.RV == rv) {
			name := ""
			if record.UID == w.target.UID {
				name = w.target.Name
			}
			if record.UID == w.config.UID {
				name = w.config.Name
			}
			requestPath := record.Path + "/" + name
			if record.UID == w.config.UID {
				requestPath = "/apis/" + api.GroupVersion.String() + "/namespaces/" + w.config.Namespace + "/storagebasedremediationconfigs/" + w.config.Name
			}
			caused := false
			for _, path := range []string{requestPath, requestPath + "/status"} {
				if at, exists := controllerWrites[path]; exists && !delivered.IsZero() && at.After(delivered) && record.At.After(at) {
					caused = true
				}
			}
			if name == "" || !caused {
				t.Fatalf("competing watch change before assignment output: %+v", record)
			}
		}
	}
	if delivered.IsZero() || write.IsZero() || write.Before(delivered) || cacheReconcileCount() <= counter || !output.Before(boundary) {
		t.Fatalf("incomplete trigger trace: watch=%v write=%v output=%v boundary=%v", delivered, write, output, boundary)
	}
	t.Logf("Ready Pod UID=%s resourceVersion=%s response=%s first periodic boundary=%s", uid, rv, output.Sub(changed), boundary)
	if output.Sub(changed) > 5*time.Second {
		t.Log("diagnostic: Ready response exceeded five seconds")
	}
	f.checkEventRequests(uid)
}

func testOperatorCacheUnrelated(t *testing.T) {
	f := newOperatorCacheFixture(t)
	w := f.seedWorkload(false)
	f.start(true)
	defer f.logTrace()
	boundary := f.started.Add(30 * time.Second)
	cacheEventually(t, boundary.Add(-3*time.Second), func() bool { return f.assignment(w.target).ClaimUID == w.claim.UID }, "initial assignment is absent")
	for _, pod := range []*corev1.Pod{w.producer, w.watcher} {
		included := false
		for _, record := range f.trace.snapshot() {
			if record.UID == pod.UID && record.Type == "ADDED" && strings.HasSuffix(record.Path, "/pods") {
				included = true
			}
		}
		if !included {
			t.Fatalf("labeled workload Pod %s did not enter the registered watch", pod.Name)
		}
	}
	f.quiet(boundary.Add(-8 * time.Second))
	counter := cacheReconcileCount()
	pod := cachePlainPod("unrelated", nil)
	f.create(pod)
	createdRV := pod.ResourceVersion
	pod.Labels = map[string]string{"unrelated": "changed"}
	if err := f.client.Update(f.ctx, pod); err != nil {
		t.Fatal(err)
	}
	t.Logf("excluded Pod UID=%s create resourceVersion=%s update and delete precondition resourceVersion=%s", pod.UID, createdRV, pod.ResourceVersion)
	f.deletePod(pod)
	time.Sleep(500 * time.Millisecond)
	for _, record := range f.trace.snapshot() {
		if record.Type != "" && record.UID == pod.UID {
			t.Fatalf("unrelated Pod reached production watch: %+v", record)
		}
	}
	if cacheReconcileCount() != counter {
		t.Fatal("unrelated Pod changes increased the reconciliation counter")
	}
	foreign := w.producer.DeepCopy()
	foreign.Name, foreign.UID, foreign.ResourceVersion = "foreign", "", ""
	foreign.Labels = nil
	foreign.Status = corev1.PodStatus{}
	foreign.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: w.daemon.Name, UID: "foreign-daemon", Controller: ptr.To(true)}}
	foreign.Spec.NodeName = w.target.Name
	f.create(foreign)
	foreign.Labels = map[string]string{blockpernode.ConfigurationUIDLabel: string(w.config.UID)}
	if err := f.client.Update(f.ctx, foreign); err != nil {
		t.Fatal(err)
	}
	addedRV := foreign.ResourceVersion
	cacheEventually(t, boundary, func() bool {
		for _, record := range f.trace.snapshot() {
			if record.UID == foreign.UID && record.Type == "ADDED" && record.RV == addedRV {
				return true
			}
		}
		return false
	}, "adding the key did not enter the production Pod watch")
	if a := f.assignment(w.target); a.AgentPodUID != w.producer.UID || a.ClaimUID != w.claim.UID {
		t.Fatalf("foreign owner changed probe identity: %+v", a)
	}
	delete(foreign.Labels, blockpernode.ConfigurationUIDLabel)
	if err := f.client.Update(f.ctx, foreign); err != nil {
		t.Fatal(err)
	}
	removedRV := foreign.ResourceVersion
	cacheEventually(t, boundary, func() bool {
		for _, record := range f.trace.snapshot() {
			if record.UID == foreign.UID && record.Type == "DELETED" && record.RV == removedRV {
				return true
			}
		}
		return false
	}, "removing the key did not leave the production watch")
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(foreign), foreign); err != nil {
		t.Fatal("removed label concealed a live Pod:", err)
	}
}

func testOperatorCacheEvents(t *testing.T) {
	f := newOperatorCacheFixture(t)
	w := f.seedWorkload(false)
	second := w.watcher.DeepCopy()
	second.Name, second.UID, second.ResourceVersion = "sbr-watcher-unscheduled", "", ""
	second.Spec.NodeName = ""
	second.Status = corev1.PodStatus{}
	f.create(second)
	f.start(true)
	defer f.logTrace()
	cacheEventually(t, time.Now().Add(15*time.Second), func() bool { return f.assignment(w.target).ClaimUID == w.claim.UID }, "initial assignment is absent")
	f.quiet(f.started.Add(25 * time.Second))
	start := time.Now()
	for i, item := range []struct {
		pod    *corev1.Pod
		reason string
	}{{w.watcher, "FailedMount"}, {second, "FailedScheduling"}} {
		f.create(&corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("diagnostic-%d", i), Namespace: w.config.Namespace}, InvolvedObject: corev1.ObjectReference{APIVersion: "v1", Kind: "Pod", Name: item.pod.Name, Namespace: item.pod.Namespace, UID: item.pod.UID}, Reason: item.reason, Message: "cache test diagnostic", Type: corev1.EventTypeWarning})
	}
	cacheEventually(t, start.Add(65*time.Second), func() bool {
		var events corev1.EventList
		if err := f.client.List(f.ctx, &events, client.InNamespace(w.config.Namespace)); err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, event := range events.Items {
			if event.InvolvedObject.UID == w.config.UID {
				found[event.Reason] = true
			}
		}
		return found["SchedulingFailed"] && found["VolumeSetupFailed"]
	}, "periodic reconciliation did not report scheduling and mount Events")
	if a := f.assignment(w.target); a.WatcherPodUID != "" {
		t.Fatalf("diagnostic Events established readiness: %+v", a)
	}
	f.checkEventRequests(w.watcher.UID)
	f.checkEventRequests(second.UID)
	for _, record := range f.trace.snapshot() {
		if record.At.Before(start) || record.Type == "" {
			continue
		}
		if record.UID == w.watcher.UID || record.UID == second.UID || record.UID == w.deployment.UID {
			t.Fatalf("Event-only interval has a competing workload change: %+v", record)
		}
	}
	f.trace.Lock()
	f.trace.failEvents = true
	f.trace.Unlock()
	cacheEventually(t, time.Now().Add(65*time.Second), func() bool {
		current := &api.StorageBasedRemediationConfig{}
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.config), current); err != nil {
			t.Fatal(err)
		}
		condition := current.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
		return condition != nil && condition.Reason == "StateUnavailable"
	}, "failed Event request did not report unavailable state")
	if a := f.assignment(w.target); a.WatcherPodUID != "" {
		t.Fatal("failed Event read established readiness")
	}
}

func testOperatorCacheDiscovery(t *testing.T) {
	f := newOperatorCacheFixture(t)
	w := f.seedWorkload(true)
	before := w.watcher.DeepCopy()
	w.watcher.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := f.client.Status().Patch(f.ctx, w.watcher, client.MergeFrom(before)); err != nil {
		t.Fatal(err)
	}
	f.start(true)
	defer f.logTrace()
	cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
		a := f.assignment(w.target)
		return a.AgentPodUID == w.producer.UID && a.ClaimUID == w.claim.UID && a.WatcherPodUID == w.watcher.UID
	}, "direct discovery missed the unlabeled producer, claim, volume, or Ready watcher")
	for _, record := range f.trace.snapshot() {
		if record.Type != "" && record.UID == w.producer.UID {
			t.Fatal("unlabeled producer entered the production watch")
		}
	}
	old := f.assignment(w.target)
	f.deletePod(w.producer)
	replacement := w.producer.DeepCopy()
	replacement.ObjectMeta = metav1.ObjectMeta{Name: "agent-target-replacement", Namespace: w.producer.Namespace, OwnerReferences: w.producer.OwnerReferences}
	replacement.Status = corev1.PodStatus{}
	f.create(replacement)
	claim := w.claim.DeepCopy()
	claim.ObjectMeta = metav1.ObjectMeta{Name: replacement.Name + "-" + blockpernode.ProbeVolume, Namespace: replacement.Namespace, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(replacement, corev1.SchemeGroupVersion.WithKind("Pod"))}}
	claim.Spec.VolumeName = "probe-replacement"
	claim.Status = corev1.PersistentVolumeClaimStatus{}
	f.create(claim)
	volume := w.volume.DeepCopy()
	volume.ObjectMeta = metav1.ObjectMeta{Name: claim.Spec.VolumeName}
	volume.Spec.ClaimRef = &corev1.ObjectReference{Namespace: claim.Namespace, Name: claim.Name, UID: claim.UID}
	volume.Spec.CSI.VolumeHandle = volume.Name
	volume.Status = corev1.PersistentVolumeStatus{}
	f.create(volume)
	claim.Status.Phase = corev1.ClaimBound
	if err := f.client.Status().Update(f.ctx, claim); err != nil {
		t.Fatal(err)
	}
	f.create(&corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "old-watcher", Namespace: w.config.Namespace}, InvolvedObject: corev1.ObjectReference{APIVersion: "v1", Kind: "Pod", Name: w.watcher.Name, Namespace: w.watcher.Namespace, UID: old.WatcherPodUID}, Reason: "FailedMount"})
	cacheEventually(t, time.Now().Add(65*time.Second), func() bool {
		a := f.assignment(w.target)
		return a.AgentPodUID == replacement.UID && a.ClaimUID == claim.UID && a.WatcherPodUID == "" && a.Generation != old.Generation
	}, "replacement probe retained the old watcher authority or probe identity")
	if replacement.UID == old.AgentPodUID || claim.UID == old.ClaimUID {
		t.Fatal("replacement reused an old identity")
	}
	t.Logf("replacement producer UID=%s claim UID=%s old watcher UID=%s", replacement.UID, claim.UID, old.WatcherPodUID)
}

func testOperatorCacheLegacyDeletion(t *testing.T) {
	f := newOperatorCacheFixture(t)
	config := watcherConfig()
	config.UID, config.Generation = "", 0
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: config.Namespace}}, config)
	binding := f.seedBinding(config)
	node := watcherNode("legacy-target")
	node.UID = ""
	f.create(&node)
	ownerFor(config, &node, "legacy-group")
	owner, _ := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
	owner.Version = 2
	owner.Phase = blockpernode.Shutdown
	data, _ := json.Marshal(owner)
	node.Annotations[blockpernode.OwnerAnnotation] = string(data)
	node.Labels[blockpernode.GroupAnnotation] = "legacy-group"
	if err := f.client.Update(f.ctx, &node); err != nil {
		t.Fatal(err)
	}
	config.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Released, InventoryComplete: true}
	if err := f.client.Status().Update(f.ctx, config); err != nil {
		t.Fatal(err)
	}
	daemon := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + config.Name, Namespace: config.Namespace}, Spec: appsv1.DaemonSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "sbr-agent"}}, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "sbr-agent"}}, Spec: corev1.PodSpec{ServiceAccountName: "sbr-agent", Containers: []corev1.Container{{Name: "sbr-agent", Image: "example.test/sbr:cache"}}}}}}
	f.create(daemon)
	pod := cachePlainPod("legacy-agent", map[string]string{"app": "sbr-agent", "sbrconfig": config.Name})
	pod.Spec.NodeName = node.Name
	pod.Spec.ServiceAccountName = "sbr-agent"
	pod.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(daemon, appsv1.SchemeGroupVersion.WithKind("DaemonSet"))}
	f.create(pod)
	config.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Released, InventoryComplete: true,
		ReleaseChecks:  []api.RetirementReleaseCheck{{NodeName: node.Name, NodeUID: string(node.UID), OwnershipGeneration: owner.OwnershipGeneration, Completed: true}},
		ShutdownChecks: []api.RetirementShutdownCheck{{PodNamespace: pod.Namespace, PodName: pod.Name, PodUID: string(pod.UID), NodeUID: string(node.UID), ContainerName: "sbr-agent", ContainerID: "runtime://legacy", DisarmRequired: ptr.To(true), DisarmConfirmed: true, TerminationEvidence: &api.RetirementTerminationEvidence{PodUID: string(pod.UID), ContainerID: "runtime://legacy", SourceResourceVersion: pod.ResourceVersion, State: corev1.ContainerStateTerminated{ExitCode: 0}}}},
	}
	if err := f.client.Status().Update(f.ctx, config); err != nil {
		t.Fatal(err)
	}
	assignment, _ := json.Marshal(blockpernode.HeartbeatAssignment{NodeUID: node.UID, ConfigUID: config.UID, AgentPodUID: pod.UID, ClaimUID: "old-claim", WatcherPodUID: "old-watcher", Generation: "old-assignment"})
	node.Annotations[blockpernode.AssignmentAnnotation] = string(assignment)
	if err := f.client.Update(f.ctx, &node); err != nil {
		t.Fatal(err)
	}
	if err := f.client.Delete(f.ctx, daemon, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
		t.Fatal(err)
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(daemon), &appsv1.DaemonSet{}); !apierrors.IsNotFound(err) {
		t.Fatalf("legacy DaemonSet remains: %v", err)
	}
	if err := f.client.Delete(f.ctx, config); err != nil {
		t.Fatal(err)
	}
	f.start(true)
	defer f.logTrace()
	cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(config), config); err != nil {
			t.Fatal(err)
		}
		condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
		return condition != nil && condition.Reason == "RetirementPending"
	}, "legacy Pod did not retain cleanup")
	if len(config.Finalizers) != 1 {
		t.Fatal("legacy Pod did not retain the configuration finalizer")
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(binding), binding); err != nil {
		t.Fatal("agent binding disappeared:", err)
	}
	checkCacheOwner(t, f, &node, owner, blockpernode.Shutdown, true)
	inventory := false
	for _, record := range f.trace.snapshot() {
		if record.Path == "/api/v1/namespaces/ns/pods" && !record.Watch && record.Fields == "" && record.Labels == "" {
			inventory = true
		}
	}
	if !inventory {
		t.Fatal("cleanup made no direct unfiltered Pod inventory request")
	}
	quiet := f.quiet(f.started.Add(25 * time.Second))
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(config), config); err != nil {
		t.Fatal(err)
	}
	condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
	if condition == nil || condition.Reason != "RetirementPending" || len(config.Finalizers) != 1 {
		t.Fatalf("cleanup no longer waits for the legacy Pod: %+v", config)
	}
	if config.Status.Retirement == nil || config.Status.Retirement.Phase != blockpernode.Released || !config.Status.Retirement.InventoryComplete || len(config.Status.Retirement.OutstandingChecks) != 0 {
		t.Fatal("retirement prerequisites changed")
	}
	for _, check := range config.Status.Retirement.ReleaseChecks {
		if !check.Completed {
			t.Fatal("release check remains incomplete")
		}
	}
	for _, check := range config.Status.Retirement.ShutdownChecks {
		if shutdownPending(check) {
			t.Fatal("shutdown check remains incomplete")
		}
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(binding), binding); err != nil {
		t.Fatal(err)
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(daemon), &appsv1.DaemonSet{}); !apierrors.IsNotFound(err) {
		t.Fatalf("legacy DaemonSet reappeared: %v", err)
	}
	var remaining corev1.PodList
	if err := f.client.List(f.ctx, &remaining, client.InNamespace(config.Namespace)); err != nil {
		t.Fatal(err)
	}
	if len(remaining.Items) != 1 || remaining.Items[0].UID != pod.UID {
		t.Fatalf("legacy Pod is not the sole workload blocker: %+v", remaining.Items)
	}
	checkCacheOwner(t, f, &node, owner, blockpernode.Shutdown, true)
	t.Logf("deletion prerequisites: phase=%s inventoryComplete=%t completed releaseChecks=%d completed shutdownChecks=%d outstandingChecks=%d sole legacy Pod UID=%s absent DaemonSet UID=%s", config.Status.Retirement.Phase, config.Status.Retirement.InventoryComplete, len(config.Status.Retirement.ReleaseChecks), len(config.Status.Retirement.ShutdownChecks), len(config.Status.Retirement.OutstandingChecks), pod.UID, daemon.UID)
	f.waitForPeriodicCleanup(quiet, pod, func() bool {
		return apierrors.IsNotFound(f.client.Get(f.ctx, client.ObjectKeyFromObject(config), &api.StorageBasedRemediationConfig{}))
	}, map[types.UID]string{
		node.UID:   "/api/v1/nodes/" + node.Name,
		config.UID: "/apis/" + api.GroupVersion.String() + "/namespaces/" + config.Namespace + "/storagebasedremediationconfigs/" + config.Name,
	})
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(binding), &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("agent binding remains: %v", err)
	}
	checkCacheOwner(t, f, &node, owner, blockpernode.Released, false)
}

func checkCacheOwner(t *testing.T, f *operatorCacheFixture, node *corev1.Node, original blockpernode.ConfigurationOwner, phase string, group bool) {
	t.Helper()
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(node), node); err != nil {
		t.Fatal(err)
	}
	owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
	if err != nil || owner.Phase != phase || owner.NodeUID != original.NodeUID || owner.ConfigUID != original.ConfigUID || owner.OwnershipGeneration != original.OwnershipGeneration {
		t.Fatalf("unexpected owner: %+v error=%v", owner, err)
	}
	if node.Annotations[blockpernode.AssignmentAnnotation] != "" {
		t.Fatal("retired Node retains heartbeat assignment")
	}
	if (node.Annotations[blockpernode.GroupAnnotation] != "") != group || (node.Labels[blockpernode.GroupAnnotation] != "") != group {
		t.Fatalf("unexpected group ownership: %+v", node.ObjectMeta)
	}
}

func testOperatorCacheNodeRetirement(t *testing.T) {
	f := newOperatorCacheFixture(t)
	w := f.seedWorkload(true)
	w.config.Spec.WatcherGroupSize = ptr.To[int32](1)
	if err := f.client.Update(f.ctx, w.config); err != nil {
		t.Fatal(err)
	}
	other := watcherNode("other-target")
	other.UID = ""
	other.Labels["selected"] = "true"
	other.Labels[corev1.LabelTopologyRegion] = "other"
	f.create(&other)
	groups, _ := watcherGroups(w.config, []corev1.Node{*w.target, other})
	for _, group := range groups {
		for _, node := range group.Nodes {
			if node.UID == other.UID {
				ownerFor(w.config, &other, group.ID)
			}
		}
	}
	if err := f.client.Update(f.ctx, &other); err != nil {
		t.Fatal(err)
	}
	otherProducer := w.producer.DeepCopy()
	otherProducer.Name, otherProducer.UID, otherProducer.ResourceVersion = "agent-other", "", ""
	otherProducer.Spec.NodeName = other.Name
	otherProducer.Status = corev1.PodStatus{}
	f.create(otherProducer)
	owner, _ := blockpernode.DecodeOwner(w.target.Annotations[blockpernode.OwnerAnnotation])
	w.config.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Released, InventoryComplete: true}
	if err := f.client.Status().Update(f.ctx, w.config); err != nil {
		t.Fatal(err)
	}
	f.deletePod(w.watcher)
	for _, object := range []client.Object{w.replica, w.deployment} {
		if err := f.client.Delete(f.ctx, object, client.GracePeriodSeconds(0), client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
			t.Fatal(err)
		}
	}
	f.start(true)
	defer f.logTrace()
	cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
		if f.assignment(w.target).AgentPodUID != w.producer.UID {
			return false
		}
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(&other), &other); err != nil {
			t.Fatal(err)
		}
		active, err := blockpernode.DecodeOwner(other.Annotations[blockpernode.OwnerAnnotation])
		return err == nil && active.Phase == blockpernode.Active
	}, "both selected Nodes did not retain active ownership")
	delete(w.target.Labels, "selected")
	if err := f.client.Update(f.ctx, w.target); err != nil {
		t.Fatal(err)
	}
	cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.target), w.target); err != nil {
			t.Fatal(err)
		}
		current, err := blockpernode.DecodeOwner(w.target.Annotations[blockpernode.OwnerAnnotation])
		return err == nil && current.Phase == blockpernode.Retiring
	}, "deselected Node did not enter Retiring")
	// Envtest has no garbage collector to finish removal of the retired Deployment.
	retired := &appsv1.Deployment{}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.deployment), retired); err == nil {
		if err := f.client.Delete(f.ctx, retired, client.GracePeriodSeconds(0), client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
			t.Fatal(err)
		}
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(retired), retired); err == nil && len(retired.Finalizers) > 0 {
			retired.Finalizers = nil
			if err := f.client.Update(f.ctx, retired); err != nil {
				t.Fatal(err)
			}
		}
	} else if !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	cacheEventually(t, time.Now().Add(5*time.Second), func() bool {
		return apierrors.IsNotFound(f.client.Get(f.ctx, client.ObjectKeyFromObject(w.deployment), &appsv1.Deployment{}))
	}, "retired Deployment remains")
	quiet := f.quiet(f.started.Add(25 * time.Second))
	checkCacheOwner(t, f, w.target, owner, blockpernode.Retiring, true)
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.config), w.config); err != nil {
		t.Fatal(err)
	}
	if w.config.Status.Retirement == nil || w.config.Status.Retirement.Phase != blockpernode.Released || !w.config.Status.Retirement.InventoryComplete || len(w.config.Status.Retirement.OutstandingChecks) != 0 {
		t.Fatal("retirement prerequisites changed")
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.producer), w.producer); err != nil {
		t.Fatal("producer blocker disappeared:", err)
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(otherProducer), otherProducer); err != nil {
		t.Fatal("selected Node lost its producer:", err)
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.deployment), &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("retired watcher Deployment remains: %v", err)
	}
	var deployments appsv1.DeploymentList
	if err := f.client.List(f.ctx, &deployments, client.InNamespace(w.config.Namespace)); err != nil {
		t.Fatal(err)
	}
	for _, deployment := range deployments.Items {
		group := deployment.Labels[watcherGroupLabel]
		if group == "" || !ownedBy(&deployment, w.config.UID) {
			continue
		}
		references := map[types.UID]bool{}
		if !collectWatcherReferences(&deployment.Spec.Template.Spec, w.config.UID, group, references) || references[w.target.UID] {
			t.Fatalf("watcher retains a retired target: %s", deployment.Name)
		}
	}
	var pods corev1.PodList
	if err := f.client.List(f.ctx, &pods, client.InNamespace(w.config.Namespace)); err != nil {
		t.Fatal(err)
	}
	for _, pod := range pods.Items {
		if pod.Labels[watcherGroupLabel] != "" {
			t.Fatalf("watcher Pod remains during retirement: %s", pod.Name)
		}
	}
	t.Logf("retirement prerequisites: phase=%s inventoryComplete=%t releaseChecks=%d shutdownChecks=%d outstandingChecks=%d target producer UID=%s other producer UID=%s", w.config.Status.Retirement.Phase, w.config.Status.Retirement.InventoryComplete, len(w.config.Status.Retirement.ReleaseChecks), len(w.config.Status.Retirement.ShutdownChecks), len(w.config.Status.Retirement.OutstandingChecks), w.producer.UID, otherProducer.UID)
	f.waitForPeriodicCleanup(quiet, w.producer, func() bool {
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.target), w.target); err != nil {
			t.Fatal(err)
		}
		current, err := blockpernode.DecodeOwner(w.target.Annotations[blockpernode.OwnerAnnotation])
		return err == nil && current.Phase == blockpernode.Released
	}, map[types.UID]string{
		w.target.UID: "/api/v1/nodes/" + w.target.Name,
		w.config.UID: "/apis/" + api.GroupVersion.String() + "/namespaces/" + w.config.Namespace + "/storagebasedremediationconfigs/" + w.config.Name,
	})
	checkCacheOwner(t, f, w.target, owner, blockpernode.Released, false)
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(&other), &other); err != nil {
		t.Fatal(err)
	}
	active, err := blockpernode.DecodeOwner(other.Annotations[blockpernode.OwnerAnnotation])
	if err != nil || active.Phase != blockpernode.Active {
		t.Fatalf("selected Node lost ownership: %+v %v", active, err)
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(otherProducer), otherProducer); err != nil {
		t.Fatal("selected Node lost its producer:", err)
	}
	if err := f.client.Get(f.ctx, client.ObjectKey{Name: "sbr-agent-" + w.config.Namespace + "-" + w.config.Name}, &rbacv1.ClusterRoleBinding{}); err != nil {
		t.Fatal("active configuration lost its binding:", err)
	}
}
