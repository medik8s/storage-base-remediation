package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

func watcherConfig() *api.StorageBasedRemediationConfig {
	return &api.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "ns", UID: "config-uid", Generation: 1, Finalizers: []string{StorageBasedRemediationConfigFinalizerName}}, Spec: api.StorageBasedRemediationConfigSpec{SharedStorageClass: "rwx", SharedStorageVolumeMode: ptr.To(api.SharedStorageVolumeModeBlockPerNode)}}
}

func watcherNode(name string) corev1.Node {
	return corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(name + "-uid"), Labels: map[string]string{corev1.LabelOSStable: "linux", "node-role.kubernetes.io/worker": ""}}}
}

func watcherReconciler(objects ...client.Object) *StorageBasedRemediationConfigReconciler {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = appsv1.AddToScheme(scheme)
	_ = storagev1.AddToScheme(scheme)
	_ = rbacv1.AddToScheme(scheme)
	_ = api.AddToScheme(scheme)
	hasClass := false
	for _, object := range objects {
		if class, ok := object.(*storagev1.StorageClass); ok && class.Name == "rwx" {
			hasClass = true
		}
	}
	if !hasClass {
		objects = append(objects, &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "rwx", UID: "rwx-class-uid"}, Provisioner: "csi.test"})
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithIndex(&corev1.Event{}, "involvedObject.uid", func(o client.Object) []string { return []string{string(o.(*corev1.Event).InvolvedObject.UID)} }).WithIndex(&corev1.Pod{}, "spec.nodeName", func(o client.Object) []string { return []string{o.(*corev1.Pod).Spec.NodeName} }).WithStatusSubresource(&api.StorageBasedRemediationConfig{}, &corev1.Node{}, &corev1.Pod{}, &corev1.PersistentVolumeClaim{}).WithObjects(objects...).Build()
	return &StorageBasedRemediationConfigReconciler{Client: c, Scheme: scheme, isOpenShift: ptr.To(false)}
}

func ownerFor(config *api.StorageBasedRemediationConfig, node *corev1.Node, group string) {
	owner := blockpernode.ConfigurationOwner{Version: 1, NodeUID: node.UID, ConfigUID: config.UID, OwnershipGeneration: "generation", Phase: blockpernode.Active}
	value, _ := json.Marshal(owner)
	node.Annotations = map[string]string{blockpernode.OwnerAnnotation: string(value), blockpernode.GroupAnnotation: group}
}

func TestWatcherGroupsAreDeterministicAndKeepLabelPresence(t *testing.T) {
	config := watcherConfig()
	var nodes []corev1.Node
	for i := 0; i < 17; i++ {
		nodes = append(nodes, watcherNode(fmt.Sprintf("node-%02d", i)))
	}
	for _, size := range []int32{1, 16, 17} {
		config.Spec.WatcherGroupSize = &size
		groups, incomplete := watcherGroups(config, nodes)
		if incomplete != 0 || len(groups) != (17+int(size)-1)/int(size) {
			t.Fatalf("size %d groups=%d incomplete=%d", size, len(groups), incomplete)
		}
		reversed := append([]corev1.Node(nil), nodes...)
		for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
			reversed[i], reversed[j] = reversed[j], reversed[i]
		}
		got, _ := watcherGroups(config, reversed)
		if !reflect.DeepEqual(groups, got) {
			t.Fatal("input order changed groups")
		}
	}
	config.Spec.WatcherGroupSize = nil
	groups, _ := watcherGroups(config, nodes)
	if len(groups) != 2 {
		t.Fatal("omitted size did not use 16")
	}
	nodes = nodes[:2]
	nodes[0].Labels[corev1.LabelTopologyRegion] = ""
	groups, _ = watcherGroups(config, nodes)
	if len(groups) != 2 {
		t.Fatal("absent and empty region merged")
	}
	config.Spec.WatcherGroupLabels = []string{blockpernode.GroupAnnotation}
	nodes[0].Labels[blockpernode.GroupAnnotation] = "user-group"
	groups, incomplete := watcherGroups(config, nodes)
	if incomplete != 1 || len(groups) != 1 {
		t.Fatal("custom label handling failed")
	}
	if err := config.Spec.ValidateAll(); err != nil {
		t.Fatalf("group-named user label rejected: %v", err)
	}
}

func TestWatcherGroupMembershipChanges(t *testing.T) {
	ctx := context.Background()
	config := watcherConfig()
	config.Spec.WatcherGroupSize = ptr.To[int32](2)
	config.Spec.NodeSelector = map[string]string{"selected": "true"}
	a1, a2, a3, b1, host := watcherNode("a1"), watcherNode("a2"), watcherNode("a3"), watcherNode("b1"), watcherNode("host")
	uids := map[string]types.UID{}
	for _, node := range []*corev1.Node{&a1, &a2, &a3, &b1} {
		node.Labels["selected"] = "true"
		node.Labels[corev1.LabelTopologyRegion] = "region"
		node.Labels[corev1.LabelTopologyZone] = "a"
		uids[node.Name] = node.UID
	}
	b1.Labels[corev1.LabelTopologyZone] = "b"
	r := watcherReconciler(config, &a1, &a3, &b1, &host, csiFor(host))
	reconcile := func(want [][]string) map[string]blockpernode.WatcherTargets {
		t.Helper()
		if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
			t.Fatalf("read stored configuration: %v", err)
		}
		if _, err := r.reconcileBlockPerNode(ctx, config, "image"); err != nil {
			t.Fatalf("reconcile watcher groups: %v", err)
		}
		var deployments appsv1.DeploymentList
		if err := r.List(ctx, &deployments, client.InNamespace(config.Namespace), client.MatchingLabels{blockpernode.ConfigurationUIDLabel: string(config.UID)}); err != nil {
			t.Fatalf("read stored watcher Deployments: %v", err)
		}
		if len(deployments.Items) != len(want) {
			t.Fatalf("watcher Deployments=%d, want groups %v", len(deployments.Items), want)
		}
		memberships := map[string]bool{}
		expected := map[string]types.UID{}
		for _, names := range want {
			memberships[fmt.Sprint(names)] = true
			for _, name := range names {
				expected[name] = uids[name]
			}
		}
		assignments := map[string]blockpernode.WatcherTargets{}
		seen := map[types.UID]bool{}
		for _, deployment := range deployments.Items {
			payload := ""
			for _, container := range deployment.Spec.Template.Spec.Containers {
				if container.Name == "sbr-watcher" {
					for _, env := range container.Env {
						if env.Name == blockpernode.TargetsEnv {
							payload = env.Value
						}
					}
				}
			}
			var assignment blockpernode.WatcherTargets
			if err := json.Unmarshal([]byte(payload), &assignment); err != nil {
				t.Fatalf("decode watcher targets in Deployment %s: %v", deployment.Name, err)
			}
			if assignment.ConfigUID != config.UID || assignment.Group == "" {
				t.Fatalf("Deployment %s has invalid assignment: %+v", deployment.Name, assignment)
			}
			var names []string
			for _, target := range assignment.Targets {
				if target.UID != expected[target.Name] || seen[target.UID] {
					t.Fatalf("unexpected or repeated target in Deployment %s: %+v", deployment.Name, target)
				}
				seen[target.UID] = true
				names = append(names, target.Name)
				node := &corev1.Node{}
				if err := r.Get(ctx, client.ObjectKey{Name: target.Name}, node); err != nil {
					t.Fatalf("read assigned Node %s: %v", target.Name, err)
				}
				if node.Annotations[blockpernode.GroupAnnotation] != assignment.Group {
					t.Fatalf("Node %s group=%q, watcher group=%q", target.Name, node.Annotations[blockpernode.GroupAnnotation], assignment.Group)
				}
			}
			if !memberships[fmt.Sprint(names)] {
				t.Fatalf("Deployment %s targets=%v, want groups %v", deployment.Name, names, want)
			}
			affinity := deployment.Spec.Template.Spec.Affinity
			if affinity == nil || affinity.NodeAffinity == nil || affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
				t.Fatalf("Deployment %s has no required node affinity", deployment.Name)
			}
			terms := affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
			wantTerms := []corev1.NodeSelectorTerm{{MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{"host"}}}}}
			if !reflect.DeepEqual(terms, wantTerms) {
				t.Fatalf("Deployment %s required node affinity=%+v, want %+v", deployment.Name, terms, wantTerms)
			}
			assignments[names[0]] = assignment
		}
		if len(seen) != len(expected) {
			t.Fatalf("assigned target UIDs=%v, want targets %v", seen, expected)
		}
		return assignments
	}
	initial := reconcile([][]string{{"a1", "a3"}, {"b1"}})
	if err := r.Create(ctx, &a2); err != nil {
		t.Fatalf("create Node a2: %v", err)
	}
	added := reconcile([][]string{{"a1", "a2"}, {"a3"}, {"b1"}})
	if initial["a1"].Group != added["a1"].Group || initial["b1"].Group != added["b1"].Group {
		t.Fatal("adding a target changed an existing partition's first group ID")
	}
	if err := r.Delete(ctx, &a1); err != nil {
		t.Fatalf("delete Node a1: %v", err)
	}
	deleted := reconcile([][]string{{"a2", "a3"}, {"b1"}})
	if initial["a1"].Group != deleted["a2"].Group || initial["b1"].Group != deleted["b1"].Group {
		t.Fatal("deleting a target changed an existing partition's first group ID")
	}
	key := client.ObjectKey{Namespace: config.Namespace, Name: watcherAccountName + "-" + added["a3"].Group}
	if err := r.Get(ctx, key, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("obsolete second zone A Deployment remains: %v", err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(&b1), &b1); err != nil {
		t.Fatalf("read Node b1: %v", err)
	}
	b1.Labels[corev1.LabelTopologyZone] = "a"
	if err := r.Update(ctx, &b1); err != nil {
		t.Fatalf("change Node b1 zone: %v", err)
	}
	want := [][]string{{"a2", "a3"}, {"b1"}}
	relabeled := reconcile(want)
	if deleted["a2"].Group != relabeled["a2"].Group || deleted["b1"].Group == relabeled["b1"].Group {
		t.Fatal("zone change did not preserve the first zone A group and replace the zone B group")
	}
	key.Name = watcherAccountName + "-" + deleted["b1"].Group
	if err := r.Get(ctx, key, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("obsolete zone B Deployment remains: %v", err)
	}
	if repeated := reconcile(want); !reflect.DeepEqual(relabeled, repeated) {
		t.Fatalf("repeated reconciliation changed watcher assignments: before=%+v after=%+v", relabeled, repeated)
	}
}

type assignmentClient struct {
	client.Client
	updates int
	rsError error
}

func (c *assignmentClient) Update(ctx context.Context, object client.Object, options ...client.UpdateOption) error {
	c.updates++
	return c.Client.Update(ctx, object, options...)
}
func (c *assignmentClient) Get(ctx context.Context, key client.ObjectKey, object client.Object, options ...client.GetOption) error {
	if _, ok := object.(*appsv1.ReplicaSet); ok && c.rsError != nil {
		return c.rsError
	}
	return c.Client.Get(ctx, key, object, options...)
}

func TestNodeAssignmentsPreserveFieldsAndSkipRepeatedWrites(t *testing.T) {
	ctx := context.Background()
	config := watcherConfig()
	node := watcherNode("a")
	node.Annotations = map[string]string{"unrelated": "keep", "sbr.medik8s.io/remediation-owner": "keep"}
	node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
	r := watcherReconciler(&node)
	counted := &assignmentClient{Client: r.Client}
	r.Client = counted
	current := &corev1.Node{}
	_ = r.Get(ctx, client.ObjectKey{Name: "a"}, current)
	updated, err := r.updateNodeAssignment(ctx, config, current, blockpernode.Active, "group")
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := blockpernode.DecodeOwner(updated.Annotations[blockpernode.OwnerAnnotation])
	generation := owner.OwnershipGeneration
	if updated.Annotations["unrelated"] != "keep" || updated.Annotations["sbr.medik8s.io/remediation-owner"] != "keep" || len(updated.Status.Conditions) != 1 {
		t.Fatal("assignment changed unrelated fields")
	}
	if _, err := r.updateNodeAssignment(ctx, config, updated, blockpernode.Active, "group"); err != nil || counted.updates != 1 {
		t.Fatalf("repeated assignment writes=%d error=%v", counted.updates, err)
	}
	if _, err := r.updateNodeAssignment(ctx, config, current, blockpernode.Active, "other"); !apierrors.IsConflict(err) {
		t.Fatalf("stale version accepted: %v", err)
	}
	updated, err = r.updateNodeAssignment(ctx, config, updated, blockpernode.Released, "")
	if err != nil {
		t.Fatal(err)
	}
	updated, err = r.updateNodeAssignment(ctx, config, updated, blockpernode.Active, "group")
	if err != nil {
		t.Fatal(err)
	}
	owner, _ = blockpernode.DecodeOwner(updated.Annotations[blockpernode.OwnerAnnotation])
	if owner.OwnershipGeneration == generation {
		t.Fatal("reactivation retained old generation")
	}
	other := watcherConfig()
	other.UID = "other"
	if _, err := r.updateNodeAssignment(ctx, other, updated, blockpernode.Active, "other"); err == nil {
		t.Fatal("another owner acquired active Node")
	}
}

func TestAssignmentRechecksLiveNodeInputs(t *testing.T) {
	for _, name := range []string{"condition", "selector", "zone", "owner", "assignment", "uid", "concurrent update"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			config := watcherConfig()
			config.Spec.NodeSelector = map[string]string{"selected": "true"}
			node := watcherNode("target")
			node.Labels["selected"] = "true"
			node.Annotations = map[string]string{}
			r := watcherReconciler(&node)
			key := client.ObjectKeyFromObject(&node)
			if err := r.Get(ctx, key, &node); err != nil {
				t.Fatal(err)
			}
			cached := node.DeepCopy()
			switch name {
			case "condition":
				node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
				if err := r.Status().Update(ctx, &node); err != nil {
					t.Fatal(err)
				}
			case "selector":
				node.Labels["selected"] = "false"
			case "zone":
				node.Labels[corev1.LabelTopologyZone] = "different"
			case "owner", "assignment":
				if node.Annotations == nil {
					node.Annotations = map[string]string{}
				}
				key := blockpernode.OwnerAnnotation
				if name == "assignment" {
					key = blockpernode.AssignmentAnnotation
				}
				node.Annotations[key] = "new value"
			case "uid":
				cached.UID = "previous-node"
			case "concurrent update":
				r.Client = &nodeWriteConflictClient{Client: r.Client}
			}
			if name != "condition" && name != "concurrent update" {
				if err := r.Update(ctx, &node); err != nil {
					t.Fatal(err)
				}
			}
			updated, err := r.updateNodeAssignment(ctx, config, cached, blockpernode.Active, "group")
			if name == "condition" {
				if err != nil || nodeReady(updated) != corev1.ConditionTrue {
					t.Fatalf("assignment lost unrelated Node status: %+v %v", updated, err)
				}
			} else if !apierrors.IsConflict(err) {
				t.Fatalf("stale assignment result: %+v %v", updated, err)
			}
		})
	}
}

type nodeWriteConflictClient struct{ client.Client }

func (c *nodeWriteConflictClient) Update(ctx context.Context, object client.Object, options ...client.UpdateOption) error {
	if node, ok := object.(*corev1.Node); ok {
		live := &corev1.Node{}
		if err := c.Client.Get(ctx, client.ObjectKeyFromObject(node), live); err != nil {
			return err
		}
		live.Labels["unrelated"] = "changed-after-get"
		if err := c.Client.Update(ctx, live); err != nil {
			return err
		}
	}
	return c.Client.Update(ctx, object, options...)
}

func probeObjects() (*api.StorageBasedRemediationConfig, *corev1.Node, *appsv1.DaemonSet, *corev1.Pod, *corev1.PersistentVolumeClaim, *corev1.PersistentVolume) {
	config := watcherConfig()
	node := watcherNode("a")
	node.CreationTimestamp = metav1.NewTime(time.Unix(10, 0))
	daemon := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + config.Name, Namespace: "ns", UID: "daemon", Labels: map[string]string{blockpernode.ConfigurationUIDLabel: string(config.UID)}}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-a", Namespace: "ns", UID: "pod", CreationTimestamp: metav1.NewTime(time.Unix(20, 0)), OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", UID: daemon.UID, Controller: ptr.To(true)}}}, Spec: corev1.PodSpec{NodeName: "a", Volumes: []corev1.Volume{{Name: blockpernode.ProbeVolume, VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{VolumeClaimTemplate: &corev1.PersistentVolumeClaimTemplate{}}}}}, Containers: []corev1.Container{{Name: "sbr-agent", Env: []corev1.EnvVar{{Name: blockpernode.ProbeIntervalEnv, Value: "5s"}, {Name: blockpernode.IOTimeoutEnv, Value: "15s"}, {Name: blockpernode.FailuresEnv, Value: "7"}}}}}}
	pvc := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "agent-a-storage-probe", Namespace: "ns", UID: "claim", OwnerReferences: []metav1.OwnerReference{{Kind: "Pod", UID: pod.UID, Controller: ptr.To(true)}}}, Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "pv", StorageClassName: ptr.To("rwx"), VolumeMode: ptr.To(corev1.PersistentVolumeBlock), AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany}}, Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound}}
	pv := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv", UID: "pv-uid"}, Spec: corev1.PersistentVolumeSpec{StorageClassName: "rwx", VolumeMode: ptr.To(corev1.PersistentVolumeBlock), AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany}, ClaimRef: &corev1.ObjectReference{Name: pvc.Name, Namespace: pvc.Namespace, UID: pvc.UID}, PersistentVolumeSource: corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "csi.test"}}}}
	return config, &node, daemon, pod, pvc, pv
}

func TestProbeMappingChecksExactResourceIdentities(t *testing.T) {
	cases := map[string]func(*corev1.Pod, *corev1.PersistentVolumeClaim, *corev1.PersistentVolume){
		"valid": func(*corev1.Pod, *corev1.PersistentVolumeClaim, *corev1.PersistentVolume) {},
		"old Node Pod": func(p *corev1.Pod, _ *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			p.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))
		},
		"wrong Pod owner": func(p *corev1.Pod, _ *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			p.OwnerReferences[0].UID = "old-daemon"
		},
		"wrong claim owner": func(_ *corev1.Pod, p *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			p.OwnerReferences[0].UID = "other-pod"
		},
		"pending replacement": func(_ *corev1.Pod, p *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			p.Status.Phase = corev1.ClaimPending
			p.Spec.VolumeName = ""
		},
		"wrong PV claim": func(_ *corev1.Pod, _ *corev1.PersistentVolumeClaim, p *corev1.PersistentVolume) {
			p.Spec.ClaimRef.UID = "old-claim"
		},
		"missing CSI": func(_ *corev1.Pod, _ *corev1.PersistentVolumeClaim, p *corev1.PersistentVolume) { p.Spec.CSI = nil },
		"wrong class": func(_ *corev1.Pod, p *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			p.Spec.StorageClassName = ptr.To("other")
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			config, node, daemon, pod, pvc, pv := probeObjects()
			mutate(pod, pvc, pv)
			r := watcherReconciler(pod, pvc, pv)
			mapping, timing, _, err := r.discoverProbe(context.Background(), config, daemon, node, 0)
			if err != nil {
				t.Fatal(err)
			}
			if name == "valid" {
				if mapping == nil || timing == nil || mapping.ClaimUID != "claim" {
					t.Fatal("valid mapping missing")
				}
			} else if mapping != nil {
				t.Fatal("invalid mapping accepted")
			}
		})
	}
}

func TestProbeTimingUsesOwningPodAndPendingRemovesOldDevice(t *testing.T) {
	config, node, daemon, pod, pvc, pv := probeObjects()
	pod.Spec.Containers[0].Env[0].Value = "10s"
	config.Spec.SBRTimeoutSeconds = ptr.To[int32](30)
	r := watcherReconciler(pod, pvc, pv)
	mapping, timing, _, err := r.discoverProbe(context.Background(), config, daemon, node, 0)
	if err != nil || timing == nil || timing.ProbeInterval.Duration != 10*time.Second {
		t.Fatalf("Pod timing not copied: %+v %v", timing, err)
	}
	assignment := blockpernode.WatcherTargets{Version: 1, ConfigUID: config.UID, Group: "group", Targets: []blockpernode.WatcherTarget{{Name: node.Name, UID: node.UID, OwnershipGeneration: "generation", Probe: mapping, Timing: timing}}}
	bound, err := buildWatcherDeployment(config, assignment, []string{"host"}, "image")
	if err != nil {
		t.Fatal(err)
	}
	pvc.Status.Phase = corev1.ClaimPending
	pvc.Spec.VolumeName = ""
	r = watcherReconciler(pod, pvc, pv)
	assignment.Targets[0].Probe, assignment.Targets[0].Timing, _, err = r.discoverProbe(context.Background(), config, daemon, node, 0)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := buildWatcherDeployment(config, assignment, []string{"host"}, "image")
	if err != nil {
		t.Fatal(err)
	}
	if len(bound.Spec.Template.Spec.Volumes) != 1 || len(pending.Spec.Template.Spec.Volumes) != 0 || len(pending.Spec.Template.Spec.Containers[0].VolumeDevices) != 0 {
		t.Fatal("pending replacement retained old reference")
	}
	pod.Spec.Containers[0].Env[0] = corev1.EnvVar{Name: blockpernode.ProbeIntervalEnv, ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}}
	pvc.Status.Phase = corev1.ClaimBound
	pvc.Spec.VolumeName = pv.Name
	r = watcherReconciler(pod, pvc, pv)
	mapping, timing, boundPV, err := r.discoverProbe(context.Background(), config, daemon, node, 0)
	if err != nil || mapping == nil || mapping.ClaimUID != pvc.UID || boundPV == nil || boundPV.UID != pv.UID || timing != nil {
		t.Fatalf("expected bound claim with unknown timing: mapping=%+v timing=%+v PV=%v err=%v", mapping, timing, boundPV, err)
	}
}

func csiFor(node corev1.Node) *storagev1.CSINode {
	return &storagev1.CSINode{ObjectMeta: metav1.ObjectMeta{Name: node.Name, OwnerReferences: []metav1.OwnerReference{{Kind: "Node", UID: node.UID}}}, Spec: storagev1.CSINodeSpec{Drivers: []storagev1.CSINodeDriver{{Name: "csi.test"}}}}
}

func TestHostSelectionIntersectsAllVolumesAndExcludesUnmappedTargets(t *testing.T) {
	ctx := context.Background()
	a, b := watcherNode("a"), watcherNode("b")
	rackOnly, diskOnly, both := watcherNode("rack-only"), watcherNode("disk-only"), watcherNode("both")
	for _, node := range []*corev1.Node{&a, &b, &both} {
		node.Labels["rack"] = "2"
		node.Labels["disk"] = "fast"
	}
	a.Labels["selected"], b.Labels["selected"] = "true", "true"
	rackOnly.Labels["rack"] = "2"
	diskOnly.Labels["disk"] = "fast"
	_, _, _, _, _, pv := probeObjects()
	pv.Spec.NodeAffinity = &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "rack", Operator: corev1.NodeSelectorOpIn, Values: []string{"2"}}}}}}}
	pv2 := pv.DeepCopy()
	pv2.Spec.NodeAffinity.Required.NodeSelectorTerms[0].MatchExpressions = []corev1.NodeSelectorRequirement{{Key: "disk", Operator: corev1.NodeSelectorOpIn, Values: []string{"fast"}}}
	r := watcherReconciler(csiFor(a), csiFor(b), csiFor(rackOnly), csiFor(diskOnly), csiFor(both))
	group := watcherGroup{Nodes: []corev1.Node{a, b}}
	nodes := []corev1.Node{a, b, rackOnly, diskOnly, both}
	volumes := []*corev1.PersistentVolume{pv, pv2}
	hosts, err := r.eligibleWatcherHosts(ctx, group, nodes, volumes, nil)
	if err != nil || !reflect.DeepEqual(hosts.schedulable, []string{"both"}) {
		t.Fatalf("hosts %v %v", hosts, err)
	}
	csi := &storagev1.CSINode{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(&both), csi); err != nil {
		t.Fatalf("read host CSINode: %v", err)
	}
	drivers := csi.Spec.Drivers
	csi.Spec.Drivers = nil
	if err := r.Update(ctx, csi); err != nil {
		t.Fatalf("remove host CSI driver: %v", err)
	}
	hosts, err = r.eligibleWatcherHosts(ctx, group, nodes, volumes, nil)
	if err != nil || len(hosts.schedulable) != 0 {
		t.Fatalf("host without required CSI driver accepted: %v %v", hosts, err)
	}
	csi.Spec.Drivers = drivers
	if err := r.Update(ctx, csi); err != nil {
		t.Fatalf("restore host CSI driver: %v", err)
	}
	hosts, err = r.eligibleWatcherHosts(ctx, group, nodes, volumes, nil)
	if err != nil || !reflect.DeepEqual(hosts.schedulable, []string{"both"}) {
		t.Fatalf("restored host not eligible: %v %v", hosts, err)
	}
	old := csiFor(both)
	old.OwnerReferences[0].UID = "old-node"
	r = watcherReconciler(old)
	hosts, err = r.eligibleWatcherHosts(ctx, group, nodes, volumes, nil)
	if err != nil || len(hosts.schedulable) != 0 {
		t.Fatalf("old CSI owner accepted: %v %v", hosts, err)
	}
}

func TestWatcherTemplatesAreStableAndCheckDevicePaths(t *testing.T) {
	config, node, daemon, pod, pvc, pv := probeObjects()
	r := watcherReconciler(pod, pvc, pv)
	mapping, timing, _, _ := r.discoverProbe(context.Background(), config, daemon, node, 0)
	w := blockpernode.WatcherTargets{Version: 1, ConfigUID: config.UID, Group: "group", Targets: []blockpernode.WatcherTarget{{Name: node.Name, UID: node.UID, OwnershipGeneration: "generation", Probe: mapping, Timing: timing}}}
	first, err := buildWatcherDeployment(config, w, []string{"host"}, "image")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := buildWatcherDeployment(config, w, []string{"host"}, "image")
	if !reflect.DeepEqual(first, second) {
		t.Fatal("reconstruction changed template")
	}
	if *first.Spec.Replicas != 1 || first.Spec.Strategy.RollingUpdate.MaxSurge.IntVal != 0 || first.Spec.Strategy.RollingUpdate.MaxUnavailable.IntVal != 1 || !first.Spec.Template.Spec.Volumes[0].PersistentVolumeClaim.ReadOnly {
		t.Fatal("unsafe watcher workload settings")
	}
	first.Spec.Template.Spec.Containers[0].VolumeDevices[0].DevicePath = "/dev/wrong"
	if validateWatcherDevices(w, &first.Spec.Template.Spec, &first.Spec.Template.Spec.Containers[0]) == nil {
		t.Fatal("payload/device mismatch accepted")
	}
	empty, _ := buildWatcherDeployment(config, w, nil, "image")
	terms := empty.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) != 1 || len(terms[0].MatchFields) != 0 || len(terms[0].MatchExpressions) != 0 {
		t.Fatal("no-host template is not an empty term")
	}
}

func currentWatcherFixture() (*appsv1.Deployment, *appsv1.ReplicaSet, *corev1.Pod) {
	config := watcherConfig()
	d, _ := buildWatcherDeployment(config, blockpernode.WatcherTargets{Version: 1, ConfigUID: config.UID, Group: "group"}, []string{"host"}, "image")
	d.UID = "deployment"
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "rs", Namespace: "ns", UID: "replicaset", OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", UID: d.UID, Controller: ptr.To(true)}}}, Spec: appsv1.ReplicaSetSpec{Template: *d.Spec.Template.DeepCopy()}}
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "watcher", Namespace: "ns", UID: "pod", Labels: d.Spec.Selector.MatchLabels, OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rs.Name, UID: rs.UID, Controller: ptr.To(true)}}}, Spec: corev1.PodSpec{NodeName: "host"}}
	return d, rs, p
}

func testCurrentWatcherPod(r *StorageBasedRemediationConfigReconciler, ctx context.Context, pod *corev1.Pod, deployment *appsv1.Deployment) (bool, error) {
	template, err := r.watcherReplicaTemplate(ctx, pod, deployment)
	return (watcherPod{template: template}).matches(&deployment.Spec.Template), err
}

func testReadyWatcherUID(r *StorageBasedRemediationConfigReconciler, ctx context.Context, deployment *appsv1.Deployment, hosts []string, result *structuralResult) (types.UID, error) {
	pods, err := r.readWatcherPods(ctx, deployment)
	if err != nil {
		return "", err
	}
	placement := watcherPlacement{schedulable: hosts, running: map[string][]corev1.Taint{}}
	for _, host := range hosts {
		placement.running[host] = nil
	}
	if err := r.updateWatcherDeployment(ctx, deployment, deployment.DeepCopy(), placement, pods); err != nil {
		return "", err
	}
	return readyWatcherUID(deployment, pods, placement, watcherGroup{}, result), nil
}

func TestReadinessDistinguishesMissingReplicaSetFromReadErrors(t *testing.T) {
	d, _, pod := currentWatcherFixture()
	r := watcherReconciler(pod)
	current, err := testCurrentWatcherPod(r, context.Background(), pod, d)
	if current || err != nil {
		t.Fatalf("missing ReplicaSet result %t %v", current, err)
	}
	r.Client = &assignmentClient{Client: r.Client, rsError: fmt.Errorf("cache read failed")}
	_, err = testReadyWatcherUID(r, context.Background(), d, []string{"host"}, newStructuralResult())
	if err == nil {
		t.Fatal("ReplicaSet read error was discarded")
	}
	result := newStructuralResult()
	result.unavailable = true
	status, reason, _ := result.condition()
	if status != metav1.ConditionUnknown || reason != "StateUnavailable" {
		t.Fatal("unavailable state did not remain Unknown")
	}
}

func TestReadinessUsesCurrentPodEventsAndRepairsPlacementOnce(t *testing.T) {
	ctx := context.Background()
	d, rs, pod := currentWatcherFixture()
	old := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: "ns"}, InvolvedObject: corev1.ObjectReference{UID: "old-pod"}, Reason: "FailedMount"}
	r := watcherReconciler(d, rs, pod, old)
	if err := r.Get(ctx, client.ObjectKeyFromObject(d), d); err != nil {
		t.Fatalf("read Deployment: %v", err)
	}
	if d.Spec.Template.Annotations != nil {
		t.Fatalf("client returned nonempty annotations: %+v", d.Spec.Template.Annotations)
	}
	if current, err := testCurrentWatcherPod(r, ctx, pod, d); err != nil || !current {
		t.Fatalf("current Pod recognition: current=%t error=%v", current, err)
	}
	result := newStructuralResult()
	_, err := testReadyWatcherUID(r, ctx, d, []string{"host"}, result)
	if err != nil {
		t.Fatalf("evaluate old Pod Event: %v", err)
	}
	if result.failures["VolumeSetupFailed"] {
		t.Fatalf("old Pod Event changed readiness: %+v", result.failures)
	}
	current := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "current", Namespace: pod.Namespace}, InvolvedObject: corev1.ObjectReference{UID: pod.UID}, Reason: "FailedMount"}
	if err := r.Create(ctx, current); err != nil {
		t.Fatalf("create current mount Event: %v", err)
	}
	result = newStructuralResult()
	if _, err := testReadyWatcherUID(r, ctx, d, []string{"host"}, result); err != nil {
		t.Fatalf("evaluate current mount Event: %v", err)
	}
	if !result.failures["VolumeSetupFailed"] {
		t.Fatalf("current mount Event ignored: %+v", result.failures)
	}
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := r.Status().Update(ctx, pod); err != nil {
		t.Fatalf("set current Pod Ready: %v", err)
	}
	result = newStructuralResult()
	ready, err := testReadyWatcherUID(r, ctx, d, []string{"host"}, result)
	if err != nil || ready == "" || result.failures["VolumeSetupFailed"] {
		t.Fatalf("old Event overrode Ready: ready=%s failures=%+v error=%v", ready, result.failures, err)
	}
	counted := &assignmentClient{Client: r.Client}
	r.Client = counted
	result = newStructuralResult()
	_, err = testReadyWatcherUID(r, ctx, d, []string{"other"}, result)
	if err != nil {
		t.Fatal(err)
	}
	if d.Spec.Template.Annotations[placementRepair] != string(pod.UID) || counted.updates != 1 {
		t.Fatal("disallowed host did not request one replacement")
	}
	_, err = testReadyWatcherUID(r, ctx, d, []string{"other"}, newStructuralResult())
	if err != nil || counted.updates != 1 {
		t.Fatalf("old-template Pod caused repeated replacement: updates=%d error=%v", counted.updates, err)
	}
}

func TestScheduledWatcherIgnoresEarlierSchedulingFailure(t *testing.T) {
	ctx := context.Background()
	d, rs, pod := currentWatcherFixture()
	pod.Spec.NodeName = ""
	scheduling := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "scheduling", Namespace: pod.Namespace}, InvolvedObject: corev1.ObjectReference{UID: pod.UID}, Reason: "FailedScheduling"}
	r := watcherReconciler(d, rs, pod, scheduling)
	if err := r.Get(ctx, client.ObjectKeyFromObject(d), d); err != nil {
		t.Fatalf("read Deployment: %v", err)
	}
	result := newStructuralResult()
	if _, err := testReadyWatcherUID(r, ctx, d, []string{"host"}, result); err != nil {
		t.Fatalf("evaluate unscheduled Pod: %v", err)
	}
	if _, reason, _ := result.condition(); reason != "SchedulingFailed" {
		t.Fatalf("unscheduled reason=%s failures=%+v", reason, result.failures)
	}
	pod.Spec.NodeName = "host"
	if err := r.Update(ctx, pod); err != nil {
		t.Fatalf("schedule the current Pod: %v", err)
	}
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionTrue}}
	if err := r.Status().Update(ctx, pod); err != nil {
		t.Fatalf("set current Pod scheduled: %v", err)
	}
	mount := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "mount", Namespace: pod.Namespace}, InvolvedObject: corev1.ObjectReference{UID: pod.UID}, Reason: "FailedMount"}
	if err := r.Create(ctx, mount); err != nil {
		t.Fatalf("create current mount Event: %v", err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(scheduling), &corev1.Event{}); err != nil {
		t.Fatalf("earlier scheduling Event disappeared: %v", err)
	}
	result = newStructuralResult()
	if _, err := testReadyWatcherUID(r, ctx, d, []string{"host"}, result); err != nil {
		t.Fatalf("evaluate scheduled Pod mount failure: %v", err)
	}
	if result.failures["SchedulingFailed"] {
		t.Fatalf("scheduled Pod retained scheduling failure: %+v", result.failures)
	}
	if _, reason, _ := result.condition(); reason != "VolumeSetupFailed" {
		t.Fatalf("scheduled reason=%s failures=%+v", reason, result.failures)
	}
}

func TestWatcherStructuralReasonsAndNodeEventFilter(t *testing.T) {
	for _, reason := range []string{"SingleConfigurationRequired", "AssignmentIncomplete", "ProbeClaimUnavailable", "NoEligibleHost", "SchedulingFailed", "VolumeSetupFailed", "PodNotReady"} {
		s := newStructuralResult()
		s.failures[reason] = true
		status, got, _ := s.condition()
		if status != metav1.ConditionFalse || got != reason {
			t.Fatalf("reason %s became %s", reason, got)
		}
	}
	s := newStructuralResult()
	if status, reason, _ := s.condition(); status != metav1.ConditionTrue || reason != "NoTargets" {
		t.Fatal("empty configuration not NoTargets")
	}
	s.targets, s.mapped, s.groups, s.ready = 2, 2, 1, 1
	if _, reason, _ := s.condition(); reason != "Ready" {
		t.Fatal("complete resources not Ready")
	}
	s.failures["ProbeClaimUnavailable"], s.failures["AssignmentIncomplete"] = true, true
	if _, reason, _ := s.condition(); reason != "AssignmentIncomplete" {
		t.Fatal("reason order changed")
	}
	a := watcherNode("a")
	b := a.DeepCopy()
	b.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionTrue}}
	predicate := blockPerNodeNodePredicate()
	if predicate.Update(event.UpdateEvent{ObjectOld: &a, ObjectNew: b}) {
		t.Fatal("unrelated Node condition caused grouping")
	}
	b.Labels["rack"] = "2"
	if !predicate.Update(event.UpdateEvent{ObjectOld: &a, ObjectNew: b}) {
		t.Fatal("label change ignored")
	}
}

func TestWatcherStatusSkipsUnchangedResultAndTracksGeneration(t *testing.T) {
	ctx := context.Background()
	config := watcherConfig()
	r := watcherReconciler(config)
	if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
		t.Fatalf("read configuration: %v", err)
	}
	result := newStructuralResult()
	if err := r.writeWatcherStatus(ctx, config, result); err != nil {
		t.Fatal(err)
	}
	version := config.ResourceVersion
	condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
	if condition == nil {
		t.Fatal("initial readiness condition is absent")
	}
	transition := condition.LastTransitionTime
	if err := r.writeWatcherStatus(ctx, config, result); err != nil {
		t.Fatalf("write unchanged status: %v", err)
	}
	if config.ResourceVersion != version {
		t.Fatalf("unchanged status changed resourceVersion: previous=%s current=%s", version, config.ResourceVersion)
	}
	config.Spec.WatcherGroupSize = ptr.To[int32](17)
	expectedGeneration := config.Generation + 1
	config.Generation = expectedGeneration
	if err := r.Update(ctx, config); err != nil {
		t.Fatalf("update stored configuration generation: %v", err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
		t.Fatalf("read updated configuration: %v", err)
	}
	if config.Generation != expectedGeneration {
		t.Fatalf("stored generation=%d expected=%d", config.Generation, expectedGeneration)
	}
	if err := r.writeWatcherStatus(ctx, config, result); err != nil {
		t.Fatal(err)
	}
	condition = config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
	if condition == nil {
		t.Fatal("updated readiness condition is absent")
	}
	if condition.ObservedGeneration != config.Generation {
		t.Fatalf("observedGeneration=%d configuration generation=%d", condition.ObservedGeneration, config.Generation)
	}
	if !condition.LastTransitionTime.Equal(&transition) {
		t.Fatalf("same status changed transition time: previous=%s current=%s", transition.Time.Format(time.RFC3339Nano), condition.LastTransitionTime.Time.Format(time.RFC3339Nano))
	}
}

func TestSelectedNodesIncludesUnreadyTargets(t *testing.T) {
	config := watcherConfig()
	target := watcherNode("target")
	target.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}
	if nodes := selectedNodes(config, []corev1.Node{target}); len(nodes) != 1 {
		t.Fatal("NotReady target left selection")
	}
}

func TestWatcherRequiresOneConfigurationAcrossNamespaces(t *testing.T) {
	t.Setenv(api.RelatedImageAgent, "sbr:test")
	for _, mode := range []api.SharedStorageVolumeModeType{api.SharedStorageVolumeModeFilesystem, api.SharedStorageVolumeModeBlock, api.SharedStorageVolumeModeBlockPerNode} {
		t.Run(string(mode), func(t *testing.T) {
			ctx := context.Background()
			config, other := watcherConfig(), watcherConfig()
			config.Finalizers = nil
			other.Namespace, other.UID = "other", "other-uid"
			other.Spec.NodeSelector = map[string]string{"pool": "other"}
			other.Spec.SharedStorageVolumeMode = &mode
			node := watcherNode("target")
			r := watcherReconciler(config, other, &node)
			if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
				t.Fatal(err)
			}
			reconcile := func() {
				t.Helper()
				if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(config)}); err != nil {
					t.Fatal(err)
				}
				if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
					t.Fatal(err)
				}
				if err := r.Get(ctx, client.ObjectKeyFromObject(&node), &node); err != nil {
					t.Fatal(err)
				}
			}
			reconcile()
			condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
			if condition == nil || condition.Reason != "SingleConfigurationRequired" || condition.Status != metav1.ConditionFalse {
				t.Fatalf("unexpected watcher readiness: %+v", condition)
			}
			if len(config.Finalizers) != 0 {
				t.Fatal("blocked configuration acquired a cleanup finalizer")
			}
			if node.Annotations[blockpernode.OwnerAnnotation] != "" {
				t.Fatal("controller assigned a node while two configurations existed")
			}
			if err := r.Delete(ctx, other); err != nil {
				t.Fatal(err)
			}
			reconcile()
			if node.Annotations[blockpernode.OwnerAnnotation] != "" {
				t.Fatal("controller ignored a terminating configuration")
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(other), other); err != nil {
				t.Fatal(err)
			}
			other.Finalizers = nil
			if err := r.Update(ctx, other); err != nil {
				t.Fatal(err)
			}
			reconcile()
			if len(config.Finalizers) != 1 || config.Finalizers[0] != StorageBasedRemediationConfigFinalizerName {
				t.Fatal("eligible configuration has no cleanup finalizer")
			}
			reconcile()
			owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
			if err != nil || owner.ConfigUID != config.UID || owner.Phase != blockpernode.Active {
				t.Fatalf("controller did not resume assignment: owner=%+v err=%v", owner, err)
			}
		})
	}
}

type unavailableReplicaSetReader struct{ client.Reader }

func (r unavailableReplicaSetReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*appsv1.ReplicaSet); ok {
		return apierrors.NewServiceUnavailable("ReplicaSet lookup failed")
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

type unavailableProbeReader struct {
	client.Reader
	resource string
}

type unavailableCSIClient struct {
	client.Client
	host string
}

func (c unavailableCSIClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*storagev1.CSINode); ok && key.Name == c.host {
		return apierrors.NewTimeoutError("CSINode lookup failed", 1)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (r unavailableProbeReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.PersistentVolumeClaim); ok && r.resource == "claim" {
		return apierrors.NewTimeoutError("claim lookup failed", 1)
	}
	if _, ok := obj.(*appsv1.DaemonSet); ok && r.resource == "producer" {
		return apierrors.NewTimeoutError("producer lookup failed", 1)
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (r unavailableProbeReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	options := (&client.ListOptions{}).ApplyOptions(opts)
	switch list.(type) {
	case *corev1.PodList:
		if r.resource == "watcher pods" && options.LabelSelector != nil {
			return apierrors.NewTimeoutError("watcher Pod list failed", 1)
		}
	case *corev1.EventList:
		if r.resource == "events" {
			return apierrors.NewTimeoutError("Event list failed", 1)
		}
	}
	return r.Reader.List(ctx, list, opts...)
}

func TestWatcherRevokesAuthorityAfterConfirmedFailureDespiteIncompleteReads(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, failedRead           string
		absent, deleting, topology bool
		wantReason                 string
	}{
		{name: "topology mismatch on host with CSI read failure", failedRead: "CSI", topology: true, wantReason: "NoEligibleHost"},
		{name: "no possible host with unavailable Pods", failedRead: "watcher pods", topology: true, wantReason: "StateUnavailable"},
		{name: "missing Deployment with unavailable CSI", failedRead: "CSI", absent: true, wantReason: "StateUnavailable"},
		{name: "missing Deployment with unavailable producer", failedRead: "producer", absent: true, wantReason: "StateUnavailable"},
		{name: "deleting Deployment with unavailable CSI", failedRead: "CSI", deleting: true, wantReason: "StateUnavailable"},
		{name: "deleting Deployment with healthy placement", deleting: true, wantReason: "PodNotReady"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, node, daemon, producer, claim, pv := probeObjects()
			node.Labels["selected"] = "true"
			config.Spec.NodeSelector = map[string]string{"selected": "true"}
			config.SetCondition(api.SBRConfigConditionWatcherResourcesReady, metav1.ConditionTrue, "Ready", "targets=1 mappedProbes=1 groups=1 readyGroups=1")
			groups, _ := watcherGroups(config, []corev1.Node{*node})
			group := groups[0].ID
			ownerFor(config, node, group)
			host := watcherNode("host")
			if tc.topology {
				pv.Spec.NodeAffinity = &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchFields: []corev1.NodeSelectorRequirement{
						{Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{"other-host"}},
					}}},
				}}
			}
			probe := &blockpernode.ProbeMapping{AgentPodUID: producer.UID, ClaimUID: claim.UID, ClaimName: claim.Name, DevicePath: blockpernode.DevicePath(0)}
			timing := &blockpernode.ProbeTiming{ProbeInterval: metav1.Duration{Duration: 5 * time.Second},
				IOTimeout: metav1.Duration{Duration: 15 * time.Second}, MaxConsecutiveFailures: 7}
			assignment := blockpernode.WatcherTargets{Version: 1, ConfigUID: config.UID, Group: group,
				Targets: []blockpernode.WatcherTarget{{Name: node.Name, UID: node.UID, OwnershipGeneration: "generation", Probe: probe, Timing: timing}}}
			deployment, err := buildWatcherDeployment(config, assignment, []string{host.Name}, "image")
			if err != nil {
				t.Fatal(err)
			}
			deployment.UID = "deployment"
			deployment.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(config, api.GroupVersion.WithKind("StorageBasedRemediationConfig"))}
			if tc.deleting {
				now := metav1.Now()
				deployment.DeletionTimestamp = &now
				deployment.Finalizers = []string{"example.test/terminate"}
			}
			rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "watcher-rs", Namespace: config.Namespace, UID: "watcher-rs",
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))}},
				Spec: appsv1.ReplicaSetSpec{Template: *deployment.Spec.Template.DeepCopy()}}
			watcher := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "watcher", Namespace: config.Namespace, UID: "active-watcher",
				Labels: rs.Spec.Template.Labels, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}},
				Spec: *rs.Spec.Template.Spec.DeepCopy(), Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}
			watcher.Spec.NodeName = host.Name
			objects := []client.Object{config, node, &host, csiFor(host), daemon, producer, claim, pv, rs, watcher}
			if !tc.absent {
				objects = append(objects, deployment)
			}
			r := watcherReconciler(objects...)
			node, err = r.updateNodeAssignment(ctx, config, node, blockpernode.Active, group)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.saveProbeAssignment(ctx, node, config, probe, watcher.UID); err != nil {
				t.Fatal(err)
			}
			assignmentBefore := blockpernode.AssignedProbe(node)
			switch tc.failedRead {
			case "CSI":
				r.Client = unavailableCSIClient{Client: r.Client, host: host.Name}
			case "watcher pods", "producer":
				r.APIReader = unavailableProbeReader{r.Client, tc.failedRead}
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
				t.Fatal(err)
			}
			_, err = r.reconcileBlockPerNode(ctx, config, "image")
			unavailable := tc.wantReason == "StateUnavailable"
			if (err != nil) != unavailable {
				t.Fatalf("unexpected reconcile error: %v", err)
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(node), node); err != nil {
				t.Fatal(err)
			}
			current := blockpernode.AssignedProbe(node)
			if current.WatcherPodUID != "" || current.ClaimUID != assignmentBefore.ClaimUID || current.AgentPodUID != assignmentBefore.AgentPodUID ||
				current.Generation == "" || current.Generation == assignmentBefore.Generation {
				t.Fatalf("controller did not revoke only watcher authority: %+v", current)
			}
			status := metav1.ConditionFalse
			if unavailable {
				status = metav1.ConditionUnknown
			}
			condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
			if condition == nil || condition.Status != status || condition.Reason != tc.wantReason {
				t.Fatalf("status after revocation: %+v", condition)
			}
		})
	}
}

func TestProbeAssignmentRevokesWatcherAndKeepsGenerationOnRetry(t *testing.T) {
	config, node, daemon, pod, claim, pv := probeObjects()
	node.Labels["selected"] = "true"
	config.Spec.NodeSelector = map[string]string{"selected": "true"}
	host, alternate := watcherNode("host"), watcherNode("alternate")
	r := watcherReconciler(config, node, &host, &alternate, csiFor(host), csiFor(alternate), pod, claim, pv)
	ctx := context.Background()
	if err := r.Create(ctx, daemon); err != nil {
		t.Fatal(err)
	}
	image := "image"
	reconcile := func(wantReadFailure ...bool) blockpernode.HeartbeatAssignment {
		t.Helper()
		if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
			t.Fatal(err)
		}
		if _, err := r.reconcileBlockPerNode(ctx, config, image); (err != nil) != (len(wantReadFailure) != 0) {
			t.Fatalf("unexpected reconcile error: %v", err)
		}
		if err := r.Get(ctx, client.ObjectKeyFromObject(node), node); err != nil {
			t.Fatal(err)
		}
		return blockpernode.AssignedProbe(node)
	}
	initial := reconcile()
	if initial.AgentPodUID != pod.UID || initial.ClaimUID != claim.UID || initial.Generation == "" || initial.WatcherPodUID != "" {
		t.Fatalf("writer-only assignment: %+v", initial)
	}
	group := node.Labels[blockpernode.GroupAnnotation]
	deployment := &appsv1.Deployment{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: config.Namespace, Name: watcherAccountName + "-" + group}, deployment); err != nil {
		t.Fatal(err)
	}
	// The fake client does not generate Deployment UIDs.
	deployment.UID = "deployment"
	sidecarVolume := corev1.Volume{Name: "probe-sidecar", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "sidecar-secret"}}}
	sidecar := corev1.Container{Name: "sidecar", Image: "sidecar-image", VolumeMounts: []corev1.VolumeMount{{Name: sidecarVolume.Name, MountPath: "/etc/sidecar"}}}
	deployment.Spec.Template.Spec.Volumes = append(deployment.Spec.Template.Spec.Volumes, sidecarVolume)
	deployment.Spec.Template.Spec.Containers = append(deployment.Spec.Template.Spec.Containers, sidecar)
	if err := r.Update(ctx, deployment); err != nil {
		t.Fatal(err)
	}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "watchers", Namespace: config.Namespace, UID: "rs", OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(deployment, appsv1.SchemeGroupVersion.WithKind("Deployment"))}}, Spec: appsv1.ReplicaSetSpec{Template: *deployment.Spec.Template.DeepCopy()}}
	if err := r.Create(ctx, rs); err != nil {
		t.Fatal(err)
	}
	watcher := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "watcher", Namespace: config.Namespace, UID: "watcher1", Labels: rs.Spec.Template.Labels, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}}, Spec: *rs.Spec.Template.Spec.DeepCopy(), Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}
	watcher.Spec.NodeName = host.Name
	readyStatus := watcher.Status
	watcher.Status = corev1.PodStatus{}
	if err := r.Create(ctx, watcher); err != nil {
		t.Fatal(err)
	}
	firstMountFailure := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: watcher.Namespace, Name: "initial-failed-mount"},
		InvolvedObject: corev1.ObjectReference{UID: watcher.UID}, Reason: "FailedMount", Message: "initial device mount failed"}
	if err := r.Create(ctx, firstMountFailure); err != nil {
		t.Fatal(err)
	}
	recorder := record.NewFakeRecorder(10)
	r.Recorder = recorder
	if pending := reconcile(); pending != initial {
		t.Fatalf("watcher with failed mount received authority: %+v", pending)
	}
	condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
	if condition == nil || condition.Reason != "VolumeSetupFailed" || condition.Message != "targets=1 mappedProbes=1 groups=1 readyGroups=0" {
		t.Fatalf("mount failure changed the aggregate condition incorrectly: %+v", condition)
	}
	select {
	case event := <-recorder.Events:
		if !strings.Contains(event, "Warning VolumeSetupFailed") || !strings.Contains(event, "target Nodes "+node.Name) || !strings.Contains(event, "initial device mount failed") {
			t.Fatalf("volume Event does not identify the target and cause: %q", event)
		}
	default:
		t.Fatal("missing volume failure Event")
	}
	reconcile()
	if len(recorder.Events) != 0 {
		t.Fatalf("repeat emitted %d duplicate Events", len(recorder.Events))
	}
	r.Recorder = nil
	watcher.Status = readyStatus
	if err := r.Status().Update(ctx, watcher); err != nil {
		t.Fatal(err)
	}
	active := reconcile()
	if active.WatcherPodUID != watcher.UID || initial.Generation == active.Generation || reconcile() != active {
		t.Fatalf("unstable watcher assignment: %+v", active)
	}
	if err := r.Delete(ctx, watcher); err != nil {
		t.Fatal(err)
	}
	watcher.UID, watcher.ResourceVersion = "watcher2", ""
	if err := r.Create(ctx, watcher); err != nil {
		t.Fatal(err)
	}
	replaced := reconcile()
	if replaced.WatcherPodUID != watcher.UID || replaced.Generation == active.Generation {
		t.Fatalf("old watcher remained authorized: %+v", replaced)
	}
	baseClient := r.Client
	r.Client = unavailableCSIClient{Client: baseClient, host: alternate.Name}
	if retained := reconcile(true); retained != replaced {
		t.Fatalf("alternate CSINode lookup revoked the working watcher: %+v", retained)
	}
	r.Client = baseClient
	if err := r.Get(ctx, client.ObjectKeyFromObject(&host), &host); err != nil {
		t.Fatal(err)
	}
	host.Spec.Unschedulable = true
	if err := r.Update(ctx, &host); err != nil {
		t.Fatal(err)
	}
	if retained := reconcile(); retained != replaced {
		t.Fatalf("cordon revoked a valid running watcher: %+v", retained)
	}
	host.Spec.Unschedulable = false
	if err := r.Update(ctx, &host); err != nil {
		t.Fatal(err)
	}
	r.APIReader = unavailableReplicaSetReader{r.Client}
	if retained := reconcile(true); retained != replaced {
		t.Fatalf("watcher lookup failure did not preserve the assignment: %+v", retained)
	}
	for _, resource := range []string{"claim", "watcher pods", "events"} {
		if resource == "events" {
			pending := watcher.DeepCopy()
			pending.ResourceVersion, pending.UID, pending.Name = "", "pending", "pending"
			pending.Status.Conditions = nil
			if err := r.Create(ctx, pending); err != nil {
				t.Fatal(err)
			}
		}
		r.APIReader = unavailableProbeReader{r.Client, resource}
		if retained := reconcile(true); retained != replaced {
			t.Fatalf("%s lookup failure did not preserve the assignment: %+v", resource, retained)
		}
		unchanged := &appsv1.Deployment{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(deployment), unchanged); err != nil || unchanged.ResourceVersion != deployment.ResourceVersion {
			t.Fatalf("%s lookup failure changed the Deployment: %v", resource, err)
		}
	}
	r.APIReader = r.Client
	image = "replacement"
	if retained := reconcile(); retained != replaced {
		t.Fatalf("old watcher lost authority before its replacement was ready: %+v", retained)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(deployment), deployment); err != nil {
		t.Fatal(err)
	}
	newRS := rs.DeepCopy()
	newRS.Name, newRS.UID, newRS.ResourceVersion = "new-watchers", "new-rs", ""
	newRS.Spec.Template = *deployment.Spec.Template.DeepCopy()
	if err := r.Create(ctx, newRS); err != nil {
		t.Fatal(err)
	}
	newWatcher := watcher.DeepCopy()
	newWatcher.Name, newWatcher.UID, newWatcher.ResourceVersion = "replacement", "new-watcher", ""
	newWatcher.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(newRS, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}
	newWatcher.Spec = *newRS.Spec.Template.Spec.DeepCopy()
	newWatcher.Spec.NodeName = host.Name
	newWatcher.Status.Conditions = nil
	if err := r.Create(ctx, newWatcher); err != nil {
		t.Fatal(err)
	}
	mount := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: newWatcher.Namespace, Name: "failed-mount"}, InvolvedObject: corev1.ObjectReference{UID: newWatcher.UID}, Reason: "FailedMount", Message: "device mount failed"}
	if err := r.Create(ctx, mount); err != nil {
		t.Fatal(err)
	}
	r.Recorder = recorder
	if retained := reconcile(); retained != replaced {
		t.Fatalf("failed replacement mount changed the old authority: %+v", retained)
	}
	condition = config.GetCondition(api.SBRConfigConditionWatcherResourcesReady)
	if condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != "Ready" {
		t.Fatalf("replacement mount failure changed active coverage: %+v", condition)
	}
	select {
	case event := <-recorder.Events:
		for _, want := range []string{"Warning VolumeSetupFailed", "Watcher group " + group, "target Nodes " + node.Name, "device mount failed"} {
			if !strings.Contains(event, want) {
				t.Fatalf("replacement volume Event lacks %q: %q", want, event)
			}
		}
	default:
		t.Fatal("missing replacement volume Event while the previous watcher covers the target")
	}
	reconcile()
	if len(recorder.Events) != 0 {
		t.Fatalf("repeat emitted %d duplicate replacement Events", len(recorder.Events))
	}
	r.Recorder = nil
	newWatcher.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	if err := r.Status().Update(ctx, newWatcher); err != nil {
		t.Fatal(err)
	}
	if current := reconcile(); current.WatcherPodUID != newWatcher.UID || current.Generation == replaced.Generation {
		t.Fatalf("current watcher did not receive authority: %+v", current)
	}
	devices := newWatcher.Spec.Containers[0].VolumeDevices
	newWatcher.Spec.Containers[0].VolumeDevices = nil
	if err := r.Update(ctx, newWatcher); err != nil {
		t.Fatal(err)
	}
	if revoked := reconcile(); revoked.WatcherPodUID != "" {
		t.Fatalf("Pod without the assigned device retained authority: %+v", revoked)
	}
	if condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady); condition == nil || condition.Reason != "AssignmentIncomplete" || condition.Status != metav1.ConditionFalse {
		t.Fatalf("Pod without the assigned device reported readiness: %+v", condition)
	}
	newWatcher.Spec.Containers[0].VolumeDevices = devices
	if err := r.Update(ctx, newWatcher); err != nil {
		t.Fatal(err)
	}
	if current := reconcile(); current.WatcherPodUID != newWatcher.UID {
		t.Fatalf("Pod with restored devices did not receive authority: %+v", current)
	}
	for _, candidate := range []corev1.Node{host, alternate} {
		csi := &storagev1.CSINode{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(&candidate), csi); err != nil {
			t.Fatal(err)
		}
		csi.Spec.Drivers = nil
		if err := r.Update(ctx, csi); err != nil {
			t.Fatal(err)
		}
	}
	if revoked := reconcile(); revoked.WatcherPodUID != "" || revoked.ClaimUID != claim.UID {
		t.Fatalf("confirmed loss of placement did not revoke only watcher authority: %+v", revoked)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(deployment), deployment); err != nil {
		t.Fatal(err)
	}
	terms := deployment.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if !reflect.DeepEqual(terms, []corev1.NodeSelectorTerm{{}}) {
		t.Fatalf("required affinity allows a host with no valid storage driver: %+v", terms)
	}
	if err := r.Delete(ctx, claim); err != nil {
		t.Fatal(err)
	}
	if stale := reconcile(); stale.Generation != "" {
		t.Fatalf("removed claim retained its assignment: %+v", stale)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(deployment), deployment); err != nil {
		t.Fatal(err)
	}
	spec := deployment.Spec.Template.Spec
	if !reflect.DeepEqual(spec.Volumes, []corev1.Volume{sidecarVolume}) || len(spec.Containers[0].VolumeDevices) != 0 || !reflect.DeepEqual(spec.Containers[1], sidecar) {
		t.Fatalf("probe removal changed sidecar attachments or retained the old device: %+v", spec)
	}
}

type configListReader struct {
	client.Reader
	calls  int
	cached bool
}

func (r *configListReader) List(ctx context.Context, list client.ObjectList, options ...client.ListOption) error {
	if err := r.Reader.List(ctx, list, options...); err != nil {
		return err
	}
	if configs, ok := list.(*api.StorageBasedRemediationConfigList); ok {
		r.calls++
		if r.cached {
			configs.Continue = "continue-not-supported"
		}
	}
	return nil
}

type configListClient struct {
	client.Client
	lists *configListReader
}

func (c *configListClient) List(ctx context.Context, list client.ObjectList, options ...client.ListOption) error {
	return c.lists.List(ctx, list, options...)
}

func TestBlockPerNodeEventHandlerFiltersBeforeLiveList(t *testing.T) {
	ctx := context.Background()
	config := watcherConfig()
	r := watcherReconciler(config)
	cached := &configListReader{Reader: r.Client, cached: true}
	live := &configListReader{Reader: r.Client}
	r.APIReader = live
	r.Client = &configListClient{Client: r.Client, lists: cached}
	handler := r.blockPerNodeEvents()
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[ctrl.Request]())
	t.Cleanup(queue.ShutDown)
	check := func(before, lists, requests int) {
		t.Helper()
		if live.calls-before != lists || cached.calls != 0 || queue.Len() != requests {
			t.Fatalf("live lists change=%d cached lists=%d queued=%d", live.calls-before, cached.calls, queue.Len())
		}
		if requests == 1 {
			request, _ := queue.Get()
			queue.Done(request)
			if request.NamespacedName != client.ObjectKeyFromObject(config) {
				t.Fatalf("wrong configuration request: %v", request)
			}
		}
	}
	ignored := &corev1.Pod{}
	handler.Create(ctx, event.CreateEvent{Object: ignored}, queue)
	handler.Create(ctx, event.CreateEvent{Object: &corev1.Event{Reason: "FailedMount", InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: watcherAccountName + "-current"}}}, queue)
	check(0, 0, 0)
	watcher := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{watcherGroupLabel: "group"}}}
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "agent-a-storage-probe", OwnerReferences: []metav1.OwnerReference{{Kind: "Pod", Name: "agent-a", Controller: ptr.To(true)}}}}
	pv := &corev1.PersistentVolume{Spec: corev1.PersistentVolumeSpec{ClaimRef: &corev1.ObjectReference{Kind: "PersistentVolumeClaim", Name: claim.Name}}}
	for _, obj := range []client.Object{watcher, claim, pv} {
		before := live.calls
		handler.Create(ctx, event.CreateEvent{Object: obj}, queue)
		check(before, 1, 1)
		before = live.calls
		handler.Update(ctx, event.UpdateEvent{ObjectOld: obj, ObjectNew: obj.DeepCopyObject().(client.Object)}, queue)
		check(before, 1, 1)
		before = live.calls
		handler.Update(ctx, event.UpdateEvent{ObjectOld: obj, ObjectNew: ignored}, queue)
		check(before, 1, 1)
		before = live.calls
		handler.Delete(ctx, event.DeleteEvent{Object: obj}, queue)
		check(before, 1, 1)
	}
	other := watcherConfig()
	other.Namespace, other.UID = "other", "other-uid"
	if err := r.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	before := live.calls
	handler.Create(ctx, event.CreateEvent{Object: watcher}, queue)
	check(before, 1, 0)
	if err := r.Delete(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(other), other); err != nil {
		t.Fatal(err)
	}
	other.Finalizers = nil
	if err := r.Update(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, config); err != nil {
		t.Fatal(err)
	}
	before = live.calls
	handler.Create(ctx, event.CreateEvent{Object: watcher}, queue)
	check(before, 1, 0)
	if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
		t.Fatal(err)
	}
	config.Finalizers = nil
	if err := r.Update(ctx, config); err != nil {
		t.Fatal(err)
	}
	before = live.calls
	handler.Create(ctx, event.CreateEvent{Object: watcher}, queue)
	check(before, 1, 0)
}

func TestWatcherWarningsTrackAffectedNodesWithoutStatusWrites(t *testing.T) {
	ctx := context.Background()
	config := watcherConfig()
	r := watcherReconciler(config)
	recorder := record.NewFakeRecorder(10)
	r.Recorder = recorder
	warn := func(name string) string {
		t.Helper()
		if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
			t.Fatal(err)
		}
		result := newStructuralResult()
		result.targets, result.mapped, result.groups, result.ready = 2, 1, 1, 1
		if name != "" {
			result.warn("ProbeClaimUnavailable", "Target Node "+name, "No usable bound probe claim")
		} else {
			result.mapped++
		}
		if err := r.writeWatcherStatus(ctx, config, result); err != nil {
			t.Fatal(err)
		}
		return config.ResourceVersion
	}
	checkEvent := func(want string) {
		t.Helper()
		select {
		case got := <-recorder.Events:
			if want == "" || !strings.Contains(got, want) || !strings.HasPrefix(got, "Warning ProbeClaimUnavailable ") {
				t.Fatalf("unexpected Event %q", got)
			}
		default:
			if want != "" {
				t.Fatalf("missing Event for %s", want)
			}
		}
	}
	first := warn("a")
	checkEvent("Target Node a")
	if want := warn("a"); want != first {
		t.Fatal("repeat wrote configuration status")
	}
	checkEvent("")
	if changed := warn("b"); changed != first {
		t.Fatal("target swap wrote unchanged configuration status")
	}
	checkEvent("Target Node b")
	warn("")
	if condition := config.GetCondition(api.SBRConfigConditionWatcherResourcesReady); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("condition did not recover: %+v", condition)
	}
	warn("b")
	checkEvent("Target Node b")
}

func TestWatcherPlacementChecksTaintsAndCordon(t *testing.T) {
	target, cordoned, blocked, tolerated, spare := watcherNode("target"), watcherNode("cordoned"), watcherNode("blocked"), watcherNode("tolerated"), watcherNode("spare")
	cordoned.Spec.Unschedulable = true
	blocked.Spec.Taints = []corev1.Taint{{Key: "dedicated", Value: "other", Effect: corev1.TaintEffectNoSchedule}}
	tolerated.Spec.Taints = []corev1.Taint{{Key: "dedicated", Value: "watcher", Effect: corev1.TaintEffectNoSchedule}}
	tolerations := []corev1.Toleration{{Key: "dedicated", Value: "watcher", Effect: corev1.TaintEffectNoSchedule}}
	r := watcherReconciler(csiFor(target), csiFor(cordoned), csiFor(blocked), csiFor(tolerated), csiFor(spare))
	group := watcherGroup{Nodes: []corev1.Node{target}}
	nodes := []corev1.Node{target, cordoned, blocked, tolerated, spare}
	placement, err := r.eligibleWatcherHosts(context.Background(), group, nodes, nil, tolerations)
	if err != nil || !slices.Equal(placement.schedulable, []string{spare.Name, tolerated.Name}) {
		t.Fatalf("schedule hosts=%v err=%v", placement.schedulable, err)
	}
	for _, node := range []corev1.Node{cordoned, blocked} {
		if !placement.permits(&corev1.Pod{Spec: corev1.PodSpec{NodeName: node.Name}}) {
			t.Fatalf("existing watcher cannot stay on %s", node.Name)
		}
	}
}

type watcherEventReader struct {
	client.Reader
	queries []client.ListOptions
	failure error
}

func (r *watcherEventReader) List(ctx context.Context, list client.ObjectList, options ...client.ListOption) error {
	if _, ok := list.(*corev1.EventList); ok {
		var applied client.ListOptions
		applied.ApplyOptions(options)
		r.queries = append(r.queries, applied)
		if r.failure != nil {
			return r.failure
		}
	}
	return r.Reader.List(ctx, list, options...)
}

func TestReadinessListsEventsForEachCurrentPodUID(t *testing.T) {
	for _, reason := range []string{"FailedScheduling", "FailedMount", "FailedMountVolume", "FailedAttachVolume", "FailedAttachVolumeTimeout", "FailedMapVolume"} {
		t.Run(reason, func(t *testing.T) {
			d, rs, first := currentWatcherFixture()
			first.Spec.NodeName = ""
			second := first.DeepCopy()
			second.Name, second.UID = "second", "second-uid"
			objects := []client.Object{d, rs, first, second}
			for i, pod := range []*corev1.Pod{first, second} {
				objects = append(objects, &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("event-%d", i), Namespace: pod.Namespace}, InvolvedObject: corev1.ObjectReference{UID: pod.UID}, Reason: reason})
			}
			objects = append(objects, &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: first.Namespace}, InvolvedObject: corev1.ObjectReference{UID: "old-pod"}, Reason: reason})
			r := watcherReconciler(objects...)
			live := &watcherEventReader{Reader: r.Client}
			r.APIReader = live
			cached := &watcherEventReader{Reader: r.Client, failure: fmt.Errorf("cached Event read")}
			r.Client = &watcherEventClient{Client: r.Client, reader: cached}
			pods, err := r.readWatcherPods(context.Background(), d)
			if err != nil || len(pods) != 2 || len(live.queries) != 2 || len(cached.queries) != 0 {
				t.Fatalf("Pods=%d live queries=%d cached queries=%d error=%v", len(pods), len(live.queries), len(cached.queries), err)
			}
			queried := map[string]bool{}
			for _, query := range live.queries {
				uid, exact := query.FieldSelector.RequiresExactMatch("involvedObject.uid")
				if !exact || query.Namespace != first.Namespace || query.FieldSelector.String() != "involvedObject.uid="+uid {
					t.Fatalf("unexpected Event query: %+v", query)
				}
				queried[uid] = true
			}
			if !queried[string(first.UID)] || !queried[string(second.UID)] {
				t.Fatalf("missing Pod query: %v", queried)
			}
			for _, pod := range pods {
				if len(pod.events) != 1 || pod.events[0].InvolvedObject.UID != pod.pod.UID {
					t.Fatalf("Pod %s has wrong Events: %+v", pod.pod.Name, pod.events)
				}
			}
			result := newStructuralResult()
			if uid := readyWatcherUID(d, pods, watcherPlacement{}, watcherGroup{}, result); uid != "" || !result.failures["PodNotReady"] {
				t.Fatalf("unready Pods established readiness: UID=%s result=%+v", uid, result)
			}
			wanted := "VolumeSetupFailed"
			if reason == "FailedScheduling" {
				wanted = "SchedulingFailed"
			}
			if !result.failures[wanted] {
				t.Fatalf("missing %s report: %+v", wanted, result)
			}
		})
	}
}

type watcherEventClient struct {
	client.Client
	reader *watcherEventReader
}

func (c *watcherEventClient) List(ctx context.Context, list client.ObjectList, options ...client.ListOption) error {
	return c.reader.List(ctx, list, options...)
}

func TestReadinessMissingOrFailedEventReadCannotEstablishReady(t *testing.T) {
	for _, failure := range []error{nil, fmt.Errorf("Event API unavailable")} {
		d, rs, pod := currentWatcherFixture()
		r := watcherReconciler(d, rs, pod)
		live := &watcherEventReader{Reader: r.Client, failure: failure}
		r.APIReader = live
		pods, err := r.readWatcherPods(context.Background(), d)
		if (err != nil) != (failure != nil) {
			t.Fatalf("Event error=%v, want %v", err, failure)
		}
		result := newStructuralResult()
		if uid := readyWatcherUID(d, pods, watcherPlacement{}, watcherGroup{}, result); uid != "" || !result.failures["PodNotReady"] {
			t.Fatalf("missing Event established readiness: UID=%s result=%+v", uid, result)
		}
	}
}

// A Node with an active assignment that stops matching the configuration
// selector must produce a TargetNodeDeselected Event before its assignment
// retires, instead of leaving the cluster silently. The Event is deduplicated
// per transition and stays silent for released assignments or foreign owners.
func TestDeselectedActiveAssignmentWarnsOnce(t *testing.T) {
	ctx := context.Background()
	mustGet := func(r *StorageBasedRemediationConfigReconciler, object client.Object) {
		t.Helper()
		if err := r.Get(ctx, client.ObjectKeyFromObject(object), object); err != nil {
			t.Fatal(err)
		}
	}
	drainDeselected := func(recorder *record.FakeRecorder) []string {
		var seen []string
		for {
			select {
			case got := <-recorder.Events:
				if strings.Contains(got, "TargetNodeDeselected") {
					seen = append(seen, got)
				}
			default:
				return seen
			}
		}
	}
	for _, tc := range []struct {
		name string
		// phase of the recorded owner annotation; Active reproduces the
		// live label-stripping incident, Released is an already-retired
		// assignment, foreign means another configuration owns the Node.
		phase   string
		foreign bool
		want    bool
	}{
		{name: "active assignment warns when deselected", phase: blockpernode.Active, want: true},
		{name: "released assignment stays silent", phase: blockpernode.Released},
		{name: "foreign owner stays silent", phase: blockpernode.Active, foreign: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := watcherConfig()
			config.Spec.NodeSelector = map[string]string{"selected": "true"}
			node := watcherNode("a")
			node.Labels["selected"] = "true"
			ownerFor(config, &node, "group")
			if tc.foreign || tc.phase != blockpernode.Active {
				owner := blockpernode.ConfigurationOwner{Version: 1, NodeUID: node.UID, OwnershipGeneration: "generation", Phase: tc.phase}
				if tc.foreign {
					owner.ConfigUID = "another-config"
				} else {
					owner.ConfigUID = config.UID
				}
				value, _ := json.Marshal(owner)
				node.Annotations[blockpernode.OwnerAnnotation] = string(value)
			}
			r := watcherReconciler(config, &node)
			recorder := record.NewFakeRecorder(20)
			r.Recorder = recorder

			// Strip the selector label, exactly like the platform-driven
			// label change observed live, then reconcile.
			mustGet(r, &node)
			node.Labels["selected"] = "false"
			if err := r.Update(ctx, &node); err != nil {
				t.Fatal(err)
			}
			mustGet(r, config)
			if _, err := r.reconcileBlockPerNode(ctx, config, "image"); err != nil {
				t.Fatal(err)
			}
			seen := drainDeselected(recorder)
			if tc.want && len(seen) != 1 {
				t.Fatalf("deselection Events=%d (%v); want exactly one TargetNodeDeselected", len(seen), seen)
			}
			if tc.want && (!strings.HasPrefix(seen[0], "Warning TargetNodeDeselected Target Node a: ") || !strings.Contains(seen[0], "no longer selected")) {
				t.Fatalf("unexpected Event %q", seen[0])
			}
			if !tc.want && len(seen) != 0 {
				t.Fatalf("unexpected deselection Event %v", seen)
			}

			// The rerun must not repeat the Event: the transition already
			// happened, and by now the assignment has retired.
			mustGet(r, config)
			if _, err := r.reconcileBlockPerNode(ctx, config, "image"); err != nil {
				t.Fatal(err)
			}
			if again := drainDeselected(recorder); len(again) != 0 {
				t.Fatalf("rerun repeated the transition Event: %v", again)
			}
			mustGet(r, &node)
			owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
			if err != nil {
				t.Fatal(err)
			}
			if tc.want && owner.Phase != blockpernode.Released {
				t.Fatalf("deselected assignment did not retire: %+v", owner)
			}
		})
	}
}
