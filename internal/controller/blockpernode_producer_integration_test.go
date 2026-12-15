package controller

import (
	"context"
	"reflect"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

func reconcileProducerEntry(t *testing.T, r *StorageBasedRemediationConfigReconciler, config *api.StorageBasedRemediationConfig) error {
	t.Helper()
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(config)})
	return err
}

func requireNoProducerResources(t *testing.T, r *StorageBasedRemediationConfigReconciler, config *api.StorageBasedRemediationConfig) {
	t.Helper()
	for _, entry := range []struct {
		key    client.ObjectKey
		object client.Object
	}{
		{client.ObjectKey{Namespace: config.Namespace, Name: "sbr-agent-" + config.Name}, &appsv1.DaemonSet{}},
		{client.ObjectKey{Namespace: config.Namespace, Name: "sbr-agent"}, &corev1.ServiceAccount{}},
		{client.ObjectKey{Name: "sbr-agent-" + config.Namespace + "-" + config.Name}, &rbacv1.ClusterRoleBinding{}},
	} {
		if err := r.Get(context.Background(), entry.key, entry.object); !apierrors.IsNotFound(err) {
			t.Fatalf("producer resource %T %s exists before permission to provision: %v", entry.object, entry.key, err)
		}
	}
}

func TestProducerEntryAddsFinalizerBeforeCreatingResources(t *testing.T) {
	t.Setenv(api.RelatedImageAgent, "agent:integration")
	ctx := context.Background()
	config := watcherConfig()
	config.Finalizers = nil
	node := watcherNode("target")
	r := watcherReconciler(config, &node)
	if err := reconcileProducerEntry(t, r, config); err != nil {
		t.Fatal(err)
	}
	requireNoProducerResources(t, r, config)
	if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil || len(config.Finalizers) != 1 {
		t.Fatalf("controller did not save the finalizer: %v", err)
	}
	if err := reconcileProducerEntry(t, r, config); err != nil {
		t.Fatal(err)
	}
	daemon := &appsv1.DaemonSet{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: config.Namespace, Name: "sbr-agent-" + config.Name}, daemon); err != nil {
		t.Fatal(err)
	}
	if !ownedBy(daemon, config.UID) || daemon.Labels[blockpernode.ConfigurationUIDLabel] != string(config.UID) {
		t.Fatalf("producer has no configuration identity: %+v", daemon.ObjectMeta)
	}
	if daemon.Spec.Template.Spec.Containers[0].Image != "agent:integration" {
		t.Fatal("producer does not use RELATED_IMAGE_AGENT")
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(&node), &node); err != nil {
		t.Fatal(err)
	}
	owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
	if err != nil || owner.ConfigUID != config.UID || owner.Phase != blockpernode.Active {
		t.Fatalf("producer Node has no active assignment: %+v %v", owner, err)
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := r.List(ctx, claims); err != nil || len(claims.Items) != 0 {
		t.Fatalf("controller directly created probe claims: %v", err)
	}
}

func TestProducerEntryBlocksConflictingConfigurationsAndIncompleteInventory(t *testing.T) {
	t.Setenv(api.RelatedImageAgent, "agent:integration")
	for _, scenario := range []string{"conflicting configuration", "incomplete inventory", "foreign Node owner"} {
		t.Run(scenario, func(t *testing.T) {
			config := watcherConfig()
			node := watcherNode("target")
			objects := []client.Object{config, &node}
			switch scenario {
			case "conflicting configuration":
				other := watcherConfig()
				other.Namespace, other.UID = "openshift-workload-availability-other", "other-config"
				objects = append(objects, other)
			case "incomplete inventory":
				config.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Retiring, InventoryComplete: false}
			case "foreign Node owner":
				other := watcherConfig()
				other.UID = "other-config"
				ownerFor(other, &node, "foreign-group")
			}
			r := watcherReconciler(objects...)
			_ = reconcileProducerEntry(t, r, config)
			requireNoProducerResources(t, r, config)
		})
	}
}

func TestProducerEntryPreservesExternalDaemonSetAndRevokesForeignProbe(t *testing.T) {
	t.Setenv(api.RelatedImageAgent, "agent:integration")
	ctx := context.Background()
	config, node, daemon, pod, claim, pv := probeObjects()
	r := watcherReconciler(config, node, daemon, pod, claim, pv)
	if err := r.Get(ctx, client.ObjectKeyFromObject(daemon), daemon); err != nil {
		t.Fatal(err)
	}
	before := daemon.DeepCopy()
	if err := reconcileProducerEntry(t, r, config); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(daemon), daemon); err != nil || !reflect.DeepEqual(before, daemon) {
		t.Fatalf("controller changed the external producer: %v", err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(node), node); err != nil {
		t.Fatal(err)
	}
	if blockpernode.AssignedProbe(node).ClaimUID != claim.UID {
		t.Fatal("controller did not discover the external producer claim")
	}
	for _, uid := range []string{"foreign-config", ""} {
		daemon.Labels[blockpernode.ConfigurationUIDLabel] = uid
		if err := r.Update(ctx, daemon); err != nil {
			t.Fatal(err)
		}
		before = daemon.DeepCopy()
		_ = reconcileProducerEntry(t, r, config)
		if err := r.Get(ctx, client.ObjectKeyFromObject(daemon), daemon); err != nil || !reflect.DeepEqual(before, daemon) {
			t.Fatalf("controller adopted an unverified producer UID %q: %v", uid, err)
		}
		if err := r.Get(ctx, client.ObjectKeyFromObject(node), node); err != nil {
			t.Fatal(err)
		}
		if blockpernode.AssignedProbe(node).Generation != "" {
			t.Fatal("controller retained permission to publish for an unverified producer")
		}
	}
}

func TestProducerEntryKeepsDaemonSetWhileRetirementChecksRemain(t *testing.T) {
	t.Setenv(api.RelatedImageAgent, "agent:integration")
	for _, deleting := range []bool{false, true} {
		name := "deselection"
		if deleting {
			name = "deletion"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			config := watcherConfig()
			node := watcherNode("target")
			ownerFor(config, &node, "group")
			config.Spec.NodeSelector = map[string]string{"selected": "true"}
			config.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Retiring, InventoryComplete: true,
				ReleaseChecks: []api.RetirementReleaseCheck{{NodeUID: string(node.UID), OwnershipGeneration: "generation"}},
			}
			r := watcherReconciler(config, &node)
			daemon := r.buildDaemonSet(config, "agent:held")
			daemon.UID = "held-producer"
			daemon.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(config, api.GroupVersion.WithKind("StorageBasedRemediationConfig"))}
			if err := r.Create(ctx, daemon); err != nil {
				t.Fatal(err)
			}
			if deleting {
				if err := r.Delete(ctx, config); err != nil {
					t.Fatal(err)
				}
			}
			if err := reconcileProducerEntry(t, r, config); err != nil {
				t.Fatal(err)
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(daemon), daemon); err != nil || daemon.DeletionTimestamp != nil {
				t.Fatalf("controller removed a producer before release completed: %v", err)
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil || len(config.Finalizers) != 1 {
				t.Fatalf("controller removed the finalizer before release completed: %v", err)
			}
		})
	}
}

func TestProducerEntryDeletesManagedResourcesAfterReleaseCompletes(t *testing.T) {
	t.Setenv(api.RelatedImageAgent, "agent:integration")
	ctx := context.Background()
	config := watcherConfig()
	node := watcherNode("target")
	r := watcherReconciler(config, &node)
	if err := reconcileProducerEntry(t, r, config); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
		t.Fatal(err)
	}
	config.Status.Retirement = &api.RetirementStatus{Phase: blockpernode.Released, InventoryComplete: true,
		ReleaseChecks: []api.RetirementReleaseCheck{{NodeUID: string(node.UID), Completed: true}},
	}
	if err := r.Status().Update(ctx, config); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, config); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := reconcileProducerEntry(t, r, config); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []struct {
		key    client.ObjectKey
		object client.Object
	}{
		{client.ObjectKey{Namespace: config.Namespace, Name: "sbr-agent-" + config.Name}, &appsv1.DaemonSet{}},
		{client.ObjectKey{Name: "sbr-agent-" + config.Namespace + "-" + config.Name}, &rbacv1.ClusterRoleBinding{}},
		{client.ObjectKey{Name: watcherAccountName}, &rbacv1.ClusterRoleBinding{}},
	} {
		if err := r.Get(ctx, entry.key, entry.object); !apierrors.IsNotFound(err) {
			t.Fatalf("released configuration retains %T %s: %v", entry.object, entry.key, err)
		}
	}
	if err := r.Get(ctx, client.ObjectKey{Namespace: config.Namespace, Name: "sbr-agent"}, &corev1.ServiceAccount{}); err != nil {
		t.Fatalf("controller removed the shared agent ServiceAccount: %v", err)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(config), config); !apierrors.IsNotFound(err) {
		t.Fatalf("controller retained the released configuration finalizer: %v", err)
	}
}
