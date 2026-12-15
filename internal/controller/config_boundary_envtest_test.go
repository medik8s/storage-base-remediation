package controller

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

func boundaryWarning(f *operatorCacheFixture, obj client.Object) bool {
	var events corev1.EventList
	if err := f.client.List(f.ctx, &events, client.InNamespace(obj.GetNamespace())); err != nil {
		f.t.Fatal(err)
	}
	for _, event := range events.Items {
		if event.InvolvedObject.UID == obj.GetUID() && event.Reason == boundary.EventReasonUntrustedNamespace && event.Type == corev1.EventTypeWarning {
			return true
		}
	}
	return false
}

func requireNoForeignConfigEffects(f *operatorCacheFixture, config *api.StorageBasedRemediationConfig, target *corev1.Node) {
	f.t.Helper()
	for _, list := range []client.ObjectList{
		&appsv1.DaemonSetList{}, &appsv1.DeploymentList{}, &corev1.PersistentVolumeClaimList{},
		&batchv1.JobList{}, &networkingv1.NetworkPolicyList{}, &corev1.ServiceAccountList{}, &rbacv1.RoleBindingList{},
	} {
		if err := f.client.List(f.ctx, list, client.InNamespace(config.Namespace)); err != nil {
			f.t.Fatal(err)
		}
		value := reflect.ValueOf(list).Elem().FieldByName("Items")
		if value.Len() != 0 {
			f.t.Fatalf("foreign config has %T artifacts: %v", list, list)
		}
	}
	var bindings rbacv1.ClusterRoleBindingList
	if err := f.client.List(f.ctx, &bindings); err != nil {
		f.t.Fatal(err)
	}
	for _, binding := range bindings.Items {
		if !strings.HasPrefix(binding.Name, "sbr-") {
			continue
		}
		for _, subject := range binding.Subjects {
			if subject.Namespace == config.Namespace {
				f.t.Fatalf("foreign config received binding %s", binding.Name)
			}
		}
	}
	live := &api.StorageBasedRemediationConfig{}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(config), live); err != nil {
		f.t.Fatal(err)
	}
	if !reflect.DeepEqual(live.Status, api.StorageBasedRemediationConfigStatus{}) {
		f.t.Fatalf("foreign config received status: %+v", live.Status)
	}
	if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(target), target); err != nil {
		f.t.Fatal(err)
	}
	if target.Annotations[blockpernode.OwnerAnnotation] != "" || target.Spec.Unschedulable {
		f.t.Fatal("foreign config changed its target Node")
	}
}

func TestRegisteredConfigBoundary(t *testing.T) {
	for _, mode := range []api.SharedStorageVolumeModeType{
		api.SharedStorageVolumeModeFilesystem, api.SharedStorageVolumeModeBlock, api.SharedStorageVolumeModeBlockPerNode,
	} {
		for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability-eu", "tenant"} {
			t.Run(string(mode)+"/"+namespace, func(t *testing.T) {
				f := newOperatorCacheFixture(t)
				f.operatorNamespace = "sbr-operator-system"
				config := &api.StorageBasedRemediationConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "boundary", Namespace: namespace},
					Spec: api.StorageBasedRemediationConfigSpec{
						SharedStorageClass: "rwx", SharedStorageVolumeMode: ptr.To(mode),
						NodeSelector: map[string]string{"selected": "true"},
					},
				}
				provisioner := "openshift-storage.cephfs.csi.ceph.com"
				if mode == api.SharedStorageVolumeModeBlock {
					provisioner = "openshift-storage.rbd.csi.ceph.com"
				}
				if mode == api.SharedStorageVolumeModeBlockPerNode {
					provisioner = "csi.test"
				}
				target, host := watcherNode("target"), watcherNode("host")
				target.UID, host.UID = "", ""
				target.Labels["selected"] = "true"
				f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}},
					&storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "rwx"}, Provisioner: provisioner},
					&target, &host, config)
				host.Spec.Taints = nil
				if err := f.client.Update(f.ctx, &host); err != nil {
					t.Fatal(err)
				}
				f.create(&storagev1.CSINode{
					ObjectMeta: metav1.ObjectMeta{Name: host.Name, OwnerReferences: []metav1.OwnerReference{
						*metav1.NewControllerRef(&host, corev1.SchemeGroupVersion.WithKind("Node")),
					}},
					Spec: storagev1.CSINodeSpec{Drivers: []storagev1.CSINodeDriver{{Name: "csi.test", NodeID: host.Name}}},
				})
				trust, err := boundary.NewTrust(f.operatorNamespace)
				if err != nil {
					t.Fatal(err)
				}
				report, err := boundary.Preflight(f.ctx, f.client, trust, &api.StorageBasedRemediationConfigList{})
				if err != nil || report.HasIgnored() != (namespace == "tenant") {
					t.Fatalf("incorrect startup report: %+v, %v", report, err)
				}
				f.start(true)
				for _, kind := range []client.Object{&api.StorageBasedRemediationConfig{}, &api.StorageBasedRemediation{}} {
					if _, err := f.manager.GetCache().GetInformer(f.ctx, kind); err != nil {
						t.Fatal(err)
					}
				}
				if namespace == "tenant" {
					cacheEventually(t, time.Now().Add(20*time.Second), func() bool { return boundaryWarning(f, config) }, "foreign config received no Gate event")
					requireNoForeignConfigEffects(f, config, &target)
					if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(config), config); err != nil {
						t.Fatal(err)
					}
					if len(config.Finalizers) != 0 {
						t.Fatal("foreign config acquired a finalizer")
					}
					config.Finalizers = []string{StorageBasedRemediationConfigFinalizerName, "example.test/keep"}
					if err := f.client.Update(f.ctx, config); err != nil {
						t.Fatal(err)
					}
					if err := f.client.Delete(f.ctx, config); err != nil {
						t.Fatal(err)
					}
					cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
						return f.client.Get(f.ctx, client.ObjectKeyFromObject(config), config) == nil &&
							slices.Equal(config.Finalizers, []string{"example.test/keep"})
					}, "foreign config retained its owned finalizer")
					requireNoForeignConfigEffects(f, config, &target)
				} else {
					daemon := &appsv1.DaemonSet{}
					cacheEventually(t, time.Now().Add(30*time.Second), func() bool {
						job := &batchv1.Job{}
						if f.client.Get(f.ctx, client.ObjectKey{Namespace: namespace, Name: config.Name + "-sbr-device-init"}, job) == nil && job.Status.Succeeded == 0 {
							job.Status.Succeeded = 1
							if err := f.client.Status().Update(f.ctx, job); err != nil {
								t.Fatal(err)
							}
						}
						return f.client.Get(f.ctx, client.ObjectKey{Namespace: namespace, Name: "sbr-agent-" + config.Name}, daemon) == nil
					}, "trusted config did not create its agent DaemonSet")
					requireDeploymentEnv(t, daemon.Spec.Template.Spec.Containers[0].Env)
					binding := &rbacv1.ClusterRoleBinding{}
					if err := f.client.Get(f.ctx, client.ObjectKey{Name: "sbr-agent-" + namespace + "-" + config.Name}, binding); err != nil {
						t.Fatal(err)
					}
					if len(binding.Subjects) != 1 || binding.Subjects[0].Namespace != namespace {
						t.Fatal("agent binding did not follow the config")
					}
					if mode == api.SharedStorageVolumeModeBlockPerNode {
						watcher := &rbacv1.ClusterRoleBinding{}
						if err := f.client.Get(f.ctx, client.ObjectKey{Name: "sbr-watcher"}, watcher); err != nil {
							t.Fatal(err)
						}
						if len(watcher.Subjects) != 1 || watcher.Subjects[0].Namespace != namespace {
							t.Fatal("watcher binding did not follow the config")
						}
					}
				}
				for _, entry := range f.trace.snapshot() {
					if entry.Watch && (strings.Contains(entry.Path, "/storagebasedremediationconfigs") || strings.Contains(entry.Path, "/storagebasedremediations")) &&
						strings.Contains(entry.Path, "/namespaces/") {
						t.Fatal("CR watch used a namespace restriction")
					}
				}
			})
		}
	}
}
