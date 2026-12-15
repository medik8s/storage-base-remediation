package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/boundary"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func requireDeploymentEnv(t *testing.T, env []corev1.EnvVar) {
	t.Helper()
	for _, value := range env {
		if value.Name == boundary.DefaultOperatorNamespaceEnv {
			if value.Value != "sbr-operator-system" || value.ValueFrom != nil {
				t.Fatalf("incorrect deployment identity: %+v", value)
			}
			return
		}
	}
	t.Fatal("deployment identity is absent")
}

func TestWorkloadsKeepOperatorTrustRoot(t *testing.T) {
	for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability-eu"} {
		for _, mode := range []api.SharedStorageVolumeModeType{api.SharedStorageVolumeModeFilesystem, api.SharedStorageVolumeModeBlock, api.SharedStorageVolumeModeBlockPerNode} {
			t.Run(namespace+"/"+string(mode), func(t *testing.T) {
				config := watcherConfig()
				config.Namespace = namespace
				config.Spec.SharedStorageVolumeMode = ptr.To(mode)
				r := watcherReconciler(config)
				r.Gate = testBoundaryGate(t, "sbr-operator-system", r.Client, StorageBasedRemediationConfigFinalizerName)
				daemon := r.buildDaemonSet(config, "example.test/sbr:boundary")
				if daemon.Namespace != namespace {
					t.Fatalf("daemon namespace = %s", daemon.Namespace)
				}
				requireDeploymentEnv(t, daemon.Spec.Template.Spec.Containers[0].Env)
				for _, value := range daemon.Spec.Template.Spec.Containers[0].Env {
					if value.Name == "POD_NAMESPACE" && (value.ValueFrom == nil || value.ValueFrom.FieldRef.FieldPath != "metadata.namespace") {
						t.Fatal("pod namespace no longer follows the pod")
					}
				}
				for _, job := range []*batchv1.Job{r.buildBlockInitJob(config, "block-init", "storage"), r.buildFSInitJob(config, "fs-init", "storage")} {
					if job.Namespace != namespace {
						t.Fatalf("job namespace = %s", job.Namespace)
					}
					requireDeploymentEnv(t, job.Spec.Template.Spec.Containers[0].Env)
				}
				if mode == api.SharedStorageVolumeModeBlockPerNode {
					stored, err := r.ensureAgentDaemonSetForClass(context.Background(), config, "example.test/sbr:boundary", "")
					if err != nil {
						t.Fatal(err)
					}
					requireDeploymentEnv(t, stored.Spec.Template.Spec.Containers[0].Env)
					updates := 0
					r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
						Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
							if _, ok := obj.(*appsv1.DaemonSet); ok {
								updates++
							}
							return c.Update(ctx, obj, opts...)
						},
					})
					if _, err := r.ensureAgentDaemonSetForClass(context.Background(), config, "example.test/sbr:boundary", ""); err != nil {
						t.Fatal(err)
					}
					if updates != 0 {
						t.Fatal("unchanged daemon received an update")
					}
				}
			})
		}
	}
}

func TestCleanupJobKeepsOperatorTrustRoot(t *testing.T) {
	config := watcherConfig()
	config.Namespace = "openshift-workload-availability-eu"
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, batchv1.AddToScheme, api.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	stop := errors.New("stop after checking the job")
	seen := false
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
		Namespace: config.Namespace, Name: config.Spec.GetSharedStoragePVCName(config.Name),
	}}).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			job := obj.(*batchv1.Job)
			seen = true
			if job.Namespace != config.Namespace {
				t.Fatal("cleanup job did not follow the config")
			}
			requireDeploymentEnv(t, job.Spec.Template.Spec.Containers[0].Env)
			return stop
		},
	}).Build()
	r := &StorageBasedRemediationConfigReconciler{Client: c, Scheme: scheme,
		Gate: testBoundaryGate(t, "sbr-operator-system", c, StorageBasedRemediationConfigFinalizerName)}
	if err := r.runNodeMapCleanupJob(context.Background(), config, logr.Discard()); !errors.Is(err, stop) || !seen {
		t.Fatalf("cleanup job did not reach the check: %v", err)
	}
}
