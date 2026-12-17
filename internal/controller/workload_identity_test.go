package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/go-logr/logr"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func TestGeneratedWorkloadDeploymentIdentity(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, batchv1.AddToScheme, medik8sv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("RELATED_IMAGE_AGENT", "test-agent:latest")
	for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability-eu"} {
		t.Run(namespace, func(t *testing.T) {
			config := defaultStorageBasedRemediationConfig("config", namespace)
			pvc := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
				Name: config.Spec.GetSharedStoragePVCName(config.Name), Namespace: namespace,
			}}
			stop := errors.New("stop after checking cleanup job")
			cleanupChecked := false
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pvc).
				WithInterceptorFuncs(interceptor.Funcs{
					Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
						job, ok := obj.(*batchv1.Job)
						if !ok {
							t.Fatalf("unexpected object: %T", obj)
						}
						checkDeploymentIdentity(t, job.Namespace, namespace, job.Spec.Template.Spec.Containers[0].Env)
						cleanupChecked = true
						return stop
					},
				}).Build()
			gate, _ := testBoundaryGate(t, c, "StorageBasedRemediationConfig", StorageBasedRemediationConfigFinalizerName)
			r := &StorageBasedRemediationConfigReconciler{Client: c, Scheme: scheme, Gate: gate}
			ds := r.buildDaemonSet(config, "test-agent:latest")
			checkDeploymentIdentity(t, ds.Namespace, namespace, ds.Spec.Template.Spec.Containers[0].Env)
			podNamespaceFound := false
			for _, env := range ds.Spec.Template.Spec.Containers[0].Env {
				if env.Name == "POD_NAMESPACE" {
					podNamespaceFound = env.ValueFrom != nil && env.ValueFrom.FieldRef.FieldPath == "metadata.namespace"
				}
			}
			if !podNamespaceFound {
				t.Fatal("POD_NAMESPACE must identify the actual pod namespace")
			}
			for _, job := range []*batchv1.Job{
				r.buildBlockInitJob(config, "block-init", pvc.Name),
				r.buildFSInitJob(config, "fs-init", pvc.Name),
			} {
				checkDeploymentIdentity(t, job.Namespace, namespace, job.Spec.Template.Spec.Containers[0].Env)
			}
			if err := r.runNodeMapCleanupJob(t.Context(), config, logr.Discard()); !errors.Is(err, stop) || !cleanupChecked {
				t.Fatalf("cleanup job check failed: %v", err)
			}
		})
	}
}

func checkDeploymentIdentity(t *testing.T, gotNamespace, wantNamespace string, envs []corev1.EnvVar) {
	t.Helper()
	if gotNamespace != wantNamespace {
		t.Fatalf("workload namespace = %s, want %s", gotNamespace, wantNamespace)
	}
	for _, env := range envs {
		if env.Name == "DEPLOYMENT_NAMESPACE" {
			if env.Value != "sbr-operator-system" || env.ValueFrom != nil {
				t.Fatalf("deployment identity must remain the literal operator namespace: %+v", env)
			}
			return
		}
	}
	t.Fatal("missing deployment identity")
}
