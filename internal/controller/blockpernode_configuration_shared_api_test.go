package controller

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func TestBlockPerNodeConfigurationSharedModeCleanupAPI(t *testing.T) {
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
	for _, add := range []func(*runtime.Scheme) error{api.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	c, err := client.New(restConfig, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		mode *api.SharedStorageVolumeModeType
	}{
		{name: "omitted"},
		{name: "filesystem", mode: ptr.To(api.SharedStorageVolumeModeFilesystem)},
		{name: "block", mode: ptr.To(api.SharedStorageVolumeModeBlock)},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			namespace := "shared-cleanup-" + test.name
			if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}); err != nil {
				t.Fatal(err)
			}
			config := &api.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: namespace},
				Spec: api.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      "shared-mode-class",
					SharedStorageVolumeMode: test.mode,
				},
			}
			if err := c.Create(ctx, config); err != nil {
				t.Fatal(err)
			}
			probeTime := metav1.NewTime(time.Unix(1700000000, 0))
			config.Status.StorageValidation = &api.StorageValidationStatus{
				ConcurrentWriteable: ptr.To(true),
				ConcurrentReadable:  ptr.To(true),
				StorageClassName:    "previous-read-class",
				StorageClassUID:     "previous-class-uid",
				ProbedNodeCount:     3,
				LastProbeTime:       &probeTime,
				Message:             "Shared writer result remains available",
			}
			config.Status.Conditions = []metav1.Condition{{Type: "SiblingStatus", Status: metav1.ConditionTrue, Reason: "SiblingConfirmed", Message: "Preserve sibling status", LastTransitionTime: probeTime}}
			if err := c.Status().Update(ctx, config); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
				t.Fatal(err)
			}
			expected := config.DeepCopy().Status
			expected.StorageValidation.ConcurrentReadable = nil
			expected.StorageValidation.StorageClassName = ""
			expected.StorageValidation.StorageClassUID = ""

			reconciler := &StorageBasedRemediationConfigReconciler{Client: c, APIReader: c, Scheme: scheme}
			reconciler.Gate = testBoundaryGate(t, config.Namespace, c, StorageBasedRemediationConfigFinalizerName)
			result, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(config)})
			if err != nil {
				t.Fatal(err)
			}
			if !result.Requeue {
				t.Fatal("shared-mode reconciliation did not continue after the finalizer step")
			}
			if err := c.Get(ctx, client.ObjectKeyFromObject(config), config); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(expected, config.Status) {
				t.Fatalf("shared-mode cleanup changed unrelated status: expected %+v, got %+v", expected, config.Status)
			}
			if !controllerutil.ContainsFinalizer(config, StorageBasedRemediationConfigFinalizerName) {
				t.Fatal("shared-mode reconciliation did not retain its finalizer step")
			}
		})
	}
}
