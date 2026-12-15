package e2e

import (
	"context"
	"errors"
	"testing"

	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestBoundaryBlockPerNodeStorage(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := storagev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	static := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "a-static"}, Provisioner: "kubernetes.io/no-provisioner"}
	dynamic := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "b-dynamic"}, Provisioner: "rbd.csi.ceph.com"}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(static, dynamic).Build()
	class, err := findBoundaryBlockPerNodeStorageClass(context.Background(), c)
	if err != nil || class == nil || class.Name != dynamic.Name {
		t.Fatalf("did not select the later dynamic class: %v, %v", class, err)
	}
	if err := c.Delete(context.Background(), dynamic); err != nil {
		t.Fatal(err)
	}
	if class, err := findBoundaryBlockPerNodeStorageClass(context.Background(), c); class != nil || err != nil {
		t.Fatalf("static-only storage must report unsupported storage: %v, %v", class, err)
	}
	injected := errors.New("storage API unavailable")
	failed := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return injected
		},
	}).Build()
	if class, err := findBoundaryBlockPerNodeStorageClass(context.Background(), failed); class != nil || !errors.Is(err, injected) {
		t.Fatalf("API failure became an unsupported-storage result: %v, %v", class, err)
	}
}
