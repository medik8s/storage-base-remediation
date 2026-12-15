package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/medik8s/common/pkg/boundary"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func testBoundaryGate(t interface {
	Helper()
	Fatal(...any)
}, root string, c client.Client, finalizer string) *boundary.Gate {
	t.Helper()
	trust, err := boundary.NewTrust(root)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := boundary.NewGate(trust, boundary.WithClient(c), boundary.WithOwnedFinalizers(finalizer))
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

type boundaryReadError struct {
	client.Reader
	err error
}

func (r boundaryReadError) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return r.err
}

func TestConfigBoundaryWrapper(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	gate := testBoundaryGate(t, "sbr-operator-system", c, StorageBasedRemediationConfigFinalizerName)
	ctx := context.Background()
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "config"}}
	r := &GatedConfigReconciler{Gate: gate, Reader: c, Next: &StorageBasedRemediationConfigReconciler{}}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	obj := &api.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{Namespace: req.Namespace, Name: req.Name}}
	if err := c.Create(ctx, obj); err != nil {
		t.Fatal(err)
	}
	// The empty delegate would panic if the foreign object reached reconciliation.
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("live read failed")
	r.Reader = boundaryReadError{err: injected}
	if _, err := r.Reconcile(ctx, req); !errors.Is(err, injected) {
		t.Fatalf("expected live read failure, got %v", err)
	}
	r.Reader = c
	for _, key := range []types.NamespacedName{{}, {Name: "config"}, {Namespace: "tenant"}} {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
			t.Fatalf("accepted invalid key %v", key)
		}
	}
	r.Gate = nil
	if _, err := r.Reconcile(ctx, req); err == nil {
		t.Fatal("accepted missing gate")
	}
	if err := (&StorageBasedRemediationConfigReconciler{}).SetupWithManager(nil); err == nil {
		t.Fatal("registered without gate")
	}
}

func TestConfigBoundaryFinalizerConflict(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	obj := &api.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{
		Name: "config", Namespace: "tenant", DeletionTimestamp: &now,
		Finalizers: []string{StorageBasedRemediationConfigFinalizerName, "other.example/keep"},
	}}
	patches := 0
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(obj).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			patches++
			if patches == 1 {
				return apierrors.NewConflict(schema.GroupResource{Resource: "storagebasedremediationconfigs"}, obj.GetName(), errors.New("another agent patched"))
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}).Build()
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	recorder := record.NewFakeRecorder(10)
	gate, err := boundary.NewGate(trust, boundary.WithClient(c), boundary.WithRecorder(recorder),
		boundary.WithOwnedFinalizers(StorageBasedRemediationConfigFinalizerName))
	if err != nil {
		t.Fatal(err)
	}
	r := &GatedConfigReconciler{Gate: gate, Reader: c, Next: &StorageBasedRemediationConfigReconciler{}}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
	if _, err := r.Reconcile(context.Background(), req); !apierrors.IsConflict(err) {
		t.Fatalf("expected retryable conflict, got %v", err)
	}
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), req.NamespacedName, obj); err != nil {
		t.Fatal(err)
	}
	if len(obj.Finalizers) != 1 || obj.Finalizers[0] != "other.example/keep" {
		t.Fatalf("wrong finalizers after retry: %v", obj.Finalizers)
	}
	select {
	case event := <-recorder.Events:
		if !strings.Contains(event, "Warning IgnoredUntrustedNamespace") {
			t.Fatalf("wrong gate event: %s", event)
		}
	default:
		t.Fatal("gate emitted no warning")
	}
}

func TestRemediationBoundaryKeys(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	gate := testBoundaryGate(t, "sbr-operator-system", c, SBRRemediationFinalizer)
	next := &SBRRemediationReconciler{Gate: gate}
	r := &GatedRemediationReconciler{Gate: gate, Reader: c, Next: next}
	ctx := context.Background()
	for _, key := range []types.NamespacedName{{}, {Name: "node"}, {Namespace: "tenant"}} {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
			t.Fatalf("accepted invalid shared key: %v", key)
		}
	}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "tenant", Name: "own-node"}}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	obj := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Namespace: req.Namespace, Name: req.Name}}
	if err := c.Create(ctx, obj); err != nil {
		t.Fatal(err)
	}
	next.SetOwnNodeInfo(1, req.Name)
	for _, bpn := range []bool{false, true} {
		next.blockPerNode = bpn
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	// A valid orphan key reaches the existing Node reader, not the CR reader.
	injected := errors.New("orphan node read")
	next.apiReader = boundaryReadError{err: injected}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "node"}}); !errors.Is(err, injected) {
		t.Fatalf("orphan path did not reach its Node read: %v", err)
	}
	r.Gate = nil
	if _, err := r.Reconcile(ctx, req); err == nil {
		t.Fatal("missing remediation gate permitted work")
	}
	if err := (&SBRRemediationReconciler{}).SetupWithManager(nil, ""); err == nil {
		t.Fatal("registered remediation without a gate")
	}
}

func TestRemediationBoundaryPropagatesReadAndPatchErrors(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	deleting := metav1.Now()
	obj := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
		Name: "node", Namespace: "tenant", DeletionTimestamp: &deleting,
		Finalizers: []string{SBRRemediationFinalizer, "example.test/keep"},
	}}
	injected := errors.New("finalizer patch unavailable")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(obj).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			return injected
		},
	}).Build()
	gate := testBoundaryGate(t, "sbr-operator-system", c, SBRRemediationFinalizer)
	r := &GatedRemediationReconciler{Gate: gate, Reader: c, Next: &SBRRemediationReconciler{}}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
	if _, err := r.Reconcile(context.Background(), req); !errors.Is(err, injected) {
		t.Fatalf("patch error did not propagate: %v", err)
	}
	r.Reader = boundaryReadError{err: injected}
	if _, err := r.Reconcile(context.Background(), req); !errors.Is(err, injected) {
		t.Fatalf("read error did not propagate: %v", err)
	}
}
