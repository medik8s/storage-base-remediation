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
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func testBoundaryGate(t interface {
	Helper()
	Fatal(...any)
}, c client.Client, kind, finalizer string) (*boundary.Gate, *record.FakeRecorder) {
	t.Helper()
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	recorder := record.NewFakeRecorder(100)
	gate, err := boundary.NewGate(trust, boundary.WithClient(c), boundary.WithRecorder(recorder),
		boundary.WithKind(kind), boundary.WithOwnedFinalizers(finalizer))
	if err != nil {
		t.Fatal(err)
	}
	return gate, recorder
}

func TestGatedConfigReconciler(t *testing.T) {
	for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability",
		"openshift-workload-availability-eu", "sbr-tenant", "openshift-workload-availabilityevil"} {
		t.Run(namespace, func(t *testing.T) {
			obj := &medik8sv1alpha1.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{
				Name: "config", Namespace: namespace,
			}}
			testGatedReconciler(t, obj, StorageBasedRemediationConfigFinalizerName, func(g *boundary.Gate, c client.Reader, next reconcile.Reconciler) reconcile.Reconciler {
				return &GatedConfigReconciler{Gate: g, Reader: c, Next: next}
			})
		})
	}
	if err := (&StorageBasedRemediationConfigReconciler{}).SetupWithManager(nil); err == nil {
		t.Fatal("registration without a gate must fail")
	}
}

func TestGatedRemediationReconciler(t *testing.T) {
	for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability",
		"openshift-workload-availability-eu", "sbr-tenant", "openshift-workload-availabilityevil"} {
		t.Run(namespace, func(t *testing.T) {
			obj := &medik8sv1alpha1.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
				Name: "node", Namespace: namespace,
			}}
			testGatedReconciler(t, obj, SBRRemediationFinalizer, func(g *boundary.Gate, c client.Reader, next reconcile.Reconciler) reconcile.Reconciler {
				return &GatedRemediationReconciler{Gate: g, Reader: c, Next: next}
			})
		})
	}
	if err := (&SBRRemediationReconciler{}).SetupWithManager(nil, ""); err == nil {
		t.Fatal("registration without a gate must fail")
	}
}

func testGatedReconciler(t *testing.T, obj client.Object, finalizer string,
	wrap func(*boundary.Gate, client.Reader, reconcile.Reconciler) reconcile.Reconciler) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := medik8sv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(obj).Build()
	gate, recorder := testBoundaryGate(t, c, "", finalizer)
	checkErr := gate.Check(t.Context(), obj.DeepCopyObject().(client.Object))
	if trusted := gate.Trust().IsTrusted(obj.GetNamespace()); (checkErr == nil) != trusted ||
		(!trusted && !errors.Is(checkErr, boundary.ErrUntrustedNamespace)) {
		t.Fatalf("direct Gate check returned %v for trusted=%v", checkErr, trusted)
	}
	calls := 0
	next := reconcile.Func(func(context.Context, ctrl.Request) (ctrl.Result, error) {
		calls++
		return ctrl.Result{}, nil
	})
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
	r := wrap(gate, c, next)
	if _, err := r.Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	trusted := gate.Trust().IsTrusted(obj.GetNamespace())
	if (calls == 1) != trusted {
		t.Fatalf("delegate calls = %d, trusted = %v", calls, trusted)
	}
	if !trusted {
		select {
		case event := <-recorder.Events:
			if !strings.Contains(event, "Warning IgnoredUntrustedNamespace") {
				t.Fatalf("unexpected event: %s", event)
			}
		default:
			t.Fatal("missing boundary warning")
		}
	}
	calls = 0
	for _, key := range []types.NamespacedName{
		{Name: "missing", Namespace: obj.GetNamespace()},
	} {
		if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: key}); err != nil || calls != 0 {
			t.Fatalf("NotFound delegated or failed: calls=%d, err=%v", calls, err)
		}
	}
	for _, key := range []types.NamespacedName{{Name: "config"}, {Namespace: obj.GetNamespace()}} {
		if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: key}); err == nil {
			t.Fatal("empty request identity must fail")
		}
	}
	for _, broken := range []reconcile.Reconciler{
		wrap(nil, c, next), wrap(gate, nil, next), wrap(gate, c, nil),
	} {
		if _, err := broken.Reconcile(t.Context(), req); err == nil {
			t.Fatal("missing dependency must fail")
		}
	}
	readErr := errors.New("read failed")
	failingReader := interceptor.NewClient(c, interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return readErr
		},
	})
	if _, err := wrap(gate, failingReader, next).Reconcile(t.Context(), req); !errors.Is(err, readErr) {
		t.Fatalf("read error did not propagate: %v", err)
	}
	if trusted {
		return
	}
	now := metav1.Now()
	terminating := obj.DeepCopyObject().(client.Object)
	terminating.SetResourceVersion("")
	terminating.SetDeletionTimestamp(&now)
	terminating.SetFinalizers([]string{finalizer, "example.com/unrelated"})
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(terminating).Build()
	gate, _ = testBoundaryGate(t, c, "", finalizer)
	if _, err := wrap(gate, c, next).Reconcile(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	stored := obj.DeepCopyObject().(client.Object)
	if err := c.Get(t.Context(), req.NamespacedName, stored); err != nil {
		t.Fatal(err)
	}
	if got := stored.GetFinalizers(); len(got) != 1 || got[0] != "example.com/unrelated" {
		t.Fatalf("unexpected finalizers: %v", got)
	}
	conflict := apierrors.NewConflict(schema.GroupResource{Resource: "configs"}, obj.GetName(), errors.New("stale"))
	failingPatch := fake.NewClientBuilder().WithScheme(scheme).WithObjects(terminating).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				return conflict
			},
		}).Build()
	gate, _ = testBoundaryGate(t, failingPatch, "", finalizer)
	if _, err := wrap(gate, failingPatch, next).Reconcile(t.Context(), req); !apierrors.IsConflict(err) {
		t.Fatalf("patch conflict did not propagate: %v", err)
	}
	if calls != 0 {
		t.Fatal("untrusted terminating object reached delegate")
	}
}
