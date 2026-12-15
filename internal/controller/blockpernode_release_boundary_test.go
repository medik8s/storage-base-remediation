package controller

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func TestTrustedRequestEvidencePages(t *testing.T) {
	for _, failLate := range []bool{false, true} {
		scheme := runtime.NewScheme()
		if err := api.AddToScheme(scheme); err != nil {
			t.Fatal(err)
		}
		injected := errors.New("late page failed")
		c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
			List: func(_ context.Context, _ client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				options := (&client.ListOptions{}).ApplyOptions(opts)
				if options.Namespace != "" {
					t.Fatal("owner evidence used a namespace restriction")
				}
				page := list.(*api.StorageBasedRemediationList)
				if options.Continue == "" {
					page.Items = []api.StorageBasedRemediation{{ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "tenant", UID: "foreign"}}}
					page.Continue = "last"
					return nil
				}
				if options.Continue != "last" {
					t.Fatal("owner evidence lost its continuation token")
				}
				if failLate {
					return injected
				}
				deleting := metav1.Now()
				page.Items = []api.StorageBasedRemediation{{ObjectMeta: metav1.ObjectMeta{
					Name: "same-name", Namespace: "openshift-workload-availability-eu", UID: "trusted", DeletionTimestamp: &deleting,
				}}}
				return nil
			},
		}).Build()
		r := &SBRRemediationReconciler{Client: c, apiReader: c, Gate: testBoundaryGate(t, "operator", c, SBRRemediationFinalizer)}
		items, err := r.listAllRequestsLive(context.Background())
		if failLate {
			if items != nil || !errors.Is(err, injected) {
				t.Fatalf("incomplete evidence returned %v, %v", items, err)
			}
			if absent, err := r.ownerAbsentLive(context.Background(), "missing"); absent || err == nil {
				t.Fatal("incomplete evidence authorized owner absence")
			}
			continue
		}
		if err != nil || len(items) != 1 || items[0].UID != "trusted" {
			t.Fatalf("wrong trusted evidence: %v, %v", items, err)
		}
		if absent, err := r.ownerAbsentLive(context.Background(), "trusted"); absent || err != nil {
			t.Fatal("deleting trusted owner did not hold its restriction")
		}
		for _, uid := range []string{"foreign", "old-trusted-uid"} {
			if absent, err := r.ownerAbsentLive(context.Background(), types.UID(uid)); !absent || err != nil {
				t.Fatalf("foreign or replaced owner held the restriction: %v, %v", absent, err)
			}
		}
		r.Gate = nil
		if absent, err := r.ownerAbsentLive(context.Background(), "missing"); absent || err == nil {
			t.Fatal("missing trust authorized owner absence")
		}
	}
}
