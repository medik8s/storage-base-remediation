package main

import (
	"context"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

type preflightReader struct {
	client.Reader
	lists int
	t     *testing.T
}

func (r *preflightReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	r.t.Helper()
	options := &client.ListOptions{}
	options.ApplyOptions(opts)
	if options.Namespace != "" {
		r.t.Fatal("preflight restricted its namespace")
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 30*time.Second {
		r.t.Fatal("preflight did not bound the scan")
	}
	r.lists++
	return r.Reader.List(ctx, list, opts...)
}

type preflightManager struct {
	ctrl.Manager
	reader client.Reader
}

func (m preflightManager) GetAPIReader() client.Reader { return m.reader }

func TestBoundaryPreflightScansBothKinds(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	config := &api.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "tenant"}}
	request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: "node", Namespace: "tenant"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(config, request).Build()
	reader := &preflightReader{Reader: c, t: t}
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	runBoundaryPreflight(preflightManager{reader: reader}, trust)
	if reader.lists != 2 {
		t.Fatalf("preflight made %d lists, want 2", reader.lists)
	}
	result, err := boundary.Preflight(context.Background(), c, trust,
		&api.StorageBasedRemediationConfigList{}, &api.StorageBasedRemediationList{})
	if err != nil || len(result.Ignored) != 2 {
		t.Fatalf("foreign objects not reported: %+v, %v", result, err)
	}
}
