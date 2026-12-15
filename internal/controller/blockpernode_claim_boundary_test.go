package controller

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func episodeBoundaryReconciler(t *testing.T, objects ...client.Object) *SBRRemediationReconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
	return &SBRRemediationReconciler{Client: c, apiReader: c,
		Gate: testBoundaryGate(t, claimConfigNS, c, SBRRemediationFinalizer)}
}

func TestEpisodeBoundary(t *testing.T) {
	for _, namespace := range []string{"tenant", "openshift-workload-availability-eu"} {
		for _, annotation := range []bool{false, true} {
			now := time.Now().UTC().Truncate(time.Second)
			current := claimRequest(claimNodeName, claimConfigNS, "current", now)
			older := claimRequest(claimNodeName, namespace, "older", now.Add(-time.Minute))
			if annotation {
				older.Name = "generated-request"
				older.Annotations = map[string]string{"remediation.medik8s.io/node-name": claimNodeName}
			}
			r := episodeBoundaryReconciler(t, current, older)
			for _, selectRequest := range []func(context.Context, *api.StorageBasedRemediation) (bool, error){r.isActiveRequest, r.isActiveRequestEarly} {
				active, err := selectRequest(context.Background(), current)
				if err != nil || active != (namespace == "tenant") {
					t.Fatalf("namespace=%s annotation=%v: active=%v error=%v", namespace, annotation, active, err)
				}
			}
		}
	}
}

func TestConfigUIDBoundaryAndMissingTrust(t *testing.T) {
	foreign := &api.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{Name: "foreign", Namespace: "tenant", UID: "foreign-uid"}}
	r := episodeBoundaryReconciler(t, foreign)
	if config, err := r.configByUID(context.Background(), foreign.UID); config != nil || err == nil {
		t.Fatal("foreign configuration matched its UID")
	}
	r.Gate = nil
	request := claimRequest(claimNodeName, claimConfigNS, "current", time.Now())
	if active, err := r.isActiveRequest(context.Background(), request); active || err == nil {
		t.Fatal("missing trust permitted live selection")
	}
	if active, err := r.isActiveRequestEarly(context.Background(), request); active || err == nil {
		t.Fatal("missing trust permitted cached selection")
	}
	if config, err := r.configByUID(context.Background(), foreign.UID); config != nil || err == nil {
		t.Fatal("missing trust permitted UID selection")
	}
}
