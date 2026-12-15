package v1alpha1

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestConfigAdmissionBoundary(t *testing.T) {
	v := &StorageBasedRemediationConfigValidator{trust: admissionTestTrust(t)}
	for _, namespace := range []string{
		"sbr-operator-system", "openshift-workload-availability", "openshift-workload-availability-eu",
		"tenant", "openshift-workload-availabilityevil",
	} {
		obj := &StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: namespace},
			Spec: StorageBasedRemediationConfigSpec{SharedStorageClass: testStorageClass}}
		trusted := v.trust.IsTrusted(namespace)
		if _, err := v.ValidateCreate(t.Context(), obj); (err == nil) != trusted {
			t.Fatalf("create namespace=%s: %v", namespace, err)
		}
		if _, err := v.ValidateUpdate(t.Context(), obj.DeepCopy(), obj); (err == nil) != trusted {
			t.Fatalf("update namespace=%s: %v", namespace, err)
		}
		old := obj.DeepCopy()
		now := metav1.Now()
		old.DeletionTimestamp = &now
		old.Finalizers = []string{"sbr-operator.medik8s.io/cleanup"}
		if _, err := v.ValidateUpdate(t.Context(), old, obj); err != nil {
			t.Fatalf("terminating old object could not release its finalizer: %v", err)
		}
		fakeTermination := obj.DeepCopy()
		fakeTermination.DeletionTimestamp = &now
		if _, err := v.ValidateUpdate(t.Context(), obj, fakeTermination); (err == nil) != trusted {
			t.Fatalf("new termination timestamp changed authorization: %v", err)
		}
		if _, err := v.ValidateDelete(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
		old.Spec.IOTimeout = &metav1.Duration{Duration: -time.Second}
		if _, err := v.ValidateUpdate(t.Context(), old, old.DeepCopy()); err == nil {
			t.Fatal("terminating old object bypassed spec validation")
		}
	}
	obj := &StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "sbr-operator-system"}}
	nilValidator := &StorageBasedRemediationConfigValidator{}
	if _, err := nilValidator.ValidateCreate(t.Context(), obj); err == nil {
		t.Fatal("nil trust allowed create")
	}
	if _, err := nilValidator.ValidateUpdate(t.Context(), obj, obj); err == nil {
		t.Fatal("nil trust allowed update")
	}
	if err := nilValidator.SetupWithManager(nil, nil); err == nil {
		t.Fatal("nil trust allowed registration")
	}
}
