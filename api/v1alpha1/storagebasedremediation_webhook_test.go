package v1alpha1

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRemediationBoundaryAdmission(t *testing.T) {
	obj := &StorageBasedRemediation{
		TypeMeta:   metav1.TypeMeta{APIVersion: GroupVersion.String(), Kind: "StorageBasedRemediation"},
		ObjectMeta: metav1.ObjectMeta{Name: "node", Namespace: "sbr-operator-system"},
	}
	validator := &StorageBasedRemediationValidator{trust: admissionTestTrust(t)}
	testBoundaryAdmission(t, obj, validator)
	testServedBoundaryAdmission(t,
		"/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation", obj, validator)
	missing := &StorageBasedRemediationValidator{}
	if _, err := missing.ValidateCreate(t.Context(), obj); err == nil {
		t.Fatal("nil trust must reject create")
	}
	if _, err := missing.ValidateUpdate(t.Context(), obj, obj); err == nil {
		t.Fatal("nil trust must reject update")
	}
	if err := missing.SetupWithManager(nil, nil); err == nil {
		t.Fatal("nil trust must reject registration")
	}
	if _, err := missing.ValidateDelete(t.Context(), obj); err != nil {
		t.Fatal("delete must remain permitted")
	}
}
