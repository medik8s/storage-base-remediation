package v1alpha1

import (
	"context"
	"fmt"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// +kubebuilder:webhook:path=/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation,mutating=false,failurePolicy=ignore,sideEffects=None,groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations,verbs=create;update,versions=v1alpha1,name=vstoragebasedremediation.kb.io,admissionReviewVersions=v1

// +kubebuilder:object:generate=false
type StorageBasedRemediationValidator struct {
	trust *boundary.Trust
}

func (v *StorageBasedRemediationValidator) ValidateCreate(_ context.Context, obj *StorageBasedRemediation) (admission.Warnings, error) {
	return nil, validateBoundary(v.trust, obj, nil)
}

func (v *StorageBasedRemediationValidator) ValidateUpdate(_ context.Context, old, obj *StorageBasedRemediation) (admission.Warnings, error) {
	return nil, validateBoundary(v.trust, obj, old)
}

func (v *StorageBasedRemediationValidator) ValidateDelete(_ context.Context, _ *StorageBasedRemediation) (admission.Warnings, error) {
	return nil, nil
}

func (v *StorageBasedRemediationValidator) SetupWithManager(mgr ctrl.Manager, trust *boundary.Trust) error {
	if trust == nil {
		return fmt.Errorf("remediation admission requires namespace trust")
	}
	v.trust = trust
	return ctrl.NewWebhookManagedBy(mgr, &StorageBasedRemediation{}).WithValidator(v).Complete()
}
