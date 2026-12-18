package v1alpha1

import (
	"context"

	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// sbrLog is for logging in this package.
var sbrLog = logf.Log.WithName("storagebasedremediation-resource")

//+kubebuilder:webhook:path=/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation,mutating=false,failurePolicy=fail,sideEffects=None,groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations,verbs=create;update,versions=v1alpha1,name=vstoragebasedremediation.kb.io,admissionReviewVersions=v1

// StorageBasedRemediationValidator validates StorageBasedRemediation CRs at
// admission time, enforcing the trusted-namespace boundary.
type StorageBasedRemediationValidator struct{}

var _ admission.Validator[*StorageBasedRemediation] = &StorageBasedRemediationValidator{}

// SetupStorageBasedRemediationWebhookWithManager registers the webhook with the manager.
func SetupStorageBasedRemediationWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &StorageBasedRemediation{}).
		WithValidator(&StorageBasedRemediationValidator{}).
		Complete()
}

// ValidateCreate rejects StorageBasedRemediation creates outside trusted namespaces.
func (v *StorageBasedRemediationValidator) ValidateCreate(_ context.Context, sbr *StorageBasedRemediation) (admission.Warnings, error) {
	sbrLog.Info("validate create", "name", sbr.Name, "namespace", sbr.Namespace)

	err := ValidateTrustedNamespace("StorageBasedRemediation", sbr.Name, sbr.Namespace)
	if err != nil {
		sbrLog.Info("Admission denied", "operation", "CREATE", "name", sbr.Name, "namespace", sbr.Namespace, "reason", err.Error())
	}

	return nil, err
}

// ValidateUpdate rejects StorageBasedRemediation updates outside trusted namespaces.
func (v *StorageBasedRemediationValidator) ValidateUpdate(_ context.Context, _ *StorageBasedRemediation, newSbr *StorageBasedRemediation) (admission.Warnings, error) {
	sbrLog.Info("validate update", "name", newSbr.Name, "namespace", newSbr.Namespace)

	err := ValidateTrustedNamespace("StorageBasedRemediation", newSbr.Name, newSbr.Namespace)
	if err != nil {
		sbrLog.Info("Admission denied", "operation", "UPDATE", "name", newSbr.Name, "namespace", newSbr.Namespace, "reason", err.Error())
	}

	return nil, err
}

// ValidateDelete is a no-op: deleting a CR is always allowed.
func (v *StorageBasedRemediationValidator) ValidateDelete(_ context.Context, sbr *StorageBasedRemediation) (admission.Warnings, error) {
	sbrLog.Info("validate delete", "name", sbr.Name, "namespace", sbr.Namespace)

	return nil, nil
}
