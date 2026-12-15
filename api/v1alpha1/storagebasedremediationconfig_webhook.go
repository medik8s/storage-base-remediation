/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	"context"
	"fmt"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// log is for logging in this package.
var sbrConfigLog = logf.Log.WithName("sbrconfig-resource")

// +kubebuilder:webhook:path=/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediationconfig,mutating=false,failurePolicy=fail,sideEffects=None,groups=storage-based-remediation.medik8s.io,resources=storagebasedremediationconfigs,verbs=create;update,versions=v1alpha1,name=vstoragebasedremediationconfig.kb.io,admissionReviewVersions=v1

// StorageBasedRemediationConfigValidator implements admission webhook validation for StorageBasedRemediationConfig
// +kubebuilder:object:generate=false
type StorageBasedRemediationConfigValidator struct {
	trust *boundary.Trust
}

// ValidateCreate implements webhook.Validator so a webhook will be registered for the type
func (v *StorageBasedRemediationConfigValidator) ValidateCreate(ctx context.Context, sbrConfig *StorageBasedRemediationConfig) (admission.Warnings, error) {
	if err := validateBoundary(v.trust, sbrConfig, nil); err != nil {
		return nil, err
	}
	sbrConfigLog.Info("validate create", "name", sbrConfig.Name, "namespace", sbrConfig.Namespace)

	// Validate the StorageBasedRemediationConfig spec
	if err := sbrConfig.Spec.ValidateAll(); err != nil {
		return nil, fmt.Errorf("StorageBasedRemediationConfig spec validation failed: %w", err)
	}

	// TODO: Add node selector overlap validation once we can access the client
	// For now, the validation logic is in the controller
	sbrConfigLog.V(1).Info("Admission webhook validation passed", "name", sbrConfig.Name)

	return nil, nil
}

// ValidateUpdate implements webhook.Validator so a webhook will be registered for the type
func (v *StorageBasedRemediationConfigValidator) ValidateUpdate(
	ctx context.Context,
	oldSbrConfig, sbrConfig *StorageBasedRemediationConfig,
) (admission.Warnings, error) {
	if err := validateBoundary(v.trust, sbrConfig, oldSbrConfig); err != nil {
		return nil, err
	}
	sbrConfigLog.Info("validate update", "name", sbrConfig.Name, "namespace", sbrConfig.Namespace)

	// Validate the StorageBasedRemediationConfig spec
	if err := sbrConfig.Spec.ValidateAll(); err != nil {
		return nil, fmt.Errorf("StorageBasedRemediationConfig spec validation failed: %w", err)
	}

	// SharedStorageVolumeMode is immutable after creation.
	// nil resolves to Filesystem for comparison: nil→Filesystem is allowed, nil→Block is rejected.
	oldMode := oldSbrConfig.Spec.GetSharedStorageVolumeMode()
	newMode := sbrConfig.Spec.GetSharedStorageVolumeMode()
	if oldMode != newMode {
		return nil, fmt.Errorf("sharedStorageVolumeMode is immutable: cannot change from %q to %q", oldMode, newMode)
	}
	if oldSbrConfig.Spec.GetTotalOutageGracePeriod() != sbrConfig.Spec.GetTotalOutageGracePeriod() {
		return nil, fmt.Errorf("totalOutageGracePeriod is immutable")
	}
	if oldSbrConfig.Spec.GetAutonomousRebootRecoveryPeriod() != sbrConfig.Spec.GetAutonomousRebootRecoveryPeriod() {
		return nil, fmt.Errorf("autonomousRebootRecoveryPeriod is immutable")
	}
	if oldSbrConfig.Spec.GetPeerCordonDelay() != sbrConfig.Spec.GetPeerCordonDelay() {
		return nil, fmt.Errorf("peerCordonDelay is immutable")
	}
	if oldSbrConfig.Spec.GetPeerOOSDelay() != sbrConfig.Spec.GetPeerOOSDelay() {
		return nil, fmt.Errorf("peerOOSDelay is immutable")
	}

	// TODO: Add node selector overlap validation once we can access the client
	// For now, the validation logic is in the controller
	sbrConfigLog.V(1).Info("Admission webhook validation passed", "name", sbrConfig.Name)

	return nil, nil
}

// ValidateDelete implements webhook.Validator so a webhook will be registered for the type
func (v *StorageBasedRemediationConfigValidator) ValidateDelete(ctx context.Context, sbrConfig *StorageBasedRemediationConfig) (admission.Warnings, error) {
	sbrConfigLog.Info("validate delete", "name", sbrConfig.Name, "namespace", sbrConfig.Namespace)

	// No validation needed for deletion
	return nil, nil
}

// SetupWithManager sets up the webhook with the Manager.
func (v *StorageBasedRemediationConfigValidator) SetupWithManager(mgr ctrl.Manager, trust *boundary.Trust) error {
	if trust == nil {
		return fmt.Errorf("config admission requires namespace trust")
	}
	v.trust = trust
	return ctrl.NewWebhookManagedBy(mgr, &StorageBasedRemediationConfig{}).
		WithValidator(v).
		Complete()
}
