package main

import (
	"fmt"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func setupWebhooks(mgr ctrl.Manager, trust *boundary.Trust, remediation, config bool) error {
	if trust == nil {
		return fmt.Errorf("webhook registration requires boundary trust")
	}
	if remediation {
		if err := (&medik8sv1alpha1.StorageBasedRemediationValidator{}).SetupWithManager(mgr, trust); err != nil {
			return fmt.Errorf("register remediation webhook: %w", err)
		}
	}
	if config {
		if err := (&medik8sv1alpha1.StorageBasedRemediationConfigValidator{}).SetupWithManager(mgr, trust); err != nil {
			return fmt.Errorf("register config webhook: %w", err)
		}
	}
	return nil
}
