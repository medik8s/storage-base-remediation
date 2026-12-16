package main

import (
	"fmt"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func setupAdmissionWebhooks(mgr ctrl.Manager, trust *boundary.Trust, remediation, config bool) error {
	if trust == nil {
		return fmt.Errorf("admission registration requires namespace trust")
	}
	if remediation {
		if err := (&api.StorageBasedRemediationValidator{}).SetupWithManager(mgr, trust); err != nil {
			return fmt.Errorf("register remediation admission: %w", err)
		}
	}
	if config {
		if err := (&api.StorageBasedRemediationConfigValidator{}).SetupWithManager(mgr, trust); err != nil {
			return fmt.Errorf("register config admission: %w", err)
		}
	}
	return nil
}
