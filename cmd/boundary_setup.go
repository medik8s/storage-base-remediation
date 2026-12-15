package main

import (
	"context"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	"github.com/medik8s/storage-based-remediation/v5/internal/utils"
)

func setupBoundary(mgr ctrl.Manager) (*boundary.Gate, error) {
	trust, err := utils.NewBoundaryTrustFromEnv()
	if err != nil {
		return nil, err
	}
	return boundary.NewGate(trust,
		boundary.WithClient(mgr.GetClient()),
		boundary.WithRecorder(mgr.GetEventRecorderFor("namespace-boundary")),
		boundary.WithLogger(setupLog),
		boundary.WithKind("StorageBasedRemediationConfig"),
		boundary.WithOwnedFinalizers(controller.StorageBasedRemediationConfigFinalizerName))
}

func runBoundaryPreflight(mgr ctrl.Manager, trust *boundary.Trust) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := boundary.Preflight(ctx, mgr.GetAPIReader(), trust,
		&api.StorageBasedRemediationConfigList{}, &api.StorageBasedRemediationList{})
	if err != nil {
		setupLog.Error(err, "namespace boundary preflight failed")
	}
	if result.HasIgnored() {
		setupLog.Info(result.String())
	}
}
