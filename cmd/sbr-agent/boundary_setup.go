package main

import (
	"context"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
)

func setupRemediationBoundary(mgr ctrl.Manager, trust *boundary.Trust) (*boundary.Gate, error) {
	return boundary.NewGate(trust,
		boundary.WithClient(mgr.GetClient()),
		boundary.WithRecorder(mgr.GetEventRecorderFor("namespace-boundary")),
		boundary.WithLogger(logger),
		boundary.WithKind("StorageBasedRemediation"),
		boundary.WithOwnedFinalizers(controller.SBRRemediationFinalizer))
}

func runRemediationPreflight(mgr ctrl.Manager, trust *boundary.Trust) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := boundary.Preflight(ctx, mgr.GetAPIReader(), trust, &api.StorageBasedRemediationList{})
	if err != nil {
		logger.Error(err, "namespace boundary preflight failed")
	}
	if result.HasIgnored() {
		logger.Info(result.String())
	}
}
