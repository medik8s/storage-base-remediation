package main

import (
	"context"
	"fmt"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
)

func setupBoundary(mgr ctrl.Manager, trust *boundary.Trust) (*boundary.Gate, error) {
	if trust == nil {
		return nil, fmt.Errorf("agent requires boundary trust")
	}
	return boundary.NewGate(trust,
		boundary.WithClient(mgr.GetClient()),
		boundary.WithRecorder(mgr.GetEventRecorderFor("sbr-agent-remediation")),
		boundary.WithLogger(logger),
		boundary.WithKind("StorageBasedRemediation"),
		boundary.WithOwnedFinalizers(controller.SBRRemediationFinalizer))
}

func runBoundaryPreflight(ctx context.Context, mgr ctrl.Manager, trust *boundary.Trust) {
	scanCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result, err := boundary.Preflight(scanCtx, mgr.GetAPIReader(), trust, &v1alpha1.StorageBasedRemediationList{})
	if err != nil {
		logger.Error(err, "Boundary preflight failed, controller enforcement remains active")
		return
	}
	if result.HasIgnored() {
		logger.Info(result.String())
	}
}
