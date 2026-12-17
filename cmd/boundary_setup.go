package main

import (
	"context"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
)

func setupBoundary(mgr ctrl.Manager, trust *boundary.Trust) (*boundary.Gate, error) {
	return boundary.NewGate(trust,
		boundary.WithClient(mgr.GetClient()),
		boundary.WithRecorder(mgr.GetEventRecorderFor("sbr-config-controller")),
		boundary.WithLogger(setupLog),
		boundary.WithKind("StorageBasedRemediationConfig"),
		boundary.WithOwnedFinalizers(controller.StorageBasedRemediationConfigFinalizerName))
}

func runBoundaryPreflight(ctx context.Context, mgr ctrl.Manager, trust *boundary.Trust) {
	for _, list := range []client.ObjectList{
		&medik8sv1alpha1.StorageBasedRemediationConfigList{},
		&medik8sv1alpha1.StorageBasedRemediationList{},
	} {
		scanCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		result, err := boundary.Preflight(scanCtx, mgr.GetAPIReader(), trust, list)
		cancel()
		if err != nil {
			setupLog.Error(err, "Boundary preflight failed, controller enforcement remains active")
			continue
		}
		if result.HasIgnored() {
			setupLog.Info(result.String())
		}
	}
}
