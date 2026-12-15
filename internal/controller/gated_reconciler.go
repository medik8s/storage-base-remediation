package controller

import (
	"context"
	"errors"
	"fmt"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

type GatedConfigReconciler struct {
	Gate   *boundary.Gate
	Reader client.Reader
	Next   *StorageBasedRemediationConfigReconciler
}

func (r *GatedConfigReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if r.Gate == nil || r.Reader == nil || r.Next == nil {
		return ctrl.Result{}, fmt.Errorf("config boundary requires gate, live reader, and reconciler")
	}
	if req.Name == "" || req.Namespace == "" {
		return ctrl.Result{}, fmt.Errorf("config boundary requires a namespaced key")
	}
	obj := &api.StorageBasedRemediationConfig{}
	if err := r.Reader.Get(ctx, req.NamespacedName, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if err := r.Gate.Check(ctx, obj); err != nil {
		if errors.Is(err, boundary.ErrUntrustedNamespace) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	return r.Next.Reconcile(ctx, req)
}
