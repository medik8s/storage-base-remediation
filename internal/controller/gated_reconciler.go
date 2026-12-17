package controller

import (
	"context"
	"errors"
	"fmt"

	"github.com/medik8s/common/pkg/boundary"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

type GatedConfigReconciler struct {
	Gate   *boundary.Gate
	Reader client.Reader
	Next   reconcile.Reconciler
}

//nolint:dupl // Keep both CR wrappers explicit for security review and backports.
func (r *GatedConfigReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if r.Gate == nil || r.Reader == nil || r.Next == nil {
		return ctrl.Result{}, fmt.Errorf("config boundary requires a gate, live reader, and delegate")
	}
	if req.Namespace == "" || req.Name == "" {
		return ctrl.Result{}, fmt.Errorf("config boundary requires a namespace and name")
	}
	obj := &medik8sv1alpha1.StorageBasedRemediationConfig{}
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

type GatedRemediationReconciler struct {
	Gate   *boundary.Gate
	Reader client.Reader
	Next   reconcile.Reconciler
}

//nolint:dupl // Keep both CR wrappers explicit for security review and backports.
func (r *GatedRemediationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if r.Gate == nil || r.Reader == nil || r.Next == nil {
		return ctrl.Result{}, fmt.Errorf("remediation boundary requires a gate, live reader, and delegate")
	}
	if req.Namespace == "" || req.Name == "" {
		return ctrl.Result{}, fmt.Errorf("remediation boundary requires a namespace and name")
	}
	obj := &medik8sv1alpha1.StorageBasedRemediation{}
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
