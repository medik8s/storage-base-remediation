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

package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/boundary"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/retry"
)

// blockPerNodeProbeRequestSize is the named PVC request size for the private
// per-node probe. A driver may allocate more; the watcher does not validate size.
const blockPerNodeProbeRequestSize = "10Mi"

// Event types and reasons for StorageBasedRemediationConfig controller
const (
	// Event types
	EventTypeNormal  = "Normal"
	EventTypeWarning = "Warning"

	// Event reasons for StorageBasedRemediationConfig operations
	ReasonStorageBasedRemediationConfigReconciled = "StorageBasedRemediationConfigReconciled"
	ReasonDaemonSetManaged                        = "DaemonSetManaged"
	ReasonNetworkPolicyManaged                    = "NetworkPolicyManaged"
	ReasonNetworkPolicyError                      = "NetworkPolicyError"
	ReasonMetricsNamespaceLabelMissing            = "MetricsNamespaceLabelMissing"
	ReasonServiceAccountCreated                   = "ServiceAccountCreated"
	ReasonClusterRoleBindingCreated               = "ClusterRoleBindingCreated"
	ReasonClusterRoleBindingError                 = "ClusterRoleBindingError"
	ReasonReconcileError                          = "ReconcileError"
	ReasonDaemonSetError                          = "DaemonSetError"
	ReasonServiceAccountError                     = "ServiceAccountError"
	ReasonValidationError                         = "ValidationError"
	ReasonCleanupCompleted                        = "CleanupCompleted"
	ReasonCleanupError                            = "CleanupError"
	ReasonPVCManaged                              = "PVCManaged"
	ReasonPVCError                                = "PVCError"
	ReasonSBRDeviceInitialized                    = "SBRDeviceInitialized"
	ReasonSBRDeviceInitWaiting                    = "SBRDeviceInitWaiting"
	ReasonSBRDeviceInitFailed                     = "SBRDeviceInitFailed"

	// Device init job constants
	DeviceInitJobDeadline     = int64(300) // 5 minutes
	DeviceInitJobBackoffLimit = int32(1)   // 1 retry (2 total pod attempts)
	DeviceInitJobTTLSeconds   = int32(3600)

	// Cleanup job timeout constants
	// CleanupJobPollTimeout is how long we wait for the cleanup job to complete
	CleanupJobPollTimeout = 240 * time.Second
	// CleanupJobDeadline is the Kubernetes ActiveDeadlineSeconds - must be > poll timeout to avoid races
	CleanupJobDeadline = int64(300) // 5 minutes, gives 60s margin over poll timeout

	// Finalizer for cleanup operations
	StorageBasedRemediationConfigFinalizerName = "sbr-operator.medik8s.io/cleanup"

	// Default image constants
	DefaultSBRAgentImage = "sbr-agent:latest"
	SBROperatorName      = "sbr-operator"

	// RuntimeMetricsPort is the TCP port exposed by the sbr-agent for runtime metrics.
	// The agent-metrics port is agent.DefaultMetricsPort.
	RuntimeMetricsPort = 8080

	// MetricsNamespaceSelectorLabelKey/Value scope NetworkPolicy ingress on the metrics ports to
	// namespaces carrying this label, matching the convention used by the operator's own static
	// NetworkPolicy
	MetricsNamespaceSelectorLabelKey   = "metrics"
	MetricsNamespaceSelectorLabelValue = "enabled"

	// ExpectedOpenShiftMonitoringNamespace is the namespace OpenShift's built-in monitoring stack
	// runs in. It is checked for the MetricsNamespaceSelectorLabelKey/Value label so that a
	// warning can be surfaced if the sbr-agent NetworkPolicy would otherwise silently cut off
	// Prometheus from the metrics ports.
	ExpectedOpenShiftMonitoringNamespace = "openshift-monitoring"

	// BlockModeHostDevMountPath is where the host /dev is mounted inside the agent container in block
	// mode. A bind mount at destination /dev makes the OCI runtime skip creating every linux.devices
	// node (runc's needsSetupDev gate; crun behaves the same), so the CSI-mapped block device never
	// appears; mounting host /dev at this side path instead lets the mapped device be created.
	BlockModeHostDevMountPath = "/host-dev"

	// Retry configuration constants for StorageBasedRemediationConfig controller
	// MaxStorageBasedRemediationConfigRetries is the maximum number of retry attempts for StorageBasedRemediationConfig operations
	MaxStorageBasedRemediationConfigRetries = 3
	// InitialStorageBasedRemediationConfigRetryDelay is the initial delay between StorageBasedRemediationConfig operation retries
	InitialStorageBasedRemediationConfigRetryDelay = 500 * time.Millisecond
	// MaxStorageBasedRemediationConfigRetryDelay is the maximum delay between StorageBasedRemediationConfig operation retries
	MaxStorageBasedRemediationConfigRetryDelay = 10 * time.Second
	// StorageBasedRemediationConfigRetryBackoffFactor is the exponential backoff factor for StorageBasedRemediationConfig operation retries
	StorageBasedRemediationConfigRetryBackoffFactor = 2.0
)

// StorageBasedRemediationConfigReconciler reconciles a StorageBasedRemediationConfig object
type StorageBasedRemediationConfigReconciler struct {
	Gate *boundary.Gate
	client.Client
	APIReader client.Reader
	Scheme    *runtime.Scheme
	Recorder  record.EventRecorder

	// Retry configuration for Kubernetes API operations
	retryConfig retry.Config

	// OpenShift detection cache
	isOpenShift     *bool
	watcherWarnings map[types.UID]map[watcherWarning]bool

	// Filter log
	FilterLog logr.Logger
}

// initializeRetryConfig initializes the retry configuration for StorageBasedRemediationConfig operations
func (r *StorageBasedRemediationConfigReconciler) initializeRetryConfig(logger logr.Logger) {
	r.retryConfig = retry.Config{
		MaxRetries:    MaxStorageBasedRemediationConfigRetries,
		InitialDelay:  InitialStorageBasedRemediationConfigRetryDelay,
		MaxDelay:      MaxStorageBasedRemediationConfigRetryDelay,
		BackoffFactor: StorageBasedRemediationConfigRetryBackoffFactor,
		Logger:        logger.WithName("sbrconfig-retry"),
	}
}

// isTransientKubernetesError determines if a Kubernetes API error is transient and should be retried
func (r *StorageBasedRemediationConfigReconciler) isTransientKubernetesError(err error) bool {
	if err == nil {
		return false
	}

	// Check for specific transient Kubernetes errors
	if errors.IsConflict(err) ||
		errors.IsServerTimeout(err) ||
		errors.IsServiceUnavailable(err) ||
		errors.IsTooManyRequests(err) ||
		errors.IsTimeout(err) {
		return true
	}

	// Check for temporary network issues
	errMsg := err.Error()
	transientPatterns := []string{
		"connection refused",
		"timeout",
		"temporary failure",
		"try again",
		"server is currently unable",
	}

	for _, pattern := range transientPatterns {
		if strings.Contains(strings.ToLower(errMsg), pattern) {
			return true
		}
	}

	return false
}

// performKubernetesAPIOperationWithRetry performs a Kubernetes API operation with retry logic
func (r *StorageBasedRemediationConfigReconciler) performKubernetesAPIOperationWithRetry(
	ctx context.Context, operation string, fn func() error, logger logr.Logger) error {
	return retry.Do(ctx, r.retryConfig, operation, func() error {
		err := fn()
		if err != nil {
			// Log retry attempt
			logger.V(1).Info("Retrying Kubernetes API operation", "operation", operation, "error", err)
			// Wrap error with retry information
			return retry.NewRetryableError(err, r.isTransientKubernetesError(err), operation)
		}
		return nil
	})
}

// emitEvent is a helper function to emit Kubernetes events for the StorageBasedRemediationConfig controller
func (r *StorageBasedRemediationConfigReconciler) emitEvent(object client.Object, eventType, reason, message string) {
	if r.Recorder != nil {
		r.Recorder.Event(object, eventType, reason, message)
	}
}

// emitEventf is a helper function to emit formatted Kubernetes events for the StorageBasedRemediationConfig controller
func (r *StorageBasedRemediationConfigReconciler) emitEventf(
	object client.Object, eventType, reason, messageFmt string, args ...interface{}) {
	if r.Recorder != nil {
		r.Recorder.Eventf(object, eventType, reason, messageFmt, args...)
	}
}

// getAgentImage reads the agent image from the RELATED_IMAGE_AGENT environment variable.
// This variable is set during deployment via the operator-sdk bundle generation and
// kustomize configuration. It must always be set for the operator to function correctly.
func (r *StorageBasedRemediationConfigReconciler) getAgentImage(logger logr.Logger) (string, error) {
	img := os.Getenv(medik8sv1alpha1.RelatedImageAgent)
	if img == "" {
		return "", fmt.Errorf("%s environment variable not set", medik8sv1alpha1.RelatedImageAgent)
	}
	logger.Info("Using agent image from environment", "env var", medik8sv1alpha1.RelatedImageAgent, "image", img)
	return img, nil
}

// isRunningOnOpenShift detects if the operator is running on OpenShift
// by checking for the presence of OpenShift-specific API resources
func (r *StorageBasedRemediationConfigReconciler) isRunningOnOpenShift(logger logr.Logger) bool {
	result, err := r.detectOpenShift(logger)
	if err != nil {
		logger.V(1).Info("Cannot determine platform", "error", err)
	}
	return result
}

func (r *StorageBasedRemediationConfigReconciler) detectOpenShift(logger logr.Logger) (bool, error) {
	if r.isOpenShift != nil {
		return *r.isOpenShift, nil
	}

	_, err := r.RESTMapper().RESTMapping(schema.GroupKind{
		Group: "security.openshift.io",
		Kind:  "SecurityContextConstraints",
	}, "v1")
	// A discovery error can wrap a no-match error for an unknown API version.
	// Cache absence only when the mapper confirms it directly.
	switch err.(type) {
	case nil, *meta.NoKindMatchError, *meta.NoResourceMatchError:
	default:
		return false, fmt.Errorf("discover security.openshift.io/v1 SecurityContextConstraints: %w", err)
	}

	result := err == nil
	r.isOpenShift = &result

	if result {
		logger.Info("Detected OpenShift platform - SCC management enabled")
	} else {
		logger.V(1).Info("Standard Kubernetes platform detected - SCC management disabled")
	}

	return result, nil
}

// ensureSCCPermissions binds the shared sbr-agent ServiceAccount to the
// built-in privileged SCC on OpenShift. This binding is per namespace because
// every configuration in a namespace uses the same ServiceAccount.
func (r *StorageBasedRemediationConfigReconciler) ensureSCCPermissions(
	ctx context.Context,
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig,
	namespaceName string,
	logger logr.Logger,
) (controllerutil.OperationResult, error) {
	if !r.isRunningOnOpenShift(logger) {
		logger.V(1).Info("Not running on OpenShift, skipping SCC management")
		return controllerutil.OperationResultNone, nil
	}
	name := fmt.Sprintf("sbr-operator-sbr-agent-privileged-scc-%s", namespaceName)
	desiredLabels := map[string]string{
		"app":                          "sbr-agent",
		"app.kubernetes.io/name":       "sbr-agent",
		"app.kubernetes.io/component":  "agent",
		"app.kubernetes.io/part-of":    SBROperatorName,
		"app.kubernetes.io/managed-by": SBROperatorName,
	}
	desiredSubjects := []rbacv1.Subject{{Kind: "ServiceAccount", Name: "sbr-agent", Namespace: namespaceName}}
	desiredRoleRef := rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "sbr-operator-sbr-agent-privileged-scc"}
	binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}}

	result, err := controllerutil.CreateOrUpdate(ctx, r.Client, binding, func() error {
		if binding.Labels == nil {
			binding.Labels = make(map[string]string)
		}
		for key, value := range desiredLabels {
			binding.Labels[key] = value
		}
		if binding.ResourceVersion != "" && binding.RoleRef != desiredRoleRef {
			return fmt.Errorf("ClusterRoleBinding %s has roleRef %+v, want %+v", name, binding.RoleRef, desiredRoleRef)
		}
		binding.RoleRef = desiredRoleRef
		binding.Subjects = desiredSubjects
		return nil
	})
	if err != nil {
		return result, fmt.Errorf("failed to create or update privileged SCC cluster role binding: %w", err)
	}
	if result == controllerutil.OperationResultCreated {
		logger.Info("Privileged SCC ClusterRoleBinding created for SBR agent",
			"clusterRoleBinding", name)
		r.emitEventf(sbrConfig, EventTypeNormal, ReasonClusterRoleBindingCreated,
			"ClusterRoleBinding '%s' created", name)
	}
	return result, nil
}

// validateStorageClass validates that the specified storage class is not known to be
// incompatible with SBR. Unknown provisioners are accepted — the agent's runtime
// preflight checks (write/read-back test) and the storage write check
// (StorageValidation.ConcurrentWriteable) are the authoritative validation.
func (r *StorageBasedRemediationConfigReconciler) validateStorageClass(
	ctx context.Context, sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, logger logr.Logger) error {
	if !sbrConfig.Spec.HasSharedStorage() {
		return fmt.Errorf("no shared storage configured")
	}

	storageClassName := sbrConfig.Spec.GetSharedStorageStorageClass()
	logger = logger.WithValues("storageClass", storageClassName)

	storageClass := &storagev1.StorageClass{}
	err := r.Get(ctx, types.NamespacedName{Name: storageClassName}, storageClass)
	if err != nil {
		if errors.IsNotFound(err) {
			return fmt.Errorf("StorageClass '%s' not found", storageClassName)
		}
		return fmt.Errorf("failed to get StorageClass '%s': %w", storageClassName, err)
	}

	provisioner := storageClass.Provisioner

	// Fast-fail on provisioners that are known to never support RWX (RWO-only block storage).
	// These cannot provide shared multi-node access regardless of volume mode.
	if r.isRWXIncompatibleProvisioner(provisioner) {
		return fmt.Errorf(
			"StorageClass '%s' uses provisioner '%s' which only supports ReadWriteOnce; "+
				"SBR requires ReadWriteMany shared storage",
			storageClassName, provisioner)
	}

	// All other provisioners are accepted. The agent's preflight write/read-back test and
	// the controller's storage write check (StorageValidation.ConcurrentWriteable) validate
	// actual I/O capability at runtime. The agent also auto-detects cache coherency strategy
	// (O_DIRECT, reopen-per-read with fcntl locking) so no mount option validation is needed.
	logger.Info("StorageClass validation passed", "provisioner", provisioner)
	return nil
}

// isRWXIncompatibleProvisioner checks if a CSI provisioner is known to NOT support ReadWriteMany.
// This is a fast-fail safeguard — it prevents creating a PVC that will never work.
func (r *StorageBasedRemediationConfigReconciler) isRWXIncompatibleProvisioner(provisioner string) bool {
	rwxIncompatibleProvisioners := map[string]bool{
		"ebs.csi.aws.com":          true, // AWS EBS
		"aws-ebs":                  true, // AWS EBS (legacy)
		"disk.csi.azure.com":       true, // Azure Disk
		"azure-disk":               true, // Azure Disk (legacy)
		"pd.csi.storage.gke.io":    true, // GCP Persistent Disk
		"gce-pd":                   true, // GCP PD (legacy)
		"csi.vsphere.vmware.com":   true, // VMware vSphere
		"cinder.csi.openstack.org": true, // OpenStack Cinder
	}
	return rwxIncompatibleProvisioners[provisioner]
}

// patchPVReclaimToDelete patches a PV's reclaimPolicy to Delete
func (r *StorageBasedRemediationConfigReconciler) patchPVReclaimToDelete(
	ctx context.Context, pvName string, logger logr.Logger) error {
	pv := &corev1.PersistentVolume{}
	if err := r.Get(ctx, types.NamespacedName{Name: pvName}, pv); err != nil {
		logger.Error(err, "Failed to get PV for reclaim policy patch", "pv", pvName)
		return err
	}
	if pv.Spec.PersistentVolumeReclaimPolicy != corev1.PersistentVolumeReclaimDelete {
		pv.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimDelete
		if err := r.Update(ctx, pv); err != nil {
			logger.Error(err, "Failed to patch PV reclaim policy to Delete", "pv", pvName)
			return err
		}
		logger.Info("Patched PV reclaim policy to Delete", "pv", pvName)
	}
	return nil
}

// ensurePVC ensures that a PVC exists for shared storage when SharedStorageClass is specified
func (r *StorageBasedRemediationConfigReconciler) ensurePVC(
	ctx context.Context,
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig,
	logger logr.Logger,
) (
	controllerutil.OperationResult, error,
) {
	if !sbrConfig.Spec.HasSharedStorage() {
		// No shared storage configured, nothing to do
		return controllerutil.OperationResultNone, nil
	}

	pvcName := sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name)
	storageClassName := sbrConfig.Spec.GetSharedStorageStorageClass()

	logger = logger.WithValues(
		"pvc.name", pvcName,
		"pvc.namespace", sbrConfig.Namespace,
		"storageClass", storageClassName,
	)

	// Define the desired PVC
	desiredPVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pvcName,
			Namespace: sbrConfig.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/name":       "sbr-operator",
				"app.kubernetes.io/component":  "shared-storage",
				"app.kubernetes.io/managed-by": "sbr-operator",
				"sbrconfig":                    sbrConfig.Name,
			},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{
				corev1.ReadWriteMany,
			},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse(sbrConfig.Spec.GetSharedStorageSize()),
				},
			},
			StorageClassName: &storageClassName,
		},
	}

	// Set volumeMode for block mode PVCs
	if sbrConfig.Spec.IsBlockMode() {
		volumeMode := corev1.PersistentVolumeBlock
		desiredPVC.Spec.VolumeMode = &volumeMode
	}

	// Set controller reference
	if err := controllerutil.SetControllerReference(sbrConfig, desiredPVC, r.Scheme); err != nil {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to set controller reference on PVC: %w", err)
	}

	// Use CreateOrUpdate to manage the PVC
	actualPVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pvcName,
			Namespace: sbrConfig.Namespace,
		},
	}

	result, err := controllerutil.CreateOrUpdate(ctx, r.Client, actualPVC, func() error {
		// Update the PVC spec with the desired configuration
		// Note: Most PVC fields are immutable after creation, so we only update what we can
		actualPVC.Labels = desiredPVC.Labels

		// Only set spec if PVC is being created (empty ResourceVersion means it's new)
		if actualPVC.ResourceVersion == "" {
			actualPVC.Spec = desiredPVC.Spec
		}

		// Set the controller reference
		return controllerutil.SetControllerReference(sbrConfig, actualPVC, r.Scheme)
	})

	if err != nil {
		logger.Error(err, "Failed to create or update PVC")
		return result, fmt.Errorf("failed to create or update PVC '%s': %w", pvcName, err)
	}

	logger.Info("PVC operation completed",
		"operation", result,
		"pvc.generation", actualPVC.Generation,
		"pvc.resourceVersion", actualPVC.ResourceVersion,
		"pvc.status.phase", actualPVC.Status.Phase)

	// Emit event for PVC management
	switch result {
	case controllerutil.OperationResultCreated:
		r.emitEventf(sbrConfig, EventTypeNormal, ReasonPVCManaged,
			"PVC '%s' for shared storage created successfully using StorageClass '%s'", pvcName, storageClassName)
		logger.Info("PVC created successfully")
	case controllerutil.OperationResultUpdated:
		r.emitEventf(sbrConfig, EventTypeNormal, ReasonPVCManaged,
			"PVC '%s' for shared storage updated successfully", pvcName)
		logger.Info("PVC updated successfully")
	default:
		logger.V(1).Info("PVC unchanged")
	}

	return result, nil
}

// ensureSBRDevice ensures that the SBR device file exists in shared storage when SharedStorageClass is specified
func (r *StorageBasedRemediationConfigReconciler) ensureSBRDevice(
	ctx context.Context,
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig,
	logger logr.Logger,
) (
	controllerutil.OperationResult, error,
) {
	if !sbrConfig.Spec.HasSharedStorage() {
		// No shared storage configured, nothing to do
		return controllerutil.OperationResultNone, nil
	}

	pvcName := sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name)
	jobName := fmt.Sprintf("%s-sbr-device-init", sbrConfig.Name)

	logger = logger.WithValues(
		"job.name", jobName,
		"job.namespace", sbrConfig.Namespace,
		"pvc.name", pvcName,
	)

	// Build init job: both modes use sbr-agent --init with auto-detection.
	// Block mode passes the block device path; filesystem mode passes the
	// mount directory. The agent detects IsDir() to choose the init path.
	var desiredJob *batchv1.Job
	if sbrConfig.Spec.IsBlockMode() {
		desiredJob = r.buildBlockInitJob(sbrConfig, jobName, pvcName)
	} else {
		desiredJob = r.buildFSInitJob(sbrConfig, jobName, pvcName)
	}

	// Set controller reference
	if err := controllerutil.SetControllerReference(sbrConfig, desiredJob, r.Scheme); err != nil {
		return controllerutil.OperationResultNone,
			fmt.Errorf(
				"failed to set controller reference on SBR device init job: %w",
				err,
			)
	}

	// Check if job already exists and is completed
	existingJob := &batchv1.Job{}
	err := r.Get(ctx, types.NamespacedName{Name: jobName, Namespace: sbrConfig.Namespace}, existingJob)
	if err == nil {
		// Job exists, check if it's completed successfully
		if existingJob.Status.Succeeded > 0 {
			logger.V(1).Info("SBR device initialization job already completed successfully")
			return controllerutil.OperationResultNone, nil
		}

		if existingJob.DeletionTimestamp != nil {
			logger.Info("SBR device initialization job is terminating, waiting for deletion to complete")
			return controllerutil.OperationResultNone, fmt.Errorf(
				"SBR device initialization job '%s' is terminating, DaemonSet creation will be delayed",
				existingJob.Name)
		}

		// If job reached terminal failure (all retries exhausted or deadline exceeded),
		// delete it so it can be recreated on next reconcile
		for _, condition := range existingJob.Status.Conditions {
			if condition.Type == batchv1.JobFailed && condition.Status == corev1.ConditionTrue {
				logger.Info("SBR device initialization job failed, recreating...",
					"failedCount", existingJob.Status.Failed,
					"reason", condition.Reason)
				r.emitEventf(sbrConfig, EventTypeWarning, ReasonSBRDeviceInitFailed,
					"Device initialization job '%s' failed (%s). Will retry. If this persists, check storage availability.",
					existingJob.Name, condition.Reason)
				if err := r.Delete(ctx, existingJob); err != nil && !errors.IsNotFound(err) {
					logger.Error(err, "Failed to delete failed SBR device init job")
					return controllerutil.OperationResultNone, fmt.Errorf("failed to delete failed SBR device init job: %w", err)
				}
				return controllerutil.OperationResultUpdated, nil
			}
		}

		// Job is still running - prevent DaemonSet creation until job completes
		logger.Info("SBR device initialization job is still running, waiting for completion before creating DaemonSet",
			"job.name", jobName,
			"job.active", existingJob.Status.Active,
			"job.succeeded", existingJob.Status.Succeeded,
			"job.failed", existingJob.Status.Failed,
			"job.conditions", len(existingJob.Status.Conditions))
		return controllerutil.OperationResultNone, fmt.Errorf(
			"SBR device initialization job '%s' is still running, DaemonSet creation will be delayed until job completes",
			jobName)
	} else if !errors.IsNotFound(err) {
		return controllerutil.OperationResultNone, fmt.Errorf("failed to get SBR device init job: %w", err)
	}

	// Create the job
	logger.Info("Creating SBR device initialization job")
	if err := r.Create(ctx, desiredJob); err != nil {
		logger.Error(err, "Failed to create SBR device initialization job")
		r.emitEventf(sbrConfig, EventTypeWarning, ReasonSBRDeviceInitWaiting,
			"Failed to create SBR device initialization job: %v", err)
		return controllerutil.OperationResultNone, fmt.Errorf("failed to create SBR device initialization job: %w", err)
	}

	logger.Info("SBR device initialization job created successfully, waiting for completion before creating DaemonSet")
	r.emitEventf(sbrConfig, EventTypeNormal, ReasonSBRDeviceInitialized,
		"SBR device initialization job '%s' created successfully", jobName)

	return controllerutil.OperationResultCreated, nil
}

// buildBlockInitJob creates a Job that runs sbr-agent --init to write the superblock on a raw block device.
func (r *StorageBasedRemediationConfigReconciler) buildBlockInitJob(
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, jobName, pvcName string,
) *batchv1.Job {
	agentImage, err := r.getAgentImage(logr.Discard())
	if err != nil {
		agentImage = DefaultSBRAgentImage
	}

	initLabels := map[string]string{
		"app.kubernetes.io/name":       "sbr-operator",
		"app.kubernetes.io/component":  "sbr-device-init",
		"app.kubernetes.io/managed-by": "sbr-operator",
		"sbrconfig":                    sbrConfig.Name,
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      jobName,
			Namespace: sbrConfig.Namespace,
			Labels:    initLabels,
		},
		Spec: batchv1.JobSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: initLabels,
				},
				Spec: corev1.PodSpec{
					RestartPolicy: corev1.RestartPolicyNever,
					Containers: []corev1.Container{
						{
							Name:  "sbr-device-init",
							Image: agentImage,
							Env:   []corev1.EnvVar{{Name: boundary.DefaultOperatorNamespaceEnv, Value: r.Gate.Trust().OperatorNamespace()}},
							Args: []string{
								fmt.Sprintf("--%s=true", agent.FlagInit),
								fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, agent.SharedStorageBlockDevicePath),
								fmt.Sprintf("--%s=%s", agent.FlagIOTimeout, agent.IoTimeout),
							},
							VolumeDevices: []corev1.VolumeDevice{
								{
									Name:       "shared-storage",
									DevicePath: agent.SharedStorageBlockDevicePath,
								},
							},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("64Mi"),
									corev1.ResourceCPU:    mustParseQuantity("10m"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("128Mi"),
									corev1.ResourceCPU:    mustParseQuantity("100m"),
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: "shared-storage",
							VolumeSource: corev1.VolumeSource{
								PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
									ClaimName: pvcName,
								},
							},
						},
					},
				},
			},
			TTLSecondsAfterFinished: func() *int32 { i := int32(3600); return &i }(),
		},
	}
}

// buildFSInitJob creates a Job that runs sbr-agent --init on the shared
// storage mount path. The agent detects that the path is a directory and
// creates the heartbeat and fence device files.
func (r *StorageBasedRemediationConfigReconciler) buildFSInitJob(
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, jobName, pvcName string,
) *batchv1.Job {
	agentImage, err := r.getAgentImage(logr.Discard())
	if err != nil {
		agentImage = DefaultSBRAgentImage
	}

	mountPath := sbrConfig.Spec.GetSharedStorageMountPath()
	initLabels := map[string]string{
		"app.kubernetes.io/name":       "sbr-operator",
		"app.kubernetes.io/component":  "sbr-device-init",
		"app.kubernetes.io/managed-by": "sbr-operator",
		"sbrconfig":                    sbrConfig.Name,
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      jobName,
			Namespace: sbrConfig.Namespace,
			Labels:    initLabels,
		},
		Spec: batchv1.JobSpec{
			ActiveDeadlineSeconds:   ptr.To(DeviceInitJobDeadline),
			BackoffLimit:            ptr.To(DeviceInitJobBackoffLimit),
			TTLSecondsAfterFinished: ptr.To(DeviceInitJobTTLSeconds),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: initLabels,
				},
				Spec: corev1.PodSpec{
					RestartPolicy: corev1.RestartPolicyNever,
					Containers: []corev1.Container{
						{
							Name:  "sbr-device-init",
							Image: agentImage,
							Env:   []corev1.EnvVar{{Name: boundary.DefaultOperatorNamespaceEnv, Value: r.Gate.Trust().OperatorNamespace()}},
							Args: []string{
								fmt.Sprintf("--%s=true", agent.FlagInit),
								fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, mountPath),
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "shared-storage",
									MountPath: mountPath,
								},
							},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("64Mi"),
									corev1.ResourceCPU:    mustParseQuantity("10m"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("128Mi"),
									corev1.ResourceCPU:    mustParseQuantity("100m"),
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: "shared-storage",
							VolumeSource: corev1.VolumeSource{
								PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
									ClaimName: pvcName,
								},
							},
						},
					},
				},
			},
		},
	}
}

// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediationconfigs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediationconfigs/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediationconfigs/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=daemonsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch;list;watch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=persistentvolumes,verbs=get;list;watch;update
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=security.openshift.io,resources=securitycontextconstraints,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=security.openshift.io,resources=securitycontextconstraints,verbs=use,resourceNames=privileged
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;delete;update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// For StorageBasedRemediationConfig, this implementation deploys and manages the SBR Agent DaemonSet.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/reconcile
func (r *StorageBasedRemediationConfigReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithName("sbrconfig-controller").WithValues(
		"request", req.NamespacedName,
		"controller", "StorageBasedRemediationConfig",
	)

	// Initialize retry configuration if not already done
	if r.retryConfig.MaxRetries == 0 {
		r.initializeRetryConfig(logger)
	}

	// Retrieve the StorageBasedRemediationConfig object
	var sbrConfig medik8sv1alpha1.StorageBasedRemediationConfig
	err := r.Get(ctx, req.NamespacedName, &sbrConfig)
	if err != nil {
		if errors.IsNotFound(err) {
			// The StorageBasedRemediationConfig resource was deleted
			logger.Info("StorageBasedRemediationConfig resource not found, it may have been deleted",
				"name", req.Name,
				"namespace", req.Namespace)
			return ctrl.Result{}, nil
		}
		// Error reading the object - requeue with backoff for transient errors
		logger.Error(err, "Failed to get StorageBasedRemediationConfig",
			"name", req.Name,
			"namespace", req.Namespace)

		// Return requeue with backoff for transient errors
		if r.isTransientKubernetesError(err) {
			return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
		}
		return ctrl.Result{}, err
	}

	// Add resource-specific context to logger
	logger = logger.WithValues(
		"sbrconfig.name", sbrConfig.Name,
		"sbrconfig.namespace", sbrConfig.Namespace,
		"sbrconfig.generation", sbrConfig.Generation,
		"sbrconfig.resourceVersion", sbrConfig.ResourceVersion,
	)

	// Handle deletion with finalizer
	if sbrConfig.DeletionTimestamp != nil {
		logger.Info("StorageBasedRemediationConfig is being deleted, performing cleanup")
		return r.handleDeletion(ctx, &sbrConfig, logger)
	}

	if sbrConfig.Spec.IsBlockPerNodeMode() {
		return r.reconcileBlockPerNode(ctx, &sbrConfig, "")
	}
	if err := r.clearConcurrentReadable(ctx, &sbrConfig); err != nil {
		return ctrl.Result{}, err
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(&sbrConfig, StorageBasedRemediationConfigFinalizerName) {
		logger.Info("Adding finalizer to StorageBasedRemediationConfig")
		controllerutil.AddFinalizer(&sbrConfig, StorageBasedRemediationConfigFinalizerName)
		return ctrl.Result{Requeue: true}, r.Update(ctx, &sbrConfig)
	}

	// Get the agent image from environment variable
	agentImage, err := r.getAgentImage(logger)
	if err != nil {
		logger.Error(err, "Failed to get agent image")
		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	}
	logger.V(1).Info("Starting StorageBasedRemediationConfig reconciliation",
		"spec.image", agentImage,
		"namespace", sbrConfig.Namespace,
		"spec.sbrWatchdogPath", sbrConfig.Spec.GetWatchdogPath())

	// Validate the StorageBasedRemediationConfig spec
	if err := sbrConfig.Spec.ValidateAll(); err != nil {
		logger.Error(err, "StorageBasedRemediationConfig validation failed")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonValidationError,
			"StorageBasedRemediationConfig validation failed: %v", err)
		// Don't requeue on validation errors - user needs to fix the configuration
		return ctrl.Result{}, fmt.Errorf("StorageBasedRemediationConfig validation failed: %w", err)
	}

	// Note: Node selector overlap validation is now handled by the admission webhook
	// to provide immediate feedback and prevent invalid configurations from being created

	// Ensure the shared service account and the per-configuration RBAC exist
	// with retry logic. Deploy in the same namespace as the config CR.
	result, err := r.ensureAgentServiceAccount(ctx, &sbrConfig, sbrConfig.Namespace, logger)
	if err != nil {
		logger.Error(err, "Failed to ensure service account exists after retries",
			"namespace", sbrConfig.Namespace,
			"operation", "serviceaccount-creation")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonServiceAccountError,
			"Failed to ensure service account 'sbr-agent' exists in namespace '%s': %v", sbrConfig.Namespace, err)

		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err

	} else if result != controllerutil.OperationResultNone {
		return ctrl.Result{Requeue: true}, err
	}

	result, err = r.ensureAgentRBAC(ctx, &sbrConfig, sbrConfig.Namespace, logger)
	if err != nil {
		logger.Error(err, "Failed to ensure agent RBAC after retries",
			"namespace", sbrConfig.Namespace,
			"operation", "agent-rbac")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonClusterRoleBindingError,
			"Failed to ensure ClusterRoleBinding for service account 'sbr-agent' in namespace '%s': %v", sbrConfig.Namespace, err)

		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err

	} else if result != controllerutil.OperationResultNone {
		return ctrl.Result{Requeue: true}, err
	}

	// Ensure SCC permissions are configured for OpenShift
	result, err = r.ensureSCCPermissions(ctx, &sbrConfig, sbrConfig.Namespace, logger)

	if err != nil {
		logger.Error(err, "Failed to ensure SCC permissions after retries",
			"namespace", sbrConfig.Namespace,
			"operation", "scc-permissions")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonReconcileError,
			"Failed to ensure SCC permissions for service account 'sbr-agent' in namespace '%s': %v", sbrConfig.Namespace, err)

		// Return requeue with backoff for transient errors
		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	} else if result != controllerutil.OperationResultNone {
		return ctrl.Result{Requeue: true}, err
	}

	// Validate storage class compatibility
	err = r.performKubernetesAPIOperationWithRetry(ctx, "validate storage class", func() error {
		return r.validateStorageClass(ctx, &sbrConfig, logger)
	}, logger)

	if err != nil {
		logger.Error(err, "Failed to validate storage class compatibility after retries",
			"namespace", sbrConfig.Namespace,
			"operation", "storage-class-validation")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonPVCError,
			"Failed to validate storage class compatibility for PVC '%s': %v",
			sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name), err)

		// Return requeue with backoff for transient errors
		if r.isTransientKubernetesError(err) {
			return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
		}
		return ctrl.Result{}, err
	}

	// Ensure PVC exists for shared storage
	action, err := r.ensurePVC(ctx, &sbrConfig, logger)
	if err != nil {
		logger.Error(err, "Waiting for PVC to be created",
			"namespace", sbrConfig.Namespace,
			"operation", "pvc-creation")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonPVCError,
			"Waiting for PVC for shared storage in namespace '%s': %v", sbrConfig.Namespace, err)
	} else if action != controllerutil.OperationResultNone {
		// Return requeue with backoff
		return ctrl.Result{Requeue: true}, err
	}

	// Ensure SBR device exists in shared storage
	action, err = r.ensureSBRDevice(ctx, &sbrConfig, logger)
	if err != nil {
		logger.Error(err, "Waiting for SBR device to be initialized",
			"namespace", sbrConfig.Namespace,
			"operation", "sbr-device-init")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonSBRDeviceInitWaiting, "%s", err.Error())

		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	} else if action != controllerutil.OperationResultNone {
		return ctrl.Result{Requeue: true}, err
	}

	// Ensure the NetworkPolicy restricting traffic to/from the agent pods exists.
	action, err = r.ensureNetworkPolicy(ctx, &sbrConfig, logger)
	if err != nil {
		logger.Error(err, "Failed to ensure NetworkPolicy after retries",
			"namespace", sbrConfig.Namespace,
			"operation", "networkpolicy-create-or-update")
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonNetworkPolicyError,
			"Failed to create or update NetworkPolicy for SBR Agent in namespace '%s': %v", sbrConfig.Namespace, err)

		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	} else if action != controllerutil.OperationResultNone {
		logger.V(1).Info(fmt.Sprintf("NetworkPolicy %s successfully", action))
	}

	// Warn if the namespace expected to run the cluster's Prometheus doesn't carry the label the
	// NetworkPolicy above requires for ingress to the metrics ports. Without it, metrics scraping
	// breaks silently once the NetworkPolicy is applied. See docs/sbr-agent-prometheus-metrics.md.
	r.warnIfMetricsNamespaceLabelMissing(ctx, &sbrConfig, logger)

	// Define the desired DaemonSet
	desiredDaemonSet := r.buildDaemonSet(&sbrConfig, agentImage)
	daemonSetLogger := logger.WithValues(
		"daemonset.name", desiredDaemonSet.Name,
		"daemonset.namespace", desiredDaemonSet.Namespace,
	)

	// Use CreateOrUpdate to manage the DaemonSet with retry logic
	actualDaemonSet := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      desiredDaemonSet.Name,
			Namespace: desiredDaemonSet.Namespace,
		},
	}

	daemonSetLogger.Info("Creating or updating DaemonSet",
		"operation", "daemonset-create-or-update",
		"desired.image", desiredDaemonSet.Spec.Template.Spec.Containers[0].Image)
	daemonSetLogger.Info("SBR agent DaemonSet watchdog configuration",
		"watchdogPath", sbrConfig.Spec.GetWatchdogPath())

	action, err = controllerutil.CreateOrUpdate(ctx, r.Client, actualDaemonSet, func() error {
		// Update the DaemonSet spec with the desired configuration
		actualDaemonSet.Spec = desiredDaemonSet.Spec
		actualDaemonSet.Labels = desiredDaemonSet.Labels
		actualDaemonSet.Annotations = desiredDaemonSet.Annotations

		// Set the controller reference
		return controllerutil.SetControllerReference(&sbrConfig, actualDaemonSet, r.Scheme)
	})
	if err != nil {
		daemonSetLogger.Error(err, "Failed to create or update DaemonSet after retries",
			"operation", "daemonset-create-or-update",
			"desired.image", desiredDaemonSet.Spec.Template.Spec.Containers[0].Image)
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonDaemonSetError,
			"Failed to create or update DaemonSet '%s': %v", desiredDaemonSet.Name, err)

		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	} else if action != controllerutil.OperationResultNone {
		// Emit event for DaemonSet management
		r.emitEventf(&sbrConfig, EventTypeNormal, ReasonDaemonSetManaged,
			"DaemonSet '%s' for SBR Agent %s successfully", actualDaemonSet.Name, action)
		daemonSetLogger.Info(fmt.Sprintf("DaemonSet %s successfully", action))
	}

	// Update the StorageBasedRemediationConfig status with retry logic
	err = r.performKubernetesAPIOperationWithRetry(ctx, "update StorageBasedRemediationConfig status", func() error {
		return r.updateStatus(ctx, &sbrConfig, actualDaemonSet)
	}, logger)
	if err != nil {
		logger.Error(err, "Failed to update StorageBasedRemediationConfig status after retries",
			"operation", "status-update",
			"daemonset.name", actualDaemonSet.Name)
		r.emitEventf(&sbrConfig, EventTypeWarning, ReasonReconcileError,
			"Failed to update StorageBasedRemediationConfig status: %v", err)

		// Return requeue with backoff for transient errors
		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	}

	logger.Info("Successfully reconciled StorageBasedRemediationConfig",
		"operation", "reconcile-complete",
		"daemonset.name", actualDaemonSet.Name)

	// Emit success event for StorageBasedRemediationConfig reconciliation
	r.emitEventf(&sbrConfig, EventTypeNormal, ReasonStorageBasedRemediationConfigReconciled,
		"StorageBasedRemediationConfig '%s' successfully reconciled", sbrConfig.Name)

	return ctrl.Result{}, nil
}

// handleDeletion handles the cleanup when an StorageBasedRemediationConfig is being deleted
func (r *StorageBasedRemediationConfigReconciler) handleDeletion(
	ctx context.Context, sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, logger logr.Logger) (ctrl.Result, error) {
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		if !controllerutil.ContainsFinalizer(sbrConfig, StorageBasedRemediationConfigFinalizerName) {
			return ctrl.Result{}, nil
		}
		return r.cleanupWatcherConfiguration(ctx, sbrConfig, true, nil)
	}
	logger.Info("Starting StorageBasedRemediationConfig cleanup")

	// Clean up the ClusterRoleBinding specific to this StorageBasedRemediationConfig
	clusterRoleBindingName := fmt.Sprintf("sbr-agent-%s-%s", sbrConfig.Namespace, sbrConfig.Name)
	clusterRoleBinding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name: clusterRoleBindingName,
		},
	}

	err := r.Delete(ctx, clusterRoleBinding)
	if err != nil && !errors.IsNotFound(err) {
		logger.Error(err, "Failed to delete ClusterRoleBinding during cleanup", "clusterRoleBinding", clusterRoleBindingName)
		r.emitEventf(sbrConfig, EventTypeWarning, ReasonCleanupError,
			"Failed to delete ClusterRoleBinding '%s': %v", clusterRoleBindingName, err)
		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	}

	if err == nil {
		logger.Info("ClusterRoleBinding deleted successfully", "clusterRoleBinding", clusterRoleBindingName)
	}

	// Note: We don't delete the shared service account because other StorageBasedRemediationConfigs in the same namespace might be using it
	// The service account will be cleaned up when the namespace is deleted or manually by administrators

	// Note: DaemonSet cleanup is handled automatically by Kubernetes garbage collection due to OwnerReference

	// Run cleanup job to wipe the node map file before deletion (RHWA-1056)
	// This prevents stale node map entries from causing agent restart loops on SBRC recreation.
	// Block mode doesn't use a filesystem-level node map file — skip cleanup.
	if sbrConfig.Spec.HasSharedStorage() && !sbrConfig.Spec.IsBlockMode() {
		if err := r.runNodeMapCleanupJob(ctx, sbrConfig, logger); err != nil {
			logger.Error(err, "Failed to run node map cleanup job - SBRC recreation may fail with restart loops")
			r.emitEventf(sbrConfig, EventTypeWarning, ReasonCleanupError,
				"Node map cleanup job failed: %v. If recreating this SBRC, you may encounter agent restart loops (RHWA-1056). "+
					"Manual cleanup: delete PVC '%s' before recreating SBRC, or manually remove the node map file from shared storage.",
				err, sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name))
			// Non-fatal: continue with deletion even if cleanup fails
			// The stale entries will eventually age out via periodic cleanup
		}
	}

	// Patch the shared-storage PV reclaimPolicy to Delete before the finalizer is removed and GC
	// deletes the PVC. This prevents Released PV accumulation when the StorageClass uses reclaimPolicy: Retain.
	if sbrConfig.Spec.HasSharedStorage() {
		pvcName := sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name)
		pvc := &corev1.PersistentVolumeClaim{}
		if getErr := r.Get(ctx, types.NamespacedName{Name: pvcName, Namespace: sbrConfig.Namespace}, pvc); getErr != nil {
			if !errors.IsNotFound(getErr) {
				logger.Error(getErr, "Failed to get shared-storage PVC during cleanup", "pvc", pvcName)
			}
		} else if pvName := pvc.Spec.VolumeName; pvName != "" {
			if err := r.patchPVReclaimToDelete(ctx, pvName, logger); err != nil {
				return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
			}
		}
	}

	// Remove the finalizer to allow deletion
	controllerutil.RemoveFinalizer(sbrConfig, StorageBasedRemediationConfigFinalizerName)
	err = r.Update(ctx, sbrConfig)
	if err != nil {
		logger.Error(err, "Failed to remove finalizer from StorageBasedRemediationConfig")
		r.emitEventf(sbrConfig, EventTypeWarning, ReasonCleanupError,
			"Failed to remove finalizer: %v", err)
		return ctrl.Result{RequeueAfter: InitialStorageBasedRemediationConfigRetryDelay}, err
	}

	logger.Info("StorageBasedRemediationConfig cleanup completed successfully")
	r.emitEventf(sbrConfig, EventTypeNormal, ReasonCleanupCompleted,
		"StorageBasedRemediationConfig cleanup completed successfully")

	return ctrl.Result{}, nil
}

// runNodeMapCleanupJob creates and waits for a job that wipes the node map file
// This prevents stale node map entries from causing agent restart loops on SBRC recreation (RHWA-1056)
func (r *StorageBasedRemediationConfigReconciler) runNodeMapCleanupJob(
	ctx context.Context, sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, logger logr.Logger) error {

	pvcName := sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name)

	// Initial logger without job name (will add after creation with generated name)
	logger = logger.WithValues(
		"job.namespace", sbrConfig.Namespace,
		"pvc.name", pvcName,
	)

	// Check if PVC exists before creating cleanup job
	pvc := &corev1.PersistentVolumeClaim{}
	if err := r.Get(ctx, types.NamespacedName{Name: pvcName, Namespace: sbrConfig.Namespace}, pvc); err != nil {
		if errors.IsNotFound(err) {
			return fmt.Errorf("shared-storage PVC %q not found; node-map cleanup could not run", pvcName)
		}
		return fmt.Errorf("failed to get PVC for cleanup job: %w", err)
	}

	// Define the cleanup job
	cleanupJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: fmt.Sprintf("%s-sbr-cleanup-", sbrConfig.Name),
			Namespace:    sbrConfig.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/name":       "sbr-operator",
				"app.kubernetes.io/component":  "sbr-cleanup",
				"app.kubernetes.io/managed-by": "sbr-operator",
				"sbrconfig":                    sbrConfig.Name,
			},
		},
		Spec: batchv1.JobSpec{
			// Clean up job 5 minutes after completion (success or failure)
			TTLSecondsAfterFinished: ptr.To[int32](300),
			// Kill pod if still running (must be > poll timeout to avoid race)
			ActiveDeadlineSeconds: ptr.To(CleanupJobDeadline),
			// Allow 1 retry on failure (2 total pod attempts)
			BackoffLimit: ptr.To[int32](1),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"app.kubernetes.io/name":       "sbr-operator",
						"app.kubernetes.io/component":  "sbr-cleanup",
						"app.kubernetes.io/managed-by": "sbr-operator",
						"sbrconfig":                    sbrConfig.Name,
					},
				},
				Spec: corev1.PodSpec{
					RestartPolicy: corev1.RestartPolicyNever,
					Containers: []corev1.Container{
						{
							Name:    "sbr-cleanup",
							Env:     []corev1.EnvVar{{Name: boundary.DefaultOperatorNamespaceEnv, Value: r.Gate.Trust().OperatorNamespace()}},
							Image:   "registry.access.redhat.com/ubi9/ubi-minimal:9.8",
							Command: []string{"sh", "-c"},
							Args: []string{
								fmt.Sprintf(`
set -e
SBR_DEVICE_PREFIX="%s"
HEARTBEAT_DEVICE_PATH="$SBR_DEVICE_PREFIX/%s"
NODE_MAP_FILE="$HEARTBEAT_DEVICE_PATH%s"

echo "Cleaning up SBR node map file: $NODE_MAP_FILE"

if [ -f "$NODE_MAP_FILE" ]; then
    echo "Node map file exists, removing it to prevent stale entries on recreation"
    rm -f "$NODE_MAP_FILE"
    echo "Node map file removed successfully"
else
    echo "Node map file does not exist, nothing to clean"
fi

echo "SBR cleanup completed successfully"
`,
									sbrConfig.Spec.GetSharedStorageMountPath(),
									agent.SharedStorageSBRDeviceFile,
									agent.SharedStorageNodeMappingSuffix),
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "shared-storage",
									MountPath: sbrConfig.Spec.GetSharedStorageMountPath(),
								},
							},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("32Mi"),
									corev1.ResourceCPU:    mustParseQuantity("10m"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("64Mi"),
									corev1.ResourceCPU:    mustParseQuantity("100m"),
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: "shared-storage",
							VolumeSource: corev1.VolumeSource{
								PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
									ClaimName: pvcName,
								},
							},
						},
					},
				},
			},
		},
	}

	// Create the cleanup job
	logger.Info("Creating node map cleanup job")
	if err := r.Create(ctx, cleanupJob); err != nil {
		return fmt.Errorf("failed to create cleanup job: %w", err)
	}

	// Get the generated job name and update logger
	jobName := cleanupJob.Name
	logger = logger.WithValues("job.name", jobName)
	logger.Info("Cleanup job created with generated name")

	// Wait for job completion with timeout
	logger.Info("Waiting for cleanup job to complete", "timeout", CleanupJobPollTimeout)
	err := wait.PollUntilContextTimeout(ctx, 5*time.Second, CleanupJobPollTimeout, true, func(ctx context.Context) (bool, error) {
		job := &batchv1.Job{}
		if err := r.Get(ctx, types.NamespacedName{Name: jobName, Namespace: sbrConfig.Namespace}, job); err != nil {
			logger.Error(err, "Failed to get cleanup job status")
			return false, err
		}

		for _, condition := range job.Status.Conditions {
			if condition.Type == batchv1.JobComplete && condition.Status == corev1.ConditionTrue {
				logger.Info("Cleanup job completed successfully")
				return true, nil
			}
			if condition.Type == batchv1.JobFailed && condition.Status == corev1.ConditionTrue {
				logger.Info("Cleanup job failed, but continuing with deletion",
					"reason", condition.Reason,
					"message", condition.Message)
				return false, fmt.Errorf("cleanup job failed: %s", condition.Reason)
			}
		}

		logger.V(1).Info("Waiting for cleanup job to complete",
			"active", job.Status.Active, "succeeded", job.Status.Succeeded, "failed", job.Status.Failed)
		return false, nil // Keep polling
	})

	return err
}

func (r *StorageBasedRemediationConfigReconciler) ensureAgentPermissions(ctx context.Context, config *medik8sv1alpha1.StorageBasedRemediationConfig, logger logr.Logger) error {
	_, err := r.ensureAgentServiceAccount(ctx, config, config.Namespace, logger)
	if err != nil {
		r.emitEventf(config, EventTypeWarning, ReasonServiceAccountError, "Failed to ensure agent ServiceAccount: %v", err)
		return err
	}
	_, err = r.ensureAgentRBAC(ctx, config, config.Namespace, logger)
	if err != nil {
		r.emitEventf(config, EventTypeWarning, ReasonClusterRoleBindingError, "Failed to ensure agent ClusterRoleBinding: %v", err)
		return err
	}
	_, err = r.ensureSCCPermissions(ctx, config, config.Namespace, logger)
	if err != nil {
		r.emitEventf(config, EventTypeWarning, ReasonReconcileError, "Failed to ensure agent SCC binding: %v", err)
		return err
	}
	return nil
}

// ensureAgentServiceAccount creates the shared agent ServiceAccount. It is
// shared by every StorageBasedRemediationConfig in the namespace and therefore
// deliberately has no owner reference.
func (r *StorageBasedRemediationConfigReconciler) ensureAgentServiceAccount(
	ctx context.Context,
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig,
	namespaceName string,
	logger logr.Logger,
) (controllerutil.OperationResult, error) {
	serviceAccount := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sbr-agent",
			Namespace: namespaceName,
			Labels: map[string]string{
				"app":                          "sbr-agent",
				"app.kubernetes.io/name":       "sbr-agent",
				"app.kubernetes.io/component":  "agent",
				"app.kubernetes.io/part-of":    "sbr-operator",
				"app.kubernetes.io/managed-by": "sbr-operator",
			},
			Annotations: map[string]string{
				"sbr-operator/shared-resource": "true",
				"sbr-operator/managed-by":      "sbr-operator",
			},
		},
	}

	result, err := controllerutil.CreateOrUpdate(ctx, r.Client, serviceAccount, func() error {
		if serviceAccount.Labels == nil {
			serviceAccount.Labels = make(map[string]string)
		}
		if serviceAccount.Annotations == nil {
			serviceAccount.Annotations = make(map[string]string)
		}
		serviceAccount.Labels["app"] = "sbr-agent"
		serviceAccount.Labels["app.kubernetes.io/name"] = "sbr-agent"
		serviceAccount.Labels["app.kubernetes.io/component"] = "agent"
		serviceAccount.Labels["app.kubernetes.io/part-of"] = SBROperatorName
		serviceAccount.Labels["app.kubernetes.io/managed-by"] = SBROperatorName
		serviceAccount.Annotations["sbr-operator/shared-resource"] = "true"
		serviceAccount.Annotations["sbr-operator/managed-by"] = SBROperatorName
		return nil
	})
	if err != nil {
		return result, fmt.Errorf("failed to create or update service account: %w", err)
	}
	if result == controllerutil.OperationResultCreated {
		logger.Info("Service account created for SBR agent", "serviceAccount", "sbr-agent", "namespace", namespaceName)
		r.emitEventf(sbrConfig, EventTypeNormal, ReasonServiceAccountCreated,
			"Service account 'sbr-agent' created in namespace '%s'", namespaceName)
	}
	return result, nil
}

// ensureAgentRBAC creates the per-configuration ClusterRoleBinding that lets
// the shared agent ServiceAccount act on behalf of this configuration.
func (r *StorageBasedRemediationConfigReconciler) ensureAgentRBAC(
	ctx context.Context,
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig,
	namespaceName string,
	logger logr.Logger,
) (controllerutil.OperationResult, error) {
	name := fmt.Sprintf("sbr-agent-%s-%s", namespaceName, sbrConfig.Name)
	desiredLabels := map[string]string{
		"app":                              "sbr-agent",
		"app.kubernetes.io/name":           "sbr-agent",
		"app.kubernetes.io/component":      "agent",
		"app.kubernetes.io/part-of":        SBROperatorName,
		"app.kubernetes.io/managed-by":     SBROperatorName,
		"sbrconfig":                        sbrConfig.Name,
		"sbrconfig-namespace":              namespaceName,
		blockpernode.ConfigurationUIDLabel: string(sbrConfig.UID),
	}
	desiredSubjects := []rbacv1.Subject{{Kind: "ServiceAccount", Name: "sbr-agent", Namespace: namespaceName}}
	desiredRoleRef := rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "sbr-operator-sbr-agent-role"}
	binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}}

	result, err := controllerutil.CreateOrUpdate(ctx, r.Client, binding, func() error {
		if binding.ResourceVersion != "" {
			uid := binding.Labels[blockpernode.ConfigurationUIDLabel]
			if binding.Labels["sbrconfig"] != sbrConfig.Name || binding.Labels["sbrconfig-namespace"] != namespaceName ||
				uid != "" && uid != string(sbrConfig.UID) || uid == "" && !bindingGrantsRole(binding, desiredRoleRef.Name, "sbr-agent", namespaceName) {
				return fmt.Errorf("agent binding %s does not belong to this configuration", name)
			}
		}
		if binding.Labels == nil {
			binding.Labels = make(map[string]string)
		}
		for key, value := range desiredLabels {
			binding.Labels[key] = value
		}
		if binding.ResourceVersion != "" && binding.RoleRef != desiredRoleRef {
			return fmt.Errorf("ClusterRoleBinding %s has roleRef %+v, want %+v", name, binding.RoleRef, desiredRoleRef)
		}
		binding.RoleRef = desiredRoleRef
		binding.Subjects = desiredSubjects
		return nil
	})
	if err != nil {
		return result, fmt.Errorf("failed to create or update cluster role binding: %w", err)
	}
	if result == controllerutil.OperationResultCreated {
		logger.Info("ClusterRoleBinding created for SBR agent", "clusterRoleBinding", name)
		r.emitEventf(sbrConfig, EventTypeNormal, ReasonClusterRoleBindingCreated,
			"ClusterRoleBinding '%s' created", name)
	}
	return result, nil
}

func sharedAgentSelector(configName string) map[string]string {
	return map[string]string{"app": "sbr-agent", "sbrconfig": configName}
}

// buildDaemonSet constructs the desired DaemonSet based on the StorageBasedRemediationConfig
func (r *StorageBasedRemediationConfigReconciler) buildDaemonSet(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, agentImage string) *appsv1.DaemonSet {
	// Readiness gates on observable agent state only: the pre-flight sentinel (written after the
	// storage write/read-back test passes) and, outside detect-only mode, the watchdog character
	// device. Deliberately no process-table check here: see the note on the absent liveness and
	// startup probes below.
	readinessCommand := fmt.Sprintf("test -f %s", agent.PreflightSentinelPath)
	if !sbrConfig.Spec.GetDetectOnlyMode() {
		readinessCommand += fmt.Sprintf(" && test -c %s", getEffectiveWatchdogPath(sbrConfig))
	}

	daemonSetName := fmt.Sprintf("sbr-agent-%s", sbrConfig.Name)
	labels := map[string]string{
		"app":        "sbr-agent",
		"component":  "sbr-agent",
		"version":    "latest",
		"managed-by": "sbr-operator",
		"sbrconfig":  sbrConfig.Name,
	}
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		// The watcher controller discovers this DaemonSet and its Pods by configuration UID.
		labels[blockpernode.ConfigurationUIDLabel] = string(sbrConfig.UID)
	}

	tolerations := []corev1.Toleration{
		{Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule},
		{Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute},
		{Key: "CriticalAddonsOnly", Operator: corev1.TolerationOpExists},
		{Key: "node-role.kubernetes.io/control-plane", Effect: corev1.TaintEffectNoSchedule},
		{Key: "node-role.kubernetes.io/master", Effect: corev1.TaintEffectNoSchedule},
	}
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		// The peer may add the OutOfService taint while the agent is still needed to
		// finish its work. Keep the tolerance permanent: no tolerationSeconds.
		tolerations = append(tolerations, corev1.Toleration{
			Key:      corev1.TaintNodeOutOfService,
			Operator: corev1.TolerationOpExists,
			Effect:   corev1.TaintEffectNoExecute,
		})
	}

	var updateStrategy appsv1.DaemonSetUpdateStrategy
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		updateStrategy = appsv1.DaemonSetUpdateStrategy{
			Type: appsv1.RollingUpdateDaemonSetStrategyType,
			RollingUpdate: &appsv1.RollingUpdateDaemonSet{
				MaxSurge:       ptr.To(intstr.FromInt32(0)),
				MaxUnavailable: ptr.To(intstr.FromInt32(1)),
			},
		}
	}

	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      daemonSetName,
			Namespace: sbrConfig.Namespace,
			Labels:    labels,
		},
		Spec: appsv1.DaemonSetSpec{
			Selector:       &metav1.LabelSelector{MatchLabels: sharedAgentSelector(sbrConfig.Name)},
			UpdateStrategy: updateStrategy,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
					Annotations: map[string]string{
						"prometheus.io/scrape": "false",
					},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: "sbr-agent",
					HostPID:            true,
					DNSPolicy:          corev1.DNSClusterFirst,
					PriorityClassName:  "system-node-critical",
					RestartPolicy:      corev1.RestartPolicyAlways,
					NodeSelector:       r.buildNodeSelector(sbrConfig),
					Affinity: &corev1.Affinity{
						NodeAffinity: &corev1.NodeAffinity{
							RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
								NodeSelectorTerms: []corev1.NodeSelectorTerm{
									{
										MatchExpressions: []corev1.NodeSelectorRequirement{
											{
												Key:      "kubernetes.io/os",
												Operator: corev1.NodeSelectorOpIn,
												Values:   []string{"linux"},
											},
										},
									},
								},
							},
						},
					},
					Tolerations: tolerations,
					Containers: []corev1.Container{
						{
							Name:  "sbr-agent",
							Image: agentImage,
							SecurityContext: &corev1.SecurityContext{
								Privileged:               &[]bool{true}[0],
								RunAsUser:                &[]int64{0}[0],
								RunAsGroup:               &[]int64{0}[0],
								RunAsNonRoot:             &[]bool{false}[0],
								ReadOnlyRootFilesystem:   &[]bool{false}[0],
								AllowPrivilegeEscalation: &[]bool{true}[0],
								Capabilities: &corev1.Capabilities{
									Add: []corev1.Capability{
										"SYS_ADMIN",
										"SYS_MODULE", // Required for loading kernel modules like softdog
									},
									Drop: []corev1.Capability{"ALL"},
								},
								SeccompProfile: &corev1.SeccompProfile{
									Type: corev1.SeccompProfileTypeUnconfined,
								},
							},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("128Mi"),
									corev1.ResourceCPU:    mustParseQuantity("50m"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceMemory: mustParseQuantity("256Mi"),
									corev1.ResourceCPU:    mustParseQuantity("100m"),
								},
							},
							Env:  r.buildSBRAgentEnv(sbrConfig),
							Args: r.buildSBRAgentArgs(sbrConfig),
							Ports: []corev1.ContainerPort{
								{
									Name:          "runtime-metrics",
									ContainerPort: RuntimeMetricsPort,
									Protocol:      corev1.ProtocolTCP,
								},
								{
									Name:          "agent-metrics",
									ContainerPort: int32(agent.DefaultMetricsPort),
									Protocol:      corev1.ProtocolTCP,
								},
							},
							VolumeMounts:  r.buildVolumeMounts(sbrConfig),
							VolumeDevices: r.buildVolumeDevices(sbrConfig),
							// No liveness or startup probe by design. Do not add a process-table
							// probe such as "grep -l sbr-agent /proc/*/cmdline" here:
							//
							//  1. It cannot detect a dead agent. With hostPID the probe's own
							//     /bin/sh and grep carry "sbr-agent" in their command lines, so
							//     the grep always matches itself and exits 0 even when no agent
							//     is running.
							//  2. Its only reachable outcome is a false positive. The shell
							//     expands /proc/*/cmdline, and any process exiting before grep
							//     opens its entry makes grep exit 2 ("match found, but an error
							//     occurred"), which 2>/dev/null hides but kubelet still sees.
							//     On a busy node that killed healthy agents at random.
							//  3. Restarting the agent is the unsafe response anyway. The agent
							//     is the container ENTRYPOINT, so if it exits the container
							//     exits and kubelet restarts it regardless of any probe. A
							//     restart releases the watchdog, and the replacement cannot
							//     complete pre-flight while the node is cut off from shared
							//     storage, leaving a node that peers have already fenced with
							//     nothing left to reboot it. The watchdog, not kubelet, is the
							//     liveness supervisor for a fencing agent: an agent that stops
							//     petting causes the reboot that fencing requires.
							//
							// If hang detection is wanted later, expose an HTTP health endpoint
							// on the agent metrics server rather than scanning /proc.
							ReadinessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									Exec: &corev1.ExecAction{
										Command: []string{"/bin/sh", "-c", readinessCommand},
									},
								},
								InitialDelaySeconds: 60,
								PeriodSeconds:       10,
								TimeoutSeconds:      5,
								FailureThreshold:    6,
								SuccessThreshold:    1,
							},
						},
					},
					Volumes:                       r.buildVolumes(sbrConfig),
					TerminationGracePeriodSeconds: &[]int64{30}[0],
				},
			},
		},
	}
}

// buildNetworkPolicy constructs a NetworkPolicy for the sbr-agent pods.
// Ingress is restricted to the two metrics ports
func (r *StorageBasedRemediationConfigReconciler) buildNetworkPolicy(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig) *networkingv1.NetworkPolicy {
	networkPolicyName := fmt.Sprintf("sbr-agent-%s", sbrConfig.Name)
	labels := map[string]string{
		"app":        "sbr-agent",
		"component":  "sbr-agent",
		"managed-by": "sbr-operator",
		"sbrconfig":  sbrConfig.Name,
	}

	tcp := corev1.ProtocolTCP
	runtimeMetricsPort := intstr.FromInt32(RuntimeMetricsPort)
	agentMetricsPort := intstr.FromInt32(int32(agent.DefaultMetricsPort))

	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      networkPolicyName,
			Namespace: sbrConfig.Namespace,
			Labels:    labels,
		},
		Spec: networkingv1.NetworkPolicySpec{
			// Select the sbr-agent pods created by this DaemonSet
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					"app":       "sbr-agent",
					"sbrconfig": sbrConfig.Name,
				},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			// Allow ingress to the metrics ports only from namespaces labeled
			// "metrics: enabled" (e.g. openshift-monitoring on OpenShift). This keeps the
			// metrics endpoints from being reachable by any pod in any namespace
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									MetricsNamespaceSelectorLabelKey: MetricsNamespaceSelectorLabelValue,
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &runtimeMetricsPort},
						{Protocol: &tcp, Port: &agentMetricsPort},
					},
				},
			},
			// Allow all egress. Unlike peer-to-peer fencing agents that talk to a fixed port on a
			// known peer-pod selector, the sbr-agent's fencing coordination happens through
			// the shared storage backend. The network endpoints, ports, and IP ranges for
			// that storage traffic vary by provisioner and cluster and are not known to the operator,
			// on top of the need to reach the API server and DNS. Scoping egress would require hardcoding
			// storage-provider-specific assumptions, so egress is left unrestricted here
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{},
			},
		},
	}
}

// ensureNetworkPolicy creates or updates the NetworkPolicy that restricts traffic to/from the
// sbr-agent pods
func (r *StorageBasedRemediationConfigReconciler) ensureNetworkPolicy(
	ctx context.Context,
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig,
	logger logr.Logger,
) (controllerutil.OperationResult, error) {
	desired := r.buildNetworkPolicy(sbrConfig)

	logger = logger.WithValues(
		"networkpolicy.name", desired.Name,
		"networkpolicy.namespace", desired.Namespace,
	)

	actual := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      desired.Name,
			Namespace: desired.Namespace,
		},
	}

	result, err := controllerutil.CreateOrUpdate(ctx, r.Client, actual, func() error {
		actual.Labels = desired.Labels
		actual.Spec = desired.Spec

		// Set the controller reference so the NetworkPolicy is cleaned up with the CR
		return controllerutil.SetControllerReference(sbrConfig, actual, r.Scheme)
	})
	if err != nil {
		return result, fmt.Errorf("failed to create or update NetworkPolicy '%s': %w", desired.Name, err)
	}

	if result != controllerutil.OperationResultNone {
		r.emitEventf(sbrConfig, EventTypeNormal, ReasonNetworkPolicyManaged,
			"NetworkPolicy '%s' for SBR Agent %s successfully", desired.Name, result)
		logger.Info(fmt.Sprintf("NetworkPolicy %s successfully", result))
	} else {
		logger.V(1).Info("NetworkPolicy unchanged")
	}

	return result, nil
}

// warnIfMetricsNamespaceLabelMissing checks whether the namespace expected to run the cluster's
// Prometheus carries the MetricsNamespaceSelectorLabelKey/Value label that the sbr-agent
// NetworkPolicy requires for ingress to the metrics ports. If the label is missing, metrics
// scraping will fail silently once the NetworkPolicy is applied - the operator reconciles
// cleanly and the DaemonSet is healthy, but the metrics endpoints are unreachable - so a warning
// event is emitted to surface the problem.
func (r *StorageBasedRemediationConfigReconciler) warnIfMetricsNamespaceLabelMissing(
	ctx context.Context, sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, logger logr.Logger,
) {
	if !r.isRunningOnOpenShift(logger) {
		return
	}

	monitoringNamespace := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: ExpectedOpenShiftMonitoringNamespace}, monitoringNamespace); err != nil {
		logger.V(1).Info("Unable to check monitoring namespace label for metrics NetworkPolicy",
			"namespace", ExpectedOpenShiftMonitoringNamespace, "error", err.Error())
		return
	}

	if monitoringNamespace.Labels[MetricsNamespaceSelectorLabelKey] != MetricsNamespaceSelectorLabelValue {
		logger.Info("Monitoring namespace is missing the label required for the metrics NetworkPolicy to allow ingress",
			"namespace", ExpectedOpenShiftMonitoringNamespace,
			"requiredLabel", fmt.Sprintf("%s=%s", MetricsNamespaceSelectorLabelKey, MetricsNamespaceSelectorLabelValue))
		r.emitEventf(sbrConfig, EventTypeWarning, ReasonMetricsNamespaceLabelMissing,
			"Namespace '%s' is missing label '%s=%s'; sbr-agent metrics will be unreachable by Prometheus until it is added (see docs/sbr-agent-prometheus-metrics.md)",
			ExpectedOpenShiftMonitoringNamespace, MetricsNamespaceSelectorLabelKey, MetricsNamespaceSelectorLabelValue)
	}
}

// buildSBRAgentEnv builds the container environment. Shipped modes keep the
// original four downward-API values. BlockPerNode adds the literal probe timing
// values that the watcher controller reads from the agent Pod (RHWA-2171/2172).
func (r *StorageBasedRemediationConfigReconciler) buildSBRAgentEnv(
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig,
) []corev1.EnvVar {
	env := []corev1.EnvVar{
		{Name: boundary.DefaultOperatorNamespaceEnv, Value: r.Gate.Trust().OperatorNamespace()},
		{
			Name: "NODE_NAME",
			ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
			},
		},
		{
			Name: "POD_NAME",
			ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"},
			},
		},
		{
			Name: "POD_NAMESPACE",
			ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
			},
		},
		{
			Name: "POD_IP",
			ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"},
			},
		},
	}
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		// Literal values, not ValueFrom: the watcher controller parses them from
		// the producer Pod to derive read deadlines and the expiry interval.
		env = append(env,
			corev1.EnvVar{
				Name:  blockpernode.ProbeIntervalEnv,
				Value: sbrConfig.Spec.GetSBRUpdateInterval().String(),
			},
			corev1.EnvVar{
				Name:  blockpernode.IOTimeoutEnv,
				Value: sbrConfig.Spec.GetIOTimeout().String(),
			},
			corev1.EnvVar{
				Name:  blockpernode.FailuresEnv,
				Value: fmt.Sprintf("%d", sbrConfig.Spec.GetMaxConsecutiveFailures()),
			},
		)
	}
	return env
}

// buildSBRAgentArgs builds the command line arguments for the sbr-agent container
func (r *StorageBasedRemediationConfigReconciler) buildSBRAgentArgs(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig) []string {
	sbrTimeoutSeconds := sbrConfig.Spec.GetSBRTimeoutSeconds()
	maxConsecutiveFailures := sbrConfig.Spec.GetMaxConsecutiveFailures()
	sbrUpdateInterval := sbrConfig.Spec.GetSBRUpdateInterval()
	peerCheckInterval := sbrConfig.Spec.GetPeerCheckInterval()
	// Shipped Filesystem and shared Block configurations keep their historical 2s
	// timeout. BlockPerNode uses the effective API timeout (15s default) that the
	// private probe contract requires.
	ioTimeout := agent.IoTimeout
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		ioTimeout = sbrConfig.Spec.GetIOTimeout()
	}
	args := []string{
		fmt.Sprintf("--%s=%s", agent.FlagWatchdogPath, getEffectiveWatchdogPath(sbrConfig)),
		fmt.Sprintf("--%s=%s", agent.FlagLogLevel, agent.LogLevel),
		fmt.Sprintf("--%s=%s", agent.FlagClusterName, sbrConfig.Name),
		fmt.Sprintf("--%s=%s", agent.FlagSBRConfigName, sbrConfig.Name),
		fmt.Sprintf("--%s=%s", agent.FlagStaleNodeTimeout, agent.StaleNodeTimeout),
		fmt.Sprintf("--%s=%s", agent.FlagIOTimeout, ioTimeout),
		fmt.Sprintf("--%s=%s", agent.FlagRebootMethod, agent.RebootMethod),
		fmt.Sprintf("--%s=%d", agent.FlagSBRTimeoutSeconds, sbrTimeoutSeconds),
		fmt.Sprintf("--%s=%d", agent.FlagMaxConsecutiveFailures, maxConsecutiveFailures),
		fmt.Sprintf("--%s=%s", agent.FlagSBRUpdateInterval, sbrUpdateInterval.String()),
		fmt.Sprintf("--%s=%s", agent.FlagPeerCheckInterval, peerCheckInterval.String()),
	}

	if sbrConfig.Spec.IsBlockPerNodeMode() {
		// One private block device per agent Pod. The device is a volumeDevice, not
		// a file in a shared filesystem, so file locking does not apply.
		args = append(args, fmt.Sprintf("--%s=true", agent.FlagBlockPerNode))
		args = append(args, fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, blockpernode.ProbeDevice))
		args = append(args, fmt.Sprintf("--%s=false", agent.FlagSBRFileLocking))
		// The combined-outage grace of the API reachability classifier
		// How long storage unhealthy AND API unavailable must persist together
		// before an autonomous reset may be committed.
		args = append(args, fmt.Sprintf("--%s=%s", agent.FlagTotalOutageGracePeriod,
			sbrConfig.Spec.GetTotalOutageGracePeriod()))
	} else if sbrConfig.Spec.HasSharedStorage() {
		if sbrConfig.Spec.IsBlockMode() {
			// Block mode: use the raw block device path directly
			args = append(args, fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, agent.SharedStorageBlockDevicePath))
			// Block mode uses direct I/O — no file locking needed
			args = append(args, fmt.Sprintf("--%s=false", agent.FlagSBRFileLocking))
		} else {
			// Filesystem mode: heartbeat device is a file within the shared storage mount
			heartbeatDevicePath := fmt.Sprintf("%s/%s",
				sbrConfig.Spec.GetSharedStorageMountPath(), agent.SharedStorageSBRDeviceFile)
			args = append(args, fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, heartbeatDevicePath))
			// Enable file locking for shared storage safety
			args = append(args, fmt.Sprintf("--%s=true", agent.FlagSBRFileLocking))
		}
	}

	if sbrConfig.Spec.GetDetectOnlyMode() {
		args = append(args, fmt.Sprintf("--%s=true", agent.FlagDetectOnlyMode))
	}

	// Node-local host state (journal, boot unit) is enabled per volume mode.
	// Both flags derive from the API getters, so extending them to another
	// mode or to a CRD field (design §5.4 bootUnitEnabled) needs no change
	// here or in the agent: the flags and the host mounts in
	// buildVolumes/buildVolumeMounts follow the getters.
	if sbrConfig.Spec.IsJournalEnabled() {
		args = append(args, fmt.Sprintf("--%s=true", agent.FlagJournalEnabled))
		// The rejoin-cordon release gate: how long this node's storage must
		// stay healthy before the agent releases the boot unit's cordon when
		// no CR ever claimed the node. Outside BlockPerNode the getter is
		// zero, and the flag is not passed at all.
		args = append(args, fmt.Sprintf("--%s=%s", agent.FlagAutonomousRebootRecoveryPeriod,
			sbrConfig.Spec.GetAutonomousRebootRecoveryPeriod()))
	}
	if sbrConfig.Spec.IsBootUnitEnabled() {
		args = append(args, fmt.Sprintf("--%s=true", agent.FlagBootUnitEnabled))
		args = append(args, fmt.Sprintf("--%s=%s", agent.FlagBootUnitTimeout, sbrConfig.Spec.GetBootUnitTimeout()))
	}

	return args
}

// buildNodeSelector builds the node selector for the DaemonSet, merging user-specified selectors with OS requirement
func (r *StorageBasedRemediationConfigReconciler) buildNodeSelector(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig) map[string]string {
	// Start with the user-specified node selector (defaults to worker nodes only)
	nodeSelector := make(map[string]string)
	for k, v := range sbrConfig.Spec.GetNodeSelector() {
		nodeSelector[k] = v
	}

	// Always require Linux OS
	nodeSelector["kubernetes.io/os"] = "linux"

	return nodeSelector
}

// getEffectiveWatchdogPath returns the in-container path the agent should use for the watchdog device.
// In block mode the host /dev is mounted at BlockModeHostDevMountPath (not over /dev), so the watchdog
// resolves under that side path; otherwise the configured path (host /dev mounted at /dev) is used.
func getEffectiveWatchdogPath(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig) string {
	watchdogPath := sbrConfig.Spec.GetWatchdogPath()
	// BlockPerNode exposes the probe as a volumeDevice at /dev/sbr-probe, so the
	// host /dev must not be mounted over /dev. Both raw-block modes use the side path.
	if sbrConfig.Spec.IsBlockMode() || sbrConfig.Spec.IsBlockPerNodeMode() {
		return filepath.Join(BlockModeHostDevMountPath, filepath.Base(watchdogPath))
	}
	return watchdogPath
}

// buildVolumeMounts builds the volume mounts for the sbr-agent container.
// Block mode shared storage uses volumeDevices instead, so it is NOT added here.
func (r *StorageBasedRemediationConfigReconciler) buildVolumeMounts(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig) []corev1.VolumeMount {
	mounts := []corev1.VolumeMount{
		{Name: "sys", MountPath: "/sys", ReadOnly: true},
		{Name: "proc", MountPath: "/proc", ReadOnly: true},
	}

	// A bind mount at destination /dev makes the OCI runtime skip creating the CSI-mapped block device
	// node, so raw-block modes mount the host /dev at a side path (/host-dev); the agent resolves the
	// watchdog under it and the runtime-created probe/watchdog device appears via the live directory mount.
	if sbrConfig.Spec.IsBlockMode() || sbrConfig.Spec.IsBlockPerNodeMode() {
		mounts = append(mounts, corev1.VolumeMount{Name: "host-dev", MountPath: BlockModeHostDevMountPath})
	} else {
		mounts = append(mounts, corev1.VolumeMount{Name: "dev", MountPath: "/dev"})
	}

	// Add shared storage mount for filesystem mode only; block and BlockPerNode
	// use volumeDevices / an ephemeral probe instead.
	if sbrConfig.Spec.HasSharedStorage() && !sbrConfig.Spec.IsBlockMode() && !sbrConfig.Spec.IsBlockPerNodeMode() {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      "shared-storage",
			MountPath: sbrConfig.Spec.GetSharedStorageMountPath(),
		})
	}

	// Host-state and boot unit wiring, enabled per volume mode (see
	// IsJournalEnabled/IsBootUnitEnabled). The state root keeps its real path
	// because the boot unit and the journal both refer to it by that path; see
	// buildVolumes for why /usr/local is mounted at a side path. Modes without
	// these features get no host-state or host-systemd surface at all.
	if sbrConfig.Spec.IsJournalEnabled() {
		mounts = append(mounts, corev1.VolumeMount{Name: "host-state", MountPath: bootunit.HostStateRoot})
	}
	if sbrConfig.Spec.IsBootUnitEnabled() {
		mounts = append(mounts,
			corev1.VolumeMount{Name: "host-systemd", MountPath: bootunit.ContainerSystemdDir},
			corev1.VolumeMount{Name: "host-usr-local", MountPath: bootunit.ContainerHostUsrLocal},
			corev1.VolumeMount{Name: "host-etc-kubernetes", MountPath: "/host/etc/kubernetes", ReadOnly: true},
		)
	}

	return mounts
}

// buildVolumeDevices builds the volume devices for the sbr-agent container.
// Shared Block uses one shared device; BlockPerNode uses its private probe.
func (r *StorageBasedRemediationConfigReconciler) buildVolumeDevices(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig) []corev1.VolumeDevice {
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		return []corev1.VolumeDevice{
			{
				Name:       blockpernode.ProbeVolume,
				DevicePath: blockpernode.ProbeDevice,
			},
		}
	}
	if !sbrConfig.Spec.HasSharedStorage() || !sbrConfig.Spec.IsBlockMode() {
		return nil
	}
	return []corev1.VolumeDevice{
		{
			Name:       "shared-storage",
			DevicePath: agent.SharedStorageBlockDevicePath,
		},
	}
}

// buildVolumes builds the volumes for the DaemonSet pod spec
func (r *StorageBasedRemediationConfigReconciler) buildVolumes(sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig) []corev1.Volume {
	volumes := []corev1.Volume{
		{
			Name: "sys",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: "/sys",
					Type: &[]corev1.HostPathType{corev1.HostPathDirectory}[0],
				},
			},
		},
		{
			Name: "proc",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: "/proc",
					Type: &[]corev1.HostPathType{corev1.HostPathDirectory}[0],
				},
			},
		},
	}

	// See buildVolumeMounts: block mode mounts the host watchdog directory at /host-dev (a bind mount
	// at /dev makes the runtime skip the CSI block-device node). The host path is derived from the
	// configured watchdog path so no /dev location is assumed; filesystem mode mounts the whole host /dev.
	if sbrConfig.Spec.IsBlockMode() || sbrConfig.Spec.IsBlockPerNodeMode() {
		volumes = append(volumes, corev1.Volume{
			Name: "host-dev",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: filepath.Dir(sbrConfig.Spec.GetWatchdogPath()),
					Type: &[]corev1.HostPathType{corev1.HostPathDirectory}[0],
				},
			},
		})
	} else {
		volumes = append(volumes, corev1.Volume{
			Name: "dev",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: "/dev",
					Type: &[]corev1.HostPathType{corev1.HostPathDirectory}[0],
				},
			},
		})
	}

	// Host-state and boot unit wiring, enabled per volume mode (see
	// IsJournalEnabled/IsBootUnitEnabled). The agent installs the systemd unit
	// and the binary on the host and keeps its journal under the state root, so
	// it needs those host directories. /usr/local is mounted at /host/usr/local
	// rather than at /usr/local: a same-path mount would shadow the image's own
	// copy of the source binary and turn the install into a no-op onto itself.
	// The state root is mounted for the journal even without the boot unit, so
	// the two gates are separate.
	if sbrConfig.Spec.IsJournalEnabled() {
		volumes = append(volumes, corev1.Volume{
			Name: "host-state",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: bootunit.HostStateRoot,
					// DirectoryOrCreate: the first agent start makes it, and the
					// journal lives here from then on.
					Type: &[]corev1.HostPathType{corev1.HostPathDirectoryOrCreate}[0],
				},
			},
		})
	}
	if sbrConfig.Spec.IsBootUnitEnabled() {
		volumes = append(volumes,
			corev1.Volume{
				Name: "host-systemd",
				VolumeSource: corev1.VolumeSource{
					HostPath: &corev1.HostPathVolumeSource{
						Path: "/etc/systemd/system",
						Type: &[]corev1.HostPathType{corev1.HostPathDirectory}[0],
					},
				},
			},
			corev1.Volume{
				Name: "host-usr-local",
				VolumeSource: corev1.VolumeSource{
					HostPath: &corev1.HostPathVolumeSource{
						Path: "/usr/local",
						Type: &[]corev1.HostPathType{corev1.HostPathDirectory}[0],
					},
				},
			},
			corev1.Volume{
				Name: "host-etc-kubernetes",
				VolumeSource: corev1.VolumeSource{
					HostPath: &corev1.HostPathVolumeSource{
						Path: "/etc/kubernetes",
						Type: &[]corev1.HostPathType{corev1.HostPathDirectory}[0],
					},
				},
			},
		)
	}

	// BlockPerNode owns one generic ephemeral probe claim per agent Pod. The Pod
	// owns the PVC; a container restart reuses it, a replacement Pod gets a new
	// one, and Kubernetes deletes it with the Pod. A driver may allocate more
	// than the requested 10Mi.
	if sbrConfig.Spec.IsBlockPerNodeMode() {
		storageClassName := sbrConfig.Spec.GetSharedStorageStorageClass()
		volumes = append(volumes, corev1.Volume{
			Name: blockpernode.ProbeVolume,
			VolumeSource: corev1.VolumeSource{
				Ephemeral: &corev1.EphemeralVolumeSource{
					VolumeClaimTemplate: &corev1.PersistentVolumeClaimTemplate{
						Spec: corev1.PersistentVolumeClaimSpec{
							AccessModes: []corev1.PersistentVolumeAccessMode{
								corev1.ReadWriteMany,
							},
							VolumeMode:       ptr.To(corev1.PersistentVolumeBlock),
							StorageClassName: ptr.To(storageClassName),
							Resources: corev1.VolumeResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceStorage: resource.MustParse(blockPerNodeProbeRequestSize),
								},
							},
						},
					},
				},
			},
		})
	}

	// Add shared storage volume if configured (not for BlockPerNode, which uses
	// the ephemeral probe above).
	if sbrConfig.Spec.HasSharedStorage() && !sbrConfig.Spec.IsBlockPerNodeMode() {
		volumes = append(volumes, corev1.Volume{
			Name: "shared-storage",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
					ClaimName: sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name),
				},
			},
		})
	}

	return volumes
}

// updateStatus updates the StorageBasedRemediationConfig status based on the DaemonSet state
func (r *StorageBasedRemediationConfigReconciler) updateStatus(
	ctx context.Context, sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, daemonSet *appsv1.DaemonSet) error {
	// Check if we need to fetch the latest DaemonSet status
	latestDaemonSet := &appsv1.DaemonSet{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      daemonSet.Name,
		Namespace: daemonSet.Namespace,
	}, latestDaemonSet)
	if err != nil {
		return err
	}

	// Determine DaemonSet readiness status
	daemonSetReady := latestDaemonSet.Status.NumberReady == latestDaemonSet.Status.DesiredNumberScheduled &&
		latestDaemonSet.Status.DesiredNumberScheduled > 0

	// Set DaemonSet readiness condition
	if daemonSetReady {
		sbrConfig.SetCondition(
			medik8sv1alpha1.SBRConfigConditionDaemonSetReady,
			metav1.ConditionTrue,
			"DaemonSetReady",
			fmt.Sprintf("All %d SBR agent pods are ready", latestDaemonSet.Status.NumberReady),
		)
	} else {
		var reason, message string
		if latestDaemonSet.Status.DesiredNumberScheduled == 0 {
			reason = "NoNodesScheduled"
			message = "No nodes are scheduled to run SBR agent pods"
		} else {
			reason = "PodsNotReady"
			message = fmt.Sprintf("%d of %d SBR agent pods are ready",
				latestDaemonSet.Status.NumberReady,
				latestDaemonSet.Status.DesiredNumberScheduled)
		}
		sbrConfig.SetCondition(
			medik8sv1alpha1.SBRConfigConditionDaemonSetReady,
			metav1.ConditionFalse,
			reason,
			message,
		)
	}

	// Record the concurrent write check result, keyed to node count (design doc section 4.3).
	r.updateStorageValidation(sbrConfig, latestDaemonSet)

	// Set shared storage readiness condition
	if sbrConfig.Spec.HasSharedStorage() {
		// For now, we'll assume shared storage is ready if the PVC name is specified
		// In the future, we could add more sophisticated checks
		sbrConfig.SetCondition(
			medik8sv1alpha1.SBRConfigConditionSharedStorageReady,
			metav1.ConditionTrue,
			"SharedStorageConfigured",
			fmt.Sprintf("Shared storage PVC '%s' is configured", sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name)),
		)
	} else {
		sbrConfig.SetCondition(
			medik8sv1alpha1.SBRConfigConditionSharedStorageReady,
			metav1.ConditionTrue,
			"SharedStorageNotRequired",
			"Shared storage is not configured and not required",
		)
	}

	// Set overall readiness condition
	storageWriteable := sbrConfig.IsStorageWriteable()
	if daemonSetReady && sbrConfig.IsConditionTrue(medik8sv1alpha1.SBRConfigConditionSharedStorageReady) && storageWriteable {
		sbrConfig.SetCondition(
			medik8sv1alpha1.SBRConfigConditionReady,
			metav1.ConditionTrue,
			"Ready",
			"StorageBasedRemediationConfig is ready and all components are operational",
		)
	} else {
		var reasons []string
		if !daemonSetReady {
			reasons = append(reasons, "DaemonSet not ready")
		}
		if !sbrConfig.IsConditionTrue(medik8sv1alpha1.SBRConfigConditionSharedStorageReady) {
			reasons = append(reasons, "Shared storage not ready")
		}
		if !storageWriteable {
			reasons = append(reasons, "Storage write check not yet confirmed")
		}

		sbrConfig.SetCondition(
			medik8sv1alpha1.SBRConfigConditionReady,
			metav1.ConditionFalse,
			"NotReady",
			fmt.Sprintf("StorageBasedRemediationConfig is not ready: %s", strings.Join(reasons, ", ")),
		)
	}

	// Update the status
	return r.Status().Update(ctx, sbrConfig)
}

// updateStorageValidation records the concurrent write-check result that agents gate fencing on.
func (r *StorageBasedRemediationConfigReconciler) updateStorageValidation(
	sbrConfig *medik8sv1alpha1.StorageBasedRemediationConfig, daemonSet *appsv1.DaemonSet) {
	desired := daemonSet.Status.DesiredNumberScheduled
	ready := daemonSet.Status.NumberReady

	if sbrConfig.Status.StorageValidation == nil {
		sbrConfig.Status.StorageValidation = &medik8sv1alpha1.StorageValidationStatus{}
	}
	sv := sbrConfig.Status.StorageValidation

	// If the DaemonSet grew past the node count we last probed at, the new nodes were never
	// checked. Require a fresh full-Ready confirmation at the new count before trusting the
	// result again.
	if sv.ConcurrentWriteable != nil && *sv.ConcurrentWriteable && desired > sv.ProbedNodeCount {
		sv.ConcurrentWriteable = nil
		sv.Message = fmt.Sprintf(
			"Node count grew from %d to %d since the last confirmed write check; re-checking",
			sv.ProbedNodeCount, desired)
	}

	// Once recorded true, do not clear it just because readiness later dips (a node rebooting
	// or being fenced is normal and must not be mistaken for a storage fault).
	if sv.ConcurrentWriteable != nil && *sv.ConcurrentWriteable {
		return
	}

	// The write check passes when at least min(2, desired) agents are Ready, confirming RWX
	// concurrent-write functionality.
	requiredReady := desired
	if requiredReady > 2 {
		requiredReady = 2
	}

	now := metav1.Now()
	if desired > 0 && requiredReady > 0 && ready >= requiredReady {
		writeable := true
		sv.ConcurrentWriteable = &writeable
		sv.ProbedNodeCount = desired
		sv.LastProbeTime = &now
		sv.Message = fmt.Sprintf(
			"Confirmed %d of %d SBR agents can write to shared storage concurrently", ready, desired)
		return
	}

	sv.LastProbeTime = &now
	sv.Message = fmt.Sprintf(
		"Waiting for at least %d of %d SBR agents to become ready before confirming concurrent write",
		requiredReady, desired)
}

// mustParseQuantity is a helper function for parsing resource quantities
func mustParseQuantity(s string) resource.Quantity {
	q, err := resource.ParseQuantity(s)
	if err != nil {
		panic(err)
	}
	return q
}

// Example predicate that only triggers on meaningful changes
// nolint:unused // kept for future event debugging
func (r *StorageBasedRemediationConfigReconciler) filterEvents() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool {
			r.FilterLog.Info("CREATE event", "object", e.Object.GetName(),
				"kind", e.Object.GetResourceVersion(),
				"namespace", e.Object.GetNamespace())
			return true
		},
		UpdateFunc: func(e event.UpdateEvent) bool {
			r.FilterLog.Info("UPDATE event",
				"object", e.ObjectNew.GetName(),
				"oldGeneration", e.ObjectOld.GetGeneration(),
				"newGeneration", e.ObjectNew.GetGeneration(),
				"kind", e.ObjectNew.GetResourceVersion(),
				"namespace", e.ObjectNew.GetNamespace())
			// Only reconcile if spec actually changed
			return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration()
		},
		DeleteFunc: func(e event.DeleteEvent) bool {
			r.FilterLog.Info("DELETE event", "object", e.Object.GetName(),
				"kind", e.Object.GetResourceVersion(),
				"namespace", e.Object.GetNamespace())
			return true
		},
		GenericFunc: func(e event.GenericEvent) bool {
			r.FilterLog.Info("GENERIC event", "object", e.Object.GetName(),
				"kind", e.Object.GetResourceVersion(),
				"namespace", e.Object.GetNamespace())
			return true
		},
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *StorageBasedRemediationConfigReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Gate == nil {
		return fmt.Errorf("config controller requires a boundary gate")
	}
	logger := mgr.GetLogger().WithName("setup").WithValues("controller", "StorageBasedRemediationConfig")

	logger.Info("Setting up StorageBasedRemediationConfig controller")

	r.FilterLog = logger.WithName("filter")
	r.APIReader = mgr.GetAPIReader()

	// only react when the spec generation actually changes. DeleteFunc explicitly
	// documents the intent to re-create the NetworkPolicy if it is ever deleted out-of-band.
	generationChangePredicate := predicate.GenerationChangedPredicate{}
	networkPolicyPredicates := predicate.Funcs{
		UpdateFunc: func(ev event.UpdateEvent) bool {
			return generationChangePredicate.Update(ev)
		},
		DeleteFunc: func(_ event.DeleteEvent) bool { return true },
	}

	err := ctrl.NewControllerManagedBy(mgr).
		For(&medik8sv1alpha1.StorageBasedRemediationConfig{}).
		Owns(&appsv1.DaemonSet{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Owns(&batchv1.Job{}).
		Owns(&networkingv1.NetworkPolicy{}, builder.WithPredicates(networkPolicyPredicates)).
		Owns(&appsv1.Deployment{}).
		Watches(&corev1.Node{}, r.blockPerNodeEvents(), builder.WithPredicates(blockPerNodeNodePredicate())).
		Watches(&corev1.Pod{}, r.blockPerNodeEvents()).
		Watches(&corev1.PersistentVolumeClaim{}, r.blockPerNodeEvents()).
		Watches(&corev1.PersistentVolume{}, r.blockPerNodeEvents()).
		Watches(&storagev1.StorageClass{}, r.blockPerNodeEvents()).
		Watches(&storagev1.CSINode{}, r.blockPerNodeEvents()).
		Watches(&storagev1.CSIDriver{}, r.blockPerNodeEvents()).
		Watches(&appsv1.ReplicaSet{}, r.blockPerNodeEvents()).
		Watches(&appsv1.DaemonSet{}, r.blockPerNodeEvents()).
		Watches(&medik8sv1alpha1.StorageBasedRemediationConfig{}, r.blockPerNodeEvents(), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("sbrconfig").
		Complete(&GatedConfigReconciler{Gate: r.Gate, Reader: mgr.GetAPIReader(), Next: r})

	//	WithEventFilter(r.filterEvents()).

	if err != nil {
		logger.Error(err, "Failed to setup StorageBasedRemediationConfig controller")
		return err
	}

	logger.Info("StorageBasedRemediationConfig controller setup completed successfully")
	return nil
}
