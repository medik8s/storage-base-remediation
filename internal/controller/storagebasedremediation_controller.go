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
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/boundary"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
	"github.com/medik8s/storage-based-remediation/v5/internal/retry"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
)

const (
	SBRRemediationFinalizer = "medik8s.io/sbr-remediation-finalizer"
	// ReasonCompleted indicates the remediation was completed successfully
	ReasonCompleted = "RemediationCompleted"
	// ReasonInProgress indicates the remediation is in progress
	ReasonInProgress = "RemediationInProgress"
	// ReasonFailed indicates the remediation failed
	ReasonFailed = "RemediationFailed"

	// Status update retry configuration
	MaxStatusUpdateRetries    = 10
	InitialStatusUpdateDelay  = 100 * time.Millisecond
	MaxStatusUpdateDelay      = 5 * time.Second
	StatusUpdateBackoffFactor = 1.5

	// Kubernetes API retry configuration
	MaxKubernetesAPIRetries    = 3
	InitialKubernetesAPIDelay  = 200 * time.Millisecond
	MaxKubernetesAPIDelay      = 10 * time.Second
	KubernetesAPIBackoffFactor = 2.0

	// Event reasons for StorageBasedRemediation operations
	ReasonNodeFenced           = "NodeFenced"
	ReasonFencingFailed        = "FencingFailed"
	ReasonFencingWithheld      = "FencingWithheld"
	ReasonRemediationInitiated = "RemediationInitiated"
	ReasonFinalizerProcessed   = "FinalizerProcessed"
	ReasonOOSTaintRemoved      = "OOSTaintRemoved"
	ReasonStoppedByNHC         = "RemediationStoppedByNHC"
	ReasonDetectOnlyMode       = "DetectOnlyMode"

	// nhcTimeOutAnnotation is the annotation NHC sets on a remediation CR
	// to signal the remediator to stop. Same key used by SNR and FAR.
	nhcTimeOutAnnotation = "remediation.medik8s.io/nhc-timed-out"

	// DefaultFencingMonitorTimeoutSeconds is how long the operator monitors for the victim
	// to stop its SBR heartbeat after a fence message is written, before retrying the write.
	DefaultFencingMonitorTimeoutSeconds int32 = 60
)

// outOfServiceTaint is used to evict workloads from the remediated node after successful fencing
var outOfServiceTaint = corev1.Taint{
	Key:    corev1.TaintNodeOutOfService,
	Value:  "nodeshutdown",
	Effect: corev1.TaintEffectNoExecute,
}

// nodeUnschedulableTaint represents the standard unschedulable taint applied by the NodeController
var nodeUnschedulableTaint = corev1.Taint{
	Key:    corev1.TaintNodeUnschedulable,
	Effect: corev1.TaintEffectNoSchedule,
}

// SBRRemediationReconciler reconciles a StorageBasedRemediation object
// This controller performs actual SBR fencing operations by writing fence messages to the SBR device.
type SBRRemediationReconciler struct {
	Gate *boundary.Gate
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder

	// apiReader reads live objects, bypassing the manager's cache, so that every
	// BlockPerNode check runs against the state the API server holds now.
	apiReader client.Reader
	// nodeWriter is the only way BlockPerNode changes a Node's restrictions. It
	// reads the Node, runs the eligibility check, and writes conditionally.
	nodeWriter noderestrictions.Writer

	// cleanupScans cancels the in-flight BlockPerNode cleanup scans when a
	// watched object invalidates them. cleanupReports carries the optional
	// cleanup findings to a worker that runs for the manager's lifetime.
	// Both stay nil outside BlockPerNode mode, and neither is used by the
	// shared-storage modes.
	cleanupScans   *cleanupScanRegistry
	cleanupReports *cleanupReporter

	// Retry configurations for API operations
	statusRetryConfig retry.Config
	apiRetryConfig    retry.Config

	// SBR device for fencing operations
	sbrDevice   mocks.BlockDeviceInterface
	fenceDevice mocks.BlockDeviceInterface
	nodeManager *sbdprotocol.NodeManager
	ownNodeID   uint16
	ownNodeName string // Changed from uint32 to uint64
	sequence    uint64 // Changed from uint32 to uint64

	// blockMode is true when the fence device is a raw RWX-Block volume opened with
	// O_DIRECT. In that case fence writes must use the block slot geometry and a page-aligned,
	// zero-padded slot buffer; a 512-byte, unpadded write fails with EINVAL. The slot size and
	// aligned buffer are supplied by the agent (which owns the O_DIRECT allocator) so this
	// package stays free of the linux-only blockdevice import.
	blockMode     bool
	blockSlotSize int64
	// fenceWriteBuf is a page-aligned, blockSlotSize buffer reused for block-mode fence writes;
	// nil in filesystem mode. Fence writes are serialized by the reconciler, so one buffer is safe.
	fenceWriteBuf []byte
	// blockReadBuf is a page-aligned, blockSlotSize buffer reused for block-mode slot reads (the
	// victim heartbeat-liveness check); nil in filesystem mode. Reads are serialized with writes in
	// the reconcile goroutine, so a dedicated buffer is safe.
	blockReadBuf []byte

	// sbrConfigName and sbrConfigNamespace identify the StorageBasedRemediationConfig CR whose
	// StorageValidation status gates fencing. Set via SetSBRConfigRef.
	sbrConfigName      string
	sbrConfigNamespace string

	blockPerNode bool // true if the SBR device is in block-per-node mode, false if shared-slot mode

	// requestedExecutor holds the host-owned requested-reboot executor once
	// the process that owns the host lock activates the connection. nil
	// until then: the peer manager starts before host ownership exists and
	// reconciles without reaching host execution.
	requestedExecutor atomic.Pointer[blockpernode.RequestedExecutor]

	// requestedWriterOnce performs one-time initialization of the retained
	// writer under the reconciler's four workers (F38, review round 4): no
	// reconciliation may replace the process counter owner.
	requestedWriterOnce sync.Once
	// requestedWriter retains the process-scoped original-ID update counts
	// across reconciliations (spec RR-05). Only the target path uses it.
	requestedWriter *beforeBootIDWriter
}

// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete

// SetSBRDevices allows setting custom SBR devices (useful for testing)
func (s *SBRRemediationReconciler) SetSBRDevices(heartbeatDevice, fenceDevice mocks.BlockDeviceInterface) {
	s.sbrDevice = heartbeatDevice
	s.fenceDevice = fenceDevice
}

// SetBlockMode selects the fence-write slot geometry. In block mode the reconciler writes to
// blockSlotSize slots using the supplied page-aligned, zero-padded fenceWriteBuf (matching the
// agent's O_DIRECT read path); otherwise it uses the 512-byte filesystem slot geometry. The slot
// size and aligned buffer are provided by the agent so this package avoids the linux-only
// blockdevice/blockformat imports.
func (r *SBRRemediationReconciler) SetBlockMode(blockMode bool, blockSlotSize int64, fenceWriteBuf, blockReadBuf []byte) {
	r.blockMode = blockMode
	r.blockSlotSize = blockSlotSize
	r.fenceWriteBuf = fenceWriteBuf
	r.blockReadBuf = blockReadBuf
}

// slotSize returns the per-slot I/O size: blockSlotSize (4096) in block mode, SBD_SLOT_SIZE (512)
// in filesystem mode. Must match the agent's slotSize so the victim reads the slot the controller
// wrote.
func (r *SBRRemediationReconciler) slotSize() int64 {
	if r.blockMode {
		return r.blockSlotSize
	}
	return sbdprotocol.SBD_SLOT_SIZE
}

// SlotOffset returns the region-relative byte offset for the given node's slot.
// In block mode the design packs slots starting at position 0:
//
//	slot_offset = (nodeID - 1) * blockSlotSize
//
// so 255 nodeIDs (1–255) fit exactly in 255 * blockSlotSize bytes.
// In filesystem mode nodeID is used directly (slot 0 is simply unused).
//
// Must match (*SBRAgent).slotOffset: the reconciler shares the agent's region-relative
// OffsetDevice adapters, so a mismatch makes the controller write the fence one slot past
// where the victim reads it, and read liveness one slot past where the victim writes it.
// Exported solely so the agent's TestSlotOffsetAgreesWithReconciler can assert that match
// across the package boundary; there is no other reason to call it from outside.
func (r *SBRRemediationReconciler) SlotOffset(nodeID uint16) int64 {
	if r.blockMode {
		return int64(nodeID-1) * r.slotSize()
	}
	return int64(nodeID) * r.slotSize()
}

// SetNodeManager sets the node manager for node ID resolution
func (r *SBRRemediationReconciler) SetNodeManager(nodeManager *sbdprotocol.NodeManager) {
	r.nodeManager = nodeManager
}

// SetOwnNodeInfo sets the own node information
func (r *SBRRemediationReconciler) SetOwnNodeInfo(nodeID uint16, nodeName string) {
	r.ownNodeID = nodeID
	r.ownNodeName = nodeName
}

// SetSBRConfigRef sets the StorageBasedRemediationConfig CR this reconciler reads the
// storage validation status from before fencing.
func (r *SBRRemediationReconciler) SetSBRConfigRef(name, namespace string) {
	r.sbrConfigName = name
	r.sbrConfigNamespace = namespace
}

// isStorageWriteable reads storage validation status from the StorageBasedRemediationConfig
// CR that owns this agent.
func (r *SBRRemediationReconciler) isStorageWriteable(ctx context.Context) (bool, error) {
	if r.sbrConfigName == "" {
		return false, fmt.Errorf("no StorageBasedRemediationConfig reference configured for this agent")
	}
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: r.sbrConfigName, Namespace: r.sbrConfigNamespace}, config); err != nil {
		return false, fmt.Errorf("failed to get StorageBasedRemediationConfig %s/%s: %w",
			r.sbrConfigNamespace, r.sbrConfigName, err)
	}
	return config.IsStorageWriteable(), nil
}

// isDetectOnlyMode reads DetectOnlyMode from the StorageBasedRemediationConfig CR that owns
// this agent. Defense-in-depth: the agent already skips self-fencing in detect-only mode, but
// if SBR is nonetheless configured as an NHC remediator, this guard prevents the controller
// from cordoning and tainting a node that will never actually be fenced or rebooted.
func (r *SBRRemediationReconciler) isDetectOnlyMode(ctx context.Context) (bool, error) {
	if r.sbrConfigName == "" {
		return false, fmt.Errorf("no StorageBasedRemediationConfig reference configured for this agent")
	}
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: r.sbrConfigName, Namespace: r.sbrConfigNamespace}, config); err != nil {
		return false, fmt.Errorf("failed to get StorageBasedRemediationConfig %s/%s: %w",
			r.sbrConfigNamespace, r.sbrConfigName, err)
	}
	return config.Spec.GetDetectOnlyMode(), nil
}

// getNextSequence returns the next sequence number for messages
func (r *SBRRemediationReconciler) getNextSequence() uint64 {
	r.sequence++
	return r.sequence
}

// initializeRetryConfigs initializes retry configurations for API operations
func (r *SBRRemediationReconciler) initializeRetryConfigs(logger logr.Logger) {
	// Status update retry configuration
	r.statusRetryConfig = retry.Config{
		MaxRetries:    MaxStatusUpdateRetries,
		InitialDelay:  InitialStatusUpdateDelay,
		MaxDelay:      MaxStatusUpdateDelay,
		BackoffFactor: StatusUpdateBackoffFactor,
	}

	// Kubernetes API retry configuration
	r.apiRetryConfig = retry.Config{
		MaxRetries:    MaxKubernetesAPIRetries,
		InitialDelay:  InitialKubernetesAPIDelay,
		MaxDelay:      MaxKubernetesAPIDelay,
		BackoffFactor: KubernetesAPIBackoffFactor,
	}

	logger.V(1).Info("Retry configurations initialized",
		"statusRetryConfig", r.statusRetryConfig,
		"apiRetryConfig", r.apiRetryConfig)
}

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
//
// The StorageBasedRemediation controller performs actual fencing operations:
// 1. Validates the remediation request
// 2. Resolves target node name to node ID
// 3. Writes fence message to SBR device
// 4. Updates status based on fencing results
func (r *SBRRemediationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := logf.FromContext(ctx).WithName("sbrremediation-controller").WithValues(
		"request", req.NamespacedName,
		"controller", "StorageBasedRemediation",
	)

	// Initialize retry configurations if not already done
	if r.statusRetryConfig.MaxRetries == 0 {
		r.initializeRetryConfigs(logger)
	}

	// BlockPerNode only: the Node watch also schedules CR-independent work
	// with an empty-namespace key whose name is the Node name. Route it
	// before the request fetch: that key names no request, and orphan
	// processing must not depend on one surviving.
	if r.blockPerNode && req.Namespace == "" && req.Name != "" {
		return r.reconcileOrphanNode(ctx, req.Name)
	}

	// Fetch the StorageBasedRemediation instance
	var sbrRemediation medik8sv1alpha1.StorageBasedRemediation
	if err := r.Get(ctx, req.NamespacedName, &sbrRemediation); err != nil {
		if apierrors.IsNotFound(err) {
			// StorageBasedRemediation resource not found, probably deleted
			logger.Info("StorageBasedRemediation resource not found, probably deleted",
				"name", req.Name,
				"namespace", req.Namespace)
			return ctrl.Result{}, nil
		}
		logger.Error(err, "Failed to get StorageBasedRemediation",
			"name", req.Name,
			"namespace", req.Namespace)
		return ctrl.Result{}, err
	}

	// Get node name from remediation name (the name is the node name)
	nodeName := sbrRemediation.Name
	if r.blockPerNode {
		return r.reconcileBlockPerNode(ctx, &sbrRemediation)
	}
	// Don't fence ourselves
	if nodeName == r.ownNodeName {
		logger.Info("Found own node in remediation request, skipping")
		r.emitEventOnly(&sbrRemediation, EventTypeNormal, ReasonCompleted,
			"Skipping remediation for own node")
		return ctrl.Result{}, nil
	}

	// Add resource-specific context to logger
	logger = logger.WithValues(
		"sbrremediation.name", sbrRemediation.Name,
		"sbrremediation.namespace", sbrRemediation.Namespace,
		"sbrremediation.generation", sbrRemediation.Generation,
		"sbrremediation.resourceVersion", sbrRemediation.ResourceVersion,
		"nodeName", nodeName,
		"fencingMonitorTimeoutSeconds", DefaultFencingMonitorTimeoutSeconds,
		"status.ready", sbrRemediation.IsReady(),
		"status.fencingSucceeded", sbrRemediation.IsFencingSucceeded(),
	)

	logger.V(1).Info("Starting StorageBasedRemediation reconciliation",
		"nodeName", nodeName)

	// Handle deletion
	if !sbrRemediation.DeletionTimestamp.IsZero() {
		logger.Info("StorageBasedRemediation is being deleted, processing finalizers",
			"deletionTimestamp", sbrRemediation.DeletionTimestamp,
			"finalizers", sbrRemediation.Finalizers)
		r.emitEventf(&sbrRemediation, EventTypeNormal, ReasonFinalizerProcessed,
			"Processing deletion of StorageBasedRemediation for node '%s'", nodeName)
		return r.handleDeletion(ctx, &sbrRemediation, logger)
	}

	// Defense-in-depth: SBR should not be configured as an NHC remediator while
	// detect-only mode is enabled, but if it is, never cordon or fence a node that
	// the agent will not actually reboot. On error determining the mode, proceed
	// as if detect-only is disabled (fail open) rather than silently withholding
	// all remediation cluster-wide on a transient config-read failure.
	if detectOnly, err := r.isDetectOnlyMode(ctx); err != nil {
		logger.Error(err, "Failed to determine detect-only mode, proceeding with remediation")
	} else if detectOnly {
		if !sbrRemediation.IsFailed() {
			logger.Info("Withholding remediation: StorageBasedRemediationConfig has detectOnlyMode enabled",
				"nodeName", nodeName)
			r.emitEventf(&sbrRemediation, EventTypeWarning, ReasonDetectOnlyMode,
				"Withholding cordon/fence/taint for node '%s': detectOnlyMode is enabled", nodeName)
			if err := r.setRemediationStoppedConditions(
				ctx,
				&sbrRemediation,
				ReasonDetectOnlyMode,
				"Remediation withheld because detectOnlyMode is enabled",
			); err != nil {
				logger.Error(err, "Failed to update status after detect-only remediation was withheld")
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	logger.V(1).Info("Checking finalizers for StorageBasedRemediation",
		"nodeName", nodeName)

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(&sbrRemediation, SBRRemediationFinalizer) {
		controllerutil.AddFinalizer(&sbrRemediation, SBRRemediationFinalizer)
		if err := r.Update(ctx, &sbrRemediation); err != nil {
			logger.Error(err, "Failed to add finalizer")
			return ctrl.Result{}, err
		}
		logger.Info("Added finalizer to StorageBasedRemediation",
			"finalizer", SBRRemediationFinalizer)
		return ctrl.Result{Requeue: true}, nil
	}

	logger.V(1).Info("Checking conditions for StorageBasedRemediation",
		"conditions", sbrRemediation.Status.Conditions)

	// Emit initial event for remediation initiation
	if len(sbrRemediation.Status.Conditions) == 0 {
		r.emitEventf(&sbrRemediation, EventTypeNormal, ReasonRemediationInitiated,
			"SBR remediation initiated for node '%s'", nodeName)
	}

	logger.V(1).Info("Checking if remediation is ready",
		"ready", sbrRemediation.IsReady(),
		"fencingSucceeded", sbrRemediation.IsFencingSucceeded(),
		"fencingInProgress", sbrRemediation.IsFencingInProgress(),
		"condition", sbrRemediation.GetCondition(medik8sv1alpha1.SBRRemediationConditionFencingSucceeded),
	)

	// Check if we already completed this remediation
	if sbrRemediation.IsFencingSucceeded() || sbrRemediation.IsSucceeded() {
		logger.Info("StorageBasedRemediation already completed successfully",
			"fencingSucceeded", sbrRemediation.IsFencingSucceeded(),
			"succeeded", sbrRemediation.IsSucceeded())
		return ctrl.Result{}, nil
	}

	if isStoppedByNHC(&sbrRemediation) {
		if !sbrRemediation.IsFailed() {
			logger.Info("NHC added the timed-out annotation, remediation will be stopped")
			r.emitEventOnly(&sbrRemediation, EventTypeWarning, ReasonStoppedByNHC,
				fmt.Sprintf("Remediation stopped by NHC for node '%s'", nodeName))
			if err := r.setRemediationStoppedConditions(
				ctx,
				&sbrRemediation,
				ReasonStoppedByNHC,
				"Remediation stopped by NHC timeout",
			); err != nil {
				logger.Error(err, "Failed to update status after NHC stop")
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	if sbrRemediation.IsFailed() {
		logger.Info("StorageBasedRemediation already failed",
			"succeeded", false)
		return ctrl.Result{}, nil
	}

	// Check if fencing is already in progress
	if sbrRemediation.IsFencingInProgress() {
		logger.Info("StorageBasedRemediation fencing already in progress")
		// Check whether the target node has been provably fenced (stopped heartbeating to storage).
		switch r.checkFencingCompletion(ctx, &sbrRemediation, logger) {
		case fencingPending:
			// Not yet proven dead and still within the monitor window; requeue to check again.
			logger.V(1).Info("Fencing not yet complete, requeueing for monitoring",
				"targetNode", nodeName)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil

		case fencingTimedOut:
			// Monitor window elapsed without heartbeat-stop. Clear FencingInProgress
			// so the next reconcile rewrites the fence. Do not apply OutOfService.
			logger.Info("Fencing monitor timed out without heartbeat-stop, will retry fence write",
				"targetNode", nodeName,
				"timeoutSeconds", DefaultFencingMonitorTimeoutSeconds)
			r.emitEventOnly(&sbrRemediation, EventTypeWarning, ReasonFencingFailed,
				fmt.Sprintf("Fencing monitor timed out for node '%s'; retrying fence write", nodeName))
			sbrRemediation.SetCondition(
				medik8sv1alpha1.SBRRemediationConditionFencingInProgress,
				metav1.ConditionFalse, ReasonFencingFailed,
				"Fencing monitor timed out without heartbeat-stop; retrying")
			if err := r.Status().Update(ctx, &sbrRemediation); err != nil {
				logger.Error(err, "Failed to clear FencingInProgress after monitor timeout")
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: time.Second}, nil

		case fencingComplete:
			// Fencing proven - apply OutOfService taint prior to success handling.
			if err := r.ensureOutOfServiceTaint(ctx, nodeName, logger); err != nil {
				logger.Error(err, "Failed to ensure OutOfService taint on remediated node",
					"node", nodeName)
				return ctrl.Result{}, err
			}
			// Proceed with successful fencing handling
			return ctrl.Result{}, r.handleFencingSuccess(ctx, &sbrRemediation, logger)
		}
	}

	// Gate fencing on the storage write check:
	if writeable, err := r.isStorageWriteable(ctx); err != nil || !writeable {
		reason := "storage write check has not passed yet"
		if err != nil {
			reason = fmt.Sprintf("could not confirm storage write check: %v", err)
		}
		logger.Info("Withholding fencing until storage write check passes",
			"targetNode", nodeName, "reason", reason)
		r.emitEventf(&sbrRemediation, EventTypeWarning, ReasonFencingWithheld,
			"Withholding fencing for node '%s': %s", nodeName, reason)
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}

	if r.nodeManager == nil {
		err := fmt.Errorf("node manager is not available for node ID resolution")
		logger.Error(err, "Cannot perform fencing")
		r.emitEventf(&sbrRemediation, EventTypeWarning, ReasonFailed,
			"Node manager is not available for node ID resolution: %v", err)
		return ctrl.Result{}, err
	}
	// Perform the actual fencing operation
	logger.Info("Starting fencing operation",
		"targetNode", nodeName)

	// Ensure the node is cordoned BEFORE setting FencingInProgress
	node := &corev1.Node{}
	if err := r.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		logger.Error(err, "Failed to get node before cordon", "node", nodeName)
		return ctrl.Result{}, fmt.Errorf("failed to get node %s: %w", nodeName, err)
	}
	// Only cordon if not already unschedulable (avoid unnecessary updates)
	if !node.Spec.Unschedulable {
		if err := r.markNodeAsUnschedulable(ctx, node, logger); err != nil {
			logger.Error(err, "Failed to mark node unschedulable prior to fencing",
				"node", nodeName)
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 1 * time.Second}, nil
	}

	// Write the fence before marking FencingInProgress (that starts the monitor window).
	if err := r.executeFencing(&sbrRemediation, logger); err != nil {
		logger.Error(err, "Fencing operation failed, will retry")
		r.emitEventOnly(&sbrRemediation, EventTypeWarning, ReasonFencingFailed,
			fmt.Sprintf("Fencing failed for node '%s': %v", nodeName, err))
		// Show an active remediation while the write is retried. Leave FencingInProgress
		// unset so the monitor window does not start before a fence is on disk.
		if !sbrRemediation.IsProcessing() {
			msg := "Fence write failed; retrying"
			sbrRemediation.SetCondition(
				medik8sv1alpha1.SBRRemediationConditionProcessing,
				metav1.ConditionTrue, ReasonInProgress, msg)
			sbrRemediation.SetCondition(
				medik8sv1alpha1.SBRRemediationConditionSucceeded,
				metav1.ConditionUnknown, ReasonInProgress, msg)
			if statusErr := r.Status().Update(ctx, &sbrRemediation); statusErr != nil {
				logger.Error(statusErr, "Failed to set in-progress conditions after fencing write failure")
			}
		}
		return ctrl.Result{}, err
	}

	if err := r.handleFencingInProgress(ctx, &sbrRemediation, logger); err != nil {
		return ctrl.Result{}, err
	}

	// Fence message written successfully, now monitor for actual fencing completion
	logger.Info("Fence message written, monitoring for target node fencing completion",
		"targetNode", nodeName,
		"timeoutSeconds", DefaultFencingMonitorTimeoutSeconds)

	return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
}

// executeFencing performs the actual fencing operation via SBR device
func (r *SBRRemediationReconciler) executeFencing(
	remediation *medik8sv1alpha1.StorageBasedRemediation, logger logr.Logger) error {
	targetNodeName := remediation.Name

	// Get target node ID using node manager
	targetNodeID, err := r.nodeManager.LookupNodeIDForNode(targetNodeName)
	if err != nil {
		logger.Info("Target node not found in node manager", "targetNode", targetNodeName)
		return err
	}

	logger.Info("Writing fence message to SBR device",
		"targetNode", targetNodeName,
		"targetNodeID", targetNodeID)

	// Write fence message to target node's slot
	if err := r.writeFenceMessage(targetNodeID, logger); err != nil {
		return fmt.Errorf("failed to write fence message to target node %d: %w", targetNodeID, err)
	}

	logger.Info("Fencing operation completed successfully",
		"targetNode", targetNodeName,
		"targetNodeID", targetNodeID)

	return nil
}

// markNodeAsUnschedulable marks the target node as unschedulable (cordon) so it will not accept new workloads
func (r *SBRRemediationReconciler) markNodeAsUnschedulable(ctx context.Context, node *corev1.Node, logger logr.Logger) error {
	node.Spec.Unschedulable = true
	if err := r.Update(ctx, node); err != nil {
		return fmt.Errorf("failed to set node %s unschedulable: %w", node.Name, err)
	}
	logger.Info("Node marked unschedulable prior to fencing", "node", node.Name)
	return nil
}

// markNodeAsSchedulable marks the node as schedulable again by clearing spec.unschedulable
func (r *SBRRemediationReconciler) markNodeAsSchedulable(ctx context.Context, nodeName string) error {
	node := &corev1.Node{}
	if err := r.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		return fmt.Errorf("failed to get node %s: %w", nodeName, err)
	}
	if !node.Spec.Unschedulable {
		return nil
	}
	node.Spec.Unschedulable = false
	if err := r.Update(ctx, node); err != nil {
		return fmt.Errorf("failed to uncordon node %s: %w", nodeName, err)
	}
	return nil
}

// writeFenceMessage writes a fence message to the target node's slot in the SBR device.
//
// The SBD wire reason is fixed (FENCE_REASON_MANUAL). Node condition SBRStorageUnhealthy
// (and its Kubernetes condition reason) exists for pre-remediation signaling to remediators
// such as NHC; it is not consulted again here after the StorageBasedRemediation CR exists.
func (r *SBRRemediationReconciler) writeFenceMessage(targetNodeID uint16, logger logr.Logger) error {
	if r.fenceDevice == nil || r.fenceDevice.IsClosed() {
		return fmt.Errorf("SBR device is not available")
	}
	fenceMsg := sbdprotocol.NewFence(r.ownNodeID, targetNodeID, r.getNextSequence(), sbdprotocol.FENCE_REASON_MANUAL)
	msgData, err := sbdprotocol.MarshalFence(fenceMsg)
	if err != nil {
		return fmt.Errorf("failed to marshal fence message: %w", err)
	}

	// Calculate slot offset for the target node using the active slot geometry.
	slotOffset := r.SlotOffset(targetNodeID)

	// In block mode the device is O_DIRECT: the write must be a page-aligned, zero-padded
	// full-slot buffer, otherwise WriteAt fails with EINVAL. In filesystem mode the raw
	// marshalled message is written directly.
	writeData := msgData
	if r.blockMode {
		clear(r.fenceWriteBuf)
		copy(r.fenceWriteBuf, msgData)
		writeData = r.fenceWriteBuf
	}

	// Write fence message to target node's slot
	n, err := r.fenceDevice.WriteAt(writeData, slotOffset)
	if err != nil {
		return fmt.Errorf("failed to write fence message to slot %d (offset %d): %w", targetNodeID, slotOffset, err)
	}

	if n != len(writeData) {
		return fmt.Errorf("partial write to slot %d: wrote %d bytes, expected %d", targetNodeID, n, len(writeData))
	}

	// Sync to ensure data is written to storage
	if err := r.fenceDevice.Sync(); err != nil {
		return fmt.Errorf("failed to sync fence message to storage: %w", err)
	}

	logger.Info("Fence message written successfully",
		"targetNodeID", targetNodeID,
		"sourceNodeID", r.ownNodeID,
		"slotOffset", slotOffset,
		"messageSize", len(msgData))

	return nil
}

// handleDeletion handles the deletion of a StorageBasedRemediation resource
func (r *SBRRemediationReconciler) handleDeletion(
	ctx context.Context, sbrRemediation *medik8sv1alpha1.StorageBasedRemediation, logger logr.Logger) (ctrl.Result, error) {
	nodeName := sbrRemediation.Name
	// First: uncordon the node so it can accept workloads again
	if err := r.markNodeAsSchedulable(ctx, nodeName); err != nil {
		logger.Error(err, "Failed to mark node schedulable during remediation deletion",
			"node", nodeName)
		return ctrl.Result{}, err
	}
	// Wait until the NodeController removes the unschedulable taint
	node := &corev1.Node{}
	if err := r.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to get node %s: %w", nodeName, err)
	}
	if taintExists(node.Spec.Taints, nodeUnschedulableTaint) {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}

	// Second: remove OutOfService taint; on failure, return error to retry
	if err := r.removeOutOfServiceTaint(ctx, nodeName); err != nil {
		logger.Error(err, "Failed to remove OutOfService taint during remediation deletion",
			"node", nodeName)
		return ctrl.Result{}, err
	}
	r.emitEventOnly(sbrRemediation, EventTypeNormal, ReasonOOSTaintRemoved,
		fmt.Sprintf("Out-of-service taint removed from node '%s'", nodeName))

	// Check if our finalizer is present
	if controllerutil.ContainsFinalizer(sbrRemediation, SBRRemediationFinalizer) {
		logger.Info("Removing finalizer from StorageBasedRemediation")

		// Remove our finalizer from the list and update it
		controllerutil.RemoveFinalizer(sbrRemediation, SBRRemediationFinalizer)
		if err := r.Update(ctx, sbrRemediation); err != nil {
			logger.Error(err, "Failed to remove finalizer")
			return ctrl.Result{}, err
		}

		logger.Info("Finalizer removed successfully")
	}

	return ctrl.Result{}, nil
}

// emitEventf emits an event for the StorageBasedRemediation resource
func (r *SBRRemediationReconciler) emitEventf(obj *medik8sv1alpha1.StorageBasedRemediation,
	eventType, reason, messageFmt string, args ...interface{}) {
	if r.Recorder != nil {
		combinedFmt := fmt.Sprintf("%s (%d): %s", r.ownNodeName, r.ownNodeID, messageFmt)
		r.Recorder.Eventf(obj, eventType, reason, combinedFmt, args...)
	}
}

// emitEventOnly emits an event without attempting to update any conditions
// This is useful for pure observability when condition updates might fail due to RBAC or other issues
func (r *SBRRemediationReconciler) emitEventOnly(remediation *medik8sv1alpha1.StorageBasedRemediation,
	eventType, eventReason, eventMessage string) {
	r.emitEventf(remediation, eventType, eventReason, eventMessage)
}

// setRemediationStoppedConditions records that a remediation was stopped before completion.
func (r *SBRRemediationReconciler) setRemediationStoppedConditions(
	ctx context.Context,
	remediation *medik8sv1alpha1.StorageBasedRemediation,
	reason, message string,
) error {
	for _, conditionType := range []medik8sv1alpha1.SBRRemediationConditionType{
		medik8sv1alpha1.SBRRemediationConditionFencingInProgress,
		medik8sv1alpha1.SBRRemediationConditionFencingSucceeded,
		medik8sv1alpha1.SBRRemediationConditionProcessing,
		medik8sv1alpha1.SBRRemediationConditionSucceeded,
		medik8sv1alpha1.SBRRemediationConditionReady,
	} {
		remediation.SetCondition(conditionType, metav1.ConditionFalse, reason, message)
	}

	return r.Status().Update(ctx, remediation)
}

// isStoppedByNHC returns true if NHC has annotated the CR with the
// timed-out annotation, signalling SBR to stop its remediation.
func isStoppedByNHC(
	remediation *medik8sv1alpha1.StorageBasedRemediation,
) bool {
	if remediation != nil && remediation.Annotations != nil {
		_, found := remediation.Annotations[nhcTimeOutAnnotation]
		return found
	}
	return false
}

// handleFencingInProgress records that fencing has started
// (FencingInProgress, Processing, and Succeeded=Unknown) in a single status update.
func (r *SBRRemediationReconciler) handleFencingInProgress(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, logger logr.Logger) error {
	nodeName := remediation.Name
	message := fmt.Sprintf("Fencing node %s", nodeName)

	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionFencingInProgress,
		metav1.ConditionTrue, ReasonInProgress, message)
	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionProcessing,
		metav1.ConditionTrue, ReasonInProgress, message)
	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionSucceeded,
		metav1.ConditionUnknown, ReasonInProgress, message)
	logger.Info("Setting fencing in-progress conditions on StorageBasedRemediation", "targetNode", nodeName)

	if err := r.Status().Update(ctx, remediation); err != nil {
		logger.Error(err, "Failed to update remediation condition to in progress")
		return err
	}
	return nil
}

// handleFencingSuccess applies all success conditions in one status update, then emits events.
func (r *SBRRemediationReconciler) handleFencingSuccess(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, logger logr.Logger) error {
	nodeName := remediation.Name
	logger.Info("Fencing operation completed successfully",
		"targetNode", nodeName)

	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionFencingInProgress,
		metav1.ConditionFalse, ReasonCompleted, "Fencing completed")
	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionFencingSucceeded,
		metav1.ConditionTrue, ReasonCompleted, fmt.Sprintf("Node %s fenced successfully", nodeName))
	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionReady,
		metav1.ConditionTrue, ReasonCompleted, "Remediation completed successfully")
	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionProcessing,
		metav1.ConditionFalse, ReasonCompleted, "Remediation completed successfully")
	remediation.SetCondition(
		medik8sv1alpha1.SBRRemediationConditionSucceeded,
		metav1.ConditionTrue, ReasonCompleted, fmt.Sprintf("Node %s remediated successfully", nodeName))
	logger.Info("Setting fencing success conditions on StorageBasedRemediation", "targetNode", nodeName)

	if err := r.Status().Update(ctx, remediation); err != nil {
		logger.Error(err, "Failed to update StorageBasedRemediation status after fencing succeeded")
		return fmt.Errorf("failed to update StorageBasedRemediation status after fencing succeeded: %w", err)
	}

	r.emitEventf(remediation, EventTypeNormal, ReasonNodeFenced,
		"Node '%s' has been fenced successfully", nodeName)

	logger.Info("Cleared fencing operation",
		"targetNode", nodeName)

	return nil
}

// ensureOutOfServiceTaint adds the OutOfService taint to the given node if not already present
func (r *SBRRemediationReconciler) ensureOutOfServiceTaint(ctx context.Context, nodeName string, logger logr.Logger) error {
	node := &corev1.Node{}
	if err := r.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		return fmt.Errorf("failed to get node %s: %w", nodeName, err)
	}

	if taintExists(node.Spec.Taints, outOfServiceTaint) {
		return nil
	}

	node.Spec.Taints = append(node.Spec.Taints, outOfServiceTaint)
	if err := r.Update(ctx, node); err != nil {
		return err
	}
	logger.Info("Out Of Service Taint successfully applied on node", "node name", nodeName)
	return nil
}

// removeOutOfServiceTaint removes the OutOfService taint from the given node if present
func (r *SBRRemediationReconciler) removeOutOfServiceTaint(ctx context.Context, nodeName string) error {
	node := &corev1.Node{}
	if err := r.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
		return fmt.Errorf("failed to get node %s: %w", nodeName, err)
	}

	if !taintExists(node.Spec.Taints, outOfServiceTaint) {
		return nil
	}

	if !removeTaint(&node.Spec.Taints, outOfServiceTaint) {
		return nil
	}
	if err := r.Update(ctx, node); err != nil {
		return err
	}
	return nil
}

func taintExists(taints []corev1.Taint, target corev1.Taint) bool {
	for _, t := range taints {
		if t.Key == target.Key && t.Effect == target.Effect {
			return true
		}
	}
	return false
}

func removeTaint(taints *[]corev1.Taint, target corev1.Taint) bool {
	list := *taints
	out := make([]corev1.Taint, 0, len(list))
	removed := false
	for _, t := range list {
		if t.Key == target.Key && t.Effect == target.Effect {
			removed = true
			continue
		}
		out = append(out, t)
	}
	if removed {
		*taints = out
	}
	return removed
}

// SetupWithManager sets up the controller with the Manager.
func (r *SBRRemediationReconciler) SetupWithManager(mgr ctrl.Manager, suffix string) error {
	if r.Gate == nil {
		return fmt.Errorf("remediation controller requires a boundary gate")
	}
	logger := mgr.GetLogger().WithName("setup").WithValues("controller", "StorageBasedRemediation")

	logger.Info("Setting up StorageBasedRemediation controller with fencing capabilities")

	controllerName := "sbrremediation"
	if suffix != "" {
		controllerName = fmt.Sprintf("%s-%s", controllerName, suffix)
	}
	blder := ctrl.NewControllerManagedBy(mgr).Named(controllerName)

	if r.blockPerNode {
		// BlockPerNode only: the request watches also cancel affected
		// cleanup scans, the bound configurations and the target Nodes are
		// watched, and the optional reporting worker runs for the
		// manager's lifetime. The bounded cleanup scans run inside
		// reconciles, so more workers keep one request's blocked
		// observation from delaying another request's deletion and
		// release. The workqueue still processes one request key at a
		// time.
		blder = blder.WithOptions(controller.Options{
			MaxConcurrentReconciles: cleanupMaxConcurrentReconciles,
		})
		if err := r.setupBlockPerNodeCleanupWatches(mgr, blder); err != nil {
			logger.Error(err, "Failed to setup BlockPerNode cleanup watches")
			return err
		}
		if err := mgr.Add(r.cleanupReports); err != nil {
			logger.Error(err, "Failed to add the BlockPerNode cleanup reporting worker")
			return err
		}
	} else {
		// The shared-storage modes keep their existing single watch.
		blder.For(&medik8sv1alpha1.StorageBasedRemediation{})
	}

	err := blder.Complete(&GatedRemediationReconciler{Gate: r.Gate, Reader: mgr.GetAPIReader(), Next: r})

	if err != nil {
		logger.Error(err, "Failed to setup StorageBasedRemediation controller")
		return err
	}

	logger.Info("StorageBasedRemediation controller setup completed successfully")
	return nil
}

// checkFencingCompletion checks if the target node has been successfully fenced
// fencingOutcome is the result of a single fencing-completion check.
type fencingOutcome int

const (
	// fencingPending: not yet proven dead and still within the monitor window; keep waiting.
	fencingPending fencingOutcome = iota
	// fencingComplete: the victim provably stopped writing its heartbeat to shared storage, so it
	// is safe to release its workloads (apply the OutOfService taint).
	fencingComplete
	// fencingTimedOut: the monitor window elapsed without proof of death. Reconcile retries the write.
	fencingTimedOut
)

// checkFencingCompletion decides whether the target node has been provably fenced.
//
// The ONLY safe proof of fencing is that the victim stopped heartbeating to the shared SBR device:
// that means it is no longer writing to shared storage, so its at-most-one workloads can be
// released. Kubernetes NodeReady=Unknown is deliberately NOT treated as proof — an apiserver
// partition is indistinguishable from a live-but-isolated node still writing to storage, and
// trusting it opens a dual-writer window. On timeout without proof we report fencingTimedOut.
func (r *SBRRemediationReconciler) checkFencingCompletion(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation, logger logr.Logger) fencingOutcome {
	targetNodeName := remediation.Name
	timeoutSeconds := DefaultFencingMonitorTimeoutSeconds

	// Check when fencing was initiated to enforce timeout
	fencingStartTime := r.getFencingStartTime(remediation)
	if fencingStartTime.IsZero() {
		// Record when we started fencing monitoring
		r.recordFencingStartTime(ctx, remediation)
		return fencingPending // First check, need to wait
	}

	elapsed := time.Since(fencingStartTime)
	timeout := time.Duration(timeoutSeconds) * time.Second

	logger.V(1).Info("Checking fencing completion",
		"targetNode", targetNodeName,
		"elapsed", elapsed,
		"timeout", timeout)

	// Proof of death: the victim stopped heartbeating to the SBR device.
	heartbeatStopped, err := r.hasNodeStoppedHeartbeating(targetNodeName, logger)
	if err != nil {
		logger.V(1).Info("Could not check SBR heartbeat; treating as not-yet-fenced", "error", err)
	}

	// NodeReady is read for observability only — it must not gate the fencing decision.
	nodeNotReady, nrErr := r.isNodeNotReady(ctx, targetNodeName)
	if nrErr != nil {
		logger.V(1).Info("Could not check node status", "error", nrErr)
	}

	if heartbeatStopped {
		logger.Info("Fencing confirmed: victim stopped heartbeating to shared storage",
			"targetNode", targetNodeName,
			"nodeNotReady", nodeNotReady,
			"elapsed", elapsed)
		return fencingComplete
	}

	if elapsed > timeout {
		logger.Info("Fencing monitor timed out without confirmed heartbeat-stop",
			"targetNode", targetNodeName,
			"nodeNotReady", nodeNotReady,
			"elapsed", elapsed,
			"timeout", timeout)
		return fencingTimedOut
	}

	return fencingPending
}

// isNodeNotReady checks if the target node is NotReady in Kubernetes
func (r *SBRRemediationReconciler) isNodeNotReady(ctx context.Context, nodeName string) (bool, error) {
	node := &corev1.Node{}
	err := r.Get(ctx, client.ObjectKey{Name: nodeName}, node)
	if err != nil {
		if apierrors.IsNotFound(err) {
			// Node not found could indicate it was removed due to fencing
			return true, nil
		}
		return false, fmt.Errorf("failed to get node %s: %w", nodeName, err)
	}

	// Check node ready condition
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady {
			return condition.Status != corev1.ConditionTrue, nil
		}
	}

	// If no Ready condition found, consider it not ready
	return true, nil
}

// hasNodeStoppedHeartbeating checks if the target node has stopped sending heartbeats to SBR device
func (r *SBRRemediationReconciler) hasNodeStoppedHeartbeating(nodeName string, logger logr.Logger) (bool, error) {
	if r.nodeManager == nil || r.sbrDevice == nil || r.sbrDevice.IsClosed() {
		return false, fmt.Errorf("SBR device or node manager not available")
	}

	// Get target node ID
	targetNodeID, err := r.nodeManager.GetNodeIDForNode(nodeName)
	if err != nil {
		return false, fmt.Errorf("failed to get node ID for %s: %w", nodeName, err)
	}

	// Read the target node's slot to check for recent heartbeat. In block mode the device is
	// O_DIRECT: read a full page-aligned slot into the pre-allocated aligned buffer, otherwise the
	// read fails with EINVAL (same constraint as the fence write). Use the active slot geometry so
	// the offset matches where the victim actually writes its heartbeat.
	slotOffset := r.SlotOffset(targetNodeID)
	slotData := make([]byte, sbdprotocol.SBD_SLOT_SIZE)
	if r.blockMode {
		slotData = r.blockReadBuf
	}

	n, err := r.sbrDevice.ReadAt(slotData, slotOffset)
	if err != nil {
		return false, fmt.Errorf("failed to read SBR slot %d: %w", targetNodeID, err)
	}

	if n < sbdprotocol.SBD_HEADER_SIZE {
		return false, fmt.Errorf("insufficient data read from SBD slot %d", targetNodeID)
	}

	// Parse the header to check message timestamp
	header, err := sbdprotocol.Unmarshal(
		slotData[:sbdprotocol.SBD_HEADER_SIZE],
	)
	if err != nil {
		logger.V(1).Info("Could not parse SBR header, assuming node stopped", "error", err)
		return true, nil
	}

	messageTimestamp := time.Unix(int64(header.Timestamp)/1000000000, 0)
	messageAge := time.Since(messageTimestamp)
	switch header.Type {
	case sbdprotocol.SBD_MSG_TYPE_HEARTBEAT:
		logger.Info(
			"Checking SBR header",
			"type", "heartbeat",
			"age", messageAge,
			"timestamp", messageTimestamp,
			"rawTimestamp", header.Timestamp,
			"nodeID", header.NodeID,
		)
	case sbdprotocol.SBD_MSG_TYPE_FENCE:
		logger.Info(
			"Checking SBR header",
			"type", "fence",
			"age", messageAge,
			"timestamp", messageTimestamp,
			"rawTimestamp", header.Timestamp,
			"nodeID", header.NodeID,
		)
	default:
		logger.Info(
			"Checking SBR header",
			"type", header.Type,
			"age", messageAge,
			"timestamp", messageTimestamp,
			"rawTimestamp", header.Timestamp,
			"nodeID", header.NodeID,
		)
	}

	// Check if this is a heartbeat message and if it's recent
	if header.Type == sbdprotocol.SBD_MSG_TYPE_HEARTBEAT {
		// Check if the heartbeat is old (more than 2x normal heartbeat interval)
		maxHeartbeatAge := 60 * time.Second // Conservative estimate for max heartbeat age

		if messageAge > maxHeartbeatAge {
			logger.Info("Node heartbeat is stale",
				"nodeID", targetNodeID,
				"messageAge", messageAge,
				"maxAge", maxHeartbeatAge)
			return true, nil
		}
	}

	// If we see a fence message in the slot, the node should have processed it
	if header.Type == sbdprotocol.SBD_MSG_TYPE_FENCE {
		logger.V(1).Info("Fence message still present in slot",
			"nodeID", targetNodeID)
		// Give more time for node to process and self-fence
		return false, nil
	}

	return false, nil
}

// getFencingStartTime gets the time when fencing monitoring started
func (r *SBRRemediationReconciler) getFencingStartTime(remediation *medik8sv1alpha1.StorageBasedRemediation) time.Time {
	// Look for the FencingInProgress condition timestamp
	for _, condition := range remediation.Status.Conditions {
		if condition.Type == string(medik8sv1alpha1.SBRRemediationConditionFencingInProgress) &&
			condition.Status == metav1.ConditionTrue {
			return condition.LastTransitionTime.Time
		}
	}
	return time.Time{}
}

// recordFencingStartTime records when fencing monitoring started
func (r *SBRRemediationReconciler) recordFencingStartTime(
	ctx context.Context, remediation *medik8sv1alpha1.StorageBasedRemediation) {
	// The FencingInProgress condition is already set when we write the fence message
	// We just need to ensure it's properly timestamped, which SetCondition handles
}
