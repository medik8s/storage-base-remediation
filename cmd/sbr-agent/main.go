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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/zapr"
	"github.com/medik8s/common/pkg/boundary"
	"github.com/medik8s/common/pkg/nodestate"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	// Kubernetes imports for StorageBasedRemediation CR watching
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockdevice"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockformat"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/retry"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
	"github.com/medik8s/storage-based-remediation/v5/internal/utils"
	"github.com/medik8s/storage-based-remediation/v5/internal/version"
	"github.com/medik8s/storage-based-remediation/v5/internal/watchdog"
)

// RBAC permissions for SBR Agent
// The agent reads StorageBasedRemediationConfig, sets SBRStorageUnhealthy node condition for unhealthy peers, and reconciles StorageBasedRemediation CRs (created by NHC) for fencing.
// The workload and volume reads are for the peer's cleanup window: after it confirms the OutOfService taint, a peer checks which Pods, volume attachments and SBR-owned DaemonSet Pods remain on the target. They are reads only — SBR never deletes workloads, volumes or attachments itself.
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediationconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediationconfigs/status,verbs=get
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations/status,verbs=get;update;patch
// The BlockPerNode removal of the SBR finalizer is a conditional patch on the live request: it needs the finalizers permission on the plural remediation resource.
// +kubebuilder:rbac:groups=storage-based-remediation.medik8s.io,resources=storagebasedremediations/finalizers,verbs=patch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups="",resources=nodes/status,verbs=get;patch;update
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims;persistentvolumes,verbs=get;list
// +kubebuilder:rbac:groups=storage.k8s.io,resources=volumeattachments,verbs=get;list
// +kubebuilder:rbac:groups=apps,resources=daemonsets,verbs=get;list

var (
	watchdogPath   = flag.String(agent.FlagWatchdogPath, agent.DefaultWatchdogPath, "Path to the watchdog device")
	sbrDevice      = flag.String(agent.FlagSBRDevice, agent.DefaultSBRDevice, "Path to the SBR block device")
	sbrFileLocking = flag.Bool(agent.FlagSBRFileLocking, agent.DefaultSBRFileLocking,
		"Enable file locking for SBR device operations (recommended for shared storage)")
	nodeName    = flag.String(agent.FlagNodeName, agent.DefaultNodeName, "Name of this Kubernetes node")
	clusterName = flag.String(agent.FlagClusterName, agent.DefaultClusterName,
		"Name of the cluster for node mapping")
	nodeID = flag.Uint(agent.FlagNodeID, agent.DefaultNodeID,
		"Unique numeric ID for this node (1-255) - deprecated, use hash-based mapping")
	sbrTimeoutSeconds = flag.Uint(agent.FlagSBRTimeoutSeconds, agent.DefaultSBRTimeoutSeconds,
		"SBR timeout in seconds (determines heartbeat interval)")
	sbrUpdateInterval = flag.Duration(agent.FlagSBRUpdateInterval, 5*time.Second,
		"Interval for updating SBR device with node status")
	peerCheckInterval          = flag.Duration(agent.FlagPeerCheckInterval, 5*time.Second, "Interval for checking peer heartbeats")
	maxConsecutiveFailuresFlag = flag.Int(agent.FlagMaxConsecutiveFailures, agent.DefaultMaxConsecutiveFailures,
		"Max consecutive SBR/watchdog failures before self-fence; peer will place SBRStorageUnhealthy condition on the node after that many missed heartbeat")
	logLevel     = flag.String(agent.FlagLogLevel, agent.DefaultLogLevel, "Log level (debug, info, warn, error)")
	rebootMethod = flag.String(agent.FlagRebootMethod, agent.DefaultRebootMethod,
		"Method to use for self-fencing (panic, systemctl-reboot, none)")
	metricsPort = flag.Int(agent.FlagMetricsPort, agent.DefaultMetricsPort,
		"Port for Prometheus metrics endpoint")
	staleNodeTimeout = flag.Duration(agent.FlagStaleNodeTimeout, 1*time.Hour,
		"Timeout for considering nodes stale and removing them from slot mapping")
	detectOnlyMode = flag.Bool(agent.FlagDetectOnlyMode, false,
		"When true, disarm watchdog and do not remediate (detect and set node conditions only)")
	sbrConfigNameFlag = flag.String(agent.FlagSBRConfigName, agent.DefaultSBRConfigName,
		"Name of the StorageBasedRemediationConfig CR that owns this agent. "+
			"Set by the controller via the DaemonSet pod spec. If empty, the agent falls back "+
			"to discovering it by listing config objects in its namespace.")
	journalEnabled = flag.Bool(agent.FlagJournalEnabled, false,
		"Enable the node-local host-state journal. Set by the controller from the "+
			"configuration's volume mode; when false, no journal is opened and every "+
			"journal write becomes a no-op.")
	bootUnitEnabled = flag.Bool(agent.FlagBootUnitEnabled, false,
		"Install and gate the pre-kubelet self-cordon boot unit. Set by the controller "+
			"from the configuration's boot enablement; when false, the agent writes nothing "+
			"to the host's systemd or state directories for the unit.")
	bootUnitTimeoutFlag = flag.Duration(agent.FlagBootUnitTimeout, 0,
		"Positive boot-unit timeout. Required when boot-unit-enabled is true.")
	autonomousRebootRecoveryPeriodFlag = flag.Duration(agent.FlagAutonomousRebootRecoveryPeriod, 5*time.Minute,
		"How long this node's storage must stay healthy before the agent releases the boot "+
			"unit's cordon when no remediation CR ever claimed the node. Set by the controller "+
			"from the configuration; the default matches the API default.")
	totalOutageGracePeriodFlag = flag.Duration(agent.FlagTotalOutageGracePeriod, v1alpha1.DefaultTotalOutageGracePeriod,
		"How long the combined storage-plus-API outage must persist before the BlockPerNode "+
			"agent may commit an autonomous reset. Set by the controller from the configuration; "+
			"the default matches the API default.")

	// I/O timeout configuration
	ioTimeout = flag.Duration(agent.FlagIOTimeout, agent.IoTimeout,
		"Timeout for I/O operations (prevents indefinite hanging when storage becomes unresponsive)")

	blockPerNode = flag.Bool(agent.FlagBlockPerNode, false,
		"Use the private per-node probe runtime (BlockPerNode mode)")

	watchdogTestOnly = flag.Bool(agent.FlagWatchdogTestOnly, false,
		"Allow a non-watchdog test device; the production DaemonSet never sets this")

	// Init mode: initialize block device superblock and exit
	initMode = flag.Bool(agent.FlagInit, false,
		"Initialize block device with V1 superblock and exit (used by init job)")

	// Previous fencing message flag
	previousFenceMessage = false
)

const (
	// SBRNodeIDOffset is the offset where node ID is written in the SBR device
	SBRNodeIDOffset = 0
	// MaxNodeNameLength is the maximum length for a node name in SBR device
	MaxNodeNameLength = 256
	// DefaultNodeID is the placeholder node ID used when none is specified
	DefaultNodeID = 1

	// bootUnitSetupTimeout bounds the one-time boot-unit reconciliation at
	// agent start. It covers a local file copy, a systemctl call through the
	// host namespace, and one Node read — a minute is generous for all three,
	// and the work must never hold up watchdog startup for longer.
	bootUnitSetupTimeout = 60 * time.Second

	// Retry configuration constants for SBR Agent operations
	// MaxCriticalRetries is the maximum number of retry attempts for critical operations
	MaxCriticalRetries = 3
	// InitialCriticalRetryDelay is the initial delay between critical operation retries
	InitialCriticalRetryDelay = 200 * time.Millisecond
	// MaxCriticalRetryDelay is the maximum delay between critical operation retries
	MaxCriticalRetryDelay = 2 * time.Second
	// CriticalRetryBackoffFactor is the exponential backoff factor for critical operation retries
	CriticalRetryBackoffFactor = 2.0

	// FailureCountResetInterval is the interval after which failure counts are reset
	FailureCountResetInterval = 10 * time.Minute
	// SBRDefaultTimeoutSec used to calculate the heartbeat, would use SBR_TIMEOUT_SECONDS var if exist
	SBRDefaultTimeoutSec = 30

	// File locking constants
	// FileLockTimeout is the maximum time to wait for acquiring a file lock
	FileLockTimeout = 5 * time.Second
	// FileLockRetryInterval is the interval between file lock acquisition attempts
	FileLockRetryInterval = 100 * time.Millisecond

	// SBRAgentRemediationGraceAnnotationKey is written on the Node right before deleting
	// an SBR-agent remediation to provide a grace period for sbr-agent to start running on the node and report health, before re-creating a new remediation.
	SBRAgentRemediationGraceAnnotationKey = "medik8s.io/sbr-remediation-grace-at"
	// SBRAgentRemediationGracePeriod is the minimum time to wait between deletion and re-creation.
	SBRAgentRemediationGracePeriod = 3 * time.Minute

	// RemediationCheckTimeout is the timeout for checking if a StorageBasedRemediation CR exists
	// when SBR is unhealthy; used to avoid blocking the watchdog loop.
	RemediationCheckTimeout = 5 * time.Second
)

// sbrUnhealthyConditionStaleAge is the duration after which SBRStorageUnhealthy=True is
// considered stale and we set it to Unknown so NHC removes its remediation and the node agent
// can run and report healthy. Set at startup to (MaxConsecutiveFailures+1)*heartbeatInterval + RemediationCheckTimeout:
// we wait long enough for the unhealthy node to self-fence (e.g. after MaxConsecutiveFailures missed heartbeats),
// plus one heartbeat buffer, plus time for the remediation CR API check.
var sbrUnhealthyConditionStaleAge time.Duration

var (
	// MaxConsecutiveFailures defaults to agent; main overwrites after flag.Parse from CLI/operator.
	MaxConsecutiveFailures = agent.DefaultMaxConsecutiveFailures
)

// Global logger instance
var logger logr.Logger

// Reboot method constants
const (
	RebootMethodPanic           = "panic"
	RebootMethodSystemctlReboot = "systemctl-reboot"
	RebootMethodNone            = "none"
)

// Event reasons for agent recorder (used in agent and tests)
const (
	EventFieldReason = "Reason" // Event field name for use in tests with HaveField

	EventReasonSelfFenceInitiated            = "SelfFenceInitiated"            // Emitted when the agent triggers self-fence (reboot/panic)
	EventReasonSBRUnhealthyWatchdogTimeout   = "SBRUnhealthyWatchdogTimeout"   // Emitted when SBR unhealthy and remediation CR exists, skipping pet
	EventReasonSBRUnhealthySkipPetAPIError   = "SBRUnhealthySkipPetAPIError"   // Emitted when SBR unhealthy and remediation CR check failed (API error), skipping pet
	EventReasonSBRUnhealthyDetectOnly        = "SBRUnhealthyDetectOnly"        // Emitted in detect-only mode when SBR becomes unhealthy (watchdog disarmed)
	EventReasonSelfFenceAbortedNoRemediation = "SelfFenceAbortedNoRemediation" // Emitted when self-fence aborted because no StorageBasedRemediation CR exists
	// Emitted when trusted history shows the current outage's autonomous
	// attempt is consumed (design §5.6); the watchdog keeps being fed.
	EventReasonBudgetExhausted       = budget.ReasonBudgetExhausted
	EventReasonWatchdogPetFailed     = "WatchdogPetFailed"     // Emitted when watchdog pet failures exceed threshold
	EventReasonRebootDecisionResumed = "RebootDecisionResumed" // Emitted when a reboot decision from the current boot is resumed at agent start
	EventReasonRejoinCordonHeld      = "RejoinCordonHeld"      // Emitted when the agent first observes this node held by the boot unit's keyed cordon
	EventReasonSBRWriteFailed        = "SBRWriteFailed"        // Emitted when SBR device write failures exceed threshold
	EventReasonHeartbeatWriteFailed  = "HeartbeatWriteFailed"  // Emitted when heartbeat write failures exceed threshold
	EventReasonFenceMessageDetected  = "FenceMessageDetected"  // Emitted when a fence message is read from the agent's own slot

	// The API reachability classification during a storage outage. One
	// event per state change, never per evaluation.
	// Unreachable: transport-level failure while storage is unhealthy.
	// Degraded: credential, certificate, configuration or authorization
	// failure - never outage evidence. IdentityMismatch: the own Node is
	// absent or was replaced. Recovered closes a reported classification.
	EventReasonAPIOutageUnreachable = "APIUnreachableDuringStorageOutage"
	EventReasonAPIOutageDegraded    = "APIOutageDegraded"
	EventReasonAPIIdentityMismatch  = "APIOutageIdentityMismatch"
	EventReasonAPIOutageRecovered   = "APIOutageRecovered"
)

// metricsOnce ensures metrics are only registered once
var metricsOnce sync.Once

// initializeLogger initializes the structured logger with the specified log level
func initializeLogger(level string) error {
	// Parse log level
	var zapLevel zapcore.Level
	switch level {
	case "debug":
		zapLevel = zapcore.DebugLevel
	case "info":
		zapLevel = zapcore.InfoLevel
	case "warn", "warning":
		zapLevel = zapcore.WarnLevel
	case "error":
		zapLevel = zapcore.ErrorLevel
	default:
		return fmt.Errorf("invalid log level: %s (valid: debug, info, warn, error)", level)
	}

	// Create zap config
	config := zap.NewProductionConfig()
	config.Level = zap.NewAtomicLevelAt(zapLevel)
	config.Development = false
	config.Encoding = "json"
	config.EncoderConfig.TimeKey = "timestamp"
	config.EncoderConfig.LevelKey = "level"
	config.EncoderConfig.MessageKey = "message"
	config.EncoderConfig.CallerKey = "caller"
	config.EncoderConfig.StacktraceKey = "stacktrace"
	config.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder
	config.EncoderConfig.EncodeLevel = zapcore.LowercaseLevelEncoder
	config.EncoderConfig.EncodeCaller = zapcore.ShortCallerEncoder

	// Build the logger
	zapLogger, err := config.Build()
	if err != nil {
		return fmt.Errorf("failed to build logger: %w", err)
	}

	// Create logr logger from zap
	logger = zapr.NewLogger(zapLogger)

	return nil
}

// Prometheus metrics definitions
var (
	// sbr_agent_status_healthy: 1 if the agent is healthy, 0 otherwise
	// This metric indicates overall agent health including watchdog and SBR device access
	agentHealthyGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "sbr_agent_status_healthy",
		Help: "SBR Agent health status (1 = healthy, 0 = unhealthy)",
	})

	// sbr_device_io_errors_total: Total number of I/O errors with shared SBR device
	// This metric tracks all I/O operation failures when interacting with the SBR device
	sbrIOErrorsCounter = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "sbr_device_io_errors_total",
		Help: "Total number of I/O errors encountered when interacting with the shared SBR device",
	})

	// sbr_watchdog_pets_total: Total number of successful watchdog pets
	// This metric counts how many times the kernel watchdog has been successfully petted
	watchdogPetsCounter = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "sbr_watchdog_pets_total",
		Help: "Total number of times the local kernel watchdog has been successfully petted",
	})

	// sbr_reboot_decisions_resumed_total: Total number of reboot decisions
	// resumed at agent start because the recorded boot never changed. A rising
	// value with no boot change means the host is not resetting: the decision
	// is kept and watchdog petting is withheld, so the node needs attention.
	rebootDecisionsResumedCounter = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "sbr_reboot_decisions_resumed_total",
		Help: "Total number of reboot decisions resumed after an agent restart in the same boot",
	})

	// sbr_peer_status: Current liveness status of each peer node
	// This metric uses labels to track the status of each peer node in the cluster
	peerStatusGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "sbr_peer_status",
		Help: "Current liveness status of each peer node (1 = alive, 0 = unhealthy/down)",
	}, []string{"node_id", "node_name", "status"})

	// sbr_self_fenced_total: Total number of self-fence initiations
	// This metric counts how many times this agent has initiated self-fencing
	selfFencedCounter = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "sbr_self_fenced_total",
		Help: "Total number of times the agent has initiated a self-fence",
	})

	// sbr_boot_unit_setup_failed_total: Times the pre-kubelet self-cordon unit
	// could not be installed, verified or cleaned up on this node. A non-zero
	// value means this node would boot without pre-kubelet self-cordon, which
	// is degraded rejoin protection — the agent still fences normally.
	bootUnitSetupFailed = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "sbr_boot_unit_setup_failed_total",
		Help: "Total number of failed attempts to reconcile the pre-kubelet self-cordon unit on this node",
	})

	// sbr_rejoin_cordon_held: 1 while this node is held by the boot unit's
	// keyed cordon after a rejoin (SBRRejoinPending), 0 otherwise. A node
	// held for long needs attention: with an active CR a peer releases it at
	// CR cleanup, and without one this agent releases it after sustained
	// healthy storage — a value stuck at 1 means neither happened.
	rejoinCordonHeldGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "sbr_rejoin_cordon_held",
		Help: "1 while this node is held by the boot unit's keyed cordon (SBRRejoinPending), 0 otherwise",
	})
)

// peerStatus represents the status of a peer node
type peerStatus struct {
	NodeID        uint16    `json:"nodeId"`
	LastTimestamp uint64    `json:"lastTimestamp"`
	LastSequence  uint64    `json:"lastSequence"`
	LastSeen      time.Time `json:"lastSeen"`
	IsHealthy     bool      `json:"isHealthy"`
}

// peerMonitor manages tracking of peer node states
type peerMonitor struct {
	peers             map[uint16]*peerStatus
	peersMutex        sync.RWMutex
	sbrTimeoutSeconds uint
	ownNodeID         uint16
	nodeManager       *sbdprotocol.NodeManager
	logger            logr.Logger
}

// newPeerMonitor creates a new peer monitor instance
func newPeerMonitor(sbrTimeoutSeconds uint, ownNodeID uint16,
	nodeManager *sbdprotocol.NodeManager, logger logr.Logger) *peerMonitor {
	return &peerMonitor{
		peers:             make(map[uint16]*peerStatus),
		sbrTimeoutSeconds: sbrTimeoutSeconds,
		ownNodeID:         ownNodeID,
		nodeManager:       nodeManager,
		logger:            logger.WithName("peer-monitor"),
	}
}

// updatePeer updates the status of a peer node
func (pm *peerMonitor) updatePeer(nodeID uint16, timestamp, sequence uint64) {
	pm.peersMutex.Lock()
	defer pm.peersMutex.Unlock()

	now := time.Now()

	// Get or create peer status
	peer, exists := pm.peers[nodeID]
	if !exists {
		peer = &peerStatus{
			NodeID:    nodeID,
			IsHealthy: true,
		}
		pm.peers[nodeID] = peer

		// Try to get node name for logging
		nodeName := "unknown"
		if pm.nodeManager != nil {
			// Ensure we have the latest node map from disk
			if err := pm.nodeManager.ReloadFromDevice(); err != nil {
				pm.logger.Error(err, "Failed to reload node map from device", "nodeID", nodeID)
			}
			if name, found := pm.nodeManager.GetNodeForNodeID(nodeID); found {
				nodeName = name
			}
		}

		pm.logger.Info("Discovered new peer node",
			"nodeID", nodeID,
			"nodeName", nodeName,
			"timestamp", timestamp,
			"sequence", sequence)
	}

	// Check if this is a newer heartbeat
	isNewer := false
	if timestamp > peer.LastTimestamp {
		isNewer = true
	} else if timestamp == peer.LastTimestamp && sequence > peer.LastSequence {
		isNewer = true
	}

	if isNewer {
		// Update peer status
		wasHealthy := peer.IsHealthy
		peer.LastTimestamp = timestamp
		peer.LastSequence = sequence
		peer.LastSeen = now
		peer.IsHealthy = true

		// Update Prometheus metrics
		pm.updatePeerMetrics(nodeID, peer.IsHealthy)

		// Log status change
		if !wasHealthy {
			pm.logger.Info("Peer node recovered to healthy status",
				"nodeID", nodeID,
				"timestamp", timestamp,
				"sequence", sequence,
				"lastSeen", peer.LastSeen)
		} else {
			pm.logger.V(1).Info("Updated peer node heartbeat",
				"nodeID", nodeID,
				"timestamp", timestamp,
				"sequence", sequence,
				"lastSeen", peer.LastSeen)
		}
	}
}

// checkPeerLiveness checks which peers are still alive based on timeout
func (pm *peerMonitor) checkPeerLiveness() {
	pm.peersMutex.Lock()
	defer pm.peersMutex.Unlock()

	now := time.Now()
	heartbeatInterval := time.Duration(pm.sbrTimeoutSeconds) / 2 * time.Second
	timeout := heartbeatInterval * time.Duration(MaxConsecutiveFailures)

	for peerNodeID, peer := range pm.peers {
		timeSinceLastSeen := now.Sub(peer.LastSeen)
		wasHealthy := peer.IsHealthy

		// Consider peer unhealthy if we haven't seen a heartbeat within timeout
		peer.IsHealthy = timeSinceLastSeen <= timeout
		// Update metrics if status changed
		if wasHealthy != peer.IsHealthy {
			pm.updatePeerMetrics(peerNodeID, peer.IsHealthy)
		}

		// Log status change
		if wasHealthy && !peer.IsHealthy {
			pm.logger.Error(nil, "Peer node became unhealthy",
				"nodeID", peerNodeID,
				"timeSinceLastSeen", timeSinceLastSeen,
				"timeout", timeout,
				"lastTimestamp", peer.LastTimestamp,
				"lastSequence", peer.LastSequence)
		} else if !wasHealthy && peer.IsHealthy {
			pm.logger.Info("Peer node recovered to healthy status",
				"nodeID", peerNodeID,
				"timeSinceLastSeen", timeSinceLastSeen,
				"lastTimestamp", peer.LastTimestamp,
				"lastSequence", peer.LastSequence)
		}
	}
}

// getPeerStatus returns a copy of the current peer status map
func (pm *peerMonitor) getPeerStatus() map[uint16]*peerStatus {
	pm.peersMutex.RLock()
	defer pm.peersMutex.RUnlock()

	// Return a deep copy to avoid race conditions
	result := make(map[uint16]*peerStatus)
	for nodeID, peer := range pm.peers {
		result[nodeID] = &peerStatus{
			NodeID:        peer.NodeID,
			LastTimestamp: peer.LastTimestamp,
			LastSequence:  peer.LastSequence,
			LastSeen:      peer.LastSeen,
			IsHealthy:     peer.IsHealthy,
		}
	}
	return result
}

// getHealthyPeerCount returns the number of healthy peers
func (pm *peerMonitor) getHealthyPeerCount() int {
	pm.peersMutex.RLock()
	defer pm.peersMutex.RUnlock()

	count := 0
	for _, peer := range pm.peers {
		if peer.IsHealthy {
			count++
		}
	}
	return count
}

// updatePeerMetrics updates Prometheus metrics for peer status
func (pm *peerMonitor) updatePeerMetrics(nodeID uint16, isHealthy bool) {
	nodeIDStr := fmt.Sprintf("%d", nodeID)
	nodeName := fmt.Sprintf("node-%d", nodeID) // Simple node name mapping

	// Set the metric value based on health status
	if isHealthy {
		peerStatusGaugeVec.WithLabelValues(nodeIDStr, nodeName, "alive").Set(1)
		peerStatusGaugeVec.WithLabelValues(nodeIDStr, nodeName, "unhealthy").Set(0)
	} else {
		peerStatusGaugeVec.WithLabelValues(nodeIDStr, nodeName, "alive").Set(0)
		peerStatusGaugeVec.WithLabelValues(nodeIDStr, nodeName, "unhealthy").Set(1)
	}
}

// generateFenceDevicePath creates the fence device path from the heartbeat device path
// by appending the fence device suffix from agent constants
func generateFenceDevicePath(heartbeatDevicePath string) string {
	return heartbeatDevicePath + agent.SharedStorageFenceDeviceSuffix
}

// SBRAgent represents the main SBR agent with self-fencing capabilities
type SBRAgent struct {
	trust               *boundary.Trust
	recorderObject      runtime.Object
	recorder            record.EventRecorder
	watchdog            mocks.WatchdogInterface
	heartbeatDevice     mocks.BlockDeviceInterface // Device used for heartbeat messages
	fenceDevice         mocks.BlockDeviceInterface // Device used for fence messages
	heartbeatDevicePath string                     // Path to heartbeat device
	fenceDevicePath     string                     // Path to fence device
	nodeName            string
	nodeID              uint16
	petInterval         time.Duration
	sbrUpdateInterval   time.Duration
	heartbeatInterval   time.Duration
	peerCheckInterval   time.Duration
	rebootMethod        string
	ioTimeout           time.Duration
	ctx                 context.Context
	cancel              context.CancelFunc
	sbrHealthy          bool
	sbrHealthyMutex     sync.RWMutex
	lastHeartbeatTime   time.Time // guarded by sbrHealthyMutex; independent of blocked storage operations
	heartbeatSequence   uint64
	heartbeatSeqMutex   sync.Mutex
	peerMonitor         *peerMonitor
	selfFenceDetected   bool
	selfFenceMutex      sync.RWMutex
	metricsPort         int
	metricsServer       *http.Server

	// Node mapping for hash-based slot assignment (always enabled)
	nodeManager      *sbdprotocol.NodeManager // Shared node manager for both devices
	nodeManagerStop  chan struct{}
	staleNodeTimeout time.Duration

	// peerMonitorDone closes when the peer monitor loop exits; Stop joins
	// it so no loop tick can outlive the agent's shutdown and race
	// whatever happens after (device closes, test teardown).
	peerMonitorDone chan struct{}
	// peerMonitorStarted reports that the peer monitor loop was launched.
	// Stop joins ONLY a started loop: an agent whose loop never ran
	// (constructed without Start - the unit-test helpers, or a heartbeat
	// path that stays unset) has a done channel nobody will ever close,
	// and waiting on it would stall every stop for the full bound. The
	// flag is set before the goroutine launches - and again as the loop's
	// first statement, so direct launches join too.
	peerMonitorStarted atomic.Bool

	// Failure tracking and retry configuration
	watchdogFailureCount  int
	sbrFailureCount       int
	heartbeatFailureCount int
	lastFailureReset      time.Time
	failureCountMutex     sync.RWMutex
	retryConfig           retry.Config

	// Kubernetes client for StorageBasedRemediation CR watching and fencing coordination
	k8sClient  client.Client
	restConfig *rest.Config

	// Controller manager for StorageBasedRemediation reconciliation
	controllerManager manager.Manager

	// Namespace for controller reconciliation (configurable for testing)
	controllerNamespace string

	// sbrConfigName is the name of the StorageBasedRemediationConfig CR that owns this agent
	sbrConfigName string

	// sbrConfigNamespace is the namespace of the StorageBasedRemediationConfig CR that owns this
	// agent. Note this is distinct from controllerNamespace, which is only a controller-name
	// suffix used to avoid name collisions between controllers sharing a manager in tests.
	sbrConfigNamespace string

	// detectOnlyMode when true disables remediation: watchdog is not armed, self-fence is never executed
	detectOnlyMode bool

	// journal is the node-local state file the pre-kubelet boot unit reads.
	// It is nil when main could not open the state root; the record* helpers
	// are then no-ops, because the journal is diagnostic and best effort and
	// must never keep this agent from fencing.
	journal *bootunit.Journal

	// journalIOMutex guards journalLastIOOK and storageHealthySince, the
	// storage-outcome state shared between the heartbeat loop (producer)
	// and the rejoin-release logic (consumer). journalLastIOOK records only
	// changes: the boot unit reads the newest entry, so recording every
	// heartbeat would add a node-local write per interval and tell it
	// nothing new. Nil means no outcome has been recorded yet in this
	// process.
	journalIOMutex  sync.Mutex
	journalLastIOOK *bool

	// storageHealthySince is when this process last transitioned to healthy
	// storage (successful heartbeat writes). Zero means unhealthy or not yet
	// observed: the rejoin-cordon release requires it to have stayed healthy
	// for autonomousRebootRecoveryPeriod — the same evidence standard,
	// inverted, that authorizes an autonomous reboot attempt. Guarded by
	// journalIOMutex.
	storageHealthySince time.Time

	// autonomousRebootRecoveryPeriod is how long fresh storage evidence must
	// stay healthy before the agent releases the boot unit's cordon when no
	// remediation CR ever claimed the node. Set from the controller-derived
	// flag; the default matches the API default.
	autonomousRebootRecoveryPeriod time.Duration

	// bootUnitEnabled reports whether the pre-kubelet boot unit is deployed
	// for this agent's configuration (BlockPerNode today). It gates the
	// rejoin-release loop: only a node with the unit can carry its keyed
	// cordon.
	bootUnitEnabled bool

	// rejoinCordonHeld is the last state the release loop observed for the
	// boot unit's keyed cordon, used to emit the held event exactly once per
	// transition. Only the release loop touches it.
	rejoinCordonHeld bool

	// verdictWriteMutex serializes recordStorageVerdict's journal writes.
	// Verdict transitions are decided under sbrHealthyMutex, so their call
	// order is the true transition order; serializing the (bounded, best
	// effort) writes preserves that order on disk, preventing a stalled
	// older write from landing after a newer one and leaving the journal
	// with a stale verdict. It is NOT held while sbrHealthyMutex is held:
	// the disk I/O stays outside the health lock.
	verdictWriteMutex sync.Mutex

	// unrecordedVerdict is the latest storage-verdict transition whose
	// journal recording the single-op admission refused while another
	// admitted operation ran (ErrJournalBusy / ErrJournalWaitExpired): a
	// short overlap that a blocking store would have serialized away, and
	// the evidence gap the boot unit must not inherit for a whole boot.
	// The entry is retried on every later observation until it lands or a
	// non-busy failure gives it up; a later, different verdict replaces it
	// so an obsolete transition is never replayed. Guarded by
	// verdictWriteMutex; nil means every verdict the disk accepted - or
	// conclusively failed to accept - is settled.
	unrecordedVerdict    *nodestate.ConditionEntry
	unrecordedVerdictSeq uint64

	// verdictSeq is the monotonic sequence of the newest DECIDED verdict
	// transition, assigned under sbrHealthyMutex at decision time. The
	// recording path enforces it under verdictWriteMutex, so concurrent
	// transitions can interleave their locks freely without the disk ever
	// seeing an older transition land after a newer one.
	verdictSeq uint64

	// lastRecordedVerdictSeq is the sequence of the newest verdict
	// transition that a recording attempt actually RECORDED, guarded by
	// verdictWriteMutex. A transition whose sequence is older is dropped
	// at the recording boundary: a newer decision already holds the
	// evidence slot.
	lastRecordedVerdictSeq uint64

	// budgetLedger is the reset-budget authority (design §5.6): it refuses
	// a second autonomous reboot attempt in the same outage and clears the
	// outage only after sustained storage recovery. Nil outside BlockPerNode
	// (no journal); charged under fenceExecMutex, observed from the
	// heartbeat path — the ledger serializes itself.
	budgetLedger *budget.Ledger

	// budgetRefusalReported latches the once-per-outage BudgetExhausted
	// report. The watchdog loop evaluates every tick, so an unlatched event
	// would flood the API with identical warnings for as long as storage
	// stays unhealthy. It re-arms when the budget permits again.
	budgetRefusalReported atomic.Bool

	// fenceExecMutex serializes executeSelfFencing: exactly one caller owns
	// the decision check, the best-effort recordFenceDecision attempt and
	// the reboot. Concurrent callers (the watchdog loop and the peer
	// monitor's fence-message path) stand down instead of racing two
	// incidents or two reboot sequences.
	fenceExecMutex sync.Mutex

	// nodeUID is this Node object's UID, read once at start-up. A reboot
	// decision is bound to it so a replaced Node — whose workloads the cluster
	// has already forgotten — cannot be cordoned on the strength of a decision
	// made for its predecessor. It is cached rather than fetched when needed:
	// the moment the decision is written is the moment the API may be
	// unreachable.
	nodeUID string

	// fenceDecisionRecorded latches the journal write in the self-fence path.
	// The path is entered once, but the latch makes that a property of the code
	// rather than of the call graph.
	fenceDecisionRecorded bool

	// blockMode is true when the device has a valid superblock (RWX block volume).
	// In block mode, heartbeat/fence I/O goes through OffsetDevice adapters and
	// the node map is stored on the block device instead of a file.
	blockMode bool

	// rawDevice holds the underlying block device when in block mode, used for
	// superblock re-reads (quiesce checking) and BlockNodeMapStore I/O.
	// Nil in filesystem mode. Never call Close() on rawDevice directly —
	// use deviceCloser instead.
	rawDevice *blockdevice.Device

	// deviceCloser manages the shared close for the underlying block device.
	// All adapters (heartbeatDevice, fenceDevice) and cleanup code use this
	// to ensure the device is closed exactly once.
	deviceCloser *blockformat.SharedCloser

	// Block mode pre-allocated O_DIRECT-aligned I/O buffers.
	// Used only when blockMode == true. Allocated once in
	// initializeBlockModeDevices. Each buffer has exactly one serialized
	// consumer goroutine (heartbeatLoop or peerMonitorLoop).
	heartbeatSlotBuf []byte // DirectIOAlloc(BlockSlotSize) — own heartbeat writes
	peerReadBuf      []byte // DirectIOAlloc(BlockSlotSize) — peer heartbeat reads
	fenceWriteBuf    []byte // DirectIOAlloc(BlockSlotSize) — fence message writes
	fenceReadBuf     []byte // DirectIOAlloc(BlockSlotSize) — fence slot reads
}

// slotSize returns the per-slot I/O size: BlockSlotSize (4096) in block mode,
// SBD_SLOT_SIZE (512) in filesystem mode.
func (s *SBRAgent) slotSize() int64 {
	if s.blockMode {
		return blockformat.BlockSlotSize
	}
	return sbdprotocol.SBD_SLOT_SIZE
}

// slotOffset returns the byte offset for the given node's slot.
// In block mode the design packs slots starting at position 0:
//
//	slot_offset = (nodeID - 1) * BlockSlotSize
//
// so 255 nodeIDs (1–255) fit exactly in 255 * BlockSlotSize bytes.
// In filesystem mode nodeID is used directly (slot 0 is simply unused).
func (s *SBRAgent) slotOffset(nodeID uint16) int64 {
	if s.blockMode {
		return int64(nodeID-1) * s.slotSize()
	}
	return int64(nodeID) * s.slotSize()
}

// NewSBRAgentWithWatchdog creates a new SBR agent with a provided watchdog interface.
// When detectOnlyMode is true, the watchdog is not used for remediation (e.g. pass a no-op mock to disarm).
func NewSBRAgentWithWatchdog(
	trust *boundary.Trust,
	wd mocks.WatchdogInterface,
	heartbeatDevicePath, nodeName, clusterName string,
	nodeID uint16,
	petInterval, sbrUpdateInterval, heartbeatInterval, peerCheckInterval time.Duration,
	sbrTimeoutSeconds uint,
	rebootMethod string,
	metricsPort int,
	staleNodeTimeout time.Duration,
	fileLockingEnabled bool,
	ioTimeout time.Duration,
	k8sClient client.Client,
	restConfig *rest.Config,
	controllerNamespace string,
	detectOnlyMode bool,
) (*SBRAgent, error) {
	if trust == nil {
		return nil, fmt.Errorf("agent requires namespace trust")
	}
	// Input validation
	if wd == nil {
		return nil, fmt.Errorf("watchdog interface cannot be nil")
	}
	if !detectOnlyMode && wd.Path() == "" {
		return nil, fmt.Errorf("watchdog path cannot be empty")
	}

	if heartbeatDevicePath == "" {
		return nil, fmt.Errorf("heartbeat device path cannot be empty")
	}
	if nodeName == "" {
		return nil, fmt.Errorf("node name cannot be empty")
	}
	if nodeID == 0 || nodeID > 255 {
		return nil, fmt.Errorf("node ID must be between 1 and 255, got %d", nodeID)
	}

	// Generate fence device path from heartbeat device path
	fenceDevicePath := generateFenceDevicePath(heartbeatDevicePath)

	if k8sClient == nil {
		return nil, fmt.Errorf("k8s client cannot be nil")
	}

	// Validate timing parameters
	if petInterval <= 0 {
		return nil, fmt.Errorf("pet interval must be positive, got %v", petInterval)
	}
	if rebootMethod != RebootMethodPanic &&
		rebootMethod != RebootMethodSystemctlReboot &&
		rebootMethod != RebootMethodNone {
		return nil, fmt.Errorf("invalid reboot method '%s', must be '%s', '%s', or '%s'",
			rebootMethod, RebootMethodPanic, RebootMethodSystemctlReboot, RebootMethodNone)
	}
	if metricsPort <= 0 || metricsPort > 65535 {
		return nil, fmt.Errorf("metrics port must be between 1 and 65535, got %d", metricsPort)
	}
	if sbrUpdateInterval <= 0 {
		return nil, fmt.Errorf("SBR update interval must be positive")
	}
	if heartbeatInterval <= 0 {
		return nil, fmt.Errorf("heartbeat interval must be positive")
	}
	if peerCheckInterval <= 0 {
		return nil, fmt.Errorf("peer check interval must be positive")
	}

	// Create context for the agent
	ctx, cancel := context.WithCancel(context.Background())

	// Initialize retry configuration
	retryConfig := retry.Config{
		MaxRetries:    MaxCriticalRetries,
		InitialDelay:  InitialCriticalRetryDelay,
		MaxDelay:      MaxCriticalRetryDelay,
		BackoffFactor: CriticalRetryBackoffFactor,
	}

	sbrAgent := &SBRAgent{
		trust:               trust,
		watchdog:            wd,
		heartbeatDevicePath: heartbeatDevicePath,
		fenceDevicePath:     fenceDevicePath,
		nodeName:            nodeName,
		nodeID:              nodeID,
		petInterval:         petInterval,
		sbrUpdateInterval:   sbrUpdateInterval,
		heartbeatInterval:   heartbeatInterval,
		peerCheckInterval:   peerCheckInterval,
		rebootMethod:        rebootMethod,
		ioTimeout:           ioTimeout,
		ctx:                 ctx,
		cancel:              cancel,
		// peerMonitorDone closes when the peer monitor loop exits; Stop
		// joins it so no loop tick can outlive the agent's shutdown and
		// race whatever happens after (device closes, test teardown).
		peerMonitorDone:     make(chan struct{}),
		sbrHealthy:          false,
		heartbeatSequence:   0,
		selfFenceDetected:   false,
		metricsPort:         metricsPort,
		nodeManagerStop:     make(chan struct{}),
		detectOnlyMode:      detectOnlyMode,
		staleNodeTimeout:    staleNodeTimeout,
		lastFailureReset:    time.Now(),
		retryConfig:         retryConfig,
		k8sClient:           k8sClient,
		restConfig:          restConfig,
		controllerManager:   nil, // Will be initialized below
		controllerNamespace: controllerNamespace,
		recorder:            nil,
		recorderObject:      nil,
	}

	// Initialize heartbeat and fence devices
	if err := sbrAgent.initializeSBRDevices(); err != nil {
		sbrAgent.cancel()
		return nil, fmt.Errorf("failed to initialize SBR devices: %w", err)
	}

	// Initialize node managers for consistent slot assignment on both devices
	if err := sbrAgent.initializeNodeManagers(clusterName, fileLockingEnabled); err != nil {
		sbrAgent.cancel()
		if sbrAgent.heartbeatDevice != nil {
			if closeErr := sbrAgent.heartbeatDevice.Close(); closeErr != nil {
				logger.Error(closeErr, "Failed to close heartbeat device during cleanup")
			}
		}
		if sbrAgent.fenceDevice != nil {
			if closeErr := sbrAgent.fenceDevice.Close(); closeErr != nil {
				logger.Error(closeErr, "Failed to close fence device during cleanup")
			}
		}
		return nil, fmt.Errorf("failed to initialize node managers: %w", err)
	}

	// Initialize the PeerMonitor
	sbrAgent.peerMonitor = newPeerMonitor(sbrTimeoutSeconds, nodeID, sbrAgent.nodeManager, logger)

	// Initialize metrics
	sbrAgent.initMetrics()

	podNamespace := os.Getenv("POD_NAMESPACE")
	if *sbrConfigNameFlag != "" {
		sbrAgent.sbrConfigName = *sbrConfigNameFlag
		sbrAgent.sbrConfigNamespace = podNamespace
		sbrConfig := &v1alpha1.StorageBasedRemediationConfig{}
		if err := sbrAgent.k8sClient.Get(
			sbrAgent.ctx,
			client.ObjectKey{Name: *sbrConfigNameFlag, Namespace: podNamespace},
			sbrConfig,
		); err != nil {
			logger.Error(err, "Failed to get StorageBasedRemediationConfig",
				"name", *sbrConfigNameFlag, "namespace", podNamespace)
			sbrAgent.recorderObject = nil
		} else {
			sbrAgent.recorderObject = sbrConfig
		}
	} else {
		logger.Info("No sbr-config-name flag set, falling back to namespace discovery",
			"namespace", podNamespace)
		sbrConfigs := &v1alpha1.StorageBasedRemediationConfigList{}
		if err := sbrAgent.k8sClient.List(
			sbrAgent.ctx,
			sbrConfigs,
			client.InNamespace(podNamespace),
		); err != nil {
			logger.Error(err, "Failed to list StorageBasedRemediationConfig objects")
		} else if len(sbrConfigs.Items) > 0 {
			sbrAgent.recorderObject = &sbrConfigs.Items[0]
			sbrAgent.sbrConfigName = sbrConfigs.Items[0].Name
			sbrAgent.sbrConfigNamespace = sbrConfigs.Items[0].Namespace
		} else {
			logger.Info("No StorageBasedRemediationConfig found in namespace", "namespace", podNamespace)
			sbrAgent.recorderObject = nil
		}
	}

	if err := sbrAgent.initializeControllerManager(); err != nil {
		return nil, fmt.Errorf("failed to initialize controller manager: %w", err)
	}
	sbrAgent.recorder = sbrAgent.controllerManager.GetEventRecorderFor("sbr-agent")
	if sbrAgent.recorder != nil && sbrAgent.recorderObject != nil {
		sbrAgent.recorder.Eventf(
			sbrAgent.recorderObject,
			"Normal",
			"AgentCreated",
			"Agent activated on %s",
			sbrAgent.nodeName,
		)
	}

	return sbrAgent, nil
}

// initMetrics initializes Prometheus metrics and starts the metrics server
func (s *SBRAgent) initMetrics() {
	// Register all metrics with the default registry only once
	metricsOnce.Do(func() {
		prometheus.MustRegister(agentHealthyGauge)
		prometheus.MustRegister(sbrIOErrorsCounter)
		prometheus.MustRegister(watchdogPetsCounter)
		prometheus.MustRegister(rebootDecisionsResumedCounter)
		prometheus.MustRegister(peerStatusGaugeVec)
		prometheus.MustRegister(selfFencedCounter)
		prometheus.MustRegister(bootUnitSetupFailed)
		prometheus.MustRegister(rejoinCordonHeldGauge)
	})

	// Initialize agent healthy status to 1 (healthy by default)
	agentHealthyGauge.Set(1)

	// Set up the HTTP server for metrics
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())

	s.metricsServer = &http.Server{
		Addr:    fmt.Sprintf(":%d", s.metricsPort),
		Handler: mux,
	}

	// Start the metrics server in a goroutine
	go func() {
		logger.Info("Starting Prometheus metrics server", "port", s.metricsPort)
		if err := s.metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error(err, "Metrics server failed", "port", s.metricsPort)
		}
	}()
}

// initializeSBRDevices opens and initializes the SBR block devices.
// It probes for a valid superblock to detect block mode. In block mode,
// a single device is opened and heartbeat/fence regions are accessed via
// OffsetDevice adapters. In filesystem mode, two separate device files
// are opened as before.
func (s *SBRAgent) initializeSBRDevices() error {
	// Try to detect block mode by reading the superblock from the heartbeat device path.
	isBlock, sb, err := s.probeBlockMode()
	if err != nil {
		return fmt.Errorf("failed to probe block mode on %s: %w", s.heartbeatDevicePath, err)
	}

	if isBlock {
		return s.initializeBlockModeDevices(sb)
	}

	return s.initializeFilesystemModeDevices()
}

// probeBlockMode checks whether the device path points to a block device
// with a valid V1 superblock.
//
// Returns:
//   - (true, superblock, nil) — block mode detected
//   - (false, nil, nil) — filesystem mode (directory path or no valid superblock)
//   - (false, nil, err) — device exists but I/O failed or superblock layout invalid
func (s *SBRAgent) probeBlockMode() (bool, *blockformat.Superblock, error) {
	// Check if the path is a directory — that is always filesystem mode.
	info, statErr := os.Stat(s.heartbeatDevicePath)
	if statErr == nil && info.IsDir() {
		logger.V(1).Info("Path is a directory, using filesystem mode",
			"path", s.heartbeatDevicePath)
		return false, nil, nil
	}

	// Use O_DIRECT + O_SYNC so the superblock probe bypasses the local page
	// cache and reads fresh data from the shared RWX block device.
	dev, err := blockdevice.OpenWithTimeout(s.heartbeatDevicePath, s.ioTimeout,
		logger.WithName("probe-device"))
	if err != nil {
		return false, nil, fmt.Errorf("failed to open device for block probe: %w", err)
	}
	defer dev.Close()

	buf := blockdevice.DirectIOAlloc(int(blockformat.BlockSuperblockSize))
	n, err := dev.ReadAt(buf, blockformat.BlockSuperblockOffset)
	if err != nil {
		if errors.Is(err, io.EOF) {
			// File is smaller than the superblock region — not a block-format device.
			logger.V(1).Info("Device too small for superblock, using filesystem mode",
				"path", s.heartbeatDevicePath)
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("failed to read superblock from %s (read %d bytes): %w",
			s.heartbeatDevicePath, n, err)
	}
	if n < blockformat.SuperblockTotalSize {
		// Short read without error — treat as filesystem mode.
		logger.V(1).Info("Short read from device, using filesystem mode",
			"path", s.heartbeatDevicePath, "bytesRead", n)
		return false, nil, nil
	}

	sb, err := blockformat.UnmarshalSuperblock(buf)
	if err != nil {
		// No valid superblock magic/version/CRC — this is a regular file, not
		// a block-format device. Treat as filesystem mode.
		logger.V(1).Info("No valid superblock found, using filesystem mode",
			"path", s.heartbeatDevicePath, "error", err)
		return false, nil, nil
	}

	if err := sb.Validate(); err != nil {
		return false, nil, fmt.Errorf("superblock found but invalid layout: %w", err)
	}

	return true, sb, nil
}

// initializeBlockModeDevices sets up block mode: opens one device and
// creates OffsetDevice-backed adapters for heartbeat and fence regions.
func (s *SBRAgent) initializeBlockModeDevices(sb *blockformat.Superblock) error {
	// Use O_DIRECT + O_SYNC for block mode runtime I/O. O_DIRECT bypasses
	// the page cache so heartbeat reads see fresh data from other nodes.
	dev, err := blockdevice.OpenWithTimeout(s.heartbeatDevicePath, s.ioTimeout,
		logger.WithName("block-device"))
	if err != nil {
		return fmt.Errorf("failed to open block device %s: %w", s.heartbeatDevicePath, err)
	}

	// Verify the backing storage is suitable for block mode. Some
	// filesystem-backed storage implementations do not provide the direct-I/O
	// and cross-node visibility semantics required by block mode, even when
	// O_DIRECT is accepted on the file descriptor.
	if err := blockdevice.DefaultStorageChecker.ValidateBlockModeStorage(dev.File(), s.heartbeatDevicePath); err != nil {
		dev.Close()
		return fmt.Errorf("storage backend incompatible with block mode: %w", err)
	}

	// Check quiesce flag before committing state
	if sb.IsQuiesced() {
		dev.Close()
		return fmt.Errorf("block device %s has quiesce flag set; agent cannot start", s.heartbeatDevicePath)
	}

	// Create OffsetDevice wrappers for heartbeat and fence regions
	heartbeatOffset := blockformat.NewOffsetDevice(dev, sb.HeartbeatRegOffset, sb.HeartbeatRegLength)
	fenceOffset := blockformat.NewOffsetDevice(dev, sb.FenceRegOffset, sb.FenceRegLength)

	// Both adapters share a single SharedCloser so the underlying device is
	// closed exactly once regardless of close ordering.
	closer := blockformat.NewSharedCloser(dev)
	s.heartbeatDevice = blockformat.NewBlockDeviceAdapter(heartbeatOffset, closer)
	s.fenceDevice = blockformat.NewBlockDeviceAdapter(fenceOffset, closer)

	// Pre-allocate O_DIRECT-aligned I/O buffers for heartbeat/fence slot I/O.
	s.heartbeatSlotBuf = blockdevice.DirectIOAlloc(int(blockformat.BlockSlotSize))
	s.peerReadBuf = blockdevice.DirectIOAlloc(int(blockformat.BlockSlotSize))
	s.fenceWriteBuf = blockdevice.DirectIOAlloc(int(blockformat.BlockSlotSize))
	s.fenceReadBuf = blockdevice.DirectIOAlloc(int(blockformat.BlockSlotSize))

	// Set state only after successful initialization
	s.blockMode = true
	s.rawDevice = dev
	s.deviceCloser = closer

	logger.Info("Block mode detected: using superblock-based device layout",
		"devicePath", s.heartbeatDevicePath,
		"heartbeatOffset", sb.HeartbeatRegOffset,
		"heartbeatLength", sb.HeartbeatRegLength,
		"fenceOffset", sb.FenceRegOffset,
		"fenceLength", sb.FenceRegLength,
		"version", sb.Version)
	return nil
}

// openWithDirectOrReopen tries O_DIRECT first for cache-coherent reads. If the
// storage backend rejects O_DIRECT or the underlying filesystem is known to not
// honor O_DIRECT semantics (NFS, CIFS, FUSE), it falls back to a
// reopen-per-read device. On NFS-backed storage (most RWX volumes) the reopen
// triggers close-to-open revalidation. On non-NFS storage that also rejects
// O_DIRECT, reopening still avoids long-lived fd caching but does not provide
// the same CTO guarantee.
//
// The ioTimeout is only used for the O_DIRECT path (Device). The reopen
// fallback uses synchronous blocking I/O with no timeout — if the storage
// backend is unresponsive, the caller blocks, which is the correct behavior
// for a fencing device (blocked heartbeat → watchdog fires).
type deviceOpenProbe func(mocks.BlockDeviceInterface) error

func openWithDirectOrReopen(path string, ioTimeout time.Duration, log logr.Logger, probe deviceOpenProbe) (mocks.BlockDeviceInterface, error) {
	dev, err := blockdevice.OpenWithTimeout(path, ioTimeout, log)
	if err == nil {
		// Some backends (e.g. Portworx sharedv4) accept O_DIRECT on open()
		// without actually providing cache-bypass I/O. Check the filesystem
		// type via fstatfs to detect this and fall back to reopen-per-read.
		if fsName, fsErr := blockdevice.IsDirectIOUnsupportedFS(dev.File()); fsErr != nil {
			log.Info("fstatfs check failed, falling back to reopen-per-read",
				"path", path, "error", fsErr.Error())
			err = fsErr
		} else if fsName != "" {
			log.Info("Filesystem does not reliably honor O_DIRECT, falling back to reopen-per-read",
				"path", path, "filesystem", fsName)
			err = fmt.Errorf("%s filesystem does not reliably honor O_DIRECT", fsName)
		} else if probe != nil {
			// Probe the actual runtime I/O shape before accepting the direct device.
			if probeErr := probe(dev); probeErr != nil {
				log.Info("O_DIRECT runtime I/O probe failed, falling back to reopen-per-read",
					"path", path, "error", probeErr.Error())
				err = fmt.Errorf("O_DIRECT runtime I/O probe failed: %w", probeErr)
			} else {
				log.Info("Opened device with O_DIRECT and runtime I/O probe succeeded", "path", path)
				return dev, nil
			}
		} else {
			log.Info("Opened device with O_DIRECT", "path", path)
			return dev, nil
		}
		dev.Close()
	}

	fallbackReason := "O_DIRECT not supported"
	if err != nil {
		fallbackReason = err.Error()
	}
	log.Info("Falling back to reopen-per-read (synchronous, no timeout)",
		"path", path, "reason", fallbackReason)

	reopenDev, reopenErr := blockdevice.NewReopenDevice(path, log)
	if reopenErr != nil {
		return nil, fmt.Errorf("failed to open device %s (O_DIRECT: %v, reopen: %w)", path, err, reopenErr)
	}

	if probe != nil {
		if probeErr := probe(reopenDev); probeErr != nil {
			_ = reopenDev.Close()
			return nil, fmt.Errorf("failed to verify reopen-per-read device %s after O_DIRECT fallback (%v): %w", path, err, probeErr)
		}
		log.Info("Reopen-per-read runtime I/O probe succeeded", "path", path)
	}

	return reopenDev, nil
}

// initializeFilesystemModeDevices opens separate heartbeat and fence device files.
// It tries O_DIRECT first for cache-coherent reads, falling back to a
// reopen-per-read strategy that leverages NFS close-to-open consistency
// when O_DIRECT is not supported by the storage backend.
func (s *SBRAgent) initializeFilesystemModeDevices() error {
	heartbeatProbe := func(device mocks.BlockDeviceInterface) error {
		return performSBRReadWriteTest(device, s.nodeID, s.nodeName)
	}
	heartbeatDevice, err := openWithDirectOrReopen(s.heartbeatDevicePath, s.ioTimeout,
		logger.WithName("heartbeat-device"), heartbeatProbe)
	if err != nil {
		return fmt.Errorf("failed to open heartbeat device %s: %w",
			s.heartbeatDevicePath, err)
	}

	fenceProbe := func(device mocks.BlockDeviceInterface) error {
		return performSBRFenceReadWriteTest(device, s.nodeID)
	}
	fenceDevice, err := openWithDirectOrReopen(s.fenceDevicePath, s.ioTimeout, logger.WithName("fence-device"), fenceProbe)
	if err != nil {
		return fmt.Errorf("failed to open fence device %s: %w", s.fenceDevicePath, err)
	}

	s.heartbeatDevice = heartbeatDevice
	s.fenceDevice = fenceDevice
	logger.Info("Filesystem mode: opened separate heartbeat and fence devices",
		"heartbeatDevicePath", s.heartbeatDevicePath,
		"fenceDevicePath", s.fenceDevicePath,
		"ioTimeout", s.ioTimeout)
	return nil
}

// setSBRDevices allows setting custom SBR devices (useful for testing)
func (s *SBRAgent) setSBRDevices(heartbeatDevice, fenceDevice mocks.BlockDeviceInterface) {
	s.heartbeatDevice = heartbeatDevice
	s.fenceDevice = fenceDevice
}

// initializeNodeManagers initializes the node managers for hash-based slot mapping
func (s *SBRAgent) initializeNodeManagers(clusterName string, fileLockingEnabled bool) error {
	if s.heartbeatDevice == nil || s.fenceDevice == nil {
		return fmt.Errorf("SBR devices must be initialized before node managers")
	}

	// Use heartbeat device for shared node manager (both devices will use same slot assignments)
	config := sbdprotocol.NodeManagerConfig{
		ClusterName:        clusterName,
		SyncInterval:       30 * time.Second,
		StaleNodeTimeout:   s.staleNodeTimeout,
		Logger:             logger.WithName("node-manager"),
		FileLockingEnabled: fileLockingEnabled,
	}

	// In block mode, use BlockNodeMapStore for on-device node map persistence
	// and disable file locking (the write-verify protocol handles coordination).
	if s.blockMode && s.rawDevice != nil {
		config.NodeMapStore = blockformat.NewBlockNodeMapStore(s.rawDevice,
			logger.WithName("block-node-map-store"))
		config.FileLockingEnabled = false
		logger.Info("Block mode: using BlockNodeMapStore for node map persistence")
	}

	nodeManager, err := sbdprotocol.NewNodeManager(s.heartbeatDevice, config)
	if err != nil {
		return fmt.Errorf("failed to create node manager: %w", err)
	}

	s.nodeManager = nodeManager

	// Get or assign slot for this node (same slot used for both devices)
	nodeID, err := s.nodeManager.GetNodeIDForNode(s.nodeName)
	if err != nil {
		return fmt.Errorf("failed to get slot for node %s: %w", s.nodeName, err)
	}

	// Update the node ID to use the hash-based slot
	s.nodeID = nodeID
	s.nodeManager.SetOwnNodeName(s.nodeName)
	logger.Info("Node assigned to slot via hash-based mapping",
		"nodeName", s.nodeName,
		"nodeID", nodeID,
		"clusterName", clusterName,
		"fileLockingEnabled", fileLockingEnabled,
		"coordinationStrategy", s.nodeManager.GetCoordinationStrategy())

	// Clean up slot 1 if we were assigned a different slot to prevent ghost peer entries
	// During pre-flight checks, a test heartbeat is written to slot 1 (DefaultNodeID)
	// If hash-based assignment gives us a different slot, we must clear slot 1 to avoid
	// all agents continuously checking a phantom peer that doesn't exist (RHWA-1058)
	if nodeID != DefaultNodeID {
		if err := s.clearPreflightSlot(); err != nil {
			logger.Error(err, "Failed to clear pre-flight slot 1 (non-fatal, will cause ghost peer warnings)",
				"assignedNodeID", nodeID)
			// Non-fatal: continue initialization even if cleanup fails
			// The ghost entry will cause log noise but won't break functionality
		} else {
			logger.Info("Cleared pre-flight test data from slot 1",
				"assignedNodeID", nodeID)
		}
	}

	return nil
}

// setSBRHealthy safely updates the SBR health status
// setSBRHealthy records the agent's storage verdict. On a transition — and
// only then — the verdict is also written to the journal, where the boot
// unit's arming tiers read it after an unclean shutdown: the published
// verdict is the evidence that storage was actually unhealthy, not the
// outcome of the last single write.
//
// Every decided transition carries a monotonic sequence number, captured
// under the health lock and enforced under the verdict lock at recording
// time: the recording can be slow or deferred, but the DISK can only ever
// hold the newest decided transition. Without it, two concurrent
// observers - the peer monitor deciding unhealthy, the device heartbeat
// deciding healthy - could interleave their locks in opposite orders and
// leave an obsolete verdict as the last durable evidence (the exact
// ordering the verdictWriteMutex comment claims; the sequence makes the
// claim true).
func (s *SBRAgent) setSBRHealthy(healthy bool) {
	s.sbrHealthyMutex.Lock()
	changed := s.sbrHealthy != healthy
	s.sbrHealthy = healthy
	var seq uint64
	if changed {
		s.verdictSeq++
		seq = s.verdictSeq
	}
	s.sbrHealthyMutex.Unlock()
	if changed {
		s.recordVerdictTransition(healthy, seq)
		return
	}
	// No transition, but an unrecorded verdict may still be waiting for a
	// free journal slot: the observation cadence is its retry point.
	s.retryUnrecordedVerdict()
}

// isSBRHealthy safely reads the SBR health status
func (s *SBRAgent) isSBRHealthy() bool {
	s.sbrHealthyMutex.RLock()
	defer s.sbrHealthyMutex.RUnlock()
	return s.sbrHealthy
}

// recordHeartbeatSuccess marks one successful heartbeat and doubles as
// the steady-cadence retry point for a retained storage verdict: a healthy
// steady state never calls setSBRHealthy again, so a busy-refused
// transition's evidence would otherwise wait for a state change that may
// never come. The retry runs OUTSIDE the health lock (its own verdict lock
// orders nothing against it - no path takes the verdict lock and then the
// health lock).
func (s *SBRAgent) recordHeartbeatSuccess() {
	s.sbrHealthyMutex.Lock()
	s.lastHeartbeatTime = time.Now()
	s.sbrHealthyMutex.Unlock()
	s.retryUnrecordedVerdict()
}

// heartbeatStalled detects I/O that never returns, even when the failure counter
// and sbrHealthy flag cannot be updated by the blocked heartbeat goroutine.
func (s *SBRAgent) heartbeatStalled() bool {
	s.sbrHealthyMutex.RLock()
	defer s.sbrHealthyMutex.RUnlock()
	if s.lastHeartbeatTime.IsZero() || s.heartbeatInterval <= 0 {
		return false
	}
	return time.Since(s.lastHeartbeatTime) >= time.Duration(MaxConsecutiveFailures)*s.heartbeatInterval
}

// remediationExistsForThisNode checks if a StorageBasedRemediation CR exists for this node.
// Uses a short timeout to avoid blocking the watchdog loop. Returns (true, nil) if the CR
// exists in a trusted namespace, (false, nil) after a complete search finds none,
// and (false, err) on API errors or timeout.
// Used when SBR is unhealthy: if we have API access and no CR exists, we pet the watchdog
// and let NHC decide (e.g. too many nodes down); only skip petting when CR exists or no API access.
func (s *SBRAgent) remediationExistsForThisNode() (bool, error) {
	if s.trust == nil {
		return false, fmt.Errorf("remediation search requires namespace trust")
	}
	checkCtx, cancel := context.WithTimeout(s.ctx, RemediationCheckTimeout)
	defer cancel()
	token := ""
	for {
		var page v1alpha1.StorageBasedRemediationList
		if err := s.k8sClient.List(checkCtx, &page, client.Limit(500), client.Continue(token)); err != nil {
			return false, err
		}
		if err := checkCtx.Err(); err != nil {
			return false, err
		}
		for _, request := range page.Items {
			if s.trust.IsTrusted(request.Namespace) && request.Name == s.nodeName {
				return true, nil
			}
		}
		if page.Continue == "" {
			return false, nil
		}
		token = page.Continue
	}
}

func (s *SBRAgent) getNextHeartbeatSequence() uint64 {
	s.heartbeatSeqMutex.Lock()
	defer s.heartbeatSeqMutex.Unlock()
	s.heartbeatSequence++
	return s.heartbeatSequence
}

// incrementFailureCount safely increments the failure count for a specific operation type
func (s *SBRAgent) incrementFailureCount(operationType string) int {
	s.failureCountMutex.Lock()
	defer s.failureCountMutex.Unlock()

	// Reset failure counts if enough time has passed
	if time.Since(s.lastFailureReset) > FailureCountResetInterval {
		s.watchdogFailureCount = 0
		s.sbrFailureCount = 0
		s.heartbeatFailureCount = 0
		s.lastFailureReset = time.Now()
		logger.V(1).Info("Reset failure counts due to time interval",
			"watchdogFailureCount", s.watchdogFailureCount,
			"sbrFailureCount", s.sbrFailureCount,
			"heartbeatFailureCount", s.heartbeatFailureCount,
			"lastFailureReset", s.lastFailureReset)
	}

	counter := 0
	switch operationType {
	case "watchdog":
		s.watchdogFailureCount++
		counter = s.watchdogFailureCount
	case "sbr":
		s.sbrFailureCount++
		counter = s.sbrFailureCount
		// Increment SBR I/O errors counter
		sbrIOErrorsCounter.Inc()
	case "heartbeat":
		s.heartbeatFailureCount++
		// Increment SBR I/O errors counter
		sbrIOErrorsCounter.Inc()
		counter = s.heartbeatFailureCount
	}

	// Mark agent as unhealthy
	agentHealthyGauge.Set(0)

	logger.V(1).Info("Incremented failure count", "operationType", operationType, "failureCount", counter)
	if counter >= MaxConsecutiveFailures {
		logger.Error(nil, "Failures exceeded threshold, will trigger self-fence on next watchdog iteration",
			"failureCount", counter,
			"threshold", MaxConsecutiveFailures)

		s.setSBRHealthy(false)
		// Try to reinitialize the device on next iteration
		if s.heartbeatDevice != nil && !s.heartbeatDevice.IsClosed() {
			if closeErr := s.heartbeatDevice.Close(); closeErr != nil {
				logger.Error(closeErr, "Failed to close heartbeat device", "devicePath", s.heartbeatDevicePath)
			}
		}
		if s.fenceDevice != nil && !s.fenceDevice.IsClosed() {
			if closeErr := s.fenceDevice.Close(); closeErr != nil {
				logger.Error(closeErr, "Failed to close fence device", "devicePath", s.fenceDevicePath)
			}
		}
	}
	return counter
}

// resetFailureCount safely resets the failure count for a specific operation type
func (s *SBRAgent) resetFailureCount(operationType string) {
	s.failureCountMutex.Lock()
	defer s.failureCountMutex.Unlock()

	switch operationType {
	case "watchdog":
		if s.watchdogFailureCount > 0 {
			logger.V(1).Info("Reset watchdog failure count", "previousCount", s.watchdogFailureCount)
			s.watchdogFailureCount = 0
		}
	case "sbr":
		if s.sbrFailureCount > 0 {
			logger.V(1).Info("Reset SBR failure count", "previousCount", s.sbrFailureCount)
			s.sbrFailureCount = 0
		}
	case "heartbeat":
		if s.heartbeatFailureCount > 0 {
			logger.V(1).Info("Reset heartbeat failure count", "previousCount", s.heartbeatFailureCount)
			s.heartbeatFailureCount = 0
		}
	}
}

// shouldTriggerSelfFence checks if consecutive failures exceed the threshold
func (s *SBRAgent) shouldTriggerSelfFence() (bool, string) {
	s.failureCountMutex.RLock()
	defer s.failureCountMutex.RUnlock()
	shouldSelfFence := false
	msg := ""
	if s.watchdogFailureCount >= MaxConsecutiveFailures {
		s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonWatchdogPetFailed,
			fmt.Sprintf("Watchdog pet failures on (%s, %d) exceeded threshold", s.nodeName, s.nodeID))
		shouldSelfFence = true
		msg = fmt.Sprintf("watchdog pet failures exceeded threshold (%d)", MaxConsecutiveFailures)
	} else if s.sbrFailureCount >= MaxConsecutiveFailures {
		s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonSBRWriteFailed,
			fmt.Sprintf("SBR device write failures on (%s, %d) exceeded threshold", s.nodeName, s.nodeID))
		shouldSelfFence = true
		msg = fmt.Sprintf("SBR device failures exceeded threshold (%d)", MaxConsecutiveFailures)
	} else if s.heartbeatFailureCount >= MaxConsecutiveFailures {
		s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonHeartbeatWriteFailed,
			fmt.Sprintf("Heartbeat write failures on (%s, %d) exceeded threshold", s.nodeName, s.nodeID))
		shouldSelfFence = true
		msg = fmt.Sprintf("heartbeat write failures exceeded threshold (%d)", MaxConsecutiveFailures)
	} else if s.heartbeatStalled() {
		// A blocked filesystem call cannot increment a returned-error counter or
		// clear sbrHealthy. Fence on missed progress as well, while retaining the
		// remediation-CR check below so NHC still decides whether fencing is allowed.
		shouldSelfFence = true
		msg = fmt.Sprintf("no completed SBR heartbeat for at least %s",
			time.Duration(MaxConsecutiveFailures)*s.heartbeatInterval)
	}
	if shouldSelfFence {
		if remediationExist, err := s.remediationExistsForThisNode(); err == nil && !remediationExist {
			s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonSelfFenceAbortedNoRemediation,
				fmt.Sprintf("Aborting self-fence on (%s, %d); no StorageBasedRemediation CR for this node, petting watchdog to allow NHC to decide", s.nodeName, s.nodeID))
			logger.Info("Aborting self-fence - no StorageBasedRemediation CR for this node; petting watchdog to allow NHC to decide",
				"reason", msg, "sbrDevicePath", s.heartbeatDevicePath, "nodeName", s.nodeName)
			shouldSelfFence = false
			msg = fmt.Sprintf("self-fence aborted (no remediation CR): %s", msg)
		}
	}
	return shouldSelfFence, msg
}

// writeHeartbeatToSBR writes a heartbeat message to the node's designated slot
func (s *SBRAgent) writeHeartbeatToSBR() error {
	if s.nodeManager != nil {
		// Use NodeManager's file locking for coordination
		return s.nodeManager.WriteWithLock("write heartbeat", func() error {
			return s.writeHeartbeatToSBRInternal()
		})
	}
	// Fallback for cases without NodeManager (shouldn't happen in normal operation)
	return s.writeHeartbeatToSBRInternal()
}

// writeHeartbeatToSBRInternal performs the actual heartbeat write operation without locking
func (s *SBRAgent) writeHeartbeatToSBRInternal() error {
	if s.heartbeatDevice == nil || s.heartbeatDevice.IsClosed() {
		// Try to reinitialize the device
		if err := s.initializeSBRDevices(); err != nil {
			return fmt.Errorf("SBR devices are closed and reinitialize failed: %w", err)
		}
	}

	// Create heartbeat message
	sequence := s.getNextHeartbeatSequence()
	heartbeatHeader := sbdprotocol.NewHeartbeat(s.nodeID, sequence)
	heartbeatMsg := sbdprotocol.SBDHeartbeatMessage{Header: heartbeatHeader}

	// Marshal the message
	msgBytes, err := sbdprotocol.MarshalHeartbeat(heartbeatMsg)
	if err != nil {
		return fmt.Errorf("failed to marshal heartbeat message: %w", err)
	}

	// Calculate slot offset for this node
	slotOffset := s.slotOffset(s.nodeID)

	// Write heartbeat message to the designated slot
	// NOTE: We use direct WriteAt/Sync here (not writeSlotWithLock) because:
	// - Each node writes only to its own slot (no inter-node contention)
	// - The node mapping file lock coordinates node-to-slot assignments, not heartbeat writes
	// - Using the node mapping lock here causes deadlocks when heartbeat writes happen
	//   concurrently with node mapping operations
	var writeData []byte
	var expectedLen int
	if s.blockMode {
		// Block mode: write full 4 KiB slot with payload + zero padding
		clear(s.heartbeatSlotBuf)
		copy(s.heartbeatSlotBuf, msgBytes)
		writeData = s.heartbeatSlotBuf
		expectedLen = len(s.heartbeatSlotBuf)
	} else {
		writeData = msgBytes
		expectedLen = len(msgBytes)
	}

	n, err := s.heartbeatDevice.WriteAt(writeData, slotOffset)
	if err != nil {
		return fmt.Errorf("failed to write heartbeat to SBR device at offset %d: %w", slotOffset, err)
	}

	if n != expectedLen {
		return fmt.Errorf("partial write to SBR device: wrote %d bytes, expected %d", n, expectedLen)
	}

	// Ensure data is committed to storage
	if err := s.heartbeatDevice.Sync(); err != nil {
		return fmt.Errorf("failed to sync SBR device after heartbeat write: %w", err)
	}

	logger.V(1).Info("Successfully wrote heartbeat message",
		"sequence", sequence,
		"nodeID", s.nodeID,
		"slotOffset", slotOffset)
	return nil
}

// readPeerHeartbeat reads and processes a heartbeat from a peer node's slot
func (s *SBRAgent) readPeerHeartbeat(peerNodeID uint16) error {
	if s.heartbeatDevice == nil || s.heartbeatDevice.IsClosed() {
		return fmt.Errorf("SBR device is not available")
	}

	// Calculate slot offset for the peer node
	slotOffset := s.slotOffset(peerNodeID)

	// Read the entire slot
	var slotData []byte
	if s.blockMode {
		slotData = s.peerReadBuf
		clear(slotData)
	} else {
		slotData = make([]byte, sbdprotocol.SBD_SLOT_SIZE)
	}
	n, err := s.heartbeatDevice.ReadAt(slotData, slotOffset)
	if err != nil {
		// EOF means the slot has never been written (file too short).
		// Treat it the same as an empty slot — not an I/O failure.
		if errors.Is(err, io.EOF) {
			logger.V(2).Info("Peer slot beyond file end", "peerNodeID", peerNodeID)
			return nil
		}
		// Increment SBR I/O errors counter for real read failures
		sbrIOErrorsCounter.Inc()
		s.incrementFailureCount("heartbeat")
		return fmt.Errorf("failed to read peer %d heartbeat from offset %d: %w", peerNodeID, slotOffset, err)
	}

	expectedSize := int(s.slotSize())
	if n != expectedSize {
		return fmt.Errorf("partial read from peer %d slot: read %d bytes, expected %d",
			peerNodeID, n, expectedSize)
	}

	if sbdprotocol.IsEmptySlot(slotData[:sbdprotocol.SBD_HEADER_SIZE]) {
		logger.V(2).Info("Peer slot is empty", "peerNodeID", peerNodeID)
		return nil
	}

	// Try to unmarshal the message header
	header, err := sbdprotocol.Unmarshal(slotData[:sbdprotocol.SBD_HEADER_SIZE])
	if err != nil {
		// Don't log as error since empty slots are expected
		logger.V(1).Info("Failed to unmarshal peer heartbeat",
			"peerNodeID", peerNodeID,
			"error", err)
		return nil
	}

	// Validate the message
	if !sbdprotocol.IsValidMessageType(header.Type) {
		logger.V(1).Info("Invalid message type from peer",
			"peerNodeID", peerNodeID,
			"messageType", header.Type)
		return nil
	}

	if header.Type != sbdprotocol.SBD_MSG_TYPE_HEARTBEAT {
		logger.V(1).Info("Non-heartbeat message from peer",
			"peerNodeID", peerNodeID,
			"messageType", header.Type)
		return nil
	}

	if header.NodeID != peerNodeID {
		logger.Error(nil, "NodeID mismatch in peer slot",
			"peerNodeID", peerNodeID,
			"expected", peerNodeID,
			"actual", header.NodeID)
		return nil
	}

	// Update peer status
	s.peerMonitor.updatePeer(peerNodeID, header.Timestamp, header.Sequence)
	return nil
}

// Start begins the SBR agent operations
func (s *SBRAgent) Start() error {
	return s.StartWithContext(s.ctx)
}

// StartWithContext begins the SBR agent operations and blocks until ctx or
// s.ctx is cancelled. Both contexts are merged: external cancellation (e.g.
// SIGTERM via ctx) and internal cancellation (e.g. quiesce detection via
// s.cancel()) both stop all loops and the controller manager.
func (s *SBRAgent) StartWithContext(ctx context.Context) error {
	// Merge the external ctx with the agent's internal ctx so that
	// s.cancel() (e.g. from quiesceCheckLoop) also stops the controller manager.
	ctx, mergedCancel := context.WithCancel(ctx)
	go func() {
		<-s.ctx.Done()
		mergedCancel()
	}()
	defer mergedCancel()
	logger.Info("Starting SBR Agent",
		"watchdogDevice", s.watchdog.Path(),
		"heartbeatDevice", s.heartbeatDevicePath,
		"fenceDevice", s.fenceDevicePath,
		"nodeName", s.nodeName,
		"nodeID", s.nodeID,
		"petInterval", s.petInterval,
		"sbrUpdateInterval", s.sbrUpdateInterval,
		"heartbeatInterval", s.heartbeatInterval,
		"peerCheckInterval", s.peerCheckInterval)

	// Record that an agent is alive in this boot before any loop starts. If
	// this process dies without reaching Stop, the journal still says
	// "running", which is what makes the next boot recognisable as an
	// unclean shutdown.
	s.recordRunning()

	// A decision recorded in the boot we are still in never became a reboot:
	// the agent died between the write and the reboot, or the reboot failed.
	// Keep that decision and withhold watchdog petting so the armed watchdog
	// completes it; dropping it would let the node keep running after peers
	// may already have applied the OutOfService taint.
	s.resumePendingRebootDecision()
	// Start the freshness deadline with one missed-heartbeat window of startup grace.
	s.recordHeartbeatSuccess()

	// Start node manager periodic sync if using hash mapping
	if s.nodeManager != nil {
		s.nodeManagerStop = s.nodeManager.StartPeriodicSync()
	}

	// Start the watchdog monitoring goroutine
	go s.watchdogLoop()

	// Start SBR device monitoring if available
	if s.heartbeatDevicePath != "" {
		go s.heartbeatLoop()
		s.peerMonitorStarted.Store(true)
		go s.peerMonitorLoop()
	}

	// The rejoin-release loop: when the boot unit cordoned this node and no CR
	// ever claimed it, this agent is the release actor (design §5.12). Gated
	// on the boot-unit flag — only such a node can carry the unit's keyed
	// cordon — and fully guarded by the key: everywhere else it is a no-op.
	if s.bootUnitEnabled {
		go s.rejoinReleaseLoop()
	}

	// In block mode, periodically re-read superblock to detect quiesce flag
	if s.blockMode {
		go s.quiesceCheckLoop()
	}

	// Start fencing loop if enabled
	logger.Info("Starting SBR Agent controller manager")
	return s.controllerManager.Start(ctx)
}

// RunUntilShutdown is the contract for "run until a shutdown signal is received".
// Callers (e.g. main, tests) depend only on this contract, not on internal method names.
// It blocks until a signal is received on sigChan, then shuts down and closes the watchdog.
func (s *SBRAgent) RunUntilShutdown(sigChan <-chan os.Signal) error {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		sig := <-sigChan
		logger.Info("Received shutdown signal", "signal", sig.String())
		cancel()
	}()
	err := s.StartWithContext(ctx)
	if stopErr := s.Stop(); stopErr != nil && err == nil {
		err = stopErr
	}
	return err
}

// Stop gracefully shuts down the SBR agent
func (s *SBRAgent) Stop() error {
	logger.Info("Stopping SBR Agent")

	// Signal all goroutines to stop
	s.cancel()
	// Join the peer monitor loop: its final tick may still hold the
	// heartbeat device open or touch agent-owned files, and every
	// consumer of a stopped agent - including test teardown - must find
	// the loop genuinely gone rather than racing its last observation.
	// ONLY a started loop is joined: a never-started loop has nobody to
	// close the done channel, and waiting would stall the stop for the
	// full bound. A healthy loop exits on the cancelled context within
	// one interval; the bound exists for a wedged tick.
	if s.peerMonitorDone != nil && s.peerMonitorStarted.Load() {
		select {
		case <-s.peerMonitorDone:
		case <-time.After(30 * time.Second):
			logger.Error(nil, "Peer monitor loop did not stop within the shutdown bound")
		}
	}

	// Record the orderly stop first, while the journal is still the agent's
	// own business. A later failure to close a device is reported below, but
	// it does not make the stop unplanned: this value exists to separate a
	// shutdown the agent performed from a reset it never saw coming.
	s.recordCleanShutdown()

	// Stop node manager coordination
	if s.nodeManagerStop != nil {
		close(s.nodeManagerStop)
	}

	// Stop metrics server if running
	if s.metricsServer != nil {
		logger.Info("Stopping metrics server")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		if err := s.metricsServer.Shutdown(shutdownCtx); err != nil {
			logger.Error(err, "Failed to shutdown metrics server gracefully")
		} else {
			logger.Info("Metrics server stopped gracefully")
		}
	}

	// Close SBR devices last (after all operations complete)
	if s.heartbeatDevice != nil && !s.heartbeatDevice.IsClosed() {
		logger.Info("Closing SBR devices", "heartbeatDevicePath", s.heartbeatDevicePath, "fenceDevicePath", s.fenceDevicePath)
		if err := s.heartbeatDevice.Close(); err != nil {
			logger.Error(err, "Failed to close heartbeat device", "devicePath", s.heartbeatDevicePath)
			return fmt.Errorf("failed to close heartbeat device: %w", err)
		}
		if s.fenceDevice != nil && !s.fenceDevice.IsClosed() {
			if closeErr := s.fenceDevice.Close(); closeErr != nil {
				logger.Error(closeErr, "Failed to close fence device", "devicePath", s.fenceDevicePath)
				return fmt.Errorf("failed to close fence device: %w", closeErr)
			}
		}
	}

	// Close watchdog device last (critical for graceful shutdown)
	if s.watchdog != nil {
		logger.Info("Closing watchdog device", "watchdogPath", s.watchdog.Path())
		if err := s.watchdog.Close(); err != nil {
			logger.Error(err, "Failed to close watchdog device", "watchdogPath", s.watchdog.Path())
			return fmt.Errorf("failed to close watchdog device: %w", err)
		}
	}

	logger.Info("SBR Agent stopped successfully")
	return nil
}

// watchdogLoop continuously pets the watchdog to prevent system reset
func (s *SBRAgent) watchdogLoop() {
	ticker := time.NewTicker(s.petInterval)
	defer ticker.Stop()

	logger.Info("Starting watchdog loop", "interval", s.petInterval)

	for {
		select {
		case <-s.ctx.Done():
			logger.Info("Watchdog loop stopping")
			return
		case <-ticker.C:
			// Never pet the watchdog if self-fence has been detected
			if s.isSelfFenceDetected() {
				logger.Error(nil, "Self-fence detected - STOPPING watchdog petting to allow system reboot")
				return
			}

			// The reset budget (design §5.6 lines 562-563): when this
			// outage's autonomous attempt is already spent, the node is
			// deliberately kept alive — the agent reports BudgetExhausted
			// once and keeps feeding the watchdog. The loop must NOT stop:
			// stopping the feed would let the hardware watchdog reset the
			// node anyway and make the budget pointless.
			spent := s.autonomousBudgetSpent()
			if spent {
				s.reportBudgetExhaustedOnce()
			} else {
				s.budgetRefusalReported.Store(false)
			}

			// Check if we should trigger self-fence due to consecutive failures
			if !spent {
				if shouldFence, reason := s.shouldTriggerSelfFence(); shouldFence {
					logger.Error(nil, "Triggering self-fence due to consecutive failures", "reason", reason)
					if s.executeSelfFencing(reason, bootunit.SourceAutonomous) {
						// The fence committed to a reboot: stop feeding so it
						// happens (software reboot, or the watchdog if that
						// stalls — the designed fallback).
						return
					}
				}
			}

			if s.isSBRHealthy() {
				s.petWatchdogWhenHealthy()
			} else {
				s.handleWatchdogTickSBRUnhealthy(spent)
			}
		}
	}
}

// petWatchdogWhenHealthy pets the watchdog when SBR is healthy, with retry and failure count handling.
func (s *SBRAgent) petWatchdogWhenHealthy() {
	err := retry.Do(s.ctx, s.retryConfig, "pet watchdog", func() error {
		return s.watchdog.Pet()
	})
	if err != nil {
		s.incrementFailureCount("watchdog")
		return
	}
	s.resetFailureCount("watchdog")
	logger.V(1).Info("Watchdog pet successful", "watchdogPath", s.watchdog.Path())
	watchdogPetsCounter.Inc()
	if s.isSBRHealthy() {
		agentHealthyGauge.Set(1)
	}
}

// autonomousBudgetSpent reports whether the reset budget has already consumed
// this outage's autonomous attempt (design §5.6). It is the cheap pre-check
// that keeps the watchdog loop from re-evaluating — and re-reporting — a
// fence the budget is going to refuse anyway.
func (s *SBRAgent) autonomousBudgetSpent() bool {
	return s.budgetLedger != nil && !s.budgetLedger.PermitsAutonomous()
}

// reportBudgetExhaustedOnce emits the BudgetExhausted warning at most once
// per outage, so a node waiting out a long outage reports the condition
// without flooding the API every watchdog tick.
func (s *SBRAgent) reportBudgetExhaustedOnce() {
	if !s.budgetRefusalReported.CompareAndSwap(false, true) {
		return
	}
	if s.recorder == nil {
		return
	}
	s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonBudgetExhausted,
		fmt.Sprintf("Reset budget exhausted on (%s, %d): this outage's autonomous reboot is already spent; "+
			"feeding the watchdog and waiting for storage to recover", s.nodeName, s.nodeID))
}

// handleWatchdogTickSBRUnhealthy handles one watchdog tick when SBR is unhealthy: detect-only event,
// or remediation CR check and either skip pet (reboot) or pet (let NHC decide).
//
// budgetSpent reports that the reset budget already refused this outage's
// autonomous reboot. It changes exactly one decision — what to do when the
// remediation state cannot be read. With a live budget that state is unknown
// and the existing choice stands (skip the pet, reboot imminent). With a spent
// budget the autonomous path is closed by design, so the node is kept alive: a
// genuinely pending requested reboot is not lost by petting, because the peer's
// requested-reboot path is never gated by this budget.
func (s *SBRAgent) handleWatchdogTickSBRUnhealthy(budgetSpent bool) {
	agentHealthyGauge.Set(0)
	if s.detectOnlyMode {
		s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonSBRUnhealthyDetectOnly,
			fmt.Sprintf("SBR device unhealthy on (%s, %d); detect-only mode, watchdog disarmed, no reboot", s.nodeName, s.nodeID))
		logger.Info("SBR unhealthy in detect-only mode (watchdog disarmed, no reboot)",
			"sbrDevicePath", s.heartbeatDevicePath)
		return
	}
	remediationExists, checkErr := s.remediationExistsForThisNode()
	if checkErr != nil {
		if budgetSpent {
			// The budget already said this node will not reboot itself again
			// in this outage; an unreadable remediation state cannot override
			// that. A requested reboot, if one is pending, arrives through the
			// peer's fence path, which the budget does not gate.
			logger.Error(checkErr, "SBR unhealthy and the remediation state is unknown, "+
				"but the reset budget is spent; petting the watchdog",
				"sbrDevicePath", s.heartbeatDevicePath)
			if err := s.watchdog.Pet(); err != nil {
				logger.Error(err, "Failed to pet watchdog while the reset budget is spent; retry next tick",
					"watchdogPath", s.watchdog.Path())
				return
			}
			watchdogPetsCounter.Inc()
			return
		}
		s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonSBRUnhealthySkipPetAPIError,
			fmt.Sprintf("SBR device unhealthy on (%s, %d); API check failed, skipping watchdog pet, reboot imminent", s.nodeName, s.nodeID))
		logger.Error(checkErr, "Skipping watchdog pet - SBR unhealthy and could not verify remediation CR",
			"sbrDevicePath", s.heartbeatDevicePath)
		return
	}
	if remediationExists {
		s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonSBRUnhealthyWatchdogTimeout,
			fmt.Sprintf("SBR device unhealthy on (%s, %d); remediation CR exists, skipping watchdog pet, reboot imminent", s.nodeName, s.nodeID))
		logger.Error(nil, "Skipping watchdog pet - SBR device is unhealthy and remediation CR exists",
			"sbrDevicePath", s.heartbeatDevicePath, "sbrHealthy", s.isSBRHealthy())
		return
	}
	if err := s.watchdog.Pet(); err != nil {
		logger.Error(err, "Failed to pet watchdog while SBR unhealthy (no remediation CR); retry next tick",
			"watchdogPath", s.watchdog.Path())
		return
	}
	watchdogPetsCounter.Inc()
	logger.Info("SBR unhealthy but no remediation CR for this node; petting watchdog to allow NHC to decide",
		"sbrDevicePath", s.heartbeatDevicePath, "nodeName", s.nodeName)
}

// heartbeatLoop continuously writes heartbeat messages to the SBR device
func (s *SBRAgent) heartbeatLoop() {
	ticker := time.NewTicker(s.heartbeatInterval)
	defer ticker.Stop()

	logger.Info("Starting SBR heartbeat loop", "interval", s.heartbeatInterval)

	for {
		select {
		case <-s.ctx.Done():
			logger.Info("SBR heartbeat loop stopping")
			return
		case <-ticker.C:
			// Use retry mechanism for heartbeat operations
			heartbeatStart := time.Now()
			err := retry.Do(s.ctx, s.retryConfig, "write heartbeat to SBR", func() error {
				return s.writeHeartbeatToSBR()
			})
			// The rejoin-release rule needs the same evidence the boot unit
			// tiers use: this node's own durable storage access, sustained.
			// Recorded FIRST, before the journal write: recordStorageOutcome
			// is an instant memory update, while recordHeartbeatWrite does
			// bounded journal I/O — a returned failure must invalidate the
			// recovery clock before that I/O can delay it.
			s.recordStorageOutcome(err == nil)
			// Record the verdict, not every attempt: the boot unit needs the
			// most recent one, and a healthy node must not write its journal
			// once per heartbeat interval.
			s.recordHeartbeatWrite(time.Since(heartbeatStart), err)

			if err != nil {
				failureCount := s.incrementFailureCount("heartbeat")
				logger.Error(err, "Failed to write heartbeat to SBR device after retries",
					"devicePath", s.heartbeatDevicePath,
					"nodeID", s.nodeID,
					"failureCount", failureCount,
					"maxFailures", MaxConsecutiveFailures)

			} else {
				// Success - reset failure count and update status. The
				// success hook also retries any retained storage verdict
				// on this cadence (see recordHeartbeatSuccess).
				s.recordHeartbeatSuccess()
				s.resetFailureCount("heartbeat")
				// Only mark as healthy if it was previously unhealthy AND no remediation CR exists
				// The regular SBR device loop will also update this
				if !s.isSBRHealthy() {
					remediationExists, err := s.remediationExistsForThisNode()
					if err != nil {
						logger.Info("warning: could not verify if CR exists: set SBR healthy for safety", "error", err)
						remediationExists = false
					}
					if remediationExists {
						logger.Info("SBR device heartbeat succeeded but remediation CR active; staying unhealthy",
							"devicePath", s.heartbeatDevicePath, "nodeName", s.nodeName)
					} else {
						logger.Info("SBR device recovered during heartbeat write", "devicePath", s.heartbeatDevicePath)
						s.setSBRHealthy(true)
						// Update agent health status
						agentHealthyGauge.Set(1)
					}
				}
			}
		}
	}
}

// peerMonitorLoop continuously reads peer heartbeats and checks liveness
func (s *SBRAgent) peerMonitorLoop() {
	s.peerMonitorStarted.Store(true)
	defer close(s.peerMonitorDone)
	ticker := time.NewTicker(s.peerCheckInterval)
	defer ticker.Stop()

	logger.Info("Starting peer monitor loop", "interval", s.peerCheckInterval)
	// Clean any old fence message from our own slot before entering the loop
	if err := s.cleanOwnFenceSlotIfPresent(logger); err != nil {
		logger.Info("Error cleaning own fence slot", "error", err)
	}
	for {
		select {
		case <-s.ctx.Done():
			logger.Info("Peer monitor loop stopping")
			return
		case <-ticker.C:
			// First, check our own slot for fence messages directed at us, will trigger fencing in case found
			if err := s.readOwnSlotForFenceMessage(); err != nil {
				logger.Info("Error reading own slot for fence messages", "error", err)
				s.incrementFailureCount("sbr")
			}

			// If self-fence was detected, stop all operations
			if s.isSelfFenceDetected() {
				logger.Error(nil, "Self-fence detected in peer monitor loop - stopping all operations")
				return
			}

			// Read heartbeats from all peer slots
			for peerNodeID := uint16(1); peerNodeID <= sbdprotocol.SBD_MAX_NODES; peerNodeID++ {
				// Skip our own slot
				if peerNodeID == s.nodeID {
					continue
				}

				if err := s.readPeerHeartbeat(peerNodeID); err != nil {
					logger.Info("Error reading peer heartbeat", "peerNodeID", peerNodeID, "error", err)
					// Continue with other peers even if one fails
				}
			}

			// Check liveness of all tracked peers
			s.peerMonitor.checkPeerLiveness()

			// Log cluster status periodically
			healthyPeers := s.peerMonitor.getHealthyPeerCount()
			logger.Info("Cluster status", "healthyPeers", healthyPeers)

			// Set or clear SBRStorageUnhealthy node condition so NHC can create remediation when needed.
			// State machine (mirrors old remediation create/delete): True -> after SBRAgentOOSTaintStaleAge -> Unknown (like deleting stale remediation);
			// Unknown -> if peer healthy set False; else after grace period set True again.
			for _, peer := range s.peerMonitor.getPeerStatus() {
				// Skip ourselves
				if peer.NodeID == s.nodeID {
					continue
				}

				// Resolve node name
				peerNodeName, ok := s.resolveNodeName(peer.NodeID)
				if !ok || peerNodeName == "" {
					logger.V(1).Info("Skipping peer check - unable to resolve node name", "peerNodeID", peer.NodeID)
					continue
				}

				currentStatus, lastTransition, hasCond := s.getSBRStorageUnhealthyCondition(peerNodeName)
				now := time.Now()

				if peer.IsHealthy {
					// Node regained health: remove condition (set False) if it was True or Unknown
					if currentStatus == corev1.ConditionTrue || currentStatus == corev1.ConditionUnknown {
						if err := s.setNodeConditionSBRStorageUnhealthyStatus(peerNodeName, corev1.ConditionFalse, "Recovered", "SBR peer heartbeats resumed"); err != nil {
							logger.Error(err, "Failed to clear SBRStorageUnhealthy condition for recovered peer",
								"peerNodeID", peer.NodeID, "peerNodeName", peerNodeName)
						} else {
							logger.V(1).Info("Cleared SBRStorageUnhealthy condition for recovered peer",
								"peerNodeID", peer.NodeID, "peerNodeName", peerNodeName)
						}
					}
					continue
				}

				// Peer unhealthy: require MaxConsecutiveFailures missed heartbeat buckets before setting condition
				// (aligns with peer liveness: unhealthy only after silence > MaxConsecutiveFailures*heartbeatInterval).
				missedHeartbeats := int(time.Since(peer.LastSeen) / s.heartbeatInterval)
				if missedHeartbeats < MaxConsecutiveFailures {
					logger.V(1).Info("Peer unhealthy but below remediation threshold",
						"peerNodeID", peer.NodeID,
						"missedHeartbeats", missedHeartbeats,
						"threshold", MaxConsecutiveFailures)
					continue
				}

				// Condition has been True too long: set Unknown (same as old "delete stale remediation") so NHC removes remediation and agent can report healthy
				if currentStatus == corev1.ConditionTrue && now.Sub(lastTransition) > sbrUnhealthyConditionStaleAge {
					if err := s.setNodeConditionSBRStorageUnhealthyStatus(peerNodeName, corev1.ConditionUnknown, "GivingAgentChance", "Condition stale; set Unknown so NHC removes remediation and agent can report healthy"); err != nil {
						logger.Error(err, "Failed to set SBRStorageUnhealthy to Unknown for stale condition", "peerNodeName", peerNodeName)
					} else {
						logger.Info("Set SBRStorageUnhealthy to Unknown (stale); NHC will remove remediation", "peerNodeName", peerNodeName)
					}
					continue
				}

				// Condition is Unknown: after grace period set True again if still unhealthy
				if currentStatus == corev1.ConditionUnknown {
					if now.Sub(lastTransition) > SBRAgentRemediationGracePeriod {
						if err := s.setNodeConditionSBRStorageUnhealthyStatus(peerNodeName, corev1.ConditionTrue, v1alpha1.SBRStorageUnhealthyReasonHeartbeatTimeout, "SBR peer heartbeat timeout"); err != nil {
							logger.Error(err, "Failed to set SBRStorageUnhealthy condition after grace period", "peerNodeID", peer.NodeID, "peerNodeName", peerNodeName)
						} else {
							logger.Info("Set SBRStorageUnhealthy condition after grace period (node still unhealthy)", "peerNodeID", peer.NodeID, "peerNodeName", peerNodeName)
						}
					}
					continue
				}

				// Condition False or absent: set True so NHC can create remediation
				if currentStatus == corev1.ConditionFalse || !hasCond {
					if err := s.setNodeConditionSBRStorageUnhealthy(peerNodeName, true, v1alpha1.SBRStorageUnhealthyReasonHeartbeatTimeout, "SBR peer heartbeat timeout"); err != nil {
						logger.Error(err, "Failed to set SBRStorageUnhealthy condition for unhealthy peer", "peerNodeID", peer.NodeID, "peerNodeName", peerNodeName)
					} else {
						logger.Info("Set SBRStorageUnhealthy condition for unhealthy peer", "peerNodeID", peer.NodeID, "peerNodeName", peerNodeName)
					}
				}
			}
		}
	}
}

// quiesceCheckLoop periodically re-reads the superblock to detect the
// quiesce flag. If set, the agent cancels its context and exits cleanly.
// The DaemonSet restart policy handles retry after the quiesce period.
func (s *SBRAgent) quiesceCheckLoop() {
	// Check every heartbeat interval — frequent enough to detect quiesce
	// promptly, infrequent enough to avoid unnecessary I/O.
	ticker := time.NewTicker(s.heartbeatInterval)
	defer ticker.Stop()

	logger.Info("Starting quiesce check loop (block mode)", "interval", s.heartbeatInterval)

	for {
		select {
		case <-s.ctx.Done():
			logger.Info("Quiesce check loop stopping")
			return
		case <-ticker.C:
			if s.rawDevice == nil || s.rawDevice.IsClosed() {
				continue
			}

			buf := blockdevice.DirectIOAlloc(int(blockformat.BlockSuperblockSize))
			n, err := s.rawDevice.ReadAt(buf, blockformat.BlockSuperblockOffset)
			if err != nil || n < blockformat.SuperblockTotalSize {
				logger.V(1).Info("Quiesce check: failed to read superblock",
					"error", err, "bytesRead", n)
				continue
			}

			sb, err := blockformat.UnmarshalSuperblock(buf)
			if err != nil {
				logger.V(1).Info("Quiesce check: failed to parse superblock", "error", err)
				continue
			}

			if sb.IsQuiesced() {
				logger.Info("Quiesce flag detected on superblock — shutting down agent cleanly")
				s.cancel()
				return
			}
		}
	}
}

// resolveNodeName maps a node ID to a node name using the NodeManager.
func (s *SBRAgent) resolveNodeName(nodeID uint16) (string, bool) {
	if s.nodeManager == nil {
		return "", false
	}
	// Best-effort refresh to get the newest map
	_ = s.nodeManager.ReloadFromDevice()
	if name, ok := s.nodeManager.GetNodeForNodeID(nodeID); ok {
		return name, true
	}
	return "", false
}

// setNodeConditionSBRStorageUnhealthy sets or clears the SBRStorageUnhealthy condition on the node's status.
// When unhealthy is true, NHC can watch this condition and create a StorageBasedRemediation.
func (s *SBRAgent) setNodeConditionSBRStorageUnhealthy(nodeName string, unhealthy bool, reason, message string) error {
	status := corev1.ConditionFalse
	if unhealthy {
		status = corev1.ConditionTrue
	}
	return s.setNodeConditionSBRStorageUnhealthyStatus(nodeName, status, reason, message)
}

// setNodeConditionSBRStorageUnhealthyStatus sets the SBRStorageUnhealthy condition to the given status (True, False, or Unknown).
// Unknown is used to signal NHC to remove its remediation so the node agent can run and report healthy; after a grace period we set True again if still unhealthy.
func (s *SBRAgent) setNodeConditionSBRStorageUnhealthyStatus(nodeName string, status corev1.ConditionStatus, reason, message string) error {
	node := &corev1.Node{}
	if err := s.k8sClient.Get(s.ctx, client.ObjectKey{Name: nodeName}, node); err != nil {
		return fmt.Errorf("get node %s: %w", nodeName, err)
	}
	now := metav1.NewTime(time.Now().UTC())
	cond := s.findOrAppendSBRStorageUnhealthyCondition(node)
	if cond.Status == status {
		return nil
	}
	cond.Status = status
	cond.Reason = reason
	cond.Message = message
	cond.LastTransitionTime = now
	cond.LastHeartbeatTime = now
	if err := s.k8sClient.Status().Update(s.ctx, node); err != nil {
		return fmt.Errorf("update node %s status (SBRStorageUnhealthy): %w", nodeName, err)
	}
	return nil
}

// getSBRStorageUnhealthyCondition returns the current SBRStorageUnhealthy condition status and last transition time for the node.
// If the condition is not present, returns (ConditionFalse, zero time, false).
func (s *SBRAgent) getSBRStorageUnhealthyCondition(nodeName string) (corev1.ConditionStatus, time.Time, bool) {
	node := &corev1.Node{}
	if err := s.k8sClient.Get(s.ctx, client.ObjectKey{Name: nodeName}, node); err != nil {
		return corev1.ConditionFalse, time.Time{}, false
	}
	for i := range node.Status.Conditions {
		c := &node.Status.Conditions[i]
		if c.Type == v1alpha1.NodeConditionSBRStorageUnhealthy {
			return c.Status, c.LastTransitionTime.Time, true
		}
	}
	return corev1.ConditionFalse, time.Time{}, false
}

// findOrAppendSBRStorageUnhealthyCondition returns the existing condition or appends a new one and returns it.
func (s *SBRAgent) findOrAppendSBRStorageUnhealthyCondition(node *corev1.Node) *corev1.NodeCondition {
	for i := range node.Status.Conditions {
		if node.Status.Conditions[i].Type == v1alpha1.NodeConditionSBRStorageUnhealthy {
			return &node.Status.Conditions[i]
		}
	}
	node.Status.Conditions = append(node.Status.Conditions, corev1.NodeCondition{
		Type: v1alpha1.NodeConditionSBRStorageUnhealthy,
	})
	return &node.Status.Conditions[len(node.Status.Conditions)-1]
}

// cleanOwnFenceSlotIfPresent checks the agent's own slot for a fence message and clears it if present.
// Any fence message found at this point is considered redundant and will be cleared by writing a NONE fence.
func (s *SBRAgent) cleanOwnFenceSlotIfPresent(logger logr.Logger) error {
	if s.fenceDevice == nil || s.fenceDevice.IsClosed() {
		return fmt.Errorf("fence device is not available")
	}

	// Calculate slot offset for our own node
	slotOffset := s.slotOffset(s.nodeID)

	// Read the slot (full slot in block mode for alignment, header only in filesystem mode)
	var headerBuf []byte
	if s.blockMode {
		headerBuf = s.fenceReadBuf
		clear(headerBuf)
	} else {
		headerBuf = make([]byte, sbdprotocol.SBD_HEADER_SIZE)
	}
	n, err := s.fenceDevice.ReadAt(headerBuf, slotOffset)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil // slot not yet written
		}
		return fmt.Errorf("failed to read header from own slot %d at offset %d: %w", s.nodeID, slotOffset, err)
	}
	if n < sbdprotocol.SBD_HEADER_SIZE {
		return nil
	}
	if sbdprotocol.IsEmptySlot(headerBuf) {
		return nil
	}

	// Slice to exactly the header. Unmarshal checksums data[:len(data)-4], so handing it the
	// full 4096-byte block-mode slot buffer checksums 4092 bytes of slot contents instead of
	// the header and can never match. That made this cleanup a silent no-op in block mode: the
	// stale fence survived, and the next readOwnSlotForFenceMessage tick acted on it and
	// rebooted a healthy node.
	header, err := sbdprotocol.Unmarshal(headerBuf[:sbdprotocol.SBD_HEADER_SIZE])
	if err != nil {
		logger.V(1).Info("Failed to unmarshal header from own slot while cleaning", "nodeID", s.nodeID, "error", err)
		return nil
	}
	if header.Type != sbdprotocol.SBD_MSG_TYPE_FENCE {
		return nil
	}

	logger.Info("Found old fence message in own slot; clearing",
		"ourNodeID", s.nodeID,
		"rawTimestamp", header.Timestamp,
		"sequence", header.Sequence)

	// Write NONE fence to clear
	clearFence := sbdprotocol.NewFence(s.nodeID, s.nodeID, 0, sbdprotocol.FENCE_REASON_NONE)
	data, err := sbdprotocol.MarshalFence(clearFence)
	if err != nil {
		return fmt.Errorf("failed to marshal clear fence message: %w", err)
	}

	// Write clear fence message to own slot
	var writeData []byte
	if s.blockMode {
		clear(s.fenceWriteBuf)
		copy(s.fenceWriteBuf, data)
		writeData = s.fenceWriteBuf
	} else {
		writeData = data
	}
	wrote, err := s.fenceDevice.WriteAt(writeData, slotOffset)
	if err != nil {
		return fmt.Errorf("failed to write clear fence message at offset %d: %w", slotOffset, err)
	}
	if wrote != len(writeData) {
		return fmt.Errorf("partial write clearing own fence slot: wrote %d expected %d", wrote, len(writeData))
	}
	if err := s.fenceDevice.Sync(); err != nil {
		return fmt.Errorf("failed to sync fence device after clearing: %w", err)
	}

	logger.Info("Cleared old fence message from own slot", "ourNodeID", s.nodeID)
	return nil
}

// writeSlotWithLock writes data to a specific slot on a device with file locking if available
func (s *SBRAgent) writeSlotWithLock(device mocks.BlockDeviceInterface, slotOffset int64, data []byte, operation string) error {
	writeFunc := func() error {
		n, err := device.WriteAt(data, slotOffset)
		if err != nil {
			return fmt.Errorf("failed to write to slot at offset %d: %w", slotOffset, err)
		}
		if n != len(data) {
			return fmt.Errorf("partial write to slot: wrote %d bytes, expected %d", n, len(data))
		}
		if err := device.Sync(); err != nil {
			return fmt.Errorf("failed to sync device after write: %w", err)
		}
		return nil
	}

	// Use node manager locking if available
	if s.nodeManager != nil {
		return s.nodeManager.WriteWithLock(operation, writeFunc)
	}

	// Fallback: direct write without locking
	return writeFunc()
}

// clearPreflightSlot clears the pre-flight test heartbeat from slot 1 (DefaultNodeID)
// This prevents ghost peer warnings when agents are assigned different slots via hash-based mapping.
//
// IMPORTANT: This unconditionally clears slot 1, even if another peer is legitimately assigned to it.
// This is acceptable because:
// 1. Probability: Low - only affects nodes that hash to slot 1 (~0.4% chance, 1/256 nodes)
// 2. Timing: Only during agent initialization (once per agent lifetime)
// 3. Duration: Brief - missing 1-2 heartbeat cycles at most (~30-60 seconds)
// 4. Tolerance: High - requires 7 consecutive missed heartbeats (210 seconds) before peer remediation
// 5. Self-healing: The affected node's next heartbeat automatically restores slot 1
//
// NOTE: In concurrent startup scenarios (e.g., DaemonSet rollouts with many nodes), the probability
// of slot 1 collision increases slightly, but the impact remains minimal due to the high tolerance
// threshold and rapid self-healing. Multiple agents clearing slot 1 concurrently is safe as each
// write is idempotent (all write zeros), and the legitimate slot 1 owner recovers on next heartbeat.
//
// The brief heartbeat gap is well within the tolerance threshold and does not trigger remediation.
func (s *SBRAgent) clearPreflightSlot() error {
	if s.heartbeatDevice == nil {
		return fmt.Errorf("heartbeat device is nil")
	}

	// If device is closed, try to reinitialize before clearing
	if s.heartbeatDevice.IsClosed() {
		logger.V(1).Info("Heartbeat device closed, reinitializing before slot 1 cleanup")
		if err := s.initializeSBRDevices(); err != nil {
			return fmt.Errorf("failed to reinitialize closed heartbeat device: %w", err)
		}
		// Double-check it's open now
		if s.heartbeatDevice.IsClosed() {
			return fmt.Errorf("heartbeat device still closed after reinitialization")
		}
		logger.V(1).Info("Heartbeat device reinitialized successfully")
	}

	// Calculate slot offset for DefaultNodeID (slot 1)
	slotOffset := s.slotOffset(DefaultNodeID)

	logger.V(1).Info("Clearing pre-flight test data from slot 1",
		"slotOffset", slotOffset,
		"assignedNodeID", s.nodeID)

	// Create an empty buffer to zero out the slot
	var emptySlot []byte
	if s.blockMode {
		emptySlot = blockdevice.DirectIOAlloc(int(blockformat.BlockSlotSize))
	} else {
		emptySlot = make([]byte, sbdprotocol.SBD_SLOT_SIZE)
	}

	// Write zeros to slot 1
	return s.writeSlotWithLock(s.heartbeatDevice, slotOffset, emptySlot, "clear pre-flight slot 1")
}

// annotateNodeGraceNow sets the grace annotation on the Node to the current time
func (s *SBRAgent) annotateNodeGraceNow(ctx context.Context, nodeName string) error {
	node := &corev1.Node{}
	if err := s.k8sClient.Get(ctx, client.ObjectKey{Name: nodeName}, node); err != nil {
		return fmt.Errorf("get node %s for grace annotation: %w", nodeName, err)
	}
	if node.Annotations == nil {
		node.Annotations = map[string]string{}
	}
	node.Annotations[SBRAgentRemediationGraceAnnotationKey] = time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.k8sClient.Update(ctx, node); err != nil {
		return fmt.Errorf("update node %s grace annotation: %w", nodeName, err)
	}
	return nil
}

// getNodeGraceAnnotation returns (ts, true) if the grace annotation exists and parses; otherwise (time.Time{}, false)
func (s *SBRAgent) getNodeGraceAnnotation(ctx context.Context, nodeName string) (time.Time, bool, error) {
	node := &corev1.Node{}
	if err := s.k8sClient.Get(ctx, client.ObjectKey{Name: nodeName}, node); err != nil {
		return time.Time{}, false, fmt.Errorf("get node %s grace annotation: %w", nodeName, err)
	}
	if node.Annotations == nil {
		return time.Time{}, false, nil
	}
	raw, ok := node.Annotations[SBRAgentRemediationGraceAnnotationKey]
	if !ok || raw == "" {
		return time.Time{}, false, nil
	}
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, false, nil
	}
	return ts, true, nil
}

// clearNodeGraceAnnotation removes the grace annotation if present
func (s *SBRAgent) clearNodeGraceAnnotation(ctx context.Context, nodeName string) error {
	node := &corev1.Node{}
	if err := s.k8sClient.Get(ctx, client.ObjectKey{Name: nodeName}, node); err != nil {
		return fmt.Errorf("get node %s to clear grace annotation: %w", nodeName, err)
	}
	if node.Annotations == nil {
		return nil
	}
	if _, ok := node.Annotations[SBRAgentRemediationGraceAnnotationKey]; !ok {
		return nil
	}
	delete(node.Annotations, SBRAgentRemediationGraceAnnotationKey)
	if err := s.k8sClient.Update(ctx, node); err != nil {
		return fmt.Errorf("update node %s clearing grace annotation: %w", nodeName, err)
	}
	return nil
}

// validateSBRDevice checks if the SBR device is accessible
func validateSBRDevice(devicePath string) error {
	if devicePath == "" {
		return fmt.Errorf("SBR device path cannot be empty")
	}

	// Check if device exists
	info, err := os.Stat(devicePath)
	if err != nil {
		return fmt.Errorf("SBR device not accessible: %w", err)
	}

	// Check if it's a block device
	if info.Mode()&os.ModeDevice == 0 {
		logger.Info("WARNING: SBR device is not a device file", "devicePath", devicePath)
	}

	return nil
}

// getNodeNameFromEnv gets the node name from environment variables if not provided via flag
func getNodeNameFromEnv() string {
	// Try various common environment variables
	envVars := []string{"NODE_NAME", "HOSTNAME", "NODENAME"}

	for _, envVar := range envVars {
		if value := os.Getenv(envVar); value != "" {
			return value
		}
	}

	// Fallback to hostname
	if hostname, err := os.Hostname(); err == nil {
		return hostname
	}

	return ""
}

// getNodeIDFromEnv gets the node ID from environment variables if not provided via flag
func getNodeIDFromEnv() uint16 {
	// Try various environment variable names
	envVars := []string{"SBR_NODE_ID", "NODE_ID"}

	for _, envVar := range envVars {
		if value := os.Getenv(envVar); value != "" {
			if id, err := strconv.ParseUint(value, 10, 16); err == nil && id >= 1 && id <= sbdprotocol.SBD_MAX_NODES {
				return uint16(id)
			}
		}
	}

	return DefaultNodeID
}

// getSBRTimeoutFromEnv gets the SBR timeout from environment variables if not provided via flag
func getSBRTimeoutFromEnv() uint {
	envVars := []string{"SBR_TIMEOUT_SECONDS", "SBR_TIMEOUT"}

	for _, envVar := range envVars {
		if value := os.Getenv(envVar); value != "" {
			if timeout, err := strconv.ParseUint(value, 10, 32); err == nil && timeout > 0 {
				return uint(timeout)
			}
		}
	}

	return SBRDefaultTimeoutSec // Default timeout
}

// getRebootMethodFromEnv gets the reboot method from environment variables if not provided via flag
func getRebootMethodFromEnv() string {
	envVars := []string{"SBR_REBOOT_METHOD", "REBOOT_METHOD"}

	for _, envVar := range envVars {
		if value := os.Getenv(envVar); value != "" {
			if value == RebootMethodPanic || value == RebootMethodSystemctlReboot {
				return value
			}
		}
	}

	return RebootMethodPanic // Default method
}

// isSelfFenceDetected checks if a self-fence has been detected
func (s *SBRAgent) isSelfFenceDetected() bool {
	s.selfFenceMutex.RLock()
	defer s.selfFenceMutex.RUnlock()
	return s.selfFenceDetected
}

// setSelfFenceDetected sets the self-fence detected flag
func (s *SBRAgent) setSelfFenceDetected(detected bool) {
	s.selfFenceMutex.Lock()
	defer s.selfFenceMutex.Unlock()
	s.selfFenceDetected = detected
}

// executeSelfFencing performs the self-fencing action based on the configured method
// The systemctl-reboot method uses multiple aggressive techniques based on destructive testing
// that showed direct reboot commands are more effective than panic() in containerized environments.
// source records who decided the reboot — the agent's own failure handling
// (bootunit.SourceAutonomous) or a remediation requested through a fence
// message from a peer (bootunit.SourceRequested) — and is written into the
// journal with the reboot decision.
//
// It reports whether this call committed to a reboot. Callers that stop
// feeding the watchdog afterwards must check the result: a refused fence
// (detect-only, another fence already in progress, or the reset budget) has
// NOT concluded the host's fate, and stopping the feed would let the
// hardware watchdog reset the node anyway — which is exactly what the reset
// budget exists to prevent (design §5.6).
func (s *SBRAgent) executeSelfFencing(reason, source string) bool {
	if s.detectOnlyMode {
		logger.Info("Detect-only mode: skipping self-fence", "reason", reason, "nodeName", s.nodeName)
		return false
	}
	// Exactly one caller owns the fence: the decision check, the journal
	// attempt and the reboot. A second concurrent caller (the watchdog loop
	// and the peer monitor can both reach this) stands down — the owner is
	// already rebooting the host, which is the outcome the second caller
	// wanted. The latch on fenceDecisionRecorded alone cannot guarantee
	// this: two callers can both observe it unset and both record
	// conflicting incidents before either reboots.
	if !s.fenceExecMutex.TryLock() {
		logger.Info("Self-fence already in progress; this caller stands down",
			"reason", reason, "nodeName", s.nodeName)
		return false
	}
	defer s.fenceExecMutex.Unlock()

	// The reset budget (design §5.6 lines 562-563): an autonomous attempt is
	// refused when trusted history shows this outage's attempt is already
	// consumed. The refusal must leave everything untouched — no
	// self-fence-detected latch, no decision recorded — so the watchdog
	// keeps being fed while storage may still recover and clear the epoch.
	// Requested reboots are never gated here: NHC limits those. They are
	// still recorded below, without consuming the allowance.
	if source == bootunit.SourceAutonomous && s.budgetLedger != nil && !s.budgetLedger.PermitsAutonomous() {
		s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonBudgetExhausted,
			fmt.Sprintf("Self-fence refused on (%s, %d): %s; this outage's autonomous attempt is "+
				"already consumed, feeding the watchdog",
				s.nodeName, s.nodeID, s.budgetLedger.Exhausted()))
		logger.Info("Self-fence refused: reset budget exhausted for the current outage; feeding the watchdog",
			"reason", reason, "nodeName", s.nodeName, "report", s.budgetLedger.Exhausted())
		return false
	}

	s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonSelfFenceInitiated,
		fmt.Sprintf("Self-fencing initiated on (%s, %d): %s", s.nodeName, s.nodeID, reason))
	logger.Error(nil, "Self-fencing initiated",
		"reason", reason,
		"rebootMethod", s.rebootMethod,
		"nodeID", s.nodeID,
		"nodeName", s.nodeName)

	// Increment self-fenced counter
	selfFencedCounter.Inc()
	// Mark agent as unhealthy
	agentHealthyGauge.Set(0)

	// Mark self-fence as detected to stop watchdog petting
	s.setSelfFenceDetected(true)

	// Record the reboot decision and the arming state durably before asking
	// the host to reboot. From here the boot unit protects the returning node
	// even if everything this process does next fails.
	//
	// With reboot method "none" nothing reboots, so there is no boot to
	// protect and no decision to record: writing one would leave an armed
	// state behind for the next unrelated restart, which nothing would release.
	if s.rebootMethod != RebootMethodNone && !s.fenceDecisionRecorded {
		s.fenceDecisionRecorded = true
		// One identity for the whole commitment: the arming decision, the
		// journal record and the budget charge all name the same incident,
		// so a restart reconcile cannot charge the same decision twice
		// (design §5.7: the attempt ID is the decision's ID).
		incidentID := ""
		if id, err := bootunit.NewIncidentID(); err != nil {
			logger.Error(err, "Cannot generate an incident ID for the reboot decision")
		} else {
			incidentID = id
		}
		// Charge the budget first: the charge is what the refusal above
		// consumed, and it must land even if the decision write below
		// fails — both writes are best-effort by design (§5.6 line 650).
		if s.budgetLedger != nil {
			epochID, err := budget.NewLocalEpochID()
			if err != nil {
				logger.Error(err, "Cannot assign an outage epoch ID; charging with the decision ID")
			}
			if epochID == "" {
				// A unique-enough fallback: the charge still opens an
				// epoch, which is what the budget needs.
				epochID = "local-" + incidentID
			}
			s.chargeBudget(sourceToBudgetKind(source), incidentID, epochID)
		}
		s.recordFenceDecision(source, reason, incidentID)
	}

	// Give some time for the log message to be written
	time.Sleep(100 * time.Millisecond)

	switch s.rebootMethod {
	case RebootMethodNone:
		logger.Error(nil, "Self-fencing disabled - would have rebooted node but reboot method is 'none'",
			"reason", reason,
			"nodeID", s.nodeID,
			"nodeName", s.nodeName)
		// Do nothing - self-fencing is disabled for testing purposes
		return true

	case "systemctl-reboot":
		logger.Error(nil, "Attempting aggressive systemctl reboot for self-fencing",
			"reason", reason,
			"nodeID", s.nodeID)

		// Try multiple aggressive reboot methods based on destructive test results.
		// nsenter variants enter the host mount namespace so that node binaries
		// (systemctl, reboot) are reachable even when the agent image lacks them.
		rebootCommands := [][]string{
			{"systemctl", "reboot", "--force", "--force"},
			{"nsenter", "-m/proc/1/ns/mnt", "--", "systemctl", "reboot", "--force", "--force"},
			{"reboot", "-f"},
			{"nsenter", "-m/proc/1/ns/mnt", "--", "reboot", "-f"},
			{"sh", "-c", "echo b > /proc/sysrq-trigger"},
		}

		for i, cmd := range rebootCommands {
			logger.Error(nil, "Attempting reboot method", "method", i+1, "command", cmd)
			if err := exec.Command(cmd[0], cmd[1:]...).Run(); err != nil {
				logger.Error(err, "Reboot method failed", "method", i+1, "command", cmd)
			} else {
				logger.Error(nil, "Reboot command executed", "method", i+1, "command", cmd)
				// Command succeeded, no need to try others
				return true
			}
		}

		// If all reboot methods failed, fall back to panic
		logger.Error(nil, "All reboot methods failed, falling back to panic for self-fencing")
		panic(fmt.Sprintf("Self-fencing via systemctl failed, all methods exhausted: %s", reason))

	case "panic":
		fallthrough
	default:
		logger.Error(nil, "Initiating panic for immediate self-fencing",
			"reason", reason,
			"nodeID", s.nodeID,
			"nodeName", s.nodeName)
		panic(fmt.Sprintf("Self-fencing: %s", reason))
	}
}

// readOwnSlotForFenceMessage reads the agent's own slot to check for fence messages
func (s *SBRAgent) readOwnSlotForFenceMessage() error {
	if s.fenceDevice == nil || s.fenceDevice.IsClosed() {
		return fmt.Errorf("fence device is not available")
	}

	// Calculate slot offset for our own node
	slotOffset := s.slotOffset(s.nodeID)

	// Read the entire slot
	var slotData []byte
	if s.blockMode {
		slotData = s.fenceReadBuf
		clear(slotData)
	} else {
		slotData = make([]byte, sbdprotocol.SBD_SLOT_SIZE)
	}
	n, err := s.fenceDevice.ReadAt(slotData, slotOffset)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil // slot not yet written
		}
		return fmt.Errorf("failed to read own slot %d from offset %d: %w", s.nodeID, slotOffset, err)
	}

	expectedSize := int(s.slotSize())
	if n != expectedSize {
		return fmt.Errorf("partial read from own slot %d: read %d bytes, expected %d", s.nodeID, n, expectedSize)
	}

	// Check if the slot is empty
	if sbdprotocol.IsEmptySlot(slotData[:sbdprotocol.SBD_HEADER_SIZE]) {
		logger.V(1).Info("Own slot is empty", "nodeID", s.nodeID)
		return nil
	}

	// Try to unmarshal the message header
	header, err := sbdprotocol.Unmarshal(slotData[:sbdprotocol.SBD_HEADER_SIZE])
	if err != nil {
		// Not a valid message, could be empty slot or heartbeat we wrote
		logger.V(1).Info("Failed to unmarshal message from own slot",
			"nodeID", s.nodeID,
			"error", err)
		return nil
	}

	// Check if this is a fence message
	if header.Type == sbdprotocol.SBD_MSG_TYPE_FENCE {
		// Try to unmarshal as a fence message to get the target
		fenceMsg, err := sbdprotocol.UnmarshalFence(slotData[:sbdprotocol.SBD_HEADER_SIZE+3])
		if err != nil {
			logger.Error(err, "Failed to unmarshal fence message from own slot",
				"nodeID", s.nodeID)
			return nil
		}

		// Check if this fence message is directed at us
		if fenceMsg.TargetNodeID == s.nodeID && fenceMsg.Reason != sbdprotocol.FENCE_REASON_NONE {
			reason := fmt.Sprintf("Fence message received from node %d, reason: %s",
				fenceMsg.Header.NodeID, sbdprotocol.GetFenceReasonName(fenceMsg.Reason))
			logger.Error(nil, "Fence message detected in own slot",
				"reason", reason,
				"sourceNodeID", fenceMsg.Header.NodeID,
				"targetNodeID", fenceMsg.TargetNodeID,
				"fenceReason", sbdprotocol.GetFenceReasonName(fenceMsg.Reason))
			s.recorder.Event(s.recorderObject, corev1.EventTypeWarning, EventReasonFenceMessageDetected,
				fmt.Sprintf("Fence message detected in own slot (%s, %d) from %d, reason: %s",
					s.nodeName, s.nodeID, fenceMsg.Header.NodeID, sbdprotocol.GetFenceReasonName(fenceMsg.Reason)))

			// Execute self-fencing immediately. A fence message from a peer
			// is a requested remediation: record the decision with the
			// requested source so the release protocol can tell it from an
			// autonomous one.
			s.executeSelfFencing(reason, bootunit.SourceRequested)
		} else if fenceMsg.TargetNodeID == s.nodeID {
			if !previousFenceMessage {
				previousFenceMessage = true
				logger.Info("Previous fencing operation is complete",
					"targetNodeID", fenceMsg.TargetNodeID,
					"ourNodeID", s.nodeID,
					"sourceNodeID", fenceMsg.Header.NodeID)
			}
		} else {
			logger.Error(nil, "Fence message in own slot not directed at us",
				"targetNodeID", fenceMsg.TargetNodeID,
				"ourNodeID", s.nodeID,
				"sourceNodeID", fenceMsg.Header.NodeID)
		}
	}

	return nil
}

// probeBlockModeAt detects whether devicePath points to a block-format device by reading and
// validating its on-disk superblock, so pre-flight classifies a device the same way the runtime does.
//
// Returns:
//   - (true, superblock, nil) — block mode detected
//   - (false, nil, nil) — filesystem mode (directory path or no valid superblock)
//   - (false, nil, err) — device exists but I/O failed or superblock layout invalid
func probeBlockModeAt(devicePath string, ioTimeout time.Duration) (bool, *blockformat.Superblock, error) {
	// A directory path is always filesystem mode.
	info, statErr := os.Stat(devicePath)
	if statErr == nil && info.IsDir() {
		logger.V(1).Info("Path is a directory, using filesystem mode", "path", devicePath)
		return false, nil, nil
	}

	// Use O_DIRECT + O_SYNC so the superblock probe bypasses the local page cache.
	dev, err := blockdevice.OpenWithTimeout(devicePath, ioTimeout, logger.WithName("probe-device"))
	if err != nil {
		return false, nil, fmt.Errorf("failed to open device for block probe: %w", err)
	}
	defer dev.Close()

	buf := blockdevice.DirectIOAlloc(int(blockformat.BlockSuperblockSize))
	n, err := dev.ReadAt(buf, blockformat.BlockSuperblockOffset)
	if err != nil {
		if errors.Is(err, io.EOF) {
			// Smaller than the superblock region — not a block-format device.
			logger.V(1).Info("Device too small for superblock, using filesystem mode", "path", devicePath)
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("failed to read superblock from %s (read %d bytes): %w", devicePath, n, err)
	}
	if n < blockformat.SuperblockTotalSize {
		logger.V(1).Info("Short read from device, using filesystem mode", "path", devicePath, "bytesRead", n)
		return false, nil, nil
	}

	sb, err := blockformat.UnmarshalSuperblock(buf)
	if err != nil {
		// No valid superblock magic/version/CRC — a regular file, not a block-format device.
		logger.V(1).Info("No valid superblock found, using filesystem mode", "path", devicePath, "error", err)
		return false, nil, nil
	}

	if err := sb.Validate(); err != nil {
		return false, nil, fmt.Errorf("superblock found but invalid layout: %w", err)
	}

	return true, sb, nil
}

// initializeKubernetesClients creates Kubernetes clients for StorageBasedRemediation CR watching
func initializeKubernetesClients(kubeconfigPath string) (client.Client, kubernetes.Interface, error) {
	var config *rest.Config
	var err error

	if kubeconfigPath != "" {
		// Use provided kubeconfig file
		config, err = clientcmd.BuildConfigFromFlags("", kubeconfigPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to build config from kubeconfig %s: %w", kubeconfigPath, err)
		}
		logger.Info("Using kubeconfig file for Kubernetes client", "kubeconfigPath", kubeconfigPath)
	} else {
		// Use in-cluster configuration
		config, err = rest.InClusterConfig()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to get in-cluster config: %w", err)
		}
		logger.Info("Using in-cluster configuration for Kubernetes client")
	}

	// Create runtime scheme with StorageBasedRemediation types
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return nil, nil, fmt.Errorf("failed to add StorageBasedRemediation types to scheme: %w", err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		return nil, nil, fmt.Errorf("failed to add v1 types to scheme: %w", err)
	}
	if err := storagev1.AddToScheme(scheme); err != nil {
		return nil, nil, fmt.Errorf("failed to add storage types to scheme: %w", err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		return nil, nil, fmt.Errorf("failed to add apps types to scheme: %w", err)
	}

	// Create controller-runtime client for CR operations
	k8sClient, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create controller-runtime client: %w", err)
	}

	// Create standard clientset for additional operations
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create Kubernetes clientset: %w", err)
	}

	return k8sClient, clientset, nil
}

// initializeControllerManager initializes the controller manager for StorageBasedRemediation reconciliation
func (s *SBRAgent) initializeControllerManager() error {
	// Get Kubernetes config

	var err error
	config := s.restConfig
	if config == nil {
		config, err = ctrl.GetConfig()
	}
	if config == nil {
		return fmt.Errorf("failed to get Kubernetes config: %w", err)
	}
	// Set the controller-runtime logger to use our structured logger
	// This must be done before creating the controller manager
	ctrl.SetLogger(logger)

	// Create controller-runtime manager options
	options := ctrl.Options{
		Scheme: s.getScheme(),
	}
	// Note: Namespace filtering is handled by the reconciler's RBAC and client configuration

	// Create controller-runtime manager
	mgr, err := ctrl.NewManager(config, options)
	if err != nil {
		return fmt.Errorf("failed to create controller-runtime manager: %w", err)
	}

	s.controllerManager = mgr

	// Add StorageBasedRemediation controller to the manager
	if err := s.addSBRRemediationController(); err != nil {
		return fmt.Errorf("failed to add StorageBasedRemediation controller: %w", err)
	}

	logger.Info("StorageBasedRemediation controller added to manager successfully")
	return nil
}

// getScheme returns the runtime scheme with the types every lifecycle client
// of the agent must be able to address: core, SBR, storage and apps types.
func (s *SBRAgent) getScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		logger.Error(err, "Failed to add v1alpha1 types to scheme")
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		logger.Error(err, "Failed to add core v1 types to scheme")
	}
	if err := storagev1.AddToScheme(scheme); err != nil {
		logger.Error(err, "Failed to add storage types to scheme")
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		logger.Error(err, "Failed to add apps types to scheme")
	}
	return scheme
}

// addSBRRemediationController adds the StorageBasedRemediation controller to the controller manager
func (s *SBRAgent) addSBRRemediationController() error {
	gate, err := setupRemediationBoundary(s.controllerManager, s.trust)
	if err != nil {
		return err
	}
	runRemediationPreflight(s.controllerManager, s.trust)
	// Create StorageBasedRemediation reconciler
	reconciler := &controller.SBRRemediationReconciler{
		Gate:     gate,
		Client:   s.controllerManager.GetClient(),
		Scheme:   s.controllerManager.GetScheme(),
		Recorder: s.controllerManager.GetEventRecorderFor("sbr-agent-remediation"),
	}

	// Set up the reconciler with agent resources
	reconciler.SetSBRDevices(s.heartbeatDevice, s.fenceDevice)
	// In block mode the fence device is O_DIRECT: hand the reconciler the block slot geometry and
	// a dedicated page-aligned buffer (not shared with the agent's own fence loop).
	if s.blockMode {
		reconciler.SetBlockMode(true, s.slotSize(),
			blockdevice.DirectIOAlloc(int(blockformat.BlockSlotSize)),
			blockdevice.DirectIOAlloc(int(blockformat.BlockSlotSize)))
	}

	reconciler.SetNodeManager(s.nodeManager)
	reconciler.SetOwnNodeInfo(s.nodeID, s.nodeName)
	reconciler.SetSBRConfigRef(s.sbrConfigName, s.sbrConfigNamespace)

	// Set up the controller with the manager
	if err := reconciler.SetupWithManager(s.controllerManager, s.controllerNamespace); err != nil {
		return fmt.Errorf("failed to setup StorageBasedRemediation controller with manager: %w", err)
	}

	logger.Info("StorageBasedRemediation controller added to manager successfully")
	return nil
}

// runInit detects whether devicePath is a directory (filesystem mode) or a
// file/block device (block mode) and runs the appropriate initialization.
//
// Filesystem mode (directory): creates empty heartbeat and fence device files.
// Block mode (file/device): writes a V1 superblock.
//
// Returns nil on success (including idempotent no-op).
func runInit(devicePath string, ioTimeout time.Duration, log logr.Logger) error {
	if devicePath == "" {
		return fmt.Errorf("--%s is required in init mode", agent.FlagSBRDevice)
	}

	info, err := os.Stat(devicePath)
	if err != nil {
		return fmt.Errorf("cannot stat %q: %w", devicePath, err)
	}

	if info.IsDir() {
		return runFSInit(devicePath, log)
	}

	return runBlockInit(devicePath, ioTimeout, log)
}

// runFSInit creates the heartbeat and fence device files for filesystem mode.
// Each file is pre-allocated to SBD_MAX_NODES * SBD_SLOT_SIZE bytes so that
// reads of any valid slot return zero-filled data rather than EOF.
// Node mapping is created by the agent on first startup, not by init.
func runFSInit(mountPath string, log logr.Logger) error {
	if mountPath == "" {
		return fmt.Errorf("mount path cannot be empty")
	}
	heartbeatPath := filepath.Join(mountPath, agent.SharedStorageSBRDeviceFile)
	fencePath := heartbeatPath + agent.SharedStorageFenceDeviceSuffix

	requiredSize := int64(sbdprotocol.SBD_MAX_NODES) * int64(sbdprotocol.SBD_SLOT_SIZE)

	for _, p := range []string{heartbeatPath, fencePath} {
		info, err := os.Stat(p)
		switch {
		case err == nil:
			if !info.Mode().IsRegular() {
				return fmt.Errorf("device path %q exists but is not a regular file (mode %s)", p, info.Mode())
			}
			if info.Size() >= requiredSize {
				log.Info("Device file already exists with sufficient size", "path", p, "size", info.Size())
				continue
			}
			log.Info("Device file exists but is too small, extending", "path", p, "currentSize", info.Size(), "requiredSize", requiredSize)
		case !os.IsNotExist(err):
			return fmt.Errorf("failed to stat device file %q: %w", p, err)
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0664)
		if err != nil {
			return fmt.Errorf("failed to create device file %q: %w", p, err)
		}
		if err := f.Truncate(requiredSize); err != nil {
			f.Close()
			return fmt.Errorf("failed to pre-allocate device file %q to %d bytes: %w", p, requiredSize, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("failed to close device file %q: %w", p, err)
		}
		log.Info("Created device file", "path", p, "size", requiredSize)
	}

	log.Info("Filesystem mode device initialization complete", "mountPath", mountPath)
	return nil
}

// runBlockInit initializes a block device with a V1 superblock.
// It opens the device, checks its size, and calls blockformat.InitDevice.
func runBlockInit(devicePath string, ioTimeout time.Duration, log logr.Logger) error {
	// Use O_DIRECT + O_SYNC (OpenWithTimeout) for init. Concurrent init Jobs
	// on different nodes can share the same RWX block device. O_DIRECT avoids
	// relying on the local page cache when checking the existing superblock.
	dev, err := blockdevice.OpenWithTimeout(devicePath, ioTimeout, log)
	if err != nil {
		return fmt.Errorf("failed to open device %q: %w", devicePath, err)
	}
	defer dev.Close()

	// Get device size via stat. For regular files this returns the file size;
	// for block devices the kernel reports 0 via stat, so we fall back to
	// seeking to the end.
	file := dev.File()
	fi, err := file.Stat()
	if err != nil {
		return fmt.Errorf("failed to stat device %q: %w", devicePath, err)
	}
	deviceSize := fi.Size()
	if deviceSize == 0 {
		// Block devices report size 0 via stat; seek to end to get actual size.
		deviceSize, err = file.Seek(0, 2) // SEEK_END
		if err != nil {
			return fmt.Errorf("failed to determine device size for %q: %w", devicePath, err)
		}
		// Seek back to beginning
		if _, err := file.Seek(0, 0); err != nil {
			return fmt.Errorf("failed to seek to beginning of %q: %w", devicePath, err)
		}
	}

	log.Info("Initializing block device", "device", devicePath, "size", deviceSize)

	ioBuffer := blockdevice.DirectIOAlloc(int(blockformat.BlockSectorSize))
	zeroBuffer := blockdevice.DirectIOAlloc(1024 * 1024) // 1 MB

	return blockformat.InitDevice(dev, deviceSize, ioBuffer, zeroBuffer, log)
}

// openNodeJournal opens the single node-local journal used by the agent and
// the pre-kubelet boot unit. A nil journal is a deliberate no-op for modes
// that do not write node-local state. The journal is constructed first - it
// resolves paths only - and the state-directory initialization runs through
// the journal's admission under a bounded startup wait: admission must
// precede the first journal filesystem access, an expired wait leaves the
// initialization running with admission occupied, and the host owner keeps
// wiring (including the requested connection) on its own schedule.
func openNodeJournal(logger logr.Logger) *bootunit.Journal {
	if !*journalEnabled {
		logger.Info("Node-local journal is not enabled; shutdown state, storage outcomes and reboot decisions are not recorded",
			"path", bootunit.HostStateRoot)
		return nil
	}
	journal, err := bootunit.NewJournal("")
	if err != nil {
		logger.Error(err, "Cannot open the node-local journal; shutdown state and storage health will not be recorded",
			"path", bootunit.HostStateRoot)
		return nil
	}
	initCtx, cancel := context.WithTimeout(context.Background(), journalStartupTimeout)
	defer cancel()
	if err := journal.InitializeStateRoot(initCtx); err != nil {
		logger.Error(err, "Cannot secure the node-local state directory within the startup wait; the journal stays available and its history stays unknown until the initialization ends",
			"path", bootunit.HostStateRoot)
	}
	return journal
}

func main() {
	flag.Parse()
	if *bootUnitEnabled && *bootUnitTimeoutFlag <= 0 {
		fmt.Fprintln(os.Stderr, "boot-unit-enabled requires a positive boot-unit-timeout")
		os.Exit(1)
	}
	MaxConsecutiveFailures = *maxConsecutiveFailuresFlag

	// Initialize structured logger first
	if err := initializeLogger(*logLevel); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize logger: %v\n", err)
		os.Exit(1)
	}

	trust, err := utils.NewBoundaryTrustFromEnv()
	if err != nil {
		logger.Error(err, "unable to configure namespace boundary")
		os.Exit(1)
	}

	// Handle --init mode: initialize devices and exit immediately.
	// Auto-detects filesystem mode (directory) vs block mode (file/device).
	// This runs before any Kubernetes client setup, watchdog, or agent logic.
	if *initMode {
		logger.Info("Running in init mode", "path", *sbrDevice)
		if err := runInit(*sbrDevice, *ioTimeout, logger); err != nil {
			logger.Error(err, "Device initialization failed")
			os.Exit(1)
		}
		logger.Info("Device initialization complete")
		os.Exit(0)
	}

	if err := resetPreflightSentinelAt(agent.PreflightSentinelPath); err != nil {
		logger.Error(err, "Failed to clear pre-flight sentinel")
		os.Exit(1)
	}

	logger.Info("SBR Agent starting", "version", "development")

	// Log build information at startup
	logger.Info("SBR Agent build information", "buildInfo", version.GetFormattedBuildInfo())

	// Determine node name
	nodeNameValue := *nodeName
	if nodeNameValue == "" {
		nodeNameValue = getNodeNameFromEnv()
		if nodeNameValue == "" {
			logger.Error(nil, "Node name must be specified via --node-name flag or NODE_NAME environment variable")
			os.Exit(1)
		}
		logger.Info("Using node name from environment", "nodeName", nodeNameValue)
	}

	// Validate node name length
	if len(nodeNameValue) > MaxNodeNameLength {
		logger.Error(nil, "Node name too long",
			"nodeNameLength", len(nodeNameValue),
			"maxLength", MaxNodeNameLength,
			"nodeName", nodeNameValue)
		os.Exit(1)
	}

	// Determine node ID
	nodeIDValue := uint16(*nodeID)
	if nodeIDValue == 0 {
		nodeIDValue = getNodeIDFromEnv()
		logger.Info("Using node ID from environment or default", "nodeID", nodeIDValue)
	}

	// Validate node ID
	if nodeIDValue < 1 || nodeIDValue > sbdprotocol.SBD_MAX_NODES {
		logger.Error(nil, "Invalid node ID",
			"nodeID", nodeIDValue,
			"minNodeID", 1,
			"maxNodeID", sbdprotocol.SBD_MAX_NODES)
		os.Exit(1)
	}

	// Determine SBR timeout
	sbrTimeoutValue := *sbrTimeoutSeconds
	if sbrTimeoutValue == SBRDefaultTimeoutSec { // Check if it's still the default
		sbrTimeoutValue = getSBRTimeoutFromEnv()
		logger.Info("Using SBR timeout from environment or default",
			"sbrTimeoutSeconds", sbrTimeoutValue)
	}

	// Determine reboot method
	rebootMethodValue := *rebootMethod
	if rebootMethodValue == RebootMethodPanic { // Check if it's still the default
		rebootMethodValue = getRebootMethodFromEnv()
		logger.Info("Using reboot method from environment or default",
			"rebootMethod", rebootMethodValue)
	}

	// Validate reboot method
	if rebootMethodValue != RebootMethodPanic && rebootMethodValue != RebootMethodSystemctlReboot &&
		rebootMethodValue != RebootMethodNone {
		logger.Error(nil, "Invalid reboot method",
			"rebootMethod", rebootMethodValue,
			"validMethods", []string{RebootMethodPanic, RebootMethodSystemctlReboot, RebootMethodNone})
		os.Exit(1)
	}

	// Calculate heartbeat interval (sbrTimeoutSeconds / 2)
	heartbeatInterval := time.Duration(sbrTimeoutValue/2) * time.Second
	if heartbeatInterval < time.Second {
		heartbeatInterval = time.Second // Minimum 1 second interval
	}
	// Stale age for SBRStorageUnhealthy=True: (MaxConsecutiveFailures+1)*heartbeatInterval + RemediationCheckTimeout
	// so we wait for the unhealthy node to have had time to self-fence plus one heartbeat buffer, plus time for
	// the remediation CR check (Get with RemediationCheckTimeout) before setting condition to Unknown.
	sbrUnhealthyConditionStaleAge = time.Duration(MaxConsecutiveFailures+1)*heartbeatInterval + RemediationCheckTimeout

	// Validate required parameters
	if *sbrDevice == "" {
		logger.Error(nil, "SBR device is required - watchdog-only mode is no longer supported")
		os.Exit(1)
	}

	// BlockPerNode selects its startup path before storage preflight: the peer
	// manager must start without waiting for the probe device, and OpenProbe
	// classifies and retries an absent device itself.
	if !*blockPerNode {
		if err := validateSBRDevice(*sbrDevice); err != nil {
			logger.Error(err, "SBR device validation failed", "sbrDevice", *sbrDevice)
			os.Exit(1)
		}
	}

	// Run pre-flight checks before creating the agent
	// Pass detectOnlyMode to skip watchdog check when not needed
	if *blockPerNode {
		// The BlockPerNode path starts the API/peer manager before it opens
		// the private probe. A probe failure must not cancel peer work.
		blockCtx, blockCancel := context.WithCancel(context.Background())
		blockSignals := make(chan os.Signal, 1)
		signal.Notify(blockSignals, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-blockSignals
			blockCancel()
		}()
		err := runBlockPerNodeMode(
			trust,
			blockCtx,
			nil,
			*sbrDevice,
			*watchdogPath,
			nodeNameValue,
			*sbrConfigNameFlag,
			os.Getenv("POD_NAMESPACE"),
			nodeIDValue,
			*sbrUpdateInterval,
			*ioTimeout,
			*maxConsecutiveFailuresFlag,
			*detectOnlyMode,
			rebootMethodValue,
			logger,
		)
		blockCancel()
		signal.Stop(blockSignals)
		if err != nil {
			logger.Error(err, "BlockPerNode agent failed")
			os.Exit(1)
		}
		logger.Info("BlockPerNode agent shutdown complete")
		return
	}
	if err := runPreflightChecks(*watchdogPath, *sbrDevice, nodeNameValue, nodeIDValue, *detectOnlyMode); err != nil {
		logger.Error(err, "Pre-flight checks failed")
		os.Exit(1)
	}

	if err := createPreflightSentinel(); err != nil {
		logger.Error(err, "Failed to create pre-flight sentinel file; readiness probe will not pass")
		os.Exit(1)
	}

	// Initialize Kubernetes clients (fencing is core functionality)
	var k8sClient client.Client
	{
		var err error
		// Get kubeconfig from controller-runtime's auto-registered flag
		kubeconfigFlag := flag.Lookup("kubeconfig")
		kubeconfigPath := ""
		if kubeconfigFlag != nil {
			kubeconfigPath = kubeconfigFlag.Value.String()
		}
		k8sClient, _, err = initializeKubernetesClients(kubeconfigPath)
		if err != nil {
			logger.Error(err, "Failed to initialize Kubernetes clients")
			os.Exit(1)
		}
		logger.Info("Kubernetes clients initialized successfully for fencing operations")
	}

	// The journal is opened once and shared with every later user. See
	// openNodeJournal for the volume-mode and state-root contract.
	journal := openNodeJournal(logger)

	// nodeUID binds a future reboot decision to this Node object. It is filled
	// in by setupBootUnit as soon as it has read the object; an empty value
	// only costs that binding, which the journal reader tolerates.
	var nodeUID string

	// Reconcile the pre-kubelet self-cordon unit before the agent takes over.
	// It is best effort: a failure degrades rejoin protection and is reported,
	// but it must never keep this agent from fencing. The boot files come from
	// the agent image and are already available at this point, so a degraded
	// result is a wiring fault worth surfacing, not a transient startup race.
	// The controller enables the unit from the API flag; a disabled unit means
	// no host writes at all for it.
	{
		bootUnitCtx, cancel := context.WithTimeout(context.Background(), bootUnitSetupTimeout)
		var bootErr error
		nodeUID, bootErr = maybeSetupBootUnit(bootUnitCtx, k8sClient, nodeNameValue, journal, *detectOnlyMode, *bootUnitEnabled, *bootUnitTimeoutFlag)
		cancel()
		if bootErr != nil {
			logger.Error(bootErr, "Boot unit wiring degraded: this node would boot without pre-kubelet self-cordon",
				"nodeName", nodeNameValue)
			bootUnitSetupFailed.Inc()
		}
	}

	// The boot unit is optional and disabled by default, and when it is off it
	// reports no UID. The reset budget still needs the binding — otherwise an
	// epoch charged by a replaced Node would keep limiting the new one — so the
	// UID falls back to a direct Node read.
	nodeUID = startupNodeUID(context.Background(), k8sClient, nodeNameValue, nodeUID)

	// Create SBR agent (hash mapping is always enabled)
	var wd mocks.WatchdogInterface
	if *detectOnlyMode {
		logger.Info("Detect-only mode: using no-op watchdog (watchdog disarmed, no remediation)")
		wd = mocks.NewMockWatchdog(*watchdogPath)
	} else {
		realWd, err := watchdog.NewWithSoftdogFallback(*watchdogPath, logger)
		if err != nil {
			logger.Error(err, "Failed to initialize watchdog",
				"watchdogPath", *watchdogPath)
			os.Exit(1)
		}
		wd = realWd
	}

	// Derive petInterval from discovered watchdog timeout
	discoveredTimeout, err := wd.Timeout()
	if err != nil {
		logger.Error(err, "Failed to discover watchdog timeout")
		os.Exit(1)
	}
	derivedPetInterval := discoveredTimeout / agent.PetIntervalMultiple

	// Validate that watchdog timeout is large enough to support the minimum pet interval
	// with required 3:1 safety margin: timeout >= 3 * MinPetInterval
	if discoveredTimeout < agent.MinWatchdogTimeout {
		logger.Error(nil, "Hardware watchdog timeout is too short",
			"timeout", discoveredTimeout,
			"minimum", agent.MinWatchdogTimeout,
			"reason", "must be at least 3x MinPetInterval to maintain safety margin")
		os.Exit(1)
	}

	// Apply floor check to ensure minimum pet interval
	if derivedPetInterval < agent.MinPetInterval {
		derivedPetInterval = agent.MinPetInterval
	}

	logger.Info("Derived petInterval from watchdog timeout",
		"timeout", discoveredTimeout,
		"multiple", agent.PetIntervalMultiple,
		"petInterval", derivedPetInterval)

	sbrAgent, err := NewSBRAgentWithWatchdog(
		trust,
		wd,
		*sbrDevice,
		nodeNameValue,
		*clusterName,
		nodeIDValue,
		derivedPetInterval,
		*sbrUpdateInterval,
		heartbeatInterval,
		*peerCheckInterval,
		sbrTimeoutValue,
		rebootMethodValue,
		*metricsPort,
		*staleNodeTimeout,
		*sbrFileLocking,
		*ioTimeout,
		k8sClient,
		nil,
		os.Getenv("POD_NAMESPACE"),
		*detectOnlyMode,
	)
	if err != nil {
		logger.Error(err, "Failed to create SBR agent",
			"watchdogPath", *watchdogPath,
			"sbrDevice", *sbrDevice,
			"nodeName", nodeNameValue,
			"nodeID", nodeIDValue)
		os.Exit(1)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Hand the agent the journal opened above. A nil journal stays nil: every
	// write through it is a no-op by design.
	sbrAgent.journal = journal
	// nodeUID is set first: the recovered budget is bound to the Node object
	// before it can affect permits, so an epoch charged by a replaced Node
	// cannot block this one.
	sbrAgent.nodeUID = nodeUID
	// The reset budget runs on the journal: no journal (non-BlockPerNode)
	// means no budget, and loadBudgetLedger already reports how it recovered.
	sbrAgent.budgetLedger = sbrAgent.loadBudgetLedger()
	sbrAgent.bootUnitEnabled = *bootUnitEnabled
	sbrAgent.autonomousRebootRecoveryPeriod = *autonomousRebootRecoveryPeriodFlag

	if err := sbrAgent.RunUntilShutdown(sigChan); err != nil {
		logger.Error(err, "Failed to run SBR agent or error during shutdown")
		os.Exit(1)
	}
	logger.Info("SBR Agent shutdown complete")
}
