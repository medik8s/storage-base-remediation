# Storage-Arbitrated Remediation for OpenShift Virtualization

| Item | Value |
|---|---|
| Status | Proposal for review |
| Target release | 5.9.0 |
| Tracking | `RHWA-1839`, `RHWA-1837`, `RFE-9581` |

Contributors: Daniel Froehlich ([@DanielFroehlich](https://github.com/DanielFroehlich)), Wesley Hayutin ([@weshayutin](https://github.com/weshayutin)), Pranav Gaikwad ([@pranavgaikwad](https://github.com/pranavgaikwad)), and Michal Pryc ([@mpryc](https://github.com/mpryc)).

The Medik8s `.github` repository stores the [organization design copy](https://github.com/medik8s/.github/blob/ea36274d4435a9d7b14806a283a90b34f894d942/designs/storage-based-remediation/0000-storage-arbitrated-remediation.md).

## Index

- [1. Introduction](#1-introduction)
- [2. Motivation](#2-motivation)
- [3. Goals](#3-goals)
- [4. Non-Goals](#4-non-goals)
- [5. Design](#5-design)
  - [5.1. Use-case matrix](#51-use-case-matrix)
  - [5.2. Components and ownership](#52-components-and-ownership)
  - [5.3. Remediation flow overview](#53-remediation-flow-overview)
  - [5.4. Configuration API](#54-configuration-api)
  - [5.5. Per-node probe and watchers](#55-per-node-probe-and-watchers)
  - [5.6. Storage and API decision policy](#56-storage-and-api-decision-policy)
  - [5.7. Host journal and repeated-request checks](#57-host-journal-and-repeated-request-checks)
  - [5.8. Remediation CR status and reboot evidence](#58-remediation-cr-status-and-reboot-evidence)
  - [5.9. Requested remediation, escalation, and cleanup](#59-requested-remediation-escalation-and-cleanup)
  - [5.10. NHC policy and reboot limits](#510-nhc-policy-and-reboot-limits)
  - [5.11. Startup, shutdown, and observability](#511-startup-shutdown-and-observability)
  - [5.12. Optional pre-kubelet self-cordon](#512-optional-pre-kubelet-self-cordon)
- [6. Open Questions](#6-open-questions)
- [7. Deployment requirements](#7-deployment-requirements)
- [8. Test Plan](#8-test-plan)
- [Alternatives considered](#alternatives-considered)
- [Terminology](#terminology)

## 1. Introduction

Storage Based Remediation (SBR) uses shared storage for heartbeats and fence messages. Each SBR agent writes heartbeats to its assigned slot. SBR agents on other nodes read those heartbeats. If the heartbeats stop, a peer sets the target Node's `SBRStorageUnhealthy` condition to `True`.

Node Healthcheck Operator (NHC) creates a `StorageBasedRemediation` custom resource (remediation CR). The CR permits a peer to write a fence message into the target node's slot. The target agent reads that message and reboots its host. Peers apply the OutOfService (OOS) taint to the target Node.

The proposed `BlockPerNode` mode gives each agent a private volume for its storage probe. Watchers read each volume without writing to it. The local agent uses storage probe results and Kubernetes API requests to determine when to reboot.

## 2. Motivation

The current shared Block volume requires several nodes to write to it at the same time. Some storage drivers, such as Portworx Block, cannot provide this access. BlockPerNode requires a StorageClass that supports the probe access described in Section 5.5.

The proposed mode lets only the local agent write to its probe volume. Other nodes read the heartbeats. If the heartbeats stop, NHC can create a remediation CR. Peers apply the OutOfService taint after the CR is accepted.

The target agent checks the API for a remediation CR for its node. It cordons its Node, sets `Accepted=True` on the CR, and reboots its host under Section 5.7. If storage and API access both fail, the agent can reboot under Section 5.6. Peers require a CR before they apply the OutOfService taint.

## 3. Goals

- Preserve existing `Filesystem` and shared `Block` behavior. Keep `Filesystem` as the effective default when the volume mode is absent.
- Introduce `BlockPerNode`. Give each selected node one private probe volume.
- Continue to feed the watchdog during API loss while storage remains healthy.
- Let the local agent reboot its host if storage and API access remain unavailable under Section 5.6.
- Have a peer apply the OutOfService taint for an active CR whether or not the target can reach the API.

## 4. Non-Goals

- Remove or redesign the existing `Filesystem` and shared `Block` modes.
- Exchange fence messages through per-node probes.
- Support multiple StorageClasses or multiple probes per node in this release.
- Force delete Terminating pods after applying OOS taint.

## 5. Design

### 5.1. Use-case matrix

These rows describe BlockPerNode with `spec.detectOnlyMode` omitted or `Disabled`. Section 5.9 describes which request actions stop when it is `Enabled`.

| # | Scenario | Proposed behavior | Limit or dependency |
|---|---|---|---|
| 1 | Healthy storage and API | The local agent checks its probe, feeds the watchdog, and reports healthy storage on the Node. NO REBOOT. | Each probe checks only the selected storage backend. |
| 2 | Cluster-wide API outage with healthy storage | The local agent continues feeding the watchdog. It does not reboot its host for API loss alone. NO REBOOT. | Other Kubernetes and workload controllers can still act on their own conditions. |
| 3 | Broad storage outage with reachable API | The agent sets `SBRStorageUnhealthy=True` after `maxConsecutiveFailures` consecutive failed evaluations. It waits for a valid NHC request. Running peers process remediation CRs and update their target Nodes through the API. REBOOT via NHC. | NHC thresholds can block new CRs. Late reports can arrive after an agent decides to reboot. These thresholds cannot prevent every reboot. CSI can prevent an agent Pod from starting its peer controller. |
| 4 | Storage and API unavailable | The local agent reboots after fresh checks show unhealthy storage and API unavailability through the total-outage grace period. It uses available journal history to avoid another autonomous reboot during the same outage. A watcher with valid readings and API access can set `SBRStorageUnhealthy=True`. A peer can apply the OutOfService taint only if NHC creates a CR and the peer can reach the API. REBOOT. | If valid history shows an earlier autonomous attempt, the agent waits for sustained healthy storage before another attempt. The policy sets no cluster-wide reboot limit. |
| 5 | One node loses API or cluster-network access | The local agent continues to feed the watchdog while storage stays healthy. NO REBOOT. | Configure NHC to check only `SBRStorageUnhealthy=True`. |
| 6 | One node loses storage with API available | The target agent or watcher reports unhealthy storage. NHC can create a CR. The target cordons its Node, sets `Accepted=True` on the CR, and reboots under Section 5.7. A peer applies OOS after `Accepted.lastTransitionTime + spec.peerOOSDelay`. If the CR remains unaccepted, a peer cordons and accepts after `metadata.creationTimestamp + spec.peerCordonDelay`. REBOOT. | A peer can apply OOS while the target still runs workloads. The design accepts this risk. |
| 7 | Kernel panic, host freeze, or power loss | A tested, armed watchdog can reboot a powered host that stops feeding it. A watcher can report expiry if successful reads show the completed probe sequence did not advance during the expiry period. After NHC creates a CR, a peer can cordon, accept, and apply OOS without a response from the target. REBOOT. | A watchdog cannot restore power. NHC must be able to create a CR from a qualifying Node condition. At least one peer must reach the API to apply OOS. |
| 8 | Planned agent restart or upgrade | Before a planned stop, the agent disarms its watchdog if it has made no reboot decision. It uses available request entries in the host journal. Another eligible peer reads the CR acceptance time and continues its timer. After startup, the local agent compares the current boot ID with `status.beforeBootID` and a matching journal entry. | Keep an eligible peer running during the rollout. Check that the watchdog supports disarm. A replacement agent must acquire the host lock before it controls the watchdog. Missing records can permit another reboot under Section 5.7. |
| 9 | Kubelet failure with healthy storage | The local agent continues feeding the watchdog while its monitoring loop continues to run. NO REBOOT. | This storage policy does not remediate every kubelet failure. |
| 10 | Slow or hung storage I/O | Use `ioTimeout` as the deadline for the complete probe. Count failed health evaluations while watchdog decisions and peer CR processing continue. NO REBOOT if the probe succeeds within `ioTimeout`. | A deadline cannot cancel I/O that blocks in the kernel. Limit each process to one unfinished probe operation per device. Do not use a lock that lets blocked probe I/O stop watchdog feeds or peer API work. |
| 11 | Network partition with healthy storage | Do not reboot solely for the partition. This NHC policy does not request relocation solely for it. NO REBOOT. | This is not a guarantee against concurrent workloads created by other controllers. |
| 12 | API or storage recovers after the reboot decision | The agent continues the reboot it chose. If possible, it keeps the original request identities and boot ID in the host journal. A peer still applies OOS at its deadline while the CR remains active. NHC requests CR deletion after sustained health. | If deletion starts before the target chooses a reboot, the target waits. Peers release restrictions under Section 5.9. A reboot already chosen can still occur. |
| 13 | Different nodes require different StorageClasses | Deferred. Each participating node uses the selected probe StorageClass. | Supporting separate classes requires node-group selection and assignment rules. |
| 14 | One node uses several storage backends | Deferred. The agent tests one backend and reports its health. | Supporting several probes requires a rule for combining their results. |
| 15 | Stuck or terminating workload Pod | After confirming OOS, a peer checks Pods, VMIs, and VolumeAttachments. It reports success when a complete check finds no relevant objects or five minutes elapse after `status.oosConfirmedAt`. The request must still be active with the exact taint present. On deletion, it releases only the restrictions SBR owns for that CR. | Workload finalizers do not block CR deletion. Workloads can remain on the target or fail to start elsewhere. |
| 16 | Host journal unavailable or recovered | The agent reads `status.beforeBootID` and a matching host journal entry to check whether the original boot ended. It attempts at most three CR writes before trying the journal write. It reboots even if both records cannot be written. | Journal failure alone does not trigger a reboot. If neither original boot record survives, the same CR can cause another reboot. |
| 17 | Repeated remediation during persistent failure | The oldest eligible CR controls the Node. Later CRs wait until it disappears, including throughout its cleanup. A later CR can require another reboot. Valid history limits the agent to one autonomous attempt per outage. | A pending CR can wait indefinitely. Each request has its own acceptance time. Storage recovery can permit another autonomous attempt under Section 5.6. |

### 5.2. Components and ownership

- **Configuration Controller**. The controller reads the SBR configuration and creates or updates the agent DaemonSet. It groups selected nodes and creates watcher Deployments for those groups.
- **Local SBR agent Pod**. One Pod runs on each selected node. It uses a private Block volume to test storage health. It runs these two components.
  - **Agent**. The agent feeds the watchdog and writes the host journal independently of its other checks. When the API is reachable, it writes its local observation, probe ordering data, and storage condition on its Node under Section 5.5. It cordons its Node, accepts an active CR, and reboots under Section 5.7. When storage and API access remain unavailable, it can reboot without a request under Section 5.6.
  - **Peer reconciler**. The peer reads remediation CRs for other nodes. It can cordon and accept for an unavailable target. It applies OOS without checking boot IDs. It updates CR status and releases restrictions under Section 5.9.
- **Watcher Deployments**. The operator deploys separate watcher Pods. Each Pod mounts the assigned probe volumes in read-only mode. It keeps heartbeat readings in process memory. It reads the target Node's health records. It updates the storage condition and probe ordering data under Section 5.5.
- **Optional Boot Service**. An optional systemd service runs before kubelet on selected worker nodes. It can delay kubelet after a recognized autonomous reboot under Section 5.12.

This example uses one node per watcher group (`watcherGroupSize: 1`). Each node can mount the other node's probe read-only.

<table>
  <tr><th colspan="2">Cluster controllers</th></tr>
  <tr>
    <td valign="top"><strong>SBR configuration controller</strong><br/>Creates or updates the agent DaemonSet.<br/>Groups selected nodes and creates watcher Deployments.</td>
    <td valign="top"><strong>Node Healthcheck Operator (NHC)</strong><br/>Checks Node conditions against its policy.<br/>Creates remediation CRs and requests their deletion.</td>
  </tr>
</table>

<table>
  <tr><th colspan="3">Node 1</th></tr>
  <tr>
    <td valign="top"><strong>Local agent (SBR agent Pod)</strong><br/>Writes, flushes, and reads Node 1's probe.<br/>Feeds the watchdog and writes reboot details to the journal.<br/>Reboots Node 1 under Section 5.6.</td>
    <td valign="top"><strong>Peer reconciler (same SBR agent Pod)</strong><br/>Cordons Node 2 and accepts its CR if the target has not accepted it by the deadline.<br/>Applies OOS after the acceptance delay.<br/>Updates CR status.<br/>Sets and removes Node 2's cordon and OutOfService taint under Section 5.9.</td>
    <td valign="top"><strong>Watcher Pod</strong><br/>Reads Node 2's probe without writing.<br/>Updates Node 2's storage condition.</td>
  </tr>
  <tr>
    <td valign="top"><strong>Optional boot service (systemd)</strong><br/>Can delay Node 1's kubelet after a recognized autonomous reboot.<br/>Allows kubelet to start when the configured period ends.</td>
    <td></td>
    <td></td>
  </tr>
</table>

<table>
  <tr><th colspan="3">Node 2</th></tr>
  <tr>
    <td valign="top"><strong>Local agent (SBR agent Pod)</strong><br/>Writes, flushes, and reads Node 2's probe.<br/>Feeds the watchdog and writes reboot details to the journal.<br/>Reboots Node 2 under Section 5.6.</td>
    <td valign="top"><strong>Peer reconciler (same SBR agent Pod)</strong><br/>Cordons Node 1 and accepts its CR if the target has not accepted it by the deadline.<br/>Applies OOS after the acceptance delay.<br/>Updates CR status.<br/>Sets and removes Node 1's cordon and OutOfService taint under Section 5.9.</td>
    <td valign="top"><strong>Watcher Pod</strong><br/>Reads Node 1's probe without writing.<br/>Updates Node 1's storage condition.</td>
  </tr>
  <tr>
    <td valign="top"><strong>Optional boot service (systemd)</strong><br/>Can delay Node 2's kubelet after a recognized autonomous reboot.<br/>Allows kubelet to start when the configured period ends.</td>
    <td></td>
    <td></td>
  </tr>
</table>

### 5.3. Remediation flow overview

The local agent tests its probe volume and feeds the watchdog until it decides to reboot. The watcher checks whether the target's completed probe sequence advances. NHC checks the Node condition and decides whether to create a remediation CR. A peer applies or removes the OutOfService taint. The target records its original boot ID in CR status when possible. The optional host service can delay kubelet startup for a configured period after reboot.

#### Example: NHC requests remediation

Node 1 loses storage access but can still reach the API. Node 2 remains healthy and runs the peer controller for Node 1.

1. The agent on Node 1 sets `SBRStorageUnhealthy=True` on its Node after its failed evaluations reach `maxConsecutiveFailures`. A watcher can also set this condition when successful reads show no completed probe progress for the expiry period.
2. NHC checks its health policy. If the policy permits remediation, NHC creates an SBR CR for Node 1.
3. The target on Node 1 cordons its Node and confirms the Node update. It sets `Accepted=True` on the CR. It preserves a condition that a peer already wrote.
4. The target checks `status.beforeBootID` and its matching journal entry. It follows Section 5.7 to record the original boot ID and request a reboot. It reboots even if all three CR writes and the journal write fail.
5. A peer on Node 2 waits until `Accepted.lastTransitionTime + spec.peerOOSDelay`. It then applies OOS without checking a boot ID. The default delay is 60 seconds. If Node 1 never accepts, the peer cordons and accepts after the default three-second creation delay.
6. The peer saves `status.oosConfirmedAt` after confirming OOS. Kubernetes and workload controllers process workload removal and volume detach. The peer reports success when a complete check finds no relevant objects or the five-minute deadline expires. The peer reports remaining resources or incomplete checks on the CR.
7. NHC requests CR deletion when its health policy permits it. The peer stops new taint operations and observation scans for that CR. It removes only the restrictions SBR owns. It preserves restrictions another actor added. It removes the finalizer after confirming release, without waiting for a reboot or workload removal.

#### Example: The local agent reboots autonomously

Node 1 loses both storage and API access. Node 2 remains healthy and runs a watcher and the peer controller for Node 1.

1. The agent on Node 1 counts failed storage evaluations. When the count reaches the threshold and the API is unavailable, the agent starts `totalOutageGracePeriod`. It waits for that period while both failures continue.
2. The agent checks the host journal for an earlier autonomous reboot attempt during this outage. If it confirms one, it waits for sustained healthy storage before another autonomous reboot. It may have no API result that shows whether NHC created a CR.
3. If possible, the agent writes the attempt ID and current boot ID to its host journal. It reboots Node 1 under the rules in Section 5.7. A failed journal write does not prevent an otherwise permitted reboot.
4. A watcher on Node 2 can set `SBRStorageUnhealthy=True` on Node 1 if successful reads show no completed probe progress for the expiry period. NHC can then create a CR if its policy permits remediation. A failed watcher read alone cannot set the condition to `True`.
5. After reboot, the optional boot service on Node 1 can delay kubelet for the configured period. The enabled service also starts the delay if a saved decision exists and it cannot tell whether this boot followed that decision. If it cannot read the decision, it may allow kubelet to start without delay. Kubelet starts when the period ends, even if the API remains unavailable.
6. When API access returns, the target checks any active CR and its boot records under Section 5.7. A peer applies OOS after the acceptance delay. It needs no boot report from Node 1.
7. An active, eligible CR is required before the peer on Node 2 can apply the OutOfService taint. A later CR waits until the earlier CR disappears. It can then request another reboot for Node 1.

See Section 5.6 for reboot decisions, Section 5.7 for boot ID checks, and Section 5.9 for OutOfService and CR deletion. See Section 5.12 for the optional pre-kubelet self-cordon.

### 5.4. Configuration API

| Field | Effective default | Validation | Meaning |
|---|---|---|---|
| `sharedStorageVolumeMode` | `Filesystem` | `Filesystem`, `Block`, or `BlockPerNode` | Existing shared Filesystem, existing shared Block, or one per-node Block probe with read-only watchers. |
| `watchdogPath` | `/dev/watchdog` | Host watchdog device path. | The local agent qualifies this device under the host lock. If its directory has no watchdog character device, the agent loads `softdog` and qualifies `watchdog` in that directory. An existing invalid device prevents this fallback. |
| `ioTimeout` | `15s` in `BlockPerNode`, `2s` in existing modes | Duration from `1s` through `10m`. Valid in all modes. | Complete probe deadline in BlockPerNode. Existing behavior in shared modes. |
| `sbrTimeoutSeconds` | Existing `30` | Existing integer range `10–300` | Supplies the BlockPerNode evaluation and probe interval. |
| `maxConsecutiveFailures` | Existing `7` | Existing integer range `2–32` | Consecutive failed local evaluations before the agent reports unhealthy storage. Watcher expiry uses Section 5.5. |
| `totalOutageGracePeriod` | `60s` in `BlockPerNode` | Duration from `0s` through `1h`. Valid only in `BlockPerNode`. | The agent can decide to reboot autonomously only after storage remains unhealthy and the API remains unavailable for this period. |
| `autonomousRebootRecoveryPeriod` | `5m` in `BlockPerNode` | Positive duration. Valid only in `BlockPerNode`. | After successful probes show healthy storage for this period, an earlier autonomous attempt no longer prevents another attempt. API recovery is optional for this check. |
| `peerCordonDelay` | `3s` | Positive duration. Valid only in `BlockPerNode`. | The peer waits this long after CR creation before cordoning and accepting an unaccepted request. |
| `peerOOSDelay` | `60s` | Positive duration. Valid only in `BlockPerNode`. | The peer waits this long after the first `Accepted=True` transition before applying OOS. |
| `bootUnitEnabled` | `false` | Boolean. Valid only in `BlockPerNode`. | Enable the optional host service that delays kubelet after a recognized autonomous reboot. |
| `bootUnitTimeout` | No default | Require a positive duration when `bootUnitEnabled` is `true`. Valid only in `BlockPerNode`. | Maximum period that the boot unit blocks kubelet. At expiry, allow kubelet to start even if the API is unavailable. |
| `watcherGroupSize` | `16` | Positive integer. Valid only in `BlockPerNode`. | Maximum selected nodes per watcher group. Each group receives one watcher. |
| `watcherGroupLabels` | Empty list | Distinct valid Node label keys. Valid only in `BlockPerNode`. | Put selected nodes in separate watcher groups if their region, zone, or configured label values differ. |

The BlockPerNode defaults do not replace existing shared-storage thresholds. Omitted `ioTimeout` preserves the existing two-second timeout in Filesystem and Block. An omitted volume mode remains equivalent to explicit `Filesystem`. Explicit `Block` continues to select shared storage.

Get each effective default from the configuration getters. In the CRD, leave `ioTimeout` without a default so the getter can select it by mode. Reject `ioTimeout: 0s`. With `totalOutageGracePeriod: 0s`, the agent still checks for unhealthy storage and API unavailability before it can reboot. It does not wait for an additional grace period. Require a positive `autonomousRebootRecoveryPeriod`.

An omitted `bootUnitEnabled` means `false`. Require an explicit positive `bootUnitTimeout` when enabling the unit. A valid timeout can remain set while the unit is disabled. The timeout is independent of `peerOOSDelay` and does not change the peer timer.

The following example shows the fields and defaults in the [configuration types](../../api/v1alpha1/storagebasedremediationconfig_types.go).

```go
package v1alpha1

// Existing imports, type, constants, and other fields are omitted.
const (
	SharedStorageVolumeModeBlockPerNode SharedStorageVolumeModeType = "BlockPerNode"
	DefaultIOTimeout                                                = 2 * time.Second
	DefaultBlockPerNodeIOTimeout                                    = 15 * time.Second
	DefaultPeerCordonDelay                                          = 3 * time.Second
	DefaultPeerOOSDelay                                             = 60 * time.Second
	DefaultWatcherGroupSize                                        = 16
)

type StorageBasedRemediationConfigSpec struct {
	// +kubebuilder:validation:Enum=Filesystem;Block;BlockPerNode
	// +optional
	SharedStorageVolumeMode *SharedStorageVolumeModeType `json:"sharedStorageVolumeMode,omitempty"`

	// +optional
	IOTimeout *metav1.Duration `json:"ioTimeout,omitempty"`

	// +optional
	TotalOutageGracePeriod *metav1.Duration `json:"totalOutageGracePeriod,omitempty"`

	// +optional
	AutonomousRebootRecoveryPeriod *metav1.Duration `json:"autonomousRebootRecoveryPeriod,omitempty"`

	// +optional
	PeerCordonDelay *metav1.Duration `json:"peerCordonDelay,omitempty"`

	// +optional
	PeerOOSDelay *metav1.Duration `json:"peerOOSDelay,omitempty"`

	// +optional
	BootUnitEnabled *bool `json:"bootUnitEnabled,omitempty"`

	// +optional
	BootUnitTimeout *metav1.Duration `json:"bootUnitTimeout,omitempty"`

	// +kubebuilder:validation:Minimum=1
	// +optional
	WatcherGroupSize *int32 `json:"watcherGroupSize,omitempty"`

	// +optional
	WatcherGroupLabels []string `json:"watcherGroupLabels,omitempty"`
}
```

An omitted volume mode selects `Filesystem`. Select `BlockPerNode` explicitly for the per-node probe.

`BlockPerNode` is an SBR configuration value. It is not a Kubernetes PV or PVC volume mode. The generated per-node claim uses `volumeMode: Block` and `ReadWriteMany`.

`BlockPerNode` requires a StorageClass that supports the per-node RWX Block claims described in Section 5.5.

Pass the effective probe deadline to the agent and block initialization job in [the configuration controller](../../internal/controller/storagebasedremediationconfig_controller.go).

Pass the effective timeout to the [storage preflight checks](../../cmd/sbr-agent/preflight.go). In BlockPerNode, start the peer reconciler before local probe initialization.

Existing modes retain per-operation timeout and retry behavior. Their complete operations can therefore exceed `ioTimeout`. The Filesystem `ReopenDevice()` fallback does not currently enforce a timeout. Exposing the field does not add a deadline guarantee to that fallback. See [device operations](../../internal/blockdevice/blockdevice.go) and [device selection](../../cmd/sbr-agent/main.go).

For BlockPerNode, apply one deadline to the write, flush, read, verification, and retries in a complete probe. Check that nested timeouts do not shorten this deadline unintentionally. An I/O error can end the probe early. Finish all retries within the original deadline. Section 5.6 specifies how the agent uses the result.

Use separate time limits for API calls, journal access, workload observations, and the hardware watchdog. Section 5.5 specifies the probe volume request.

#### Field interactions

| Configuration | Existing `Filesystem` or `Block` outcome | `BlockPerNode` outcome |
|---|---|---|
| `sharedStorageVolumeMode` omitted or `Filesystem` | Existing shared Filesystem behavior. | Not selected. |
| `sharedStorageVolumeMode: Block` | Existing shared ReadWriteMany (RWX) Block behavior. | Not selected. |
| `sharedStorageVolumeMode: BlockPerNode` | Not selected. | One ReadWriteMany (RWX) Block claim per agent Pod. Only that agent writes it. |
| `sharedStorageClass` | Existing shared-storage validation and provisioning. | Required. Selects one StorageClass for per-node probes. It must support dynamic RWX Block provisioning and concurrent read-only watchers. |
| `watchdogPath` | Existing behavior. | The local agent qualifies and controls this device. If its directory has no watchdog character device, the agent loads `softdog` with `soft_margin=60`. The agent qualifies `watchdog` in the same directory before arming it. An existing invalid device prevents this fallback. A failed load or qualification produces a warning, and the agent continues without watchdog coverage. |
| `nodeSelector` omitted or empty | Existing worker-node selection. | Same worker-node selection. The effective selector includes Linux nodes only. |
| `sbrTimeoutSeconds` | Existing timeout and derived intervals. | The evaluation interval is one sixth of this duration, with a minimum of one second. |
| `maxConsecutiveFailures` | Existing counter behavior. | Sets how many failed evaluations the local agent counts before it declares storage unhealthy. The watcher uses the expiry period in Section 5.5. |
| `ioTimeout` | Existing per-operation behavior with a configurable value. Omission retains `2s`. | Deadline for a complete probe. Omission selects `15s`. Reaching the deadline starts the count of failed evaluations. The agent waits for the counter to reach the threshold before reporting unhealthy storage. |
| `detectOnlyMode: Enabled` | Existing detection-only behavior. | Continue storage monitoring. Hold new cordons, acceptance, OOS, workload checks, and fencing results for remediation CRs. Block new requested and autonomous reboot decisions. Complete a reboot already chosen. Release restrictions when CR deletion starts. |
| `detectOnlyMode` omitted or `Disabled` | Existing behavior. | A local agent can reboot for a request or after combined storage and API loss under the rules below. |
| `totalOutageGracePeriod` or `autonomousRebootRecoveryPeriod` is present | Admission rejects the inapplicable field. | Use the configured duration or default for the combined-outage timer or storage recovery timer. |
| `peerCordonDelay` or `peerOOSDelay` is present | Admission rejects the inapplicable field. | Peers read the fixed effective delays from the configuration identified by `status.configUID`. |
| `bootUnitEnabled` or `bootUnitTimeout` is present | Admission rejects the inapplicable field. | Configure the standalone host service. Only an enabled unit with a valid timeout delays kubelet. |
| `watcherGroupSize` or `watcherGroupLabels` is present | Admission rejects the inapplicable field. | Partition by region, zone, and custom label values. Split each partition at the configured size. |

The existing defaults remain `30` seconds and seven consecutive failures. The schema ranges stay the same. BlockPerNode uses consecutive failed evaluations at the interval in Section 5.6. The shared modes use shared-heartbeat expiry and mixed operation counters. Use the evaluation schedule in Section 5.6 to calculate detection time.

Test the fifteen-second BlockPerNode default and supported overrides on CSI storage that represents the storage used by supported workloads. The `1s–10m` range matches current device validation. A backend can require a different value within that range. Allow `ioTimeout` values longer than the probe interval or hardware watchdog timeout. Continue API checks and watchdog feeds while a probe runs.

An example BlockPerNode configuration is:

```yaml
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: sbr-block-per-node
  namespace: sbr-system
spec:
  sharedStorageVolumeMode: BlockPerNode
  sharedStorageClass: example-block
  ioTimeout: 15s
  sbrTimeoutSeconds: 30
  maxConsecutiveFailures: 7
  totalOutageGracePeriod: 60s
  autonomousRebootRecoveryPeriod: 5m
  peerCordonDelay: 3s
  peerOOSDelay: 60s
  bootUnitEnabled: false
  watcherGroupSize: 16
  watcherGroupLabels:
    - storage.example.com/failure-domain
```

To enable the optional boot unit, set both fields in the same configuration:

```yaml
spec:
  bootUnitEnabled: true
  bootUnitTimeout: 2m
```

The two-minute timeout is an example, not a default. It does not change the peer's OOS deadline.

#### Validation and immutability (VERY TECHNICAL, CAN BE SKIPPED)

Extend `ValidateCreate()` and `ValidateUpdate()` in the [configuration webhook](../../api/v1alpha1/storagebasedremediationconfig_webhook.go).

1. Accept `Filesystem`, `Block`, and `BlockPerNode` in the existing volume-mode validation.
2. Check the syntax and allowed ranges of the duration fields. Require positive values for the autonomous recovery period and both peer delays. The peer delays have no additional upper limit. Require a StorageClass for `BlockPerNode`.
3. Accept `ioTimeout` in all modes. Reject both peer delay fields outside BlockPerNode.
4. Reject changes to the effective volume mode, total-outage grace, autonomous recovery period, and both peer delays.
5. Reject a configuration if it selects any node that another BlockPerNode configuration selects.
6. Reject different StorageClasses across BlockPerNode configurations in this release.
7. Validate positive watcherGroupSize and distinct valid watcherGroupLabels keys. Reject the fields outside BlockPerNode.
8. Validate `bootUnitEnabled` and `bootUnitTimeout`. Require a positive timeout when enabled. Reject either field outside BlockPerNode.

Compare parsed duration values. Treat an omitted volume mode and explicit `Filesystem` as equal. Treat an omitted duration and its explicit effective default as equal. Reject removal of a nondefault immutable duration. Apply valid `ioTimeout` changes to later probes. A probe already running retains its original deadline.

To switch to or from `BlockPerNode`, replace the configuration. Changes to mutable fields can require replacement agent Pods. Keep each request's Node UID, configuration UID, original boot ID, acceptance time, and OOS confirmation time.

Before retiring the configuration, prevent new cordon, acceptance, reboot, and CR-driven taint operations. Complete the required Node updates to release its CRs' restrictions. Release does not require a boot ID change.

A replacement configuration cannot resume an unfinished request. The target can still issue a reboot it already chose.

Changes to the selector, StorageClass, or watchdog path can require replacement agent Pods. A Pod replacement under the same configuration preserves the CRs and their timers. Changing `spec.detectOnlyMode` affects active and waiting requests as described in Section 5.9. For group-size or group-label changes, replace watcher assignments under Section 5.5. Check both nodes that leave and nodes that enter the selection before changing their assignments.

Both boot-unit fields are mutable. Apply changes to the host settings for later eligible boots. A delay already in progress keeps its original deadline. Disabling the unit prevents future delays once the host receives the setting. An API update alone does not confirm that an unreachable host has received it.

A timing change applies to a later probe. A probe in progress retains the deadline with which it started.

The webhook and controller each rely on the other to check for configurations that select the same node. Check configurations across namespaces with their effective worker selectors and the Linux restriction. Concurrent creates and later node-label changes require controller checks after admission.

After admission, the configuration controller checks which nodes each configuration selects. Repeat the checks after concurrent creates and node-label changes. If a configuration is invalid or conflicts with another, prevent new actions under it. A running agent can continue to use settings it already verified when the API becomes unavailable. Starting a new process after simultaneous API and journal loss is deferred. This proposal adds no separate file with a copy of the configuration for that case.

The local agent acquires a non-blocking exclusive file lock at `/var/lib/medik8s/state/sbr-executor.lock`. Keep the lock file separate from the journal file that the agent replaces atomically. Do not delete the lock file during operation. The agent acquires the lock before operating the watchdog or writing the journal. The target also holds the lock while choosing a requested reboot under Section 5.7.

If the agent cannot acquire the lock, it reports `LocalAgentConflict`. That process cannot write to the watchdog or journal. Its peer controller can continue to process other Nodes' remediation CRs if it meets Section 5.2. A new Pod UID, expired Lease, replacement peer, or elapsed time does not release the lock. Do not disarm a watchdog that an unknown process opened.

Set DaemonSet `maxSurge: 0` and `maxUnavailable: 1` explicitly. The local agent still acquires the host lock. Check the Node assignment to select its configuration. Read CRs for the Node and select the oldest eligible request under Section 5.9. Check the host lock to determine which process can control the watchdog.

#### Configuration replacement (VERY TECHNICAL, CAN BE SKIPPED)

To change an immutable value, the administrator deletes the old SBR config CR. After the components stop and the resources are removed as described below, the administrator creates the replacement. For mutable values, follow the rollout procedure above.

When the administrator deletes a BlockPerNode SBR config CR, the components complete these steps:

1. The configuration controller prevents new cordon, acceptance, reboot, and OOS actions for the old configuration.
2. Peers prevent new OutOfService updates and stop observation scans. They release the CRs' scheduling restrictions under Section 5.9. They release the restrictions even if the host has not rebooted or the last scan showed remaining resources. They keep the CR's saved identities and original boot ID. A replacement configuration cannot resume the old requests.
3. Each local agent that has made no reboot decision checks that it disarmed its watchdog before stopping its monitoring loop. Each reachable agent also disables future boot delays on its host. The controller reports an unreachable host where saved boot settings can still apply.
4. The configuration controller removes the old watcher assignments and their PVC references. It waits for the old watcher and agent Pods to stop. Then it releases the selected nodes from the old configuration.
5. The configuration controller removes resources owned by the old configuration and permits a replacement configuration.

An unreachable node can delay SBR configuration replacement. Only the local agent that holds the host lock can control its watchdog. Keep the host journal and its completed request identities when the administrator deletes or replaces the configuration.

Keep the agent DaemonSet, service account, and permissions until peers stop new actions and confirm the Node updates that release each CR's restrictions. Check saved owner UIDs even after a CR disappears. Removal does not require a boot ID change. Keep an eligible peer until the required Node updates finish.

If the configuration is terminating, a peer stops OutOfService updates and workload checks for its CRs. It releases only the restrictions those CRs own under Section 5.9. It starts no new action for that configuration. A replacement configuration cannot resume an old request.

If no eligible peer remains, the configuration controller reports that it cannot complete the required Node updates and waits for a peer.

When the selector removes one Node, the configuration controller sets `Retiring` in that Node's `metadata.annotations["sbr.medik8s.io/configuration-owner"]`. It removes `metadata.annotations["sbr.medik8s.io/heartbeat-assignment"]` from the same Node. The controller reads the watcher Pod and Deployment references to the target. It also reads the producer Pods and the release and shutdown records for the target in `StorageBasedRemediationConfig.status.retirement`.

The component that manages the producer removes the target's Pod after the peers release its restrictions. It also waits for the agent to disarm its watchdog when disarm is required. The configuration controller then sets the Node owner phase to `Released`. During configuration deletion it waits for these checks across all targets before it removes the finalizer.

The current deletion handler removes role-based access control (RBAC) and uses garbage collection to delete the DaemonSet. Add a separate BlockPerNode path to [the configuration controller](../../internal/controller/storagebasedremediationconfig_controller.go) to release restrictions before removing the RBAC and DaemonSet. Let Kubernetes delete the generic ephemeral PVCs with their owning Pods. Skip the shared-PV cleanup path for these claims.

### 5.5. Per-node probe and watchers

#### Summary

Each selected node tests storage using its own small volume. Only that node writes to the volume. Watchers on other nodes read the results and report whether the storage checks continue to succeed. The operator assigns watchers to groups and reports which targets they can monitor. A failed watcher read does not, by itself, show that the target node has failed. New successful checks are required before the agent or watcher reports recovery.

#### Technical details

Each selected node runs one local SBR agent with one generic ephemeral Block volume. The Pod owns its PersistentVolumeClaim (PVC). Set the PVC request from a named `10Mi` value in the controller. The driver can allocate a larger volume. A supported backend must accept the request or specify a minimum request size that passes its tests.

The StorageClass must support raw Block, dynamic provisioning, direct I/O, and concurrent read-only access from other nodes. The claim requests `ReadWriteMany`. Only the target agent writes. The driver must make completed writes visible to the watcher. If the watcher cannot establish that it is reading current data, it cannot use the result to report expiry or recovery.

`SBRStorageUnhealthy` describes the health of the configured probe storage. The administrator selects a StorageClass and topology that represent the storage used by the affected workloads. Use distinct status and event results for PVC provisioning, volume attachment, probe I/O, and storage health.

The [configuration controller](../../internal/controller/storagebasedremediationconfig_controller.go) creates the per-node probe claim template. The shared Block path creates one shared RWX PVC. Prefer `WaitForFirstConsumer` for topology-constrained storage. Report a warning if the StorageClass sets `volumeBindingMode: Immediate` with topology constraints. Accept that combination.

The proposed DaemonSet fragment is:

```yaml
spec:
  updateStrategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 1
      maxSurge: 0
  template:
    spec:
      containers:
        - name: sbr-agent
          # Existing image, arguments, and host mounts are omitted.
          volumeDevices:
            - name: storage-probe
              devicePath: /dev/sbr-probe
      volumes:
        - name: storage-probe
          ephemeral:
            volumeClaimTemplate:
              spec:
                accessModes: [ReadWriteMany]
                volumeMode: Block
                storageClassName: example-block
                resources:
                  requests:
                    storage: 10Mi
```

Keep the watchdog device mount separate from `/dev/sbr-probe`. Mounting the entire host `/dev` over that path can hide the CSI device.

A container restart reuses the Pod's PVC. A node reboot can also retain the same Pod and PVC. A replacement Pod receives its own PVC. Kubernetes deletes the old PVC with its owning Pod. The PersistentVolume (PV) reclaim policy controls what happens to the underlying volume. See [generic ephemeral volume lifecycle](https://kubernetes.io/docs/concepts/storage/ephemeral-volumes/#lifecycle-and-persistentvolumeclaim).

The local agent writes heartbeat data to its probe. The probe stores no reboot evidence, shared NodeMap, or fence messages. Assigned watchers mount the same PVC read-only. Replacing the probe does not delete the host journal.

The [agent](../../cmd/sbr-agent/main.go) starts its API clients and peer reconciler before local probe initialization. Initialize the local probe independently. Section 5.11 specifies which tasks must continue if another task stops.

If CSI cannot attach the probe, the agent Pod can remain Pending. The configuration controller reports the unavailable agent in status and events.

Use the same StorageClass in all BlockPerNode configurations in the initial implementation. Admission rejects a different StorageClass. The controller checks for conflicts from concurrent creations before it starts agent Pods. Section 6 describes the deferred extension.

##### Watcher assignment and observations

The operator puts each selected target Node in a group and sets its `sbr.medik8s.io/heartbeat-group` label. Group targets by `topology.kubernetes.io/region`, `topology.kubernetes.io/zone`, and the keys in `watcherGroupLabels`. Put targets in separate groups if any value differs. Treat an absent standard topology label as a separate value. Volumes still require a watcher on a node that can attach them. If a required custom label is missing, report that the operator cannot assign a watcher and the watcher cannot check the target's probe.

Split targets with matching values into groups of at most `watcherGroupSize` Nodes. The default limit is 16. Run one watcher Pod per group. A watcher references the existing PVCs in its namespace with `persistentVolumeClaim.readOnly: true` and raw block devices. It creates no probe PVCs.

Use required node affinity to select a watcher node outside its group. That node must satisfy the driver and topology constraints of every assigned volume. If no node meets these requirements, the watcher remains Pending. The operator reports that the watcher cannot read probes for that group.

A watcher rejects an assignment that includes its own node. The operator replaces affected watcher Pods when it changes group membership. Label changes alone do not move a running Pod.

The configuration controller sets one replica and uses a replacement strategy with no extra Pod. Before it enables overlap for a driver, both watcher Pods must be able to mount the same probe read-only. The controller can keep the existing Pod authorized while it is ready and its mapping and placement stay valid. The controller transfers authority through one update to `Node.metadata.annotations["sbr.medik8s.io/heartbeat-assignment"]` after the replacement Pod is ready. If the previous Pod stops first, the controller removes its authority and reports the loss of coverage. The replacement watcher waits for a fresh baseline after it reads the new assignment.

Each target has one agent Pod, one probe PVC, and its PV. The peer controller runs in the agent Pod. With N targets and at most S targets per group, `ceil(N / S)` is the minimum number of groups before grouping by topology. One failed mount can prevent the watcher from reading all probes in its group. Report for each target whether a watcher can read its probe.

The configuration controller writes aggregate readiness to `StorageBasedRemediationConfig.status.conditions[type=WatcherResourcesReady]`. It records affected Node names and the cause of assignment, placement, and volume setup failures in Warning Events for that configuration. The operator process keeps the previous warnings for each configuration UID in memory. If one target has no usable claim, the controller omits its device from the watcher Pod. The watcher can still monitor the mapped devices for other targets. A volume setup failure affects the targets that depend on the Pod with that volume.

The configuration controller writes `sbr.medik8s.io/heartbeat-assignment` in the target Node's `metadata.annotations`. It records the Node, configuration, agent Pod, PVC, and watcher Pod UIDs, and the assignment generation. Only the assigned watcher Pod can publish a result for that probe.

The watcher reads the target's assigned block device read-only. Each heartbeat identifies the writer by its host boot ID and process incarnation. The incarnation is a new identifier for each agent process. The heartbeat contains the submitted sequence and the last verified completion. The agent publishes that completion in a later probe write, as Section 5.6 describes.

The watcher keeps the baseline, last valid read time, last progress time, and number of advances in process memory for each target. Its logs identify the target and the result of a check. Ordinary reads cause no health GET or PATCH on the Node.

| Observation | Meaning | Effect on `SBRStorageUnhealthy` |
|---|---|---|
| `Progressing` | A valid read shows a higher completed sequence than the previous valid read. | Three separate advances after a fresh baseline can establish `False` under the ordering rules below. |
| `Expired` | Valid reads show the same completed sequence for the full expiry interval. | The watcher can set `True` if the submitted sequence meets the ordering rules below. |
| `Unknown` | The watcher lacks enough valid, current readings for this assignment and writer. | The watcher preserves the current condition. |

The watcher applies the same expiry rule for all Node `Ready` values. It reads only heartbeat data from the probe. It reports expiry or recovery in the Node condition. NHC checks that condition against its policy before it creates a remediation CR. Peers can then apply the OutOfService taint under Section 5.9.

The watcher starts the expiry interval at the first valid read. Each observed advance restarts the interval on the watcher's elapsed-time clock. Section 5.6 defines the probe interval `P`, I/O timeout `I`, and failure threshold `M`. The watcher sets its read deadline to `min(P, I)`. The maximum gap between valid reads is `G = P + min(P, I)`. The expiry interval is `2 × (I + P) + 1s + (M − 1) × P + G`. The defaults give 81 seconds from the baseline or last advance. The watcher evaluates expiry on a valid read.

Each target has a separate read loop and at most one unfinished read. A read error, timeout, skipped poll, excessive gap, or decrease in completed sequence discards the accumulated evidence. An invalid heartbeat or a heartbeat from another writer cannot qualify. A blocked read on one target allows the other target loops to continue.

When a replacement agent Pod gets a new PVC, remove the old watcher assignment. Wait for the first valid heartbeat from the new PVC. Remove watcher references to the old claims so Kubernetes can delete them. Peers can still process remediation CRs when the watcher cannot read a probe.

##### Order agent and watcher condition updates

The Node condition `status.conditions[type="SBRStorageUnhealthy"]` is the result that NHC reads. Two entries in the target Node's `metadata.annotations` serve different purposes.

| Node annotation | Writer | Contents |
|---|---|---|
| `sbr.medik8s.io/agent-storage-observation` | Target agent | The agent records an opaque `revision`, its local Boolean `unhealthy` result, and the probe `sequence` for that observation. |
| `sbr.medik8s.io/storage-order` | Target agent and assigned watcher | Both writers use the registered probe writer, failure producer, failure revision, failure sequence, and completed sequence to check proposed updates. |

At startup, the agent registers its Node, configuration, Pod, PVC, boot ID, and process incarnation in `storage-order.writer`. Registration clears the previous agent observation and resets the registered writer's completed sequence. For the same Node and configuration, registration retains the recorded failure. The agent compares probe sequences only within one producer.

**Agent publication.** The agent watches its own Node by `metadata.name`. Its health reporter keeps the current Node, local result, and pending report in agent process memory. The first qualifying result, a local health change, or a fresh correction of a conflicting condition can require publication. Stable probes in agreement with the Node cause zero health GETs and PATCHes. Startup, watch reconnection, and a failed patch have separate API requests.

1. For failure, the agent waits for `maxConsecutiveFailures` failed evaluations. Its observation records the submitted sequence at the local transition. The shared failure record can use a later submission known at the first patch attempt. The agent retains that submission when retrying the same report.
2. For recovery, the agent uses one verified local completion. The probe must start after the agent observes the relevant Node decision. Its completed sequence must pass the ordering checks below.
3. The agent sends one conditional `nodes/status` PATCH with its observation, the shared ordering record, and the effective condition. A new failure after an unpublished local recovery gets a new revision even if the condition still reads `True`.

**Watcher publication.** The watcher reads the assignment, registered writer, agent observation, and effective condition from its Node watch. A new agent revision discards all earlier watcher evidence, including a read already in progress. This applies even when the condition still reads `True` with the same `lastTransitionTime`. A relevant change of assignment, writer, ordering record, or condition also invalidates the evidence. The watcher requires a fresh Node snapshot when its watch loses synchronization.

1. After observing the current Node state, the watcher waits until more than one second has elapsed before starting a baseline read. The storage driver must make acknowledged durable writes visible to the watcher within one second.
2. For recovery, the watcher requires three subsequent valid reads that each show an increase in completed sequence. The baseline and repeated values earn no advances. One jump over several sequence numbers counts as one advance.
3. For failure, the watcher requires valid reads without completed progress throughout the full expiry interval. A read error or loss of API access cannot establish failure.
4. The watcher patches the effective condition and `storage-order` together. It preserves the exact value of `agent-storage-observation` on both paths. A watcher with API access can report either result while the agent lacks API access. The observation records a local decision. Its age cannot establish whether the agent can reach the API.

**Sequence and conflict checks.** Both publishers require a nonzero sequence at least as high as the registered writer's recorded completed sequence. For the producer that recorded the failure, a failure uses a submitted sequence at least as high as `failureSequence`. Recovery requires a completed sequence greater than `failureSequence`. A registered replacement producer supplies fresh evidence from its own sequence. A later qualifying failure can advance the failure record while the effective condition stays `True`.

Each status patch includes the Node UID and `resourceVersion`. If the status stays the same, the publisher preserves the existing condition, including its reason and `lastTransitionTime`. After a failed patch, the publisher reads the live Node. An unrelated change permits a retry against the new version while the evidence remains valid. A relevant change requires fresh evidence. The watcher measures the age of a retry from the original read.

For example, the agent reports failure at sequence 45 while the condition already reads `True`. The watcher discards two advances it saw before this report. After the visibility interval, it reads a new baseline of 43. Completions 44, 45, and 46 provide three advances. Completion 46 exceeds the recorded failure sequence and permits recovery. The Node can then report `False` while the agent annotation still records the failure at 45.

### 5.6. Storage and API decision policy

#### Summary

The local agent checks storage and API access separately.

- If storage stays healthy, the agent keeps feeding the watchdog even when the API is unavailable.
- If storage reaches the failure threshold and the API remains available, the agent reports the failure and waits for a remediation request.
- If storage stays unhealthy and the API remains unavailable, the agent waits through the configured grace period. It checks earlier autonomous attempts before deciding to reboot.

A valid remediation request can also cause a reboot while storage is healthy. Slow storage operations must not stop watchdog feeds or the other checks.

#### Technical details

The local agent checks storage with probes and checks API reachability with live requests. Run probes, API calls, journal writes, and watchdog feeds independently. If one of these operations blocks, the others can continue.

The local agent writes, flushes, reads, and verifies each probe. Increase the completed probe sequence only when all four steps succeed. The next probe write includes that sequence. The watcher can see a completion one cycle after it occurred. Do not use a separate heartbeat loop that can increase the completed sequence while the probe fails. Include the publication delay when setting the expiry period.

Use one deadline for the complete probe, including flushes and retries. The heartbeat format is deferred. Use these values in the failure count below.

- `I` is the effective `ioTimeout`, defaulting to fifteen seconds.
- `P` is `GetSBRUpdateInterval()`, defaulting to five seconds.
- `M` is `maxConsecutiveFailures`, defaulting to seven.

The local agent applies this failure-count policy:

1. At each scheduled probe time, start a new probe only if the process has no unfinished probe or probe I/O.
2. When the first probe returns an error or reaches deadline `I`, start the failed interval with a count of one.
3. Wait at least `P` after the first failure before the next failed-state evaluation.
4. While storage remains in the failed state, increase the count once per evaluation. Wait at least `P` between increments.
5. If another probe fails between evaluations, keep the count and the next evaluation time.
6. When the count reaches `M`, treat storage as unhealthy and publish `SBRStorageUnhealthy=True` when API access permits.
7. Before the agent decides to reboot, a new probe that completes successfully clears the failed state and sets the count to zero.

Count failed health evaluations. A probe that reaches its deadline starts the count, and the agent waits for the threshold before it declares storage unhealthy. Pending I/O before its deadline neither adds a new failure nor clears an existing one.

Keep the count if only time elapsed. Measure intervals with a monotonic clock. If scheduling skips an evaluation, continue the schedule without adding an increment for the skipped evaluation.

If a probe reaches its deadline while a kernel operation is blocked, count the timeout as a failure. A Go timeout cannot cancel the blocked operation. Allow at most one unfinished probe operation per device in the process. Continue the failed-state evaluations while the operation blocks. Start another operation only after the blocked one ends.

If an operation finishes after its deadline, ignore its result for recovery. Require a later probe that completes successfully. Process that success before a failed-state evaluation due at the same time. Once the agent chooses a reboot, keep the decision in memory for the current boot under Section 5.7.

This example starts with healthy storage and a zero failure count. With default values, the agent needs six more failed evaluations after the first failure. These evaluations take at least thirty seconds. If a probe blocks, it takes fifteen seconds to reach its deadline and start the failure count. The agent declares storage unhealthy at least forty-five seconds after it starts that probe.

Scheduling the agent and updating the Node condition can add delay. If the probe returns an error immediately, the agent starts the failure count sooner.

If the API remains unavailable, the agent then waits sixty seconds under the default total-outage grace period. In the blocked-probe example, the agent can decide to reboot no earlier than 105 seconds after it starts the probe. The reboot can occur later. The peer calculates the separate OutOfService deadline from the CR's `Accepted.lastTransitionTime`.

NHC reads the effective `SBRStorageUnhealthy` condition on the target Node and applies its own condition duration. The agent and watcher publish health under Section 5.5. The target agent uses its own probe results for its failure count and autonomous reboot checks.

Once the agent observes `spec.detectOnlyMode: Enabled`, it continues checking storage and reporting health. It cannot choose a new reboot for a CR or for a combined storage and API outage. It completes any reboot it already chose for this boot. This applies even if the mode changes before the agent sends the command or stops feeding the watchdog.

When detect-only mode is enabled, use its row below for every request, storage, and API state.

| Storage state | Request or API state | Local action before a reboot decision |
|---|---|---|
| Any state | The oldest eligible CR names this Node | Cordon the Node and confirm `Accepted=True`. Check the boot records under Section 5.7 before choosing a reboot. |
| Healthy or below the failure threshold | No active CR | Continue checking the probe and feeding the watchdog. |
| Unhealthy | API reachable, no active CR | Update `SBRStorageUnhealthy=True` and feed the watchdog while NHC evaluates its policy. |
| Unhealthy | API unavailable before `totalOutageGracePeriod` ends | Feed the watchdog until the grace period ends or storage or API access recovers. |
| Unhealthy | API unavailable through `totalOutageGracePeriod`, with no known earlier autonomous attempt in this outage | Try to write the autonomous reboot decision to the host journal. Reboot even if the write fails. |
| Unhealthy | API unavailable through `totalOutageGracePeriod`, with valid history of an earlier autonomous attempt in this outage | Feed the watchdog until storage recovers for `autonomousRebootRecoveryPeriod`. |
| Any state | Detect-only enabled | Continue to report storage health. Hold request actions under Section 5.9. Block new requested and autonomous reboot decisions. Complete any reboot the agent already chose. |

Storage recovery does not cancel a valid requested reboot. Before deciding, check the Node and configuration UIDs, CR order, and deletion state under Section 5.9.

Send an authenticated API request with a time limit to check reachability. Use a live result. The routine check reads the small SBR remediation CR, or requests `/readyz` when RBAC permits. Check the live Node and CR identities under Section 5.9.

A successful empty response or `NotFound` shows that the API endpoint is reachable. For a requested reboot, the target also checks that the live Node exists and matches the UID on the CR. If authorization, certificate, proxy, or client configuration fails, do not accept a request on that basis. Do not count these errors as API unavailability for an autonomous reboot.

Count connection failures and network deadlines toward API unavailability. A received `429` or `5xx` shows that the configured endpoint is reachable. Do not use such a response to authorize a request. On either response, continue to feed the watchdog and reset the API-unavailability timer.

Report credential, certificate-validation, and client-configuration errors as degraded API access. Do not use those errors to start an autonomous reboot. A failed Node status update or a missing remediation CR alone does not show API unavailability.

The local agent starts `totalOutageGracePeriod` when the failed-evaluation count reaches its threshold and the API is unavailable. If the API is still reachable at the threshold, the agent starts the timer when the API becomes unavailable while storage remains unhealthy. Reset the timer if storage recovers or the API becomes reachable.

Repeat the API checks throughout the grace period. Require fresh results that show API unavailability. If the checks stop or stall, restart the grace period when fresh checks resume.

To permit another autonomous reboot after a known earlier attempt, require healthy storage for `autonomousRebootRecoveryPeriod`. API failures do not restart this storage recovery timer. While storage remains healthy, the agent continues to feed the watchdog without API access. A later autonomous reboot still requires the agent to reach the failed-evaluation threshold again and verify API unavailability through the grace period.

NHC thresholds can limit new CRs during a broad storage outage. Local agents use their own storage and API checks to decide when to reboot autonomously. Several hosts can reboot during the same outage. In a later boot, the agent may have no usable history of an earlier autonomous reboot during this outage. It can reboot again after it satisfies the checks and grace period.

### 5.7. Host journal and repeated-request checks

#### Summary

The agent tries to save reboot decisions and earlier attempts in a file on the host. After restart, it uses that file and available API information to decide which work can continue. If either record shows that the original boot ended, the agent skips that request. If it knows that it already attempted an autonomous reboot during the outage, it waits for sustained storage recovery before another attempt.

A journal failure does not, by itself, trigger or prevent a permitted reboot. If earlier attempt information is lost, the agent can reboot again after fresh failure checks and the required wait. Once the agent chooses a reboot, it continues even if storage or API access returns.

#### Technical details

The local agent writes request IDs, the corresponding Node, configuration, and boot IDs, reboot decisions, and autonomous attempts to the host journal. Keep this file at `/var/lib/medik8s/state/sbr.json`, separate from the probe volume and the Pod. The local agent uses the host lock in Section 5.4.

The journal format, library API, and implementation are separate work.

Use the CR UID as the ID of a requested attempt. Save the Node UID, configuration UID, and original boot ID with it.

For an autonomous attempt, the agent uses a locally assigned ID. That ID cannot let the agent execute a request or let the peer apply OutOfService.

The local agent reads the active CR and its `Accepted` condition through the live API. A journal entry alone cannot authorize a new requested reboot.

##### Decide a requested reboot

The target holds the host lock. It confirms the active request, the cordon, and `Accepted=True` under Section 5.9. A peer may have written the condition while the target was offline. If detect-only mode is enabled, the target defers the steps for a new reboot. If it observes the mode change during these checks, only a decision already made in step 7 permits the reboot. The target reads its current boot ID from `/proc/sys/kernel/random/boot_id`. If the ID is missing or invalid, it postpones any new requested or autonomous reboot.

1. Read `status.beforeBootID` from the live CR. If the read fails, retry reconciliation. Only a successful read can establish that the field is empty. Read the matching request entry from `/var/lib/medik8s/state/sbr.json`. Allow at most two seconds for that read. If it fails, treat the journal history as unknown and use the live CR. Ignore entries for other requests, Nodes, or configurations.
2. Compare each valid original boot ID with the current kernel boot ID. If the records for this request disagree, report the conflicting records and skip a new reboot. Preserve both records for inspection.
3. If a valid original boot ID differs from the current ID, skip the reboot for this CR. If only the journal retained the original ID, try to restore **that original ID** to the empty CR field. Failure to restore it does not permit another reboot while the journal still identifies the earlier boot.
4. If the CR already contains the current boot ID, continue the same attempt. If the field is empty, try to write the current boot ID to `status.beforeBootID`. **Only the target agent writes this field.** A successful write fixes the value for this CR.
5. Make at most three update attempts per running target process for this CR and boot. Allow at most two seconds per write or follow-up read and at most one second between attempts. If the response is unknown, read the live CR. Finding the intended value confirms the write. After a conflict, check the live identity, eligibility, and saved value before retrying. Preserve another writer's status changes.
6. After three unsuccessful or unconfirmed writes, proceed with the previously verified request. This exception applies only to recording the boot ID. It does not permit the agent to act on a known deleting request, a mismatched UID, an unconfirmed cordon, or unconfirmed acceptance.
7. Keep the reboot decision in memory for this boot. Try to write the CR UID, Node UID, configuration UID, original boot ID, and decision to the host journal. Wait at most two seconds for the journal operation. Continue to reboot if the write fails, the wait ends, or another journal operation prevents the write.

If all three CR writes and the journal write fail, the target still reboots. If neither record can later identify the original boot, the same CR can cause another reboot.

The agent can execute a request while storage is healthy. A requested reboot neither counts toward the autonomous limit nor permits another autonomous reboot in the same outage.

Once the agent chooses reboot, maintenance, health recovery, and later API or journal failures cannot reverse the decision.

##### Keep journal writes independent of reboot

The local agent can continue without a successful journal write. Allow only one unfinished journal operation on the host. When the wait ends, the operation can still update the file. Keep the host lock until that operation finishes.

A replacement process cannot start another journal operation while the earlier operation can still update the file. A late write can save attempt information. It cannot let the agent choose reboot or reverse a decision.

If the agent cannot read or write the journal, it keeps current decisions and observations in memory. Keep any trusted information that shows the agent already attempted an autonomous reboot during the outage. Report missing history as Unknown. Keep confirmed matching information from the API.

If the file is corrupt, the agent can recreate it atomically while holding the host lock. If recreation fails, use the information in memory. Preserve a journal that uses an unsupported format.

After the local agent chooses reboot, it keeps that decision and stops feeding any armed watchdog for the current boot. It initiates the software reboot. The watchdog can reset the host even if the software reboot command stalls. The command result and elapsed time cannot establish that a boot ended. See [the agent's reboot implementation](../../cmd/sbr-agent/main.go).

##### Recover after restart

The local agent reads `/proc/sys/kernel/random/boot_id` and any available journal entries. It reads `status.beforeBootID` from the live CR. The kernel boot ID stays the same across process restarts and changes when the host reboots.

- If either record shows that the request's original boot ended, the agent must never execute it on the new boot. Ignore the saved instruction to stop feeding the watchdog on the previous boot. The agent can feed the watchdog on the current boot even if the old instruction remains in the journal.
- If the replacement process resumes the same attempt in the same boot, it can retry the software reboot command when the outcome is unknown.
- If the target confirmed acceptance and has not chosen reboot, it checks the live request and both boot records under Section 5.7.
- If the current boot ID is invalid, the agent cannot choose a new reboot. Keep any reboot decision that the agent can establish it already made.
- If a replacement process cannot read the API or the journal, it cannot choose a requested reboot based on missing request IDs. It can continue checking the conditions for an autonomous reboot only with a trusted effective configuration and fresh observations. Starting the process without a trusted configuration is deferred.

##### How either record can prevent a second reboot

The target accepts CR A in boot B1. It requests a reboot and starts boot B2. CR A still exists.

| What the target reads in B2 | What the target does |
|---|---|
| The CR contains B1. The journal is unreadable. | Skip the reboot. The CR identifies a boot that ended. |
| The CR field is empty. The matching journal entry contains B1. | Skip the reboot. Try to restore B1 to the CR. |
| Both records contain B1. | Skip the reboot. The two records identify the same completed boot. |
| The CR field is empty. No matching journal entry survives. | Process A as an outstanding request. The host can reboot again for A. Repeated loss of both records can cause repeated reboots. |
| The CR field is empty. The journal read times out. | The target can proceed. The unread journal might contain B1, so A can cause another reboot. |

If a peer accepted A while the target was offline, the original boot ID can legitimately be empty. If the target first sees A after an unrelated reboot, it uses its current boot for A. An agent must not write the boot ID for a queued request before that request becomes active.

##### Check earlier autonomous attempts before reboot

If trusted information is available, limit the agent to one autonomous reboot attempt per outage. Assign a local ID to the attempt. Before reboot, try to write the attempt ID, original boot ID, Node and configuration identities, and available outage history to the journal. The agent can continue with the permitted reboot if the write fails. If trusted information shows an attempt during the current outage, the agent cannot make another autonomous attempt during that outage.

If the agent cannot determine whether it attempted an autonomous reboot, it can reboot after it completes the fresh storage and API checks in Section 5.6. In a continuing outage, the host can reboot again if no attempt information survives. A journal failure alone never starts a reboot.

The agent can make another autonomous attempt after it observes healthy local storage for `autonomousRebootRecoveryPeriod`. The effective default is five minutes. Start the recovery timer again after a failed or expired probe or a gap in fresh storage observations. Keep the timer running during API failures.

A requested reboot does not change the journal's count of autonomous attempts. A CR boot ID cannot reconstruct an autonomous attempt made without that CR.

### 5.8. Remediation CR status and reboot evidence

#### Summary

Each host boot has a different boot ID. The target compares its current ID with the original ID in the CR or its journal. Peers use the time of acceptance to decide when to add OutOfService.

The request status shows acceptance and the time a peer confirmed OutOfService. A changed boot ID does not explain why the host rebooted or prove that workloads remain stopped. Success of the remediation policy does not necessarily mean that a reboot occurred.

#### Technical details

Add optional BlockPerNode fields to [remediation status](../../api/v1alpha1/storagebasedremediation_types.go). Preserve the existing fields and conditions for Filesystem and shared Block.

| CR status field | Writer and value | When another component uses it |
|---|---|---|
| `status.nodeUID` | The first SBR reconciler writes the UID of the live Node it finds under the target name. | Both reconcilers check the live Node UID before acting. |
| `status.configUID` | The first SBR reconciler writes the UID of the applicable SBR configuration. | Both reconcilers verify the configuration and read its fixed delays. |
| `status.beforeBootID` | The target alone writes the original kernel boot ID under Section 5.7. Every peer preserves the field. | The target checks whether the boot already ended. |
| `status.oosConfirmedAt` | A peer writes the first recorded time it confirmed that the exact OOS taint was present for this request. | Peers use that time to calculate the deadline for checking workloads and attachments. |

The proposed fields extend the existing status type. Other existing fields are omitted:

```go
package v1alpha1

type StorageBasedRemediationStatus struct {
	// Other fields omitted.
	NodeUID        types.UID    `json:"nodeUID,omitempty"`
	ConfigUID      types.UID    `json:"configUID,omitempty"`
	BeforeBootID   string       `json:"beforeBootID,omitempty"`
	OOSConfirmedAt *metav1.Time `json:"oosConfirmedAt,omitempty"`
}
```

| Type in `status.conditions` | Value | Writer and reason |
|---|---|---|
| `Accepted` | `True` | The target writes `TargetConfirmedCordon` or a peer writes `PeerConfirmedCordon` after confirming the cordon. The first successful transition fixes `lastTransitionTime`. |
| `FencingSucceeded` | `True` | The peer writes `WorkloadCleanupObserved` for early completion or `OutOfServiceWaitCompleted` at the deadline. |
| `Succeeded` | `True` | The peer writes the same reason as `FencingSucceeded`. NHC uses this condition during escalation. |
| `Ready` | `True` | The peer writes the same reason as `FencingSucceeded`. |
| `Processing` | `False` | The peer writes the same reason as `FencingSucceeded`. |
| `FencingInProgress` | `False` | The peer writes the same reason as `FencingSucceeded`. |

The peer writes the five terminal conditions together only while the request is active and the matching taint is present. Their values report that SBR completed the OOS policy. The host can still be running. Pods, virtual machine instances, or attachments can remain. `Accepted` retains its first reason and timestamp when the target later acts on a peer-accepted request.

If an API response is lost, read the live object before retrying the same request UID. Do not apply the change twice.

### 5.9. Requested remediation, escalation, and cleanup

#### Summary

The target cordons its own Node, confirms the cordon, and sets `Accepted=True` on the active CR before choosing a reboot. If the CR remains unaccepted, a peer can cordon and accept it after the configured delay. The peer adds the OutOfService taint after the acceptance delay. Kubernetes and workload controllers then process workload removal and volume detach.

After confirming the taint, the peer reports success when a complete check finds no relevant workloads or attachments, or when the five-minute deadline expires. This success does not prove that all workloads stopped or moved. When the CR is deleted, the peer removes only the scheduling restrictions that SBR owns for that request. It can finish CR deletion while workloads or attachments remain.

#### Technical details

To let Kubernetes process Pod deletion and volume detach, SBR adds node.kubernetes.io/out-of-service=nodeshutdown:NoExecute to the Node. Kubernetes, KubeVirt, and CSI controllers act on their own resources. SBR does not delete Pods, VMIs, VolumeAttachments, PVCs, or PVs directly.

##### Select the target and the active CR

NHC names the target through the CR's `remediation.medik8s.io/node-name` annotation. SBR uses the request name as the target name when that annotation is absent. Verify that NHC created the request through the supported template and creation permissions. A manually copied owner reference does not establish that origin.

1. Read the live Node by its target name. On first observation, write its UID to `status.nodeUID`. If the applicable configuration is already known, the same update can also set `status.configUID`. Check the CR UID and `resourceVersion` on every status write. After a conflict, read the values the API stored.
2. Read the configuration assigned to the original Node. A missing, conflicting, or retiring assignment prevents a new cordon, acceptance, reboot, or taint. Once an applicable `BlockPerNode` configuration exists, save its UID if `status.configUID` is empty. Check both saved UIDs before acting. A replacement object cannot take over a bound request.
3. Consider requests across namespaces for the same target Node. Select the oldest eligible CR by `metadata.creationTimestamp`. For equal timestamps, select the lexicographically smallest CR UID. Use the same ordering in the target and every peer. Updating a CR preserves its UID and its place in that order.
4. Before changing the Node, ensure the active CR carries the SBR finalizer `medik8s.io/sbr-remediation-finalizer`. Confirm the finalizer and the saved UIDs through the API. Check again that the request can act.
5. A later CR remains pending while the first CR exists, including while the first releases restrictions during deletion. Pending requests acquire no cordon, taint, acceptance timestamp, or original boot ID. If a pending CR enters deletion, it cannot acquire restrictions.
6. When A disappears, B can become active. Its cordon delay still runs from **B's creation time**. B can therefore qualify for peer acceptance immediately. Its own acceptance time starts its OOS delay. B can request a second reboot even when A already rebooted the host. A retained indefinitely can keep B waiting indefinitely.

NHC supplies the target's name. If Kubernetes replaces the Node before SBR's first observation, SBR can bind to the replacement UID and act on that machine. Once SBR has saved the UID, a different Node with the same name cannot receive the request.

Peers do not continue an unfinished request under a replacement configuration. The target can still carry out a reboot it already chose.

Each writer preserves unrelated fields and requires resourceVersion to match on update. After a conflict, read the live API objects again. Check their UIDs and whether the requested change is still allowed. BlockPerNode condition writers also follow the ordering checks in Section 5.5. A merge without those checks is insufficient.

##### Detect-only mode during a request

Each agent applies these rules when it observes `spec.detectOnlyMode: Enabled` for the target's configuration.

- The target and peers leave existing restrictions in place. They do not add or restore a cordon or OutOfService taint, or set `Accepted=True`.
- The target completes a reboot it already chose. It defers any new reboot decision, including for a CR already marked `Accepted=True`.
- Peers hold workload checks and new fencing results, even if the five-minute wait ends. When CR deletion starts, peers release its restrictions and remove its finalizer under the normal deletion rules below.

When detect-only mode is disabled, the target and peers check the live CR and Node again. They resume only the oldest eligible request. The target checks its boot records before choosing a reboot. Peers use the original creation, acceptance, and OOS confirmation timestamps for deadlines that have already started.

##### Cordon and accept the request

With detect-only mode disabled, the target acts as soon as the request is active. A peer acts on an unaccepted request only when `metadata.creationTimestamp + spec.peerCordonDelay` has passed. Each actor checks live CR and Node state before starting or retrying a write. Conditional updates use the object's `resourceVersion` and preserve unrelated fields.

The actor sets `Node.spec.unschedulable=true` if necessary. It records ownership as described below in that same Node update. A successful response confirms the cordon. If the response is lost, read the live Node before retrying. If the Node already has the cordon, confirm it without claiming another actor's restriction.

After confirming the cordon, set `Accepted=True` in CR status. If another writer already set it, keep the stored condition. The target follows Section 5.7 even if a peer accepted first. Peers use the CR's `status.conditions[type=Accepted].lastTransitionTime`. A target restart, peer replacement, or later acceptance check cannot restart the delay.

##### Select when to apply OutOfService

A peer can apply OutOfService only for an active, eligible NHC-created BlockPerNode CR. Before accepting the request or applying OOS, check that NHC created the CR. Check the live CR and Node UIDs. Restrict request creation to the supported NHC path so a manually copied owner reference cannot bypass NHC policy.

1. Wait until `Accepted.lastTransitionTime + spec.peerOOSDelay`. Check the live CR and Node again. Storage recovery, `Ready=True` on the Node, and NHC pause do not stop an active request.
2. On the original Node's `spec.taints`, add `node.kubernetes.io/out-of-service=nodeshutdown:NoExecute`. Record ownership in the same Node update. A peer acts without checking a boot ID or waiting for proof of shutdown.
3. A successful Node update confirms the taint. For an unknown response, read the live Node. An exact taint already present also qualifies, including one added by another actor. If the same key and effect have a different value, preserve the entry, report the conflict, and wait. Retry an unsuccessful operation while the request remains active.

Storage recovery does not end the policy of an active eligible CR. NHC can request deletion separately. NHC can use a watcher report when deciding whether to create a request. A watcher report or autonomous reboot alone cannot let the peer apply OutOfService or start the timer.

##### Apply one cleanup observation window

Write the confirmation time to `status.oosConfirmedAt` only if the field is empty. After a conflict or a lost response, read the live CR and preserve any saved value. If the first peer stopped before saving a time, its replacement confirms the live taint and saves its own confirmation time. The deadline is five minutes after the saved time.

While the peer can still apply OutOfService, keep failed or unconfirmed taint writes pending. The five-minute window limits only checks after confirmation. Limit the duration of each workload list so a scan cannot delay CR deletion.

Use live API reads during the window:

- Check Pods assigned to the node name and check that the live Node UID matches the UID saved for the CR.
- Check the KubeVirt virtual machine instances (VMIs) associated with the target's workload Pods.
- Check VolumeAttachments for the Node independently of Pods.
- Count relevant terminating objects as present.
- Treat permission errors, failed lists, incomplete pages, and failed discovery as unknown.
- Treat the optional KubeVirt API as not applicable only if discovery confirms its absence.

Exclude only SBR agent Pods whose identities the peer can check. Check their namespace, Node, Pod UID, DaemonSet owner UID, and configuration. Exclude a probe attachment only if the links among its PV, PVC, and Pod identify the probe. A label alone is insufficient.

Give the SBR agent Pods a permanent OutOfService NoExecute toleration. Do not set tolerationSeconds. Other deletion or detach paths can still affect them.

End observation as soon as one complete check finds no relevant Pods, VMIs, or VolumeAttachments. This includes the first check after OOS confirmation. If any relevant object remains or any applicable list is incomplete, repeat the checks until the deadline.

The lists can represent different points in time. Before either success update, the peer checks that the live CR still controls the request and has no deletion timestamp. It verifies the original Node and configuration UIDs. It confirms that detect-only mode is disabled and the original Node carries the exact taint.

##### Report policy success and process deletion

Report known remaining resources in a Kubernetes Event on this CR with reason `WorkloadsRemain`. Report incomplete checks with reason `WorkloadObservationIncomplete`. Identify the affected resource kinds and counts that the peer could establish. Report both facts if both apply.

If a complete check finds no relevant objects before the deadline, the peer uses reason `WorkloadCleanupObserved`. At expiry, the peer uses `OutOfServiceWaitCompleted`. Use the existing success conditions `FencingSucceeded=True`, `Succeeded=True`, `Ready=True`, `Processing=False`, and `FencingInProgress=False`. The peer writes all five conditions together with the same reason. A later peer preserves the recorded result. These conditions report the CR's policy result. The target may still be running and its health is a separate check.

Workloads that remain or an incomplete observation do not extend the wait. If the taint was removed, restore it before reporting success. Keep the original `status.oosConfirmedAt`.

The current [shared-storage success handler](../../internal/controller/storagebasedremediation_controller.go) sets success conditions, and its reconciler can return early. Keep that behavior for existing modes. In BlockPerNode, keep watching the Node after success. The peer can restore a removed restriction or release it when the CR is deleted.

When a peer observes `metadata.deletionTimestamp`, it stops new OOS operations and workload checks for that CR. It proceeds directly to release without publishing a new success result. It releases the request's restrictions without waiting for the five-minute deadline, workload removal, or a host reboot. A reboot the target already chose can still occur.

NHC requests deletion after health recovery, subject to its healthyDelay policy. It does not use FencingSucceeded to trigger deletion. It uses Succeeded during escalation. It can advance on its own timeout while the Node remains unhealthy. When no shared coordination exists, do not configure another provider to act concurrently. See [NHC escalation](https://github.com/medik8s/node-healthcheck-operator/blob/dc02045b23a8a0d091116a4f4d679d26e9ef3004/internal/controller/nodehealthcheck_controller.go) and [NHC deletion](https://github.com/medik8s/node-healthcheck-operator/blob/dc02045b23a8a0d091116a4f4d679d26e9ef3004/internal/controller/resources/manager.go).

##### Release a CR's restrictions

SBR keeps two optional fields in the JSON value of the Node annotation `sbr.medik8s.io/remediation-owner`. In this example, CR A caused SBR to add both restrictions.

```json
{"cordonOwnerUID":"11111111-1111-4111-8111-111111111111","oosOwnerUID":"11111111-1111-4111-8111-111111111111"}
```

| Field | When SBR writes the CR UID | When a peer removes the restriction |
|---|---|---|
| `cordonOwnerUID` | The target or peer changes `Node.spec.unschedulable` from `false` to `true` for this CR. | The saved UID matches the request being released. |
| `oosOwnerUID` | The peer adds the exact OOS taint to `Node.spec.taints` for this CR. | The saved UID matches and the live taint still has the key, value, and effect SBR added. |

A pre-existing restriction has no owner field for this CR. Preserve it even if someone added it after CR creation. Store the owner and change its restriction together in one conditional Node update. Preserve the other owner and unrelated Node fields. While the CR is active and detect-only mode is disabled, restore a removed cordon or qualifying taint and record ownership if SBR adds it. An administrator who requires a cordon already owned by SBR must coordinate release: setting the same Boolean again creates no distinct claim.

A cordon applied by the pre-kubelet boot unit is recorded under the `sbr.medik8s.io/rejoin-cordon` annotation. When releasing the active CR, the peer also releases the unit's keyed cordon and clears `SBRRejoinPending`. Without the key, a peer cannot distinguish the unit's cordon from one that existed before SBR acted and must preserve it. See Section 5.12 for the agent-side release when no CR exists.

Before removing the finalizer, perform these steps:

1. Read the live CR whose deletion has started. Check its UID.
2. Read the live Node. Compare its UID with the UID saved for the CR. On the original Node, release only restrictions owned by this CR and the applicable boot-unit cordon. A pending CR never releases the active CR's restrictions.
3. Require the Node version to match. Remove each released owner field in the same write. Remove the annotation when both fields are absent. If no restriction belongs to this CR, confirm that through the live API.
4. Confirm the Node update or the absence of owned restrictions. Remove the finalizer only if the CR UID and resourceVersion still match.

The peer can remove the finalizer when workload checks are incomplete or boot evidence is missing. If a live read confirms that the original Node is absent or its name now has a different UID, remove the finalizer using the CR UID and version checks. Do not change a replacement Node. Node disappearance does not prove fencing. An API error does not establish absence.

If the ownership record is unreadable, report the need for repair. Do not guess ownership. Do not wait for the Node to become schedulable or for the node controller to remove its unschedulable taint.

Peers watch Nodes as well as CRs. A Node update can complete after a peer last checked the CR, including after deletion begins. If a saved owner UID has no live CR, release the matching SBR-owned restriction. Before doing so, confirm the CR is absent across namespaces and reread the Node. Retry conflicts with fresh data. Forced finalizer removal requires the same check.

A replacement CR with the same name has a different UID. Deleting a Node also deletes its annotation. Use only information that survives in a trusted source. A missing or invalid annotation cannot let a peer change a replacement Node.

For example, A finds a Node already cordoned by an administrator, then adds OOS. On deletion, A's peer removes only OOS. If B is waiting, B can act after A disappears. When A owned the cordon, its release and B's later cordon can leave a short interval in which the Node is schedulable. A late taint can also start an eviction before a peer removes it. Removing the taint cannot reverse an eviction that Kubernetes already started.

##### Accepted limitations

A peer can apply OutOfService while Ready=True and while workloads still run. Elapsed time does not show that the Node shut down. Kubernetes expects an administrator to check that the Node is shut down before using this taint.

Workloads can restart before the peer adds the taint. Forced deletion or detach can allow a second writer and can corrupt data. SBR accepts these risks to allow workload removal. [Kubernetes shutdown guidance](https://kubernetes.io/docs/concepts/cluster-administration/node-shutdown/#non-graceful-node-shutdown-handling)

Pods can remain after the window if they tolerate the taint, have finalizers, or depend on an unavailable controller. Terminating Pods and pending detach can also remain. Removing OutOfService cannot cancel operations that other controllers already accepted. The peer can remove the restrictions before those operations finish. Whether replacement workloads started can still be unknown.

The optional boot gate uses its own timer to let kubelet start. It can let kubelet start before API access returns, workloads disappear, or volumes detach. CR status, workload checks, node health, and API access do not control when the gate lets kubelet start.

### 5.10. NHC policy and reboot limits

#### Summary

NHC watches the storage health condition and decides whether to create a remediation request. Its health thresholds and pause settings can prevent new requests during a broad failure. These controls do not stop autonomous reboots or reverse a reboot that an agent already chose. Different valid requests can cause separate reboots.

After health recovery, NHC can request deletion of the CR according to its configured delay. The peer then removes that CR's restrictions under Section 5.9. Detect-only mode holds new remediation actions even if NHC creates a CR or a CR is already accepted. Pausing NHC alone does not prevent autonomous reboots.

#### Technical details

Configure NHC to watch only `SBRStorageUnhealthy=True`. Use one SBR remediation template. The local agent reports unhealthy storage after its failure count reaches the threshold in Section 5.6. A watcher can report an expired heartbeat when it meets the checks in Section 5.5. It can report expiry even if the agent cannot publish the condition. A failed probe read alone cannot establish expiry.

NHC can create a request if any configured unhealthy condition qualifies. Adding a `Ready` condition could let NHC create a request during API or network loss while storage stays healthy.

NHC uses the condition duration, minHealthy, pause setting, and optional stormCooldownDuration when it decides whether to create a CR. A broad outage can prevent NHC from creating a CR. A peer can apply OOS only for a current eligible NHC-created CR. It does not recalculate the NHC thresholds before each taint update.

If the watcher cannot determine expiry or recovery, leave a valid True condition unchanged. NHC can use that condition to create a CR until a new report that meets Section 5.5 clears it. See [the reviewed NHC API](https://github.com/medik8s/node-healthcheck-operator/blob/dc02045b23a8a0d091116a4f4d679d26e9ef3004/api/v1alpha1/nodehealthcheck_types.go).

NHC uses one Lease per node to control request creation. Two NHC configurations that select the same node use that same Lease. A pause or a block on new requests cannot reverse a reboot that the agent already chose. NHC does not limit autonomous reboots across the cluster. The local agent checks the conditions in Sections 5.6 and 5.7. If trusted information shows an autonomous attempt in the current outage, the agent cannot make another.

The following example uses worker nodes. Select thresholds and durations for the deployment.

```yaml
apiVersion: remediation.medik8s.io/v1alpha1
kind: NodeHealthCheck
metadata:
  name: sbr-storage
spec:
  selector:
    matchLabels:
      node-role.kubernetes.io/worker: ""
      kubernetes.io/os: linux
  minHealthy: "51%"          # size against the storage failure domain
  stormCooldownDuration: 10m # inactive when unset
  healthyDelay: 2m           # deletion delay
  unhealthyConditions:
    - type: SBRStorageUnhealthy
      status: "True"
      duration: 30s
  remediationTemplate:
    apiVersion: storage-based-remediation.medik8s.io/v1alpha1
    kind: StorageBasedRemediationTemplate
    name: sbr-block-per-node
    namespace: sbr-system
```

The local agent or watcher can report healthy storage after a fresh observation meets the checks in Section 5.5. The agent continues to measure how long fresh probes show healthy storage during API loss. When the recovery period completes, the agent can make another autonomous attempt if the required failure checks later qualify.

API loss can prevent the agent from reporting recovery. Peers report remaining workloads or incomplete observations in Events on the CR under Section 5.9.

NHC requests CR deletion after the node no longer meets the unhealthy condition for the configured `healthyDelay`. The delay can end before workloads disappear or volumes detach. Once a peer observes CR deletion, it stops adding or retrying OutOfService for that CR.

During deletion, peers remove the restrictions owned by that CR under Section 5.9. SBR can remove its taint while workloads or attachments remain. The boot gate in Section 5.12 lets kubelet start on its own deadline.

A zero healthyDelay lets NHC request immediate deletion. A negative value disables NHC's automatic deletion under the reviewed contract. In that configuration, success alone does not cause NHC to delete the CR or cause the peer to remove its restrictions.

Peers measure `spec.peerOOSDelay` from the first `Accepted=True` transition in CR status. They preserve its `lastTransitionTime` when the target later confirms acceptance. Peers add OutOfService without checking a boot ID. After confirming the taint, peers report success under the workload observation rules in Section 5.9.

With detect-only mode disabled, SBR continues processing an active CR when NHC pauses new requests or adds `remediation.medik8s.io/nhc-timed-out`. NHC cannot cancel an existing request through those controls. CR deletion starts release under Section 5.9. Configuration deletion stops new actions and starts release under Section 5.4. A reboot already chosen can still occur.

The local agent can reboot autonomously before NHC creates a CR or when NHC creates none. The peer cannot apply OOS without an eligible CR. A later valid CR can request another reboot. Requested reboots do not count toward the autonomous limit. See Sections 5.6 and 5.7 for when the agent can make or count an autonomous attempt.

Use one remediation template for this policy. Other providers and administrators can act independently of SBR. The SBR owner annotation does not track or control actions by Self Node Remediation, Fence Agents Remediation, Machine Deletion Remediation, MachineHealthCheck, or administrators. The administrator must prevent concurrent remediation of the same node in BlockPerNode mode.

For planned maintenance, enable detect-only mode before disrupting storage or API access. Check that the target agent and peers have observed that mode. Pausing NHC, cordoning the Node, or applying a maintenance taint does not stop the agent from choosing an autonomous reboot. Detect-only mode cannot reverse a reboot that the agent already chose. Check outstanding CRs before maintenance. If CR A enters deletion, its peer still releases A's restrictions. Once A disappears, B can become the oldest request. Detect-only mode continues to hold new actions for B.

### 5.11. Startup, shutdown, and observability

#### Summary

The agent starts its peer controller before it initializes local storage checks. Once running, that controller can process other nodes' requests even when local storage or journal operations fail. However, an agent Pod that cannot start because its probe volume cannot attach provides no peer controller.

Only one local agent can control the host watchdog and write the journal at a time. During a planned stop, it disarms the watchdog unless it has already chosen a reboot. Status, events, and metrics show which components are available and which operations need attention.

#### Technical details

The agent process initializes the API clients and schemes, then starts the BlockPerNode peer manager. Start it before storage preflight or local agent initialization. The current `main()` performs storage preflight before constructing the agent. `NewSBRAgentWithWatchdog()` initializes devices and NodeMap before its controller manager. Add the earlier BlockPerNode startup in [the agent entry point](../../cmd/sbr-agent/main.go). Keep the existing shared-storage startup order.

The agent process stops the peer manager during process shutdown or configuration removal as Section 5.4 specifies. The current `StartWithContext()` stops the manager when the agent context ends. A BlockPerNode probe or journal worker must report its error without cancelling the peer manager through a shared context or error group. The peer manager continues processing requests through the API.

The peer processes requests for other nodes even if the local probe, journal, or watchdog is unavailable.

The agent acquires the host lock before operating the watchdog or writing the journal. It starts fresh storage and API checks on restart. It checks the local boot ID before choosing a new reboot under Section 5.7.

In detect-only mode, monitoring alone does not arm the watchdog. The target issues the software reboot command only for a reboot it already chose before observing that mode.

Use the time limits in Section 5.7 to read saved information. If the journal fails, the agent can still perform otherwise permitted actions. It may be unable to tell whether it made an autonomous attempt during the outage.

Provisioning delay alone does not establish a storage failure. The agent cannot choose a new reboot if it cannot determine the effective configuration from trusted data. Starting the agent when it has neither API access nor usable local state remains deferred, regardless of storage health.

When the process restarts or is replaced, clear temporary failure counts and timers. Start a new probe and new API reachability checks. A process or host restart cannot establish that storage is healthy.

Keep the current storage condition until fresh observations meet the checks in Section 5.5. Restart the storage recovery timer if the agent cannot establish that fresh storage checks continued. API failures do not restart that timer.

Allow one unfinished probe operation per device in each process. A new process starts a fresh probe after its startup checks pass. Keep only one unfinished journal operation per host, even across process replacement, as Section 5.7 specifies.

Use ordinary shutdown only if the agent has not chosen reboot for the current boot. Disarm the watchdog before stopping its monitoring loop. Use the existing shutdown path where it meets this requirement. The agent can still carry out a reboot it already chose after configuration retirement.

The operator reports watcher coverage per target and distinguishes agent, peer, probe, and watchdog readiness. Count targets with an available watcher, ready peers outside the target, and armed watchdogs. A blocked local probe does not stop a running peer from processing another node's CR.

Use conditions and events to report when an eligible peer is unavailable.

Use status and Events to report the reasons defined in Sections 5.8 and 5.9. Report `LocalAgentConflict` when the host lock is unavailable. Report failed boot ID writes, failed journal writes, unknown autonomous history, and repeated reboot decisions. Peers report ownership conflicts and incomplete workload observations. Never use tokens or UIDs as metric labels.

While the API is unavailable, the agent keeps the times of its latest storage and API checks in process memory. When access returns, publish current conditions from fresh observations under Section 5.5. Alert on a CR finalizer preventing release. Alert on repeated autonomous resets and a Node that retains `SBRRejoinPending` after rejoining.

Keep separate service accounts for the operator, the agent that runs both the peer controller and local monitoring, and the watchers. The peer controller and local agent share one process identity and therefore share its API permissions. Kubernetes RBAC cannot separate those roles inside that process.

Update [agent RBAC markers](../../cmd/sbr-agent/main.go) and the generated [agent role](../../config/rbac/sbr_agent_generated_role.yaml) to give peers access to the following resources.

| Resource | Required peer access | Purpose |
|---|---|---|
| SBR remediation CRs, status, and finalizers | Read, list, watch, and conditional update or patch as applicable | Save request IDs, update status, and manage finalizers across namespaces. NHC creates and deletes requests. |
| SBR config CRs | Read, list, and watch | Check the configuration assigned to the target and the configuration UID saved for the request. |
| Nodes and Node status | Read, list, watch, and conditional update or patch | Check Node UIDs, record restriction ownership in the Node annotation, cordon the Node, and update its taints. Report storage health on the local Node. The agent lists its own Node to restore its health watch. |
| Pods | Read | List Pods across namespaces and check which SBR Pods the peer must exclude. |
| PVCs, PVs, and VolumeAttachments | Read | Find attachments for the target Node, check which attachments belong to the probe, and check whether relevant attachments remain. |
| DaemonSets | Read | Check the Pod and DaemonSet owner UIDs before excluding SBR Pods. |
| VMIs | Read when the API is present | Check whether relevant KubeVirt workloads remain. |
| Kubernetes Events | Write | Report remaining workloads and incomplete observations on the affected CR. |

Keep permission in the agent role to update the main Node resource. Add the attachment and workload read permissions. The peer needs no permission to delete workloads. Other controllers delete workload resources.

Register `storage/v1` and `apps/v1` in the schemes for the agent API clients. Register KubeVirt types if using a typed VMI client. The current `getScheme()` registers only core and SBR types. Check `initializeKubernetesClients()` and manager setup. Read the live API to check which request controls OutOfService, which CR owns each restriction, and which workloads or attachments remain.

Keep the request watch in `SetupWithManager()`. Watch CRs and the ownership annotation on Nodes. Check existing objects at startup, including Node owners whose CRs are absent. Timers must also wake peers when a deadline expires without an API event. Use live reads before Node changes, final success, or finalizer removal. Bound workload and attachment checks so a scan cannot delay CR deletion.

Cached clients require list and watch permissions for their informers. Do not restrict workload scans or remediation CR watches to the configuration namespace.

Only the local agent accesses the watchdog and writes the journal. A shared DaemonSet service account cannot limit each Pod to its current Node or restrict individual status fields.

RBAC cannot restrict a Node update to one annotation field. The design trusts the agent and watcher code to use only their permitted fields. Preserve unrelated Node fields during every update.

The watcher lists and watches Nodes and can read a live Node after a failed patch. It patches `nodes/status` for the assigned target. Its patch writes the `SBRStorageUnhealthy` condition and the `sbr.medik8s.io/storage-order` annotation. Only the target agent writes its local observation. Node permissions cannot restrict updates to individual annotations. The watcher role grants no permission to write remediation CRs or add OOS.

Update manifests and OpenShift Security Context Constraints (SCC) bindings for the `/var/lib/medik8s/state` host mount. Require directory mode `0700`, file mode `0600`, and the expected file and directory owner. Open files without following symbolic links. Prevent symbolic link and path replacement. Keep credentials out of the journal.

Host root can forge the local state if compromised. The design trusts host root.

##### Deferred watchdog details

The local agent must hold the host lock before accessing the watchdog. When the agent feeds the watchdog, probe or journal I/O must not delay the feeds. Closing the device does not establish that the watchdog is disarmed.

Test watchdog driver behavior, disarm, process termination, and reset on real hosts under Section 8.2. Preserve any reboot decision the agent already made.

Forced finalizer removal or a missing API object, including a deleted Node, cannot establish fencing.

### 5.12. Optional pre-kubelet self-cordon

#### Summary

An optional host service runs before kubelet after a recognized autonomous reboot. It tries to cordon the Node and publishes the `SBRRejoinPending` condition. The scheduler avoids the Node after a successful cordon. Set `spec.bootUnitEnabled: true` and a positive `spec.bootUnitTimeout` in the SBR config CR to enable it. The default is disabled.

The unit never releases what it applied. The timeout bounds the unit's own runtime: when the period ends, the service lets kubelet start even if the cordon could not be published, the API is unavailable, or workload removal is incomplete. The cordon and the condition are released by a peer or by the local agent under Section 5.9. Separate work will define installation and how the operator applies these settings to each selected host.

#### Technical details

A standalone host service reads the effective `bootUnitEnabled` and `bootUnitTimeout` values saved on its host. The service uses the node's kubelet certificate identity for its API writes. It does not need to read a remediation CR. The whole sequence, cordon retries included, is bounded by the timeout. These local settings configure only the boot unit. They do not provide offline configuration or reboot permission for the SBR agent.

When enabled for a recognized autonomous reboot, the service measures the timeout from the start of its delay in that boot. Include local checks in that time limit. Use a local elapsed-time clock and retain the original deadline across service restarts within the same boot. Settings received during a delay apply to later eligible boots and cannot extend the active deadline.

At its deadline, the service lets kubelet start even if the API is unavailable. Its deadline applies independently of the OutOfService taint, Node health, or any message from a peer. If the API is unreachable for the whole bounded retry window, the cordon fails and kubelet starts anyway; when a CR exists, the peer's cordon and OutOfService taint — cluster-side state that survives the node's reboot — are the durable backstop. A disabled unit adds no delay. Missing or invalid local settings must not cause an indefinite wait or an invented timeout. In that case, report the local error and allow kubelet to start.

The recognition rules are deferred work, but this rule is not. If the service finds a stored reboot decision and cannot establish whether this boot follows that decision, it runs its cordon sequence and reports the local ambiguity. An absent or unreadable decision can cause the service to skip the delay. A missing or invalid configuration still allows kubelet to start, as above.

The peer measures its OOS delay from the CR's first acceptance time, independently of the host service's deadline. It can add the OutOfService taint before the reset, during the delay, or after the delay ends.

A workload already assigned to the node can restart before the peer adds the taint or before its volumes detach. Local state that cannot be read at all can cause the service to miss a delay. An expired delay does not show that workloads stopped or that volumes detached. The policy accepts missed delays.

If the boot unit cordons the Node, it sets `spec.unschedulable=true` and the `sbr.medik8s.io/rejoin-cordon` annotation in the same Node update. It publishes the Node condition `SBRRejoinPending`. It preserves a cordon that an administrator already set. The unit leaves release to the following components.

- A peer, when the active CR's restrictions are released under Section 5.9. It removes only the restrictions owned by that CR and releases the unit's keyed cordon and `SBRRejoinPending`. It preserves another actor's cordon or taint.
- The local agent, after sustained healthy storage for `autonomousRebootRecoveryPeriod`. Before each write, it reads the live CRs and the Node UID, resource version, OOS taints, and ownership annotations. It postpones release if a CR names the Node, an OOS taint exists, or `cordonOwnerUID` is present. Otherwise it clears `SBRRejoinPending` through the Node status API. It then removes the unit's keyed cordon and annotation in one conditional Node update. It preserves an unkeyed cordon. After a conflict, it repeats the live checks.

Kubernetes handles CR creation and a Node update separately. A CR can appear after the agent's last check. If the agent removes the keyed cordon first, the active CR's reconciler must confirm or restore the cordon under Section 5.9.

Separate work will define installation, host setting delivery, reboot recognition, and platform-specific tests. Disabling or removing the configuration must remove future SBR boot delays when host reconciliation succeeds. Preserve normal kubelet startup when removing the service. API validation alone does not establish that the host installed or enabled it. BlockPerNode can run with the service disabled.

The agent installs the host service on selected worker nodes and refuses installation on control-plane nodes. The supported installation path is the agent-managed lifecycle.

## 6. Open Questions

### 6.1. Residual limitation: reboot records unavailable

The target makes up to three attempts to save `status.beforeBootID` before writing its host journal. After confirming the cordon and acceptance, it reboots even if both writes fail. If neither record survives, the same CR can cause another reboot under Section 5.7.

Peers require no boot report before adding OutOfService. A peer can remove the CR finalizer after confirming the release update or verifying that the original Node UID is absent. API failure can delay both checks.

### 6.2. Accepted risks: OutOfService and scheduling restoration

The peer can add the OutOfService taint while the target runs in its original boot. It does not check a boot ID. A rebooted host can restart workloads before the peer adds the taint. Force deletion or detach can overlap workload writes and cause duplicate writers or data corruption.

The optional boot gate delays kubelet until its local deadline. It is disabled by default. It lets kubelet start when the deadline expires, even if it cannot reach the API or workload removal remains unconfirmed. The peer uses its own deadline to decide when to add the OutOfService taint. If journal data is lost, the service can miss a delay it would otherwise apply. The policy accepts these limits.

A changed boot ID can show that a specific boot ended. `FencingSucceeded=True` means the peer confirmed OutOfService and either observed complete cleanup or reached the observation deadline in Section 5.9. Workloads can still run or restart after any of these events.

Pods can remain Terminating after the peer adds the OutOfService taint to a Ready Node. Workloads with matching tolerations, static workloads, finalizers, and storage controllers can prevent removal or detach. SBR leaves workload deletion to the Kubernetes and KubeVirt controllers, and volume detach to the storage controllers.

During CR deletion, the peer removes only the cordon and OutOfService taint recorded as owned by that CR. Pods, VMIs, or attachments can remain, or the peer can lack a complete list. With a positive NHC healthyDelay, NHC can still delete the CR before controllers finish removal and detach. Controller actions can continue after the peer removes the taint. The policy accepts this risk.

Test these limits on supported platforms under Section 8.

### 6.3. Accepted limitation: cleanup during API loss

An agent can reboot without API access. A peer must reach the API and find a current eligible NHC-created CR before it can add the OutOfService taint. A failed watcher read does not set the target's storage condition to True. NHC might not create a CR for that reboot. Without an eligible CR, the target retains available autonomous history in its host journal and process memory. Kubernetes can leave workloads assigned to the original node after the reboot.

When the API returns, peers read the CR's acceptance time to determine whether its OOS delay has ended. Before adding the taint, the peer reads the live CR and Node and repeats the checks in Section 5.9. A peer that observes deletion starts release. A Node update can finish after that check. Peers must detect and remove orphaned owned restrictions under Section 5.9.

### 6.4. Limits on autonomous and requested reboots

The agent can choose one autonomous reboot per unresolved outage when its local history shows a known attempt count. If those data show that it already chose an attempt, the agent waits for sustained successful storage probes before it can choose another. The default recovery period is five minutes. The agent counts storage recovery even if the API remains unavailable. If the count is Unknown, the agent can reboot again after fresh failure checks and a new total-outage grace period. Saved data for an attempt in the same outage still prevents another reboot for that outage.

Distinct valid CR UIDs can each request a reboot. A requested attempt does not change the count of autonomous attempts for the outage. A later CR can request another reboot after an autonomous reboot. The design accepts that result. If the agent loses the data that show whether it sent the software reboot command, it can send that command again in the same boot. The agent cannot execute a CR when a matching boot record shows that the original boot ended. Losing both records can permit another reboot for the same CR.

This design sets no absolute limit on autonomous resets. During the same outage, a later boot can lack usable history of an earlier attempt. The agent can reboot again if fresh storage and API checks meet the conditions throughout a new grace period. In that case, the agent reports unknown autonomous history and repeated reboot decisions. Alert on repeated autonomous resets. NHC applies its limits when it creates remediation requests.

Each local agent decides whether its host can reboot autonomously. Multiple nodes can reboot together or reboot again when their history is unavailable. NHC applies its limits when it decides whether to create a CR. Peers add OutOfService only for current eligible NHC-created CRs. If NHC creates no CRs, peers cannot add OutOfService for the outage. The design accepts these availability risks.

### 6.5. Deferred multiple StorageClasses

Scenario 13 needs a configuration that specifies which StorageClass each node group uses. The configuration controller must generate the corresponding probe claim templates and report their identities. Validation must reject overlapping node assignments. It must also reject configurations that give two agents control of the same watchdog. NHC may need separate thresholds for groups that depend on different storage backends.

Scenario 14 needs several probes per node and a rule for setting `SBRStorageUnhealthy`. One possible rule sets it to True when any required backend fails. Another requires all required backends to fail. The policy must identify the workload storage that each probe tests.

Both extensions need status for each probe and rules for attaching each probe volume. They also need checks that identify which probe attachments the peer excludes from workload observations. Add tests when the API fields and controller behavior for either extension are defined.

### 6.6. Unknown history and missing Node annotations

Read only matching request and attempt records from the host journal. The target also reads `status.beforeBootID` from its CR. Peers use the ownership annotation only to identify which CR owns a restriction. Report unavailable local history as unknown.

Under the host lock, the agent can recreate a corrupt journal atomically. If recreation fails, keep decisions and observations in memory without reporting a durable write. A failed update can leave an older valid journal available. Keep an unsupported journal format unchanged.

Normal CR deletion releases its owned restrictions before the peer removes the finalizer. A late Node write or forced deletion can leave an orphaned owner. Deleting the Node removes the annotation. A different UID for the same Node name does not show that the old host stopped. Never run the old request on the replacement Node or change its cordon or taints using the old UIDs.

If a live API read confirms that the original Node UID is gone, the peer can remove the CR finalizer under Section 5.9. The peer leaves a replacement Node unchanged. If the original Node still exists but its ownership annotation is corrupt, report the need for repair. Do not infer ownership from a missing annotation.

If the journal and the CR boot ID are lost, SBR cannot reconstruct the original boot for that request. An agent with a trusted effective configuration can run fresh storage and API checks for autonomous reboot. Journal loss alone never triggers reboot. A replacement process verifies the active CR, the live Node, the cordon, and acceptance before choosing a requested reboot. Offline startup without API access or usable local state remains deferred. This design adds no separate saved copy of the configuration or administrative approval API.

### 6.7. Limits on local processes and scheduling restrictions

The exclusive host file lock permits only one cooperating local agent to hold it. A process that ignores the lock can still act. The design assumes that host root is trusted because it can change the journal and other host state.

SBR records each restriction owner in the same Node update that adds the restriction. These values let the peer preserve restrictions that another actor added, including after CR creation. If another actor sets the same cordon after SBR set it, the peer cannot distinguish the two changes. Document how administrators must coordinate updates to the cordon.

A second CR waits until the oldest eligible CR disappears. The first can keep the second pending indefinitely. On CR deletion, confirm the required Node update before removing the finalizer. The peer can omit that update when it confirms the original Node is gone or no restriction needs release under Section 5.9.

### 6.8. Accepted limitation: peer availability

Each target needs at least one controller in another running agent Pod that can reach the API and meets Section 5.2 requirements. The controller can process that target's requests while its own probe is unhealthy. Run peer API operations independently of the local storage calls.

If CSI cannot attach a probe volume, the replacement agent Pod and its peer controller can remain Pending. A shared outage or rollout can therefore leave a target without a peer that meets Section 5.2 requirements. A cluster with one selected node has no other agent Pod to process that node's requests. A later release could run that controller in a Pod without a probe volume. This proposal keeps it in the agent Pod.

Without an available peer, no component adds OutOfService or removes the CR finalizer. The target agent still handles its local request. When a peer becomes available, it reads the acceptance and taint confirmation timestamps from CR status. It continues the saved deadlines under Section 5.9.

### 6.9. Deferred work and operating assumptions

Assume synchronized clocks on the target, peers, watchers, and NHC. Use the saved timestamps to calculate deadlines that these components share. For each request, calculate the cordon deadline from CR creation and the OOS deadline from the first acceptance transition. Use a monotonic clock to measure local elapsed intervals.

Assume that users select a probe StorageClass that represents the storage their VMs use. The operator groups nodes using topology labels. It places each watcher on a different node that can mount all assigned volumes. If no suitable node outside the group exists, report that the watcher cannot read those probes. A watcher cannot monitor its own node.

The following work remains deferred:

- Define the bytes and fields in a heartbeat. Section 5.5 specifies the identities and probe sequences that readers need to order condition updates.
- Define how an agent starts when it cannot reach the API and has no usable local state.
- Define the journal file format, library interface, and watchdog implementation in the separate journal work.
- Define installation, host setting delivery, and reboot recognition for the optional service. Section 5.4 defines its configuration fields.
- Test the supported storage drivers and platforms separately.

Test each supported storage driver and topology with separate writer and watcher nodes. Check that the watcher can read an acknowledged durable write within one second. A longer visibility delay invalidates the assumption behind watcher expiry and recovery.

When peers check Pods, VMIs, and attachments, they report which old resources remain. A replacement VM or Pod can still fail to start after those resources disappear.

### 6.10. Accepted limitations of the optional boot gate

A cordon stops new scheduling on the Node. Workloads already assigned to it can start. The optional host service lets kubelet start at its local deadline even if the CR or taint remains, the Node is unhealthy, or no peer sends a message.

API loss can delay the taint update. A missing or unreadable journal, or a short delay, can let workloads restart before or after the peer adds the taint. A long delay postpones kubelet startup. At expiry, the service can let kubelet start while old workloads or attachments remain. Users accept these limits when they enable the service.

### 6.11. Configuration deletion during unfinished execution

When configuration deletion starts, SBR prevents new actions under that configuration. Peers release its requests' owned restrictions under Sections 5.4 and 5.9. Keep the agent Pods, API permissions, and configuration available until release succeeds or the original Node UID is confirmed absent. A reboot already chosen can still occur. A replacement configuration cannot execute a CR bound to the deleted configuration UID.

## 7. Deployment requirements

Select participating Linux nodes and a StorageClass that represents their workload storage. Verify that another node can mount each assigned probe read-only. Install the CRDs and webhooks. Deploy the operator, agent, and watcher images before enabling BlockPerNode. Install the required API permissions and OutOfService tolerations before enabling cleanup. Verify that each target has an eligible peer, an accessible probe, and a watcher on another node. Each peer changes only the fields for its operation and checks the live UIDs and `resourceVersion` before it commits a Node update.

Use `maxSurge: 0`, `maxUnavailable: 1`, and the host lock during replacement. For each target with an unfinished request, keep another agent Pod running with API access and a controller that meets Section 5.2 requirements.

Omitting `bootUnitEnabled` preserves normal kubelet startup. Enabling it requires an explicit positive `bootUnitTimeout`. Install and check the optional host service through the agent when enabled. Disable the service on affected hosts before removing it. An unreachable host can retain its last applied settings until host reconciliation succeeds.

The effective mode is immutable. To change modes, delete the configuration under Section 5.4. Confirm the Node updates that release its requests' restrictions. Use the disarm and shutdown procedure that the watchdog driver supports when no reboot was chosen. Preserve the host journal. Do not delete the lock file while a process can hold it.

Keep peer Pods running with API access until the required Node updates succeed. If a CR still owns a restriction, configuration deletion can wait for its release. Report that CR as the cause of the delay. Remaining workloads or attachments alone must not delay configuration deletion.

Existing shared-storage configurations can coexist only if their node sets do not overlap. The webhook and configuration controller both check whether configurations select the same nodes. The replacement process cannot use the watchdog while the old process holds the host lock.

Document when workloads can restart before the OOS taint or detach, and when CR deletion can remove scheduling restrictions while cleanup is incomplete. Test storage drivers and platforms separately.

## 8. Test Plan

Use API and controller tests for object writes and conflicts. Use real hosts and representative storage drivers for reboot, watchdog, and volume behavior. The following cases specify the expected results.

### 8.1. API and configuration

- Omit both peer delays. Verify effective values of `3s` for `peerCordonDelay` and `60s` for `peerOOSDelay`. Supply explicit positive overrides. Reject malformed, zero, and negative durations. Reject either field outside `BlockPerNode`.
- Try equivalent duration spellings and explicit defaults. Accept equal effective values. Reject changes to either effective peer delay, volume mode, total-outage grace, or autonomous recovery period.
- Validate `ioTimeout` at both limits, zero total-outage grace, boot-unit settings, watcher group limits, and distinct label keys. Verify actual admission on a running API server with the webhook enabled.
- Test conflicting configurations across namespaces, concurrent creations, and Node label changes. Verify the controller checks assignments after admission. Check each per-node PVC's raw Block mode, RWX access, unique writer, and read-only watcher mount.
- Create a CR while the target is offline. Verify its recorded Node and configuration UIDs. Replace the Node before the first observation and again after that observation. Verify the documented difference in target selection. A peer must never change the replacement Node using a saved UID for the original.
- Delete a bound configuration with an active CR. Verify that peers release its restrictions, stop new taint writes, and retain the resources required to finish cleanup. A replacement configuration cannot execute that CR.

### 8.2. Probe, local decisions, and watchdog

- Exercise matrix rows 1 through 12 with and without an outstanding request where applicable. Test healthy storage during API loss, storage loss with API access, and sustained combined loss. Check fresh failure evidence throughout `totalOutageGracePeriod`.
- Test early probe errors, complete deadlines, retries within one deadline, a kernel operation that blocks past its deadline, and a late successful return. Check threshold counts, skipped evaluation intervals, one unfinished operation per device, and fresh recovery.
- Test a live empty API result, `NotFound`, authorization and certificate errors, `429`, `5xx`, connection errors, and transport deadlines. Verify the agent's reachability decision for each.
- Restart the agent during a failure or storage recovery. Check its fresh probe, cleared temporary counters, and preservation of the Node condition until fresh evidence qualifies. Confirm that sustained healthy storage resets a known autonomous attempt even during API loss.
- Block a local probe or journal write. Verify that API work on another node's CR and watchdog decisions continue. Hold the host lock with one agent. Verify that a replacement process cannot open the watchdog or write the journal.
- Enable detect-only mode without a CR. Keep storage unhealthy and the API unavailable beyond `totalOutageGracePeriod`. Check that the agent chooses no reboot. Restore API access and verify storage health reporting.
- Test planned disarm, process termination, a stalled software reboot, and watchdog reset. Use real hardware to verify driver behavior, including a device that cannot disarm. Starting a new process must not resume a previous boot's instruction to stop watchdog feeds.

### 8.3. Saved requests, boot evidence, and autonomous reboot history

| Case | Expected result |
|---|---|
| Target accepts first | The target confirms the cordon, writes `Accepted=True` with `TargetConfirmedCordon`, records its kernel boot ID when possible, and reboots. |
| Peer accepts first | After the creation delay, the peer confirms the cordon and sets `PeerConfirmedCordon`. The boot ID remains empty. The target can later execute that CR without changing the acceptance time. |
| Simultaneous acceptance | The first confirmed transition determines the reason and timestamp. The other writer preserves both after a conflict. |
| Cordon or acceptance cannot be confirmed | The target waits before choosing a new requested reboot. Failure of either prerequisite cannot qualify as a failed boot ID write. |
| Response to a boot ID write is lost | A live read that finds the intended value ends retries. The target preserves the original boot ID. |
| Initial read of the CR fails | Retry reconciliation. An unread CR cannot establish an empty boot ID or count as one of the three write attempts. |
| Three boot ID writes fail or remain unknown | Count at most three writes per process for that CR and boot. Each write or follow-up read takes at most two seconds. The retry delay is at most one second. A successful journal write preserves the attempt. The target reboots. |
| All three CR writes and the journal write fail | The target still reboots. Leave the CR present in the next boot with no surviving record. Verify that it can reboot again for the same CR. |
| Only one original boot record survives | Test the CR and journal independently. An original ID different from the current boot prevents a repeat. Restore the earlier ID from a matching journal to an empty CR field when possible. |
| Same boot after process restart | A matching request can resume. An unknown software command result can cause a retry in that boot. |
| Trusted records for the same request disagree | The target reports the conflicting IDs and skips a new reboot. Records for another CR, Node, or configuration cannot authorize a reboot. |
| Invalid current boot ID or known deletion | The target chooses no new reboot. A later loss of API access cannot reverse a reboot already chosen. |
| Journal blocked, corrupt, unsupported, or missing | Check bounded waits, one writer under the host lock, recovery of valid records, and unknown autonomous history. Journal failure alone never initiates a reboot. |
| A then B during one outage | B acquires no original boot ID while queued. It waits until A disappears. It can request a reboot in the new boot, independently of A or an autonomous attempt. |

### 8.4. Add and remove scheduling restrictions and check workloads

- Use a controllable clock for the default delays. With creation at `t=0` and peer acceptance at `t=3s`, the earliest OOS is `t=63s`. Delay peer availability and check that the actual acceptance time controls OOS. With target acceptance at `t=1s`, the earliest OOS is `t=61s`.
- Keep the target offline or powered off. Check that the peer adds OOS without reading a boot ID. Restore storage during the wait. Verify the peer still adds OOS while the CR is active. Delete the CR before the deadline and verify release instead.
- Exercise at least two peers. Restart them before OOS, after a successful Node write with a lost response, and after saving `status.oosConfirmedAt`. Verify that the first durably recorded confirmation time survives. An existing exact taint can qualify without changing its owner.
- Return complete empty lists on the first check after OOS. Check that the peer immediately writes all five terminal conditions with reason `WorkloadCleanupObserved`. Repeat with a VolumeAttachment that remains after the last Pod disappears. Require early success only after the attachment disappears and all applicable lists are complete.
- Keep a relevant Pod, VMI, or attachment through the deadline. Repeat with a failed list or incomplete page. Check that the peer waits until expiry and writes all five terminal conditions with reason `OutOfServiceWaitCompleted`. Verify `WorkloadsRemain` and `WorkloadObservationIncomplete` with the affected kinds and known counts. Check that confirmed absence of the optional KubeVirt API permits a complete check. Verify that SBR deletes no workloads.
- Remove an SBR restriction during an active CR. Verify restoration and preservation of the OOS confirmation time. Supply the same taint key and effect with another value. Verify that SBR preserves the entry, reports the conflict, and waits for the exact taint before success.
- Set an administrator's cordon or OOS before CR creation. Repeat after creation but before SBR acts. Test SBR adding only one restriction. Verify that ownership and the restriction change in the same Node write. Release only the owned restriction. Preserve unrelated annotations and taints.
- Delete the CR before acceptance, during the OOS delay, during workload observation, and after terminal success. During observation, check that the peer starts release immediately and skips the success update. An absent original Node permits finalizer removal. An API error must not stand in for confirmed absence.
- Race deletion and a late Node write. Force finalizer removal. Verify that a peer checks the owner UID against live CRs and removes the orphaned restriction. A differently owned restriction or a replacement Node remains intact. Verify that malformed ownership requires inspection.
- Create CRs in different namespaces for the same Node. Force equal creation timestamps and select the smaller UID. Retain A indefinitely, then delete it. B waits through A's release. B's peer can accept immediately if B's creation delay has elapsed.
- Enable detect-only mode before CR creation. Let the peer cordon deadline pass. Verify that the OOS delay never starts. Check that neither the target nor a peer cordons the Node, accepts the CR, or adds OOS. Check that the target continues monitoring and defers the requested reboot.
- Enable detect-only mode after acceptance but before the target chooses a reboot. Check that the target holds the reboot and peers hold OOS. Repeat after the target chooses reboot but before it sends the command or stops feeding the watchdog. Check that it completes that reboot.
- Enable detect-only mode after OOS confirmation. Let five minutes elapse. Check that peers hold workload checks and success reporting. Remove a restriction and verify that peers do not restore it. Disable the mode with the CR still active. Check the live request, boot records, and original deadlines before actions resume.
- Delete A during detect-only mode while B waits. Check that the peer releases A's restrictions and removes A's finalizer. Check that B causes no new remediation action until the mode is disabled and B still qualifies.
- With detect-only mode disabled, pause NHC or set its timeout indication during an active request. Test target-first and peer-first acceptance, OOS, workload observation, and release.

#### Watcher reads and storage condition updates

- Fail the target's probe reads while writes succeed. Check that the heartbeat can publish the last earlier successful completion. Check that its completed sequence does not advance for failed reads.
- Check that the watcher mounts its assigned probes read-only. Check that ordinary polls cause zero health GETs and PATCHes. Check that a qualifying patch changes only the storage condition and shared ordering data. Check that the watcher cannot accept a remediation request, reboot a host, or add OutOfService.
- Keep the completed sequence fixed across the expiry interval with valid reads. Check that the watcher reports expiry on the first qualifying read. Interrupt the series with a read error, invalid heartbeat, or excessive gap. Check that the watcher requires a new baseline and a full expiry interval.
- Replace the target agent Pod, its PVC, and the watcher assignment. Submit a delayed condition patch for the previous assignment. Check that the old watcher cannot publish it. Remove watcher references and check that PVC protection can release retired claims.
- Stop the watcher after it reports expiry. Check that its absence preserves the unhealthy condition. Restart its Node watch. Check that the watcher waits through the visibility interval and reads a new baseline.
- Block a probe read and check that the watcher continues reading other targets. Block an assigned volume mount and check that the operator reports which targets lack a watcher able to read their probes.
- Group nodes with matching region, zone, and configured custom label values. Check that the operator splits each set into groups no larger than `watcherGroupSize`, which defaults to 16.
- Omit a standard topology label and check that its absence has its own grouping value. Omit a configured custom label and check that the operator reports that it cannot assign a watcher or monitor the affected probe.
- Check that the operator creates one watcher for each group and places it on a node outside the group that can mount all its claims. If no such host exists, check that the operator reports that the assigned probes lack an available watcher.
- Change grouping labels or `watcherGroupSize`. Check that the operator replaces the affected watcher Pods. Submit old assignment UIDs or generation values and check that the target Node rejects the reports.
- Submit valid Expired observations with Node Ready True, False, and Unknown. Check that each sets `SBRStorageUnhealthy=True`. Check that NHC applies its request policy before it creates a CR.
- Inject read errors, invalid heartbeat data, stale assignments, or heartbeats without an increase in the completed probe sequence. Check that they cannot clear the unhealthy condition. Check that an Unknown observation does not set the condition to True.
- Publish an initial local result. Repeat healthy probes and then repeat failed evaluations after the failure threshold. Check for one report per local health change and zero per-probe health GETs or PATCHes during stable periods.
- Start a healthy local probe before the agent observes a watcher failure. Complete it after the agent observes the failure. Check that the agent waits for one verified probe started after that decision before publishing recovery.
- Let the watcher collect two completion advances. Publish a new agent failure revision while the condition stays `True`. Check that the watcher discards both advances and any read already in progress. Check that the condition retains its reason and `lastTransitionTime`.
- After the visibility interval, read a new baseline. Supply repeated completions and one large jump. Check that the jump counts once. Require three observed advances and a final completion above the same producer's failure sequence.
- Record failure at submitted sequence 42. Retry expiry at 41 and a delayed completion at 41. Check that neither can replace the recorded failure. Repeat with a registered replacement writer and fresh evidence from its own sequence.
- Interrupt only the agent's API access. Use valid watcher reads to establish expiry and then recovery. Check that both watcher patches preserve the agent annotation byte for byte. Interrupt the watcher's own API access separately. Check that the watcher collects fresh evidence after it reconnects.
- Retry a watcher patch after an unrelated Node update. Check that the original sample deadline still applies. Race the retry with a new agent revision. Check that the watcher discards the old sample.
- Use a live API server to check each publisher's conditional `nodes/status` patch. For the agent, check the local observation, ordering record, and condition in one watch event. For the watcher, check the ordering record and condition together. Race these writes with kubelet status and unrelated annotation updates. Check that unrelated values survive.
- Check that a watcher cannot add OutOfService. Set NHC thresholds that prevent it from creating a CR. Check that an autonomous reboot alone does not create a CR.
- Make fresh local storage and API checks permit autonomous reboots on several nodes. Check that the agents apply no cluster-wide limit. When a node's history shows it already used its attempt for that outage, check that the local agent does not reboot it again.

### 8.5. End-to-end tests

Run the supported matrix scenarios with representative CSI storage and virtualization workloads. Observe a workload restarting before OOS. Record old workloads and attachments that remain after five minutes, and whether a replacement actually starts. Test an API outage, agent Pod replacement with a new probe PVC, an unavailable peer, return of a peer, and recovery with `healthyDelay` shorter than the OOS or observation wait. Rows 13 and 14 remain deferred.

Use at least three worker nodes for concurrent peer tests. Keep one target active while two peers act on the same CR. Stop one peer during a Node write or workload scan. Block a peer's own probe I/O. Separately prevent a peer Pod from starting because its probe cannot attach. Check its availability report and the surviving peer's progress.

### 8.6. Kind cluster testing in CI

Use the [Kind workflow](../../.github/workflows/kind-e2e-block.yaml), the [block setup script](https://github.com/medik8s/tools/blob/main/dev/kind-block.sh), and its [setup tests](https://github.com/medik8s/tools/blob/main/dev/tests/test_kind_block.py). Create a distinct backing image, loop device, and RWX volume for each target. Expose each device to its target and eligible readers. Replace claims and test partial setup, repeated teardown, and failed detach. Collect device mappings, PV and PVC UIDs, agent logs, CR conditions, Events, and Node ownership records.

Run teardown even after setup or tests fail. Stop the Kind nodes before detaching their loop devices. Remove each backing file only after its device detaches. If detach fails, retain the device, its backing file, and the error details.

Kind nodes share a host kernel. Use a test-only reboot adapter that changes the simulated boot ID when the target requests reboot. Drive the peer clocks separately. A timer expiring in the test does not establish that the simulated host rebooted. Test real watchdogs, storage visibility, KubeVirt, and the effects of OOS separately on supported platforms.

### 8.7. Tests for the optional boot service

- On a real host, verify systemd ordering before kubelet. Test disabled, missing, corrupt, and valid local settings. Only a recognized or ambiguous recorded autonomous decision can start the configured delay.
- Restart the service within a boot and change settings during a delay. Check that the original deadline stands and that future eligible boots use the applied settings.
- Disconnect the API, make credentials unavailable, or prevent a probe attachment. Confirm that kubelet can start at the local deadline. Test an unreadable journal and check that the service cannot block journal repair.
- Test peer OOS before, during, and after the local delay. Exercise release of the boot unit's keyed cordon with a CR, without a CR after sustained storage recovery, and while a new CR arrives. Preserve an administrator's cordon.
- Confirm that the agent refuses installation on control-plane nodes. Disable or remove the configuration and verify removal of future delays once the agent applies the host change.

## Alternatives considered

- Run the BlockPerNode controller in the elected operator manager or in a separate Pod without a probe volume. That controller could process requests before the target's storage attaches. The selected design keeps it in the agent Pod, which can remain Pending if its own probe cannot attach as Section 6.8 describes.
- Elect one peer or acquire a Lease for each remediation CR. Either option can reduce duplicate processing. This proposal lets peers run concurrently. Each peer selects the oldest eligible CR and uses conditional API updates.
- Keep the current shared-storage SBR design. It requires multiple agents to write to one shared volume. The CSI drivers targeted by this proposal cannot provide the required shared Block volume for those concurrent writes.
- Use NHC to chain Self Node Remediation and SBR. This reuses SNR's reboot and cleanup behavior. Both providers would need to agree which process controls the watchdog, how they exchange boot IDs, and which provider handles workload removal.
- Use Node `Ready` to trigger remediation or use out-of-band fencing as the primary method. A `Ready` trigger would permit a request during API or network failure with healthy storage. Out-of-band fencing can stop a host independently where power controls exist. Some target environments lack them.
- Require the agent to save its reboot decision to the journal before every reboot. This could prevent some attempts from going uncounted. If the journal write failed, the agent could not reboot. The selected policy lets the agent reboot when the write fails or its wait expires.
- Before an outage, save that the current boot may use one autonomous reboot. This could limit repeated resets if the final journal write fails. The design instead checks whether surviving journal data shows a used attempt. When that history is Unknown, the agent can reboot after fresh failure checks and total-outage grace.
- Block kubelet until a peer sends a release message or an administrator removes a saved systemd mask. This would require rules for who sends the message or removes the mask and when. The selected host service lets kubelet start when its local delay ends.
- Require admission approval before a node can rejoin after remediation. This would require components to check and enforce the approval, and tests on each supported platform. The selected design allows the peer to remove SBR restrictions while old workloads or attachments remain.

The selected design uses one remediation provider. Only the local agent controls its host watchdog and chooses a local reboot. It gives each selected node a Block probe and assigns watchers to mount it read-only. Existing modes keep their shared probes. BlockPerNode measures storage health separately from API reachability.

## Terminology

A **remediation CR** is a `StorageBasedRemediation` resource. An **SBR config CR** selects nodes and supplies agent settings. An **NHC config CR** tells NHC which conditions, thresholds, and template to use when it creates a remediation CR.

| Term | Meaning in this design |
|---|---|
| Local agent | The process that tests its node's storage, feeds or disarms its watchdog, chooses and starts reboot, and writes its journal. |
| Peer controller | The API controller in an agent Pod. It cordons and accepts unavailable targets, adds or removes scheduling restrictions, and updates CR status for other nodes. |
| Probe | A per-node RWX Block volume that the target agent writes, flushes, and reads to test storage. Its data include the current probe sequence and the last completed sequence. |
| Watcher | A Pod that reads assigned probes. It keeps heartbeat readings in process memory and can update `SBRStorageUnhealthy` with the shared ordering checks. |
| Journal | The host file at `/var/lib/medik8s/state/sbr.json`. The agent tries to save attempt IDs, reboot decisions, boot IDs, and available outage history. It continues with available state if a read or write fails. |
| Request identity | The CR UID identifies one request. SBR saves the fixed Node UID and configuration UID in CR status. Only the target saves the original boot ID. |
| Accepted | The target or a peer confirms the cordon and writes `Accepted=True` in CR status. Peers measure the OOS delay from its first `lastTransitionTime`. |
| Chosen reboot | The agent decides to reboot its host during the current boot. It keeps that decision in memory, tries to write it to the journal, and stops feeding an armed watchdog. |
| Attempt | One requested or autonomous reboot operation. The target uses the CR UID for a requested attempt and a locally generated ID for an autonomous attempt. |
| Current reboot request | The oldest eligible CR for the target Node. Later requests wait until it disappears. Deletion permits only release of its restrictions. |
| Saved scheduling restrictions | The Node annotation `sbr.medik8s.io/remediation-owner` identifies which CR caused SBR to add each cordon or OOS restriction. |
| Cleanup observation | After confirming OOS, a peer checks Pods, VMIs, and VolumeAttachments for the target. It reports success when a complete check finds no relevant objects or five minutes elapse from `status.oosConfirmedAt`. |
| Rejoin | During CR deletion, the peer removes only the cordon and taint that SBR owns for that CR. The optional boot service uses its own deadline. |
| Autonomous reboot count and limit | If valid history shows that the agent already chose an autonomous reboot for the outage, it cannot choose another during that outage. With Unknown history, fresh failure checks and total-outage grace can permit another reboot. A requested reboot does not change this count. |
| Outage period | An interval without sustained storage recovery. If history shows that the agent already chose an autonomous reboot, it cannot choose another until storage recovers for the configured period. API recovery does not end the interval. |
| Permit another autonomous reboot | After fresh storage probes stay healthy for the configured recovery period, the agent can choose one autonomous reboot in a later outage. The default is five minutes. It measures that time even when the API is unavailable. |
| Watcher group | Nodes with matching region, zone, and configured custom label values. The operator assigns no more than `watcherGroupSize` targets to one group and runs one watcher for it. |
| Boot unit or gate | Optional host service controlled by `bootUnitEnabled` and `bootUnitTimeout`. It delays kubelet after a recognized autonomous reboot and defaults to disabled. |
| Held | The host service prevents kubelet from starting. It lets kubelet start when the local deadline expires, even if the API is unavailable or workload removal is unconfirmed. |

The target confirms its cordon and writes `Accepted=True` on the CR before choosing a requested reboot. A peer can accept for an unavailable target. The peer adds OOS after the acceptance delay without checking the boot ID. After confirming OOS, it reports success when a complete check finds no relevant objects or the five-minute deadline expires. Workloads can still run or restart after success.
