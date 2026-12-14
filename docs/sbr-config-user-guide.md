# StorageBasedRemediationConfig User Guide

## Overview

When you use `BlockPerNode`, use exactly one `StorageBasedRemediationConfig` in the cluster.
The controller deploys read-only watchers using the `sbr-watcher` service account.
Each target needs an assigned agent Pod with a bound probe claim.
The watcher needs no agent registration or saved storage report.
Until the assignment and probe are available, the watcher preserves the Node storage condition.
The shared-mode service account descriptions below apply to Filesystem and shared Block configurations.

StorageBasedRemediationConfig is a **namespaced** Kubernetes custom resource that configures the Storage-Based Remediation (SBR) operator for high-availability clustering with automatic node remediation. The SBR operator provides watchdog-based fencing to ensure cluster integrity by automatically rebooting unresponsive nodes.

## Key Features

- **Automatic Node Fencing**: Unresponsive nodes are automatically rebooted via watchdog timeout
- **Shared Storage Coordination**: Optional coordination via shared block devices for split-brain prevention
- **Flexible Watchdog Support**: Works with hardware watchdogs or software fallback (softdog)
- **File Locking Coordination**: Configurable file locking for shared storage environments
- **Prometheus Metrics**: Built-in monitoring and observability
- **Multiple Configurations**: Support for multiple StorageBasedRemediationConfig resources in the same namespace for different use cases

## Prerequisites

### Required
- Kubernetes cluster (1.21+) or OpenShift (4.8+)
- Cluster administrator privileges
- Nodes with watchdog devices (hardware or software)

### Optional (for shared storage mode)
- Shared block storage accessible from all nodes
- Storage that supports POSIX file locking (NFS, CephFS, GlusterFS)
- **StorageClass** with ReadWriteMany (RWX) access mode support

---

## Quick Start

1. Install the operator from OperatorHub (OpenShift) or using manifests (Kubernetes)
2. Create a StorageBasedRemediationConfig in your target namespace:

```yaml
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: default
  namespace: sbr-operator-system
spec:
  sharedStorageClass: "ocs-storagecluster-cephfs"
```

3. Verify deployment:

```bash
kubectl get storagebasedremediationconfig -n <namespace>
kubectl get daemonset -n <namespace>
kubectl get pods -n <namespace> -l app=sbr-agent
```

> **Note**: The agent image is managed automatically by the operator via the `RELATED_IMAGE_AGENT`
> environment variable set during OLM installation. Do not set `spec.image` — the field does not exist
> in the CRD.

---

## Multiple StorageBasedRemediationConfig Support

**New in v1.1+**: The SBR operator now supports multiple StorageBasedRemediationConfig resources in the same namespace, enabling advanced deployment scenarios:

### Use Cases
- **A/B Testing**: Deploy different SBR configurations side by side
- **Gradual Rollouts**: Roll out new configurations incrementally
- **Environment Separation**: Separate dev/staging configs in the same namespace
- **Different Requirements**: Multiple teams with different SBR settings

### How It Works
- **Shared Service Account**: All StorageBasedRemediationConfigs in a namespace share the same `sbr-agent` service account
- **Separate DaemonSets**: Each StorageBasedRemediationConfig creates its own DaemonSet with unique naming
- **Independent Configurations**: Each StorageBasedRemediationConfig can have different settings
- **Automatic Cleanup**: Deleting a StorageBasedRemediationConfig only removes its specific resources

### Resource Naming
- Service Account: `sbr-agent` (shared across all StorageBasedRemediationConfigs in namespace)
- DaemonSet: `sbr-agent-{sbrconfig-name}` (unique per StorageBasedRemediationConfig)
- ClusterRoleBinding: `sbr-agent-{namespace}-{sbrconfig-name}` (globally unique)

### Example: Multiple Configurations

```yaml
# Production configuration
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: production-sbr
  namespace: my-app
spec:
  watchdogPath: "/dev/watchdog1"
---
# Canary configuration for testing
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: canary-sbr
  namespace: my-app
spec:
  nodeSelector:
    canary: "true"
```

This creates:
- Shared service account: `my-app/sbr-agent`
- Production DaemonSet: `my-app/sbr-agent-production-sbr`
- Canary DaemonSet: `my-app/sbr-agent-canary-sbr`
- Separate ClusterRoleBindings for each configuration

---

## Installation

### Standard Kubernetes
```bash
kubectl apply -f https://github.com/medik8s/storage-based-remediation/releases/latest/download/install.yaml
```

### OpenShift (Recommended)

1. **Install from OperatorHub:**
   - Navigate to **Operators** → **OperatorHub**
   - Search for "Storage-Based Remediation"
   - Click **Install** and follow the wizard

2. **Verify operator installation:**

```bash
oc get csv -n openshift-operators | grep storage-based-remediation
oc get pods -n openshift-operators | grep -E 'storage-based-remediation|sbr'
```

> **OpenShift SCC**: The operator controller automatically creates a ClusterRoleBinding granting the
> `sbr-agent` service account access to the `privileged` SCC. No manual SCC configuration is needed.

---

## Configuration Reference

### StorageBasedRemediationConfig Fields

#### `watchdogPath` (string, optional)
- **Default**: `/dev/watchdog`
- **Description**: Path to the watchdog device on cluster nodes
- **Notes**:
  - The agent tries `softdog` only when the configured directory has no watchdog character device.
  - In BlockPerNode mode, the agent qualifies the device before arming it.
  - An existing invalid device prevents the BlockPerNode fallback.
  - The fallback loads `softdog` with a 60-second timeout and qualifies `watchdog` in the same directory.
  - If the load or qualification fails, BlockPerNode continues without watchdog coverage and publishes a warning.
  - Common paths: `/dev/watchdog`, `/dev/watchdog0`, `/dev/watchdog1`

#### `sharedStorageClass` (string, optional)
- **Default**: None (shared storage disabled)
- **Description**: StorageClass name for automatic shared storage provisioning
- **Requirements**:
  - Filesystem and Block require ReadWriteMany (RWX) access mode.
  - BlockPerNode defines one ReadWriteMany (RWX) Block claim per node with read-only watchers.
  - Filesystem storage must support POSIX file locking for coordination.
  - Raw Block storage must support direct I/O from participating nodes.
- **Examples**: `"efs-sc"`, `"nfs-client"`, `"cephfs"`, `"glusterfs"`
- **Behavior**: Implemented shared modes create a shared PVC from this StorageClass and provide it to the agents.
  BlockPerNode agents use one claim per node. Assigned watchers mount those claims in read-only mode.

#### Storage mode and duration API

In BlockPerNode, the controller checks the selected StorageClass during initial setup.
The class must exist and use a dynamic provisioner.
The controller logs a warning for Immediate binding with nonempty `allowedTopologies` and accepts that combination.
The controller reuses successful setup for the same class and checks again when the class identity changes.
If the API cannot read the class, the controller logs the error and can continue with the saved setup result.
If the API confirms that the class is absent, the controller waits before it creates agents or assigns probes to new nodes.
It can still restrict the existing agent DaemonSet to the retained nodes during retirement.
These checks do not establish backend capabilities.

`StorageBasedRemediationConfig.spec.sharedStorageVolumeMode` accepts `Filesystem`, `Block`, and `BlockPerNode`.
Omission selects Filesystem. Block and BlockPerNode require a nonempty `spec.sharedStorageClass`.
BlockPerNode is an SBR mode. Its Kubernetes claims use `spec.volumeMode: Block`.

The controller records each probe in `Node.metadata.annotations["sbr.medik8s.io/heartbeat-assignment"]`.
The record identifies the Node, configuration, agent Pod, and claim by their Kubernetes UIDs.
It includes the current watcher Pod UID when one eligible watcher is ready.
The controller changes the assignment generation when it replaces the writer, claim, or watcher.
The group label is `sbr.medik8s.io/heartbeat-group`. If the configuration uses that label as input, the controller preserves its value.
The assignment gives the watcher permission to publish for that Node and probe.
Each heartbeat contains a boot ID, a process incarnation, and submitted and completed sequence numbers.
The process incarnation identifies one agent process.
After each relevant Node change, the watcher waits more than one second before it starts a baseline read.
Supported storage must make acknowledged durable writes visible within this interval.
The first valid, on-time heartbeat starts the baseline and expiry interval, including when its completed number is zero.
A saved agent or watcher report is optional.

The first accepted heartbeat from another process discards the previous process's readings and pending reports.
The new heartbeat starts a fresh baseline without an additional visibility wait.
A change to either the boot ID or process incarnation identifies another process.
A late heartbeat cannot change the accepted process or start its baseline.
An assignment generation change also discards earlier readings.
The same watcher can publish after fresh visibility, a baseline, and qualifying readings if it remains assigned.

Valid reads without completed progress through the full expiry interval can report `HeartbeatTimeout`.
Only an increase in completed sequence restarts that interval.
New timestamps and submitted numbers do not restart it.
Recovery requires three separate valid reads that increase the completed number after the baseline.
Repeated values earn no increase, and one jump earns only one increase.
Read errors, invalid data, late results, skipped polls, excessive gaps, and decreasing completed numbers discard the earlier readings.

The watcher also retains the existing blocked-read failure path.
After an accepted heartbeat, consecutive missed read deadlines can report `ProbeReadTimeout` at the configured failure threshold.
The first deadline is the smaller of the probe interval and I/O timeout.
A pending read counts one further miss per probe interval.
The watcher requires current assignment, synchronized Node state, valid ordering, and current evidence before publication.
Timeouts before the first accepted heartbeat cannot report failure.

Watcher publication writes the storage condition and `sbr.medik8s.io/storage-order` together in one conditional Node status patch.
The ordering record holds independent failure and completion producers and sequence numbers, plus the failure revision.
Saved numbers limit publication and retries only, and only when the proposed producer matches the saved producer.
They do not reject valid baseline or progress readings.
Failure uses the submitted number. Recovery uses the completed number.
Recovery must exceed a saved failure number from the same producer.
A different producer can publish qualifying evidence with lower numbers.

The watcher reads `sbr.medik8s.io/agent-storage-observation` to detect a newer local decision.
It preserves that annotation exactly, including its absence.
A new agent revision discards earlier watcher readings even when the storage condition remains `True`.
A same-status watcher patch preserves the complete existing condition.
The annotation's age does not establish whether the agent can reach the API.

| JSON field under `spec` | Effective default | Valid values | Applicable modes |
| --- | --- | --- | --- |
| `ioTimeout` | BlockPerNode: `15s`. Shared modes: `2s`. | `1s` through `10m`, inclusive | All |
| `totalOutageGracePeriod` | `60s` | `0s` through `1h`, inclusive | BlockPerNode |
| `autonomousRebootRecoveryPeriod` | `5m` | Positive duration | BlockPerNode |
| `peerCordonDelay` | `3s` | Positive duration, with no additional upper limit | BlockPerNode |
| `peerOOSDelay` | `60s` | Positive duration, with no additional upper limit | BlockPerNode |
| `bootUnitEnabled` | `false` | Boolean | BlockPerNode |
| `bootUnitTimeout` | None | Positive duration. Required when the boot unit is enabled. | BlockPerNode |
| `watcherGroupSize` | `16` | Integer of at least one | BlockPerNode |
| `watcherGroupLabels` | Empty list | Distinct valid Kubernetes label keys | BlockPerNode |

All fields in this table are optional. The API server does not store their effective defaults.
The configuration getters read `spec` and return effective values without changing the object in process memory.
Omitted BlockPerNode-only durations return zero in shared modes. Admission rejects explicit BlockPerNode-only values in shared modes.
This rule includes `spec.bootUnitEnabled: false` and `spec.watcherGroupLabels: []`.
Explicit `spec.totalOutageGracePeriod: 0s` removes only the additional wait after storage and API access fail.

In BlockPerNode, `spec.ioTimeout` defines the deadline for the complete probe, including retries.
Shared modes retain their existing per-operation timeout meaning.
`spec.sbrTimeoutSeconds` retains its default of 30 and range of 10 through 300.
The BlockPerNode evaluation and probe interval is one sixth of this timeout, with a minimum of one second.
The default interval is five seconds.
`spec.maxConsecutiveFailures` counts failed local evaluations in BlockPerNode. Its default remains seven and its range remains two through 32.

A peer reads `spec.peerCordonDelay` from the configuration identified by the request's `status.configUID`.
The peer measures this delay from the request's `metadata.creationTimestamp` before cordoning and accepting an unaccepted request.
The peer measures `spec.peerOOSDelay` from `status.conditions[type=Accepted].lastTransitionTime` before applying OutOfService.
These are separate delays. Neither delay defines the boot service timeout.

The configuration webhook compares effective modes and parsed durations on updates.
Omission and explicit Filesystem can replace each other.
The webhook rejects changes to the effective mode, outage grace, recovery period, and both peer delays.
Omission and an explicit effective default can replace each other.
Equivalent strings, such as `60s` and `1m`, have the same duration.
The webhook rejects removal of a nondefault immutable duration. It accepts valid `spec.ioTimeout` changes.

Both boot-unit fields and both watcher fields are mutable.
A disabled boot unit accepts a positive `spec.bootUnitTimeout`. The timeout has no effect while the unit is disabled.
The host service uses its timeout to limit the delay before kubelet starts.
Admission rejects zero and negative boot timeouts, including when the unit is disabled.
Watcher groups use region and zone separately from custom label keys.
Admission checks key syntax and duplicates. It does not require these labels on selected Nodes.
The exact 253-character key-prefix limit and effective-value immutability require the installed and enabled configuration webhook.
Runtime consumers must handle missing labels and apply mutable settings. API acceptance does not confirm that a host received a setting.

An API example with the boot unit disabled follows. The StorageClass must support RWX Block claims.
These settings do not provide a working BlockPerNode deployment.

```yaml
spec:
  sharedStorageClass: rwx-block-storage
  sharedStorageVolumeMode: BlockPerNode
  peerCordonDelay: 3s
  peerOOSDelay: 60s
  bootUnitEnabled: false
  watcherGroupSize: 16
  watcherGroupLabels:
    - example.com/rack
```

For an enabled example, set both boot-unit fields:

```yaml
spec:
  bootUnitEnabled: true
  bootUnitTimeout: 2m
```

The two-minute timeout is an example. The API has no boot timeout default.
The BlockPerNode detect-only contract continues monitoring while it holds new remediation actions.
A target completes a reboot that it already chose.
The shared Filesystem and Block modes retain their existing behavior.

#### `nodeSelector` (map[string]string, optional)
- **Default**: Worker nodes only (`node-role.kubernetes.io/worker: ""`)
- **Description**: Label selector to restrict which nodes run the SBR agent DaemonSet
- **Note**: Merged with the default requirement `kubernetes.io/os=linux`
- **Example**:
  ```yaml
  nodeSelector:
    topology.kubernetes.io/zone: us-east-1a
  ```

#### `sbrTimeoutSeconds` (integer, optional)
- **Default**: `30`
- **Range**: `10` to `300`
- **Description**: Controls the SBR detection timing. Drives derived intervals:
  - Heartbeat = `sbrTimeoutSeconds / 2`
  - Peer-check and update = `sbrTimeoutSeconds / 6` (~3 scans per heartbeat)

#### `maxConsecutiveFailures` (integer, optional)
- **Default**: `7`
- **Range**: `2` to `32`
- **Description**: Number of consecutive watchdog, SBR-device, local-heartbeat, or peer-heartbeat
  failures before a node is marked unhealthy — not limited to storage I/O.
  Time-to-detection scales with `maxConsecutiveFailures × heartbeatInterval` for both local
  and peer failures. The local agent also uses this window as a deadline for a completed
  heartbeat, so a storage operation that stalls without returning an error still reaches
  the remediation-CR check. A confirmed absent CR keeps the watchdog petted for NHC to decide.

#### `detectOnlyMode` (string, optional)
- **Default**: `Disabled`
- **Valid values**: `Disabled`, `Enabled`
- **Description**: When `Enabled`, the agent detects storage failures and updates node conditions
  (e.g., `SBRStorageUnhealthy`) but does **not** perform any remediation actions (watchdog disarmed,
  no self-fence or node reboot). Useful for monitoring-only deployments or gradual rollouts.

> **Warning — NHC interaction**: `detectOnlyMode` only controls the SBR **agent**, not the
> remediation controller. If NHC references a `StorageBasedRemediationTemplate`, remediation can
> still occur. See [Integrating with Node Health Check (NHC)](#integrating-with-node-health-check-nhc)
> for details.

---

### StorageBasedRemediationConfig Status Fields

The operator reports status via a standard Kubernetes `conditions` array. Inspect it with:

```bash
kubectl get storagebasedremediationconfig <name> -n <namespace> -o yaml
```


For BlockPerNode, `status.storageValidation.concurrentReadable` records one successful remote raw read for the selected StorageClass in this cluster.
One watcher on another Node can establish this result with one probe.
The optional `storageClassName` and `storageClassUID` fields bind the result to that class object.
An absent Boolean means that the controller has no accepted result for the bound class.
A false Boolean records a verified failed attempt before success.
A failed attempt does not establish that the backend cannot support BlockPerNode.

The controller retains true across watcher replacement, assignment changes, later failures, outages, and controller restart.
A configuration generation change or a larger Node selection does not require another read.
A known class name change or class UID change clears the earlier result.
If you recreate the StorageClass with the same name, SBR updates any old UID in the agent DaemonSet's probe claim template.
Kubernetes then replaces the agent Pods in a rolling update and creates new probe claims.
A failed lookup for the same class name preserves the historical result.
The controller logs current StorageClass lookup errors.
An unbound legacy Boolean cannot certify a class.

After success, `probedNodeCount` equals one.
`lastProbeTime` records the accepted attempt completion time.
Ordinary Pod Ready, PVC binding, and agent health cannot establish raw read success.
A completed raw read can qualify even if heartbeat decoding then fails.
The result does not report current heartbeat health, representative workload storage, or backend qualification.
It grants no runtime permission and requires no storage qualification gate.

The watcher publishes a complete raw read through `SBRStorageReadValidated` on its own Pod.
The watcher checks the Pod UID before it writes the condition.
The configuration controller grants the watcher permission to get Pods and patch Pod status in the configuration namespace.
The condition does not change operational Pod Ready.
Use matching operator and watcher images to publish and consume the result.

Use the operator logs to diagnose StorageClass errors, probe claim failures, and device attachment.
When the controller cannot confirm attachment, it logs matching volume failure Events for the current agent Pod.
Use `SBRStorageUnhealthy` on the target Nodes to check current storage health.

#### Condition Types

| Type | `status: "True"` | `status: "False"` | Purpose |
| ---- | ---------------- | ----------------- | ------- |
| **DaemonSetReady** | All desired SBR agent pods are ready | No nodes scheduled, or some pods not ready | DaemonSet rollout and pod health |
| **SharedStorageReady** | Shared storage PVC is configured, or not used | PVC not bound or unavailable | Shared storage availability |
| **Ready** | DaemonSetReady and SharedStorageReady are both True | Any dependency not ready | Overall readiness |

Each condition object contains:

| Field | Type | Description |
| ----- | ---- | ----------- |
| `type` | string | Condition type |
| `status` | string | `"True"`, `"False"`, or `"Unknown"` |
| `reason` | string | Short, CamelCase reason |
| `message` | string | Human-readable description |
| `lastTransitionTime` | string (RFC3339) | Time of the last change |
| `observedGeneration` | int64 | `.metadata.generation` when condition was set |

**Example status:**

```yaml
status:
  conditions:
  - type: DaemonSetReady
    status: "True"
    reason: DaemonSetReady
    message: All 3 SBR agent pods are ready
    lastTransitionTime: "2026-07-12T10:00:00Z"
  - type: SharedStorageReady
    status: "True"
    reason: SharedStorageConfigured
    message: Shared storage PVC 'default-shared-storage' is configured
    lastTransitionTime: "2026-07-12T10:00:00Z"
  - type: Ready
    status: "True"
    reason: Ready
    message: StorageBasedRemediationConfig is ready
    lastTransitionTime: "2026-07-12T10:00:00Z"
```

---

## Configuration Examples

### Basic Watchdog-Only Configuration

```yaml
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: basic-sbr
  namespace: sbr-operator-system
spec:
  # Minimal configuration - uses defaults for all fields
```

### Production Configuration

```yaml
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: production-sbr
  namespace: sbr-operator-system
spec:
  watchdogPath: "/dev/watchdog1"
  sharedStorageClass: "ocs-storagecluster-cephfs"
  sbrTimeoutSeconds: 60
  maxConsecutiveFailures: 5
```

### Development/Testing Configuration

```yaml
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: dev-sbr
  namespace: sbr-dev
spec:
  watchdogPath: "/dev/watchdog"
  detectOnlyMode: Enabled   # detect without fencing; do not list SBR as an NHC remediator in this mode
```

### Zone-Scoped Configuration

```yaml
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: zone-a-sbr
  namespace: sbr-operator-system
spec:
  nodeSelector:
    topology.kubernetes.io/zone: us-east-1a
  sharedStorageClass: "efs-sc"
```

### Multi-Cluster Configuration

Each StorageBasedRemediationConfig below targets a **different cluster** — apply each manifest
against its own cluster context (`kubectl config use-context <cluster>` or `--context`), not
together with a single `kubectl apply`.

```yaml
# Apply against the "west" cluster context
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: cluster-west-sbr
  namespace: sbr-cluster-west
spec:
  watchdogPath: "/dev/watchdog"
```

```yaml
# Apply against the "east" cluster context
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: cluster-east-sbr
  namespace: sbr-cluster-east
spec:
  watchdogPath: "/dev/watchdog"
```

---

## Deployment and Management

### Create StorageBasedRemediationConfig

```bash
# Apply configuration
kubectl apply -f sbrconfig.yaml

# Verify creation
kubectl get storagebasedremediationconfig -n <namespace>
kubectl describe storagebasedremediationconfig basic-sbr -n <namespace>
```

### Monitor Deployment

```bash
# Check SBR agent DaemonSet
kubectl get daemonset -n <namespace>

# Check agent pods
kubectl get pods -n <namespace> -o wide

# View agent logs
kubectl logs -n <namespace> -l app=sbr-agent

# Check conditions
kubectl get storagebasedremediationconfig <name> -n <namespace> \
  -o jsonpath='{range .status.conditions[*]}{.type}: {.status} ({.reason}){"\n"}{end}'
```

### Update Configuration

```bash
# Edit existing configuration
kubectl edit storagebasedremediationconfig basic-sbr -n <namespace>

# Apply updated configuration
kubectl apply -f updated-sbrconfig.yaml
```

### Remove StorageBasedRemediationConfig

```bash
# Delete configuration (this will remove all associated SBR agents)
kubectl delete storagebasedremediationconfig basic-sbr -n <namespace>

# Verify cleanup
kubectl get pods -n <namespace> -l app=sbr-agent
kubectl get daemonset -n <namespace>
```

> **Note**: The shared service account (`sbr-agent`) is not automatically deleted when removing
> a StorageBasedRemediationConfig, as other configs in the same namespace may still be using it.

---

## Storage Integration

### Supported Storage Types

#### ✅ Fully Supported (with file locking)
- **NFS**: Network File System with full POSIX locking
- **CephFS**: Ceph filesystem with distributed locking
- **GlusterFS**: Distributed filesystem with locking support

#### ⚠️ Partially Supported (jitter coordination)
- **Ceph RBD**: Block storage without file locking
- **iSCSI**: Block storage protocols
- **Local storage**: Node-local block devices
- **Cloud block storage**: AWS EBS, Azure Disk, GCP PD

#### ❌ Not Recommended
- **Object storage**: S3, MinIO, etc. (not block devices)
- **Read-only storage**: ConfigMaps, Secrets

### Storage Configuration

The SBR operator automatically detects storage capabilities:
- **File locking enabled**: Used with NFS, CephFS, GlusterFS
- **Jitter coordination**: Used with block storage without file locking
- **Watchdog-only**: Used when no shared storage is configured

---

## Shared Storage Configuration

### StorageClass-Based Approach (Recommended)

#### Requirements
- **StorageClass**: Must support ReadWriteMany (RWX) access mode
- **Storage Backend**: Must support POSIX file locking (NFS, CephFS, GlusterFS, EFS)
- **Permissions**: Controller needs permissions to create/manage PVCs

#### Configuration
```yaml
apiVersion: storage-based-remediation.medik8s.io/v1alpha1
kind: StorageBasedRemediationConfig
metadata:
  name: shared-storage-example
  namespace: sbr-operator-system
spec:
  sharedStorageClass: "efs-sc"
```

#### How It Works
1. **Automatic PVC Creation**: Controller creates a PVC using the specified StorageClass
2. **RWX Validation**: Ensures the StorageClass supports ReadWriteMany access mode
3. **DaemonSet Integration**: Mounts the PVC at `/dev/sbr` in all sbr-agent pods
4. **Coordination**: Enables cross-node coordination via shared storage
5. **Lifecycle Management**: PVC is owned by StorageBasedRemediationConfig and cleaned up automatically

#### Supported StorageClass Examples
- **AWS EFS**: `efs-sc` (via EFS CSI driver)
- **NFS**: `nfs-client` (via NFS CSI driver)
- **CephFS**: `cephfs` (via Ceph CSI driver)
- **GlusterFS**: `glusterfs` (via GlusterFS CSI driver)
- **Azure Files**: `azurefile-csi`, **NFS v4.1-backed shares only** — SMB-backed Azure Files
  does not provide the POSIX file-locking semantics the coordination contract requires

---

## Monitoring and Observability

### Prometheus Metrics

The SBR agent exposes metrics on port **8082**:

```yaml
sbr_agent_status_healthy          # Agent health (1=healthy, 0=unhealthy)
sbr_device_io_errors_total        # I/O errors with shared storage
sbr_watchdog_pets_total           # Successful watchdog pets
sbr_peer_status                   # Peer node status
sbr_self_fenced_total             # Self-fencing events
```

See [SBR Agent Prometheus Metrics](sbr-agent-prometheus-metrics.md) for the complete list.

### Health Checks

```bash
# Check overall status
kubectl get storagebasedremediationconfig -o wide -n <namespace>

# Check agent pod health
kubectl get pods -n <namespace> -o wide

# View recent events
kubectl get events -n <namespace> --sort-by='.lastTimestamp'
```

### Log Analysis

```bash
# View agent logs
kubectl logs -n <namespace> -l app=sbr-agent --tail=100

# Follow logs in real-time
kubectl logs -n <namespace> -l app=sbr-agent -f

# Check for specific issues
kubectl logs -n <namespace> -l app=sbr-agent | grep -i error
```

---

## Troubleshooting

### Common Issues

#### SBR Agent Pods Not Starting

**Symptoms**: Pods in `Pending` or `CrashLoopBackOff` state

**Diagnosis**:
```bash
kubectl describe pods -n <namespace>
kubectl logs -n <namespace> <pod-name>
```

**Common Causes**:

1. **Missing watchdog device**: Check if `/dev/watchdog` exists on nodes

   For OpenShift:
   ```bash
   oc debug node/<node-name> -- chroot /host sh -c 'ls -la /dev/watchdog*'
   ```

   For Standard Kubernetes:
   ```bash
   kubectl debug node/<node-name> -it --image=busybox --profile=sysadmin \
     -- chroot /host sh -c 'ls -la /dev/watchdog*'
   ```

2. **Insufficient privileges (OpenShift)**: Verify the ClusterRoleBinding was created:
   ```bash
   oc get clusterrolebinding | grep sbr-agent
   ```

3. **Resource constraints**: Verify node resources:
   ```bash
   kubectl describe node <node-name>
   ```

#### Watchdog Device Issues

**Symptoms**: Logs showing "failed to open watchdog device"

**Diagnosis**:
```bash
# For OpenShift:
oc debug node/<node-name> -- chroot /host sh -c 'dmesg | grep -i watchdog'
# For standard Kubernetes:
kubectl debug node/<node-name> -it --image=busybox --profile=sysadmin \
  -- chroot /host sh -c 'dmesg | grep -i watchdog'
```

**Solutions**:
- **Hardware watchdog**: Ensure hardware watchdog is enabled in BIOS/UEFI
- **Software fallback**: The agent will automatically try to load `softdog` module
- **Custom path**: Update `watchdogPath` if watchdog is at non-standard location

#### Shared Storage Issues

**Symptoms**: I/O errors or coordination failures

**Diagnosis**:
```bash
kubectl logs -n <namespace> -l app=sbr-agent | grep -i "sbr device"
kubectl logs -n <namespace> -l app=sbr-agent | grep -i "coordination strategy"
kubectl get pvc -n <namespace>
kubectl describe pvc <pvc-name> -n <namespace>
```

#### Node Slot Exhaustion

**Symptoms**: Logs showing "all preferred slots are occupied"

**Solutions**:
- **Manual cleanup**: Remove stale node entries if needed
- **Scale considerations**: SBR supports up to 255 nodes per cluster

### Performance Tuning

#### `sbrTimeoutSeconds` Guidance

- **Responsive environments**: `15`–`30` (fast detection, lower tolerance for transient failures)
- **Standard environments**: `30`–`60` (default 30 is appropriate for most cases)
- **Conservative**: `60`–`300` for high-latency storage or noisy environments

#### `maxConsecutiveFailures` Guidance

- **Fast detection**: `2`–`3` (detect quickly, higher false-positive risk)
- **Balanced**: `5`–`7` (default 7 balances sensitivity vs. flap avoidance)
- **Resilient**: `10`–`32` for environments with frequent transient I/O errors

#### Resource Limits

```yaml
resources:
  limits:
    cpu: 100m
    memory: 128Mi
  requests:
    cpu: 50m
    memory: 64Mi
```

---

## Security Considerations

### Privileges Required

The SBR agent requires elevated privileges for:
- **Watchdog access**: Direct hardware device access
- **System reboot**: Ability to trigger node reboot
- **Shared storage**: Access to block devices

### OpenShift Security

The controller automatically creates a ClusterRoleBinding binding the `sbr-agent` service account
to the `privileged` SCC at reconcile time. No manual SCC configuration is needed.

To verify:
```bash
oc get clusterrolebinding | grep sbr-agent
```

### Network Security

- **Metrics endpoint**: Port 8082 for Prometheus scraping
- **No external network**: Agent operates locally on each node
- **Shared storage**: Network access to storage backend required

---

## Best Practices

### Production Deployment

1. **Monitor metrics**: Set up Prometheus monitoring and alerting on port 8082
2. **Test failover**: Regularly test node failure scenarios
3. **Resource planning**: Ensure adequate node resources
4. **Backup configuration**: Store StorageBasedRemediationConfig in version control
5. **Tune thresholds**: Adjust `sbrTimeoutSeconds` and `maxConsecutiveFailures` to your storage latency profile
6. **Roll out detect-only first**: Use `detectOnlyMode: Enabled` initially to validate behavior before enabling fencing. If NHC is deployed, do **not** configure SBR as a remediator while in detect-only mode — see [Integrating with Node Health Check (NHC)](#integrating-with-node-health-check-nhc)

### High Availability

1. **Multiple watchdogs**: Use hardware watchdog with software fallback
2. **Shared storage**: Use redundant storage with file locking
3. **Network redundancy**: Ensure multiple paths to shared storage
4. **Regular testing**: Verify fencing behavior under load

---

## Integration Examples

### With Prometheus Monitoring

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: sbr-agent-metrics
spec:
  selector:
    matchLabels:
      app: sbr-agent
  endpoints:
  - port: metrics
    interval: 30s
    path: /metrics
```

> The `port` field above must match the **named port on the Service** fronting the agent
> (see `config/prometheus/sbr-agent-metrics.yaml`), not the container's port name.

### With Alerting Rules

```yaml
groups:
- name: sbr-agent
  rules:
  - alert: SBRAgentUnhealthy
    expr: sbr_agent_status_healthy == 0
    for: 1m
    labels:
      severity: critical
    annotations:
      summary: "SBR Agent unhealthy on {{ $labels.instance }}"

  - alert: WatchdogPetFailure
    expr: increase(sbr_watchdog_pets_total[5m]) == 0
    for: 2m
    labels:
      severity: warning
    annotations:
      summary: "Watchdog not being petted on {{ $labels.instance }}"
```

### Integrating with Node Health Check (NHC)

[Node Health Check (NHC)](https://github.com/medik8s/node-healthcheck-operator) can use SBR as an
external remediator by referencing a `StorageBasedRemediationTemplate`. When NHC detects an
unhealthy node (by default, `Ready=False` or `Ready=Unknown` for 300 s — **not**
`SBRStorageUnhealthy`), it creates a `StorageBasedRemediation` CR and the SBR remediation controller
processes it.

> **Important**: The CRD API documents that the controller should not write fence messages when
> detect-only mode is active, but the current implementation does not enforce that check.
> If NHC references a `StorageBasedRemediationTemplate` (via `remediationTemplate` or
> `escalatingRemediations`) and `detectOnlyMode` is `Enabled`, the following can happen:
>
> 1. NHC creates a `StorageBasedRemediation` CR when any condition it watches (by default
>    `Ready`) becomes unhealthy — whether or not storage has actually failed. For example,
>    a kubelet problem can trigger the same remediation path. The SBR remediation controller
>    acts on **any** `StorageBasedRemediation` CR regardless of what caused the unhealthy
>    condition.
> 2. The controller cordons the node and writes a fence message once storage is writeable.
>    Two outcomes are then possible:
>    - If the node's storage heartbeat stops (likely when its storage path has failed), the
>      controller also applies the `node.kubernetes.io/out-of-service` taint — even though
>      the node was never rebooted — so volumes can be detached while workloads still use them.
>    - If the heartbeat does not stop, the controller retries the fence indefinitely and the
>      node stays cordoned with repeated `FencingFailed` events.
>
> This can partially remove a running node from the cluster. This gap is tracked in
> [#142](https://github.com/medik8s/storage-based-remediation/issues/142).
>
> **Mitigation**: While `detectOnlyMode` is `Enabled`, make sure no `NodeHealthCheck` references
> `StorageBasedRemediationTemplate`, either via `remediationTemplate` or `escalatingRemediations`.
>
> Removing SBR from the NHC remediator config stops NHC from creating **new**
> `StorageBasedRemediation` CRs, but does not affect CRs that were already created. The SBR
> remediation controller keeps processing any in-flight CR — it will still cordon the node, write a
> fence message, and potentially apply the `out-of-service` taint.
>
> To clean up in-flight CRs:
>
> 1. List existing CRs:
>    ```bash
>    kubectl get storagebasedremediation -A
>    ```
> 2. Delete any in-flight CRs you no longer want remediated:
>    ```bash
>    kubectl delete storagebasedremediation -n <namespace> <name>
>    ```

---

## API Reference

### Remediation status API

`StorageBasedRemediation.spec` remains empty.
The four BlockPerNode status fields are optional. Shared-mode requests do not require them.
The API defines the following writer contract for later BlockPerNode controllers.

| JSON field | Type | Writer and value |
| --- | --- | --- |
| `status.nodeUID` | string | The first reconciler writes the live target Node UID. Both reconcilers preserve it. |
| `status.configUID` | string | The first reconciler writes the applicable configuration UID. Both reconcilers preserve it. |
| `status.beforeBootID` | string | Only the target writes the original kernel boot ID. Every peer preserves it. |
| `status.oosConfirmedAt` | timestamp | A peer writes the first recorded confirmation of this request's exact OutOfService taint. Later peers preserve it. |

The three identity strings reject explicit empty values. They have no UUID format requirement.
The CRD rejects replacement or removal after assignment for all four fields.
Root CEL rules, which are schema expressions, also reject removal of the complete `status` object after assignment.
The CRD applies these rules without a remediation webhook.

| Type in `status.conditions` | Value | BlockPerNode reason and writer |
| --- | --- | --- |
| `Accepted` | `True` | The target writes `TargetConfirmedCordon` after confirming `Node.spec.unschedulable=true`. A peer writes `PeerConfirmedCordon` after confirming the request's `NoSchedule` taint. |
| `FencingSucceeded` | `True` | The peer writes `OutOfServiceWaitCompleted`. |
| `Succeeded` | `True` | The peer writes `OutOfServiceWaitCompleted`. |
| `Ready` | `True` | The peer writes `OutOfServiceWaitCompleted`. |
| `Processing` | `False` | The peer writes `OutOfServiceWaitCompleted`. |
| `FencingInProgress` | `False` | The peer writes `OutOfServiceWaitCompleted`. |

The peer cordon uses `Node.spec.taints` with `sbr.medik8s.io/peer-cordon=<CR UID>:NoSchedule`.
The target and peers must preserve the first `Accepted=True` reason and `lastTransitionTime`.
The generic condition helper retains its shared-mode behavior. BlockPerNode consumers must explicitly preserve an existing accepted condition.

Peers measure the five-minute OutOfService wait from `status.oosConfirmedAt`.
After the full wait, a peer checks the active request, original Node UID, and exact taint.
It writes all five terminal conditions in one status update.
These values report policy completion. They do not prove a reboot, workload removal, or volume detach.
`LeadershipAcquired` retains its shared-mode meaning. It does not identify BlockPerNode acceptance or authorize a reboot.

This API update does not implement these runtime actions or convert earlier BlockPerNode objects.
Retire earlier feature objects with their matching implementation before installing this schema.
The API server prunes removed fields unless the request requires strict field validation.
The host journal retains its separate original boot ID. This API change does not change the journal at `/var/lib/medik8s/state/sbr.json`.

For complete API documentation, see:
- [StorageBasedRemediationConfig API Types](../api/v1alpha1/storagebasedremediationconfig_types.go)
- [Generated CRD](../config/crd/bases/storage-based-remediation.medik8s.io_storagebasedremediationconfigs.yaml)
- [Sample Configurations](../config/samples/)

## Repository

- <https://github.com/medik8s/storage-based-remediation>

## Related Documentation

- [SBR Coordination Strategies](sbr-coordination-strategies.md)
- [SBR Agent Prometheus Metrics](sbr-agent-prometheus-metrics.md)
- [Design Documentation](archive/design.md)
- [OpenShift Configuration](../config/openshift/README.md)
