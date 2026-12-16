# Admission Webhook Validation

The production installation through Operator Lifecycle Manager (OLM) validates namespaces for `StorageBasedRemediation` CREATE and UPDATE requests.
The development overlay also enables `StorageBasedRemediationConfig` validation.
The controller Gate enforces namespace trust in every installation, regardless of webhook health.

## Features

### Planned Node Selector Overlap Prevention

Configuration overlap checks remain separate work. This API update does not implement them.
The following examples describe proposed checks. The installed webhook does not enforce these overlap checks.
The complete design requires checks across namespaces, with effective worker selectors and the Linux restriction.
It also requires controller checks after concurrent creates and Node label changes.

#### Why This Validation Is Important

In SBD (STONITH Block Device) coordination, each node must be assigned a unique slot ID in the shared storage device. If multiple StorageBasedRemediationConfigs select the same nodes, this could lead to:

- **Slot assignment conflicts**: Multiple StorageBasedRemediationConfigs trying to assign different slot IDs to the same node
- **Split-brain scenarios**: Conflicting remediation decisions from different StorageBasedRemediationConfigs
- **Data corruption**: Overlapping writes to SBD device slots

#### Validation Logic

The proposed checks must compare the effective node selections. These examples alone do not define that algorithm:

1. **Empty selectors**: An omitted or empty selector uses the effective worker selector.
2. **Identical selectors**: Selectors with the same key-value pairs overlap
3. **Compatible selectors**: Selectors that don't contradict each other may overlap
4. **Contradictory selectors**: Selectors with different values for the same key don't overlap

#### Examples

**Proposed non-overlapping example:**

```yaml
# StorageBasedRemediationConfig 1
nodeSelector:
  example.com/pool: a

# StorageBasedRemediationConfig 2
nodeSelector:
  example.com/pool: b
```

**Proposed overlapping example:**

```yaml
# StorageBasedRemediationConfig 1
nodeSelector:
  node-role.kubernetes.io/worker: ""

# StorageBasedRemediationConfig 2
nodeSelector:
  node-role.kubernetes.io/worker: ""
```

**Proposed overlap with an omitted worker selector:**

```yaml
# StorageBasedRemediationConfig 1
nodeSelector: {}  # The effective selector uses worker nodes.

# StorageBasedRemediationConfig 2
nodeSelector:
  zone: "us-west-2a"
```

### Spec Validation

The CRD accepts Filesystem, Block, and BlockPerNode modes.
Block and BlockPerNode require a nonempty `sharedStorageClass`.
The CRD checks duration bounds. It limits outage, recovery, peer delay, boot-unit, and watcher fields to BlockPerNode.
The config webhook applies matching typed checks and preserves StorageClass name checks.

The webhook compares effective modes and duration values on updates.
It permits omission and explicit Filesystem to replace each other.
It rejects changes between distinct effective modes.
It permits valid `ioTimeout` changes.
It rejects changes to the effective outage grace, recovery period, and both peer delays.
Omission and an explicit effective default can replace each other.
Equivalent duration strings, such as `60s` and `1m`, are equal.

The duration getters do not persist defaults or change the object.

Both boot-unit fields and both watcher fields are mutable.
Shared modes reject their presence, including `bootUnitEnabled: false` and an empty watcher label list.
Both peer delays and the boot-unit timeout must be positive. The peer delays have no additional upper limit.
Enabling the boot unit requires an explicit timeout. A disabled unit accepts a valid timeout without using it.
Watcher group size must be at least one. Watcher label keys must be valid and distinct.
The CRD set list rejects duplicate keys. The item pattern checks label-key syntax and bounds the name to 63 characters.
The webhook also enforces the exact 253-character prefix limit.
This prefix check requires the installed and enabled configuration webhook.
The CRD alone permits some longer prefixes.
The development config webhook uses `failurePolicy: Fail`.
The production bundle enables only the remediation webhook with `failurePolicy: Ignore`.
The default deployment enables neither webhook.
Admission does not check whether selected Nodes have these labels.
BlockPerNode defines the API only. The operator does not implement this mode or apply `ioTimeout` to running agents.
See the [API contract](sbr-config-user-guide.md#storage-mode-and-duration-api) for defaults and bounds.

The remediation CRD uses root CEL rules to protect `status.nodeUID`, `status.configUID`, `status.beforeBootID`, and `status.oosConfirmedAt`.
The rules reject removal of these fields or their parent objects.
The remediation resource does not use a webhook for these checks.

## Benefits of Admission-Time Validation

1. **Immediate Feedback**: Users get validation errors immediately when applying configurations
2. **Prevents Invalid State**: Invalid StorageBasedRemediationConfigs never enter the cluster
3. **Better UX**: Clear error messages via `kubectl apply` rather than checking controller logs
4. **API Consistency**: Validation happens before storage, maintaining data integrity

## Error Messages

When validation fails, you'll see descriptive error messages:

```bash
$ kubectl apply -f overlapping-storagebasedremediationconfig.yaml
error validating data: ValidationError(StorageBasedRemediationConfig): 
node selector validation failed: StorageBasedRemediationConfig node selector overlaps with existing StorageBasedRemediationConfig 'existing-config' in namespace 'sbr-operator-system'. 
Each node can only be managed by one StorageBasedRemediationConfig to prevent slot assignment conflicts. 
Current selector: map[node-role.kubernetes.io/worker:], Conflicting selector: map[node-role.kubernetes.io/worker:]
```

## Configuration

The production bundle declares one ClusterServiceVersion (CSV) `spec.webhookdefinitions` entry.
OLM creates the Service and the validating admission configuration.
The entry uses these settings:

- **Path**: `/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation`.
- **Operations**: CREATE and UPDATE.
- **Failure policy**: Ignore.
- **Side effects**: None.
- **Server port**: 9443, through Service port 443.

The production deployment sets `--enable-remediation-webhook=true`.
It leaves `--enable-config-webhook` at its false default.
An unavailable remediation webhook does not stop API requests.
The controller Gate still excludes requests from untrusted namespaces.

The development overlay sets both flags to true.
Its additional config entry uses `/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediationconfig` and `failurePolicy: Fail`.
The default deployment contains no admission resources and sets neither flag.

## Certificates

OLM generates and mounts the production certificates at `/tmp/k8s-webhook-server/serving-certs`.
It injects the CA bundle into the admission configuration.
It rotates certificates every two years and redeploys the operator.
The operator adds no certificate-management code for this installation.
The production CSV contains no manual Secret volume or certificate mount.
OLM provides this certificate flow on any cluster where it runs.

The live installation must confirm the mounted certificate filename.
OLM documentation names it `tls.cert`, but the Kubebuilder server expects `tls.crt`.
This filename check remains a live verification item.

The development overlay retains its existing script-managed `webhook-server-certs` Secret.
Its certificate procedures remain separate from OLM.
See the [development installation instructions](../README.md#admission-development-installation).

## Troubleshooting

### Webhook Not Working

1. Check webhook pod is running:

   ```bash
   kubectl get pods -n sbr-operator-system
   ```

2. Check webhook configuration:

   ```bash
   kubectl get validatingwebhookconfiguration
   ```

3. Check webhook logs:

   ```bash
   kubectl logs -n sbr-operator-system deployment/sbr-operator-controller-manager
   ```

### Certificate Issues

For an OLM installation, inspect the Service and certificate Secret that OLM created for the CSV deployment.
Check the mounted filenames in the running operator Pod.
Do not replace OLM-managed certificates with the development certificate script.

For the development overlay:

1. Check the webhook Service:

   ```bash
   kubectl get service -n sbr-operator-system sbr-operator-webhook-service
   ```

2. Check the certificate Secret:

   ```bash
   kubectl get secret -n sbr-operator-system webhook-server-certs
   ```

### Admission Availability

The production remediation webhook uses `failurePolicy: Ignore`.
API requests can continue when that webhook is unavailable.
The controller Gate still excludes requests from untrusted namespaces.
Removing an admission configuration does not disable the Gate.

The development config webhook uses `failurePolicy: Fail`.
Use the documented development certificate recovery procedure if that webhook cannot serve requests.
Do not replace OLM-managed resources with development resources.

## Implementation Details

The webhook is implemented in:
- `api/v1alpha1/storagebasedremediation_webhook.go` - Remediation namespace validation.
- `api/v1alpha1/storagebasedremediationconfig_webhook.go` - Config validation.
- `config/manifests/` - Production inputs for SDK conversion into the CSV.
- `config/dev-webhook/` - Development admission configuration and certificate mount.
- `cmd/main.go` and `cmd/webhook_setup.go` - Independent registration controls.

Both validators use the shared namespace trust rules.
The config validator also checks its resource specification.
