# Storage-Based Remediation Operator

A Kubernetes operator for managing STONITH Block Device (SBD) configurations
and remediations for high-availability clustering. The operator provides
automated node remediation when nodes become unresponsive by leveraging shared
storage for fencing operations.

## Overview

The Storage-based remediation operator implements a cloud-native approach to
Storage-Based Death (SBD) for Kubernetes environments where traditional
out-of-band management (IPMI, iDRAC) is unavailable. It uses shared storage
(ReadWriteMany PVC with a coordination file) to provide reliable node fencing
capabilities, ensuring data consistency and preventing split-brain scenarios in
stateful workloads.

## Architecture

The operator consists of two main components:

- **SBR Operator**: Manages `StorageBasedRemediationConfig` and
  `StorageBasedRemediation` custom resources and deploys the SBR agent
- **SBR Agent**: Runs as a DaemonSet on cluster nodes, handling local watchdog
  operations and shared storage communication

### Key Features

- **Shared Storage Fencing**: Uses ReadWriteMany (RWX) shared storage and a
  coordination file for inter-node communication
- **Dual Watchdog System**: Combines shared storage watchdog with local kernel
  watchdog for robust failure detection
- **Kubernetes Integration**: Native CRDs for configuration management and
  remediation requests
- **Prometheus Metrics**: Built-in monitoring and observability
- **Split-Brain Prevention**: Shared storage arbitration ensures cluster
  consistency

## Custom Resources

### StorageBasedRemediationConfig

Defines the SBR configuration for the cluster:

- Shared storage class (RWX-capable StorageClass)
- Watchdog device path
- Node selection criteria

### StorageBasedRemediation

Triggers node remediation operations:

- Target node specification
- Remediation status tracking
- Integration with Medik8s Node Healthcheck Operator

### StorageBasedRemediationTemplate

Optional template for creating `StorageBasedRemediation` resources with a
predefined spec.

## Quick Start

### Prerequisites

- Kubernetes cluster with a StorageClass that supports **ReadWriteMany** (RWX)
  access mode (for example CephFS, NFS, or AWS EFS)
- Cluster nodes with kernel watchdog support

### Installation

Recommended: install via OLM (OperatorHub on OpenShift, or the latest release
manifests) rather than `make deploy` — see [SBR Config User Guide -
Installation](docs/sbr-config-user-guide.md#installation) for OLM/OperatorHub
steps.

> **TODO**: `make deploy` currently has known RBAC/kustomize issues.
> `config/rbac/leader_election_role_binding.yaml`,
> `metrics_auth_role_binding.yaml`, and `sbr_operator_role_binding.yaml`
> hardcode their ServiceAccount subject as `name:
> sbr-operator-controller-manager` / `namespace: system`. Because the name is
> already prefixed, kustomize's nameReference transformer doesn't recognize it
> as a reference to the ServiceAccount and skips rewriting `namespace: system`
> to the real `sbr-operator-system` namespace — verified via `kustomize build
> config/default`, which still renders the stale `namespace: system` on these
> bindings. This breaks leader election and metrics-auth RBAC on `make
> deploy`. Fix: use base ServiceAccount names in these subjects instead of
> pre-prefixed names, so kustomize's nameReference transformer can rewrite
> both name and namespace correctly.

1. Install the operator via OLM (see the
   [Installation guide](docs/sbr-config-user-guide.md#installation) for details):

```bash
operator-sdk run bundle quay.io/medik8s/storage-based-remediation-operator-bundle:latest
```

2. Create a StorageBasedRemediationConfig:

```bash
kubectl apply -f config/samples/storage-based-remediation_v1alpha1_storagebasedremediationconfig.yaml
```

### Development

Build and test locally:

```bash
# Build the operator
make build

# Run tests
make test

# Run e2e tests
make test-e2e

# Build and push images
make build-images push-images IMG=<your-registry>/storage-based-remediation-operator:tag
# Or: make build-push IMG=<your-registry>/storage-based-remediation-operator:tag
# (build-images, push-images, and update-manifests)

# Install CRDs and deploy the operator with kustomize
make install
make deploy IMG=<your-registry>/storage-based-remediation-operator:tag
```

## Documentation

Comprehensive documentation is available in the `docs/` directory.

Files under `docs/archive/` are historical: they use older resource names
(for example `SBDConfig`) and may not reflect the current implementation.

- [Design Document](docs/archive/design.md) - Architecture and design
  principles (archive)
- [Blueprint](docs/archive/blueprint.md) - Detailed implementation blueprint
  (archive)
- [User Guide](docs/sbr-config-user-guide.md) - Configuration and usage
- [Webhook Requirements](docs/admission-webhook-validation.md) - Admission
  webhook setup

## Testing

The project includes comprehensive testing:

- **Unit Tests**: `make test`
- **E2E Tests**: `make test-e2e`

E2E tests run against a deployed operator and verify functionality end-to-end.
See [E2E Storage Disruption Testing](docs/e2e-storage-disruption.md) for
prerequisites, how to run the suite.

## Namespace authorization

SBR processes configs and remediations only in trusted namespaces.
The trusted set contains the operator namespace and common's fixed platform prefix.
The prefix permits `openshift-workload-availability` and names that start with `openshift-workload-availability-`.
It does not permit `openshift-workload-availabilityevil`.

The operator obtains its namespace only from `DEPLOYMENT_NAMESPACE`.
Missing or invalid identity stops startup.
Generated agents, watchers, and Jobs receive that operator namespace as a literal value.
Their `POD_NAMESPACE` still identifies their actual namespace.
Workloads and PVCs follow their config into any trusted namespace.
Administrators must restrict role grants in every trusted namespace.

Controller gates enforce this rule without admission resources.
The gates emit `IgnoredUntrustedNamespace` warnings for excluded objects.
For a terminating excluded object, a gate removes only SBR-owned finalizers.
Startup preflight reports excluded objects without changing them.
Both CR kinds remain visible across namespaces.

## Production admission webhook

The Operator Lifecycle Manager (OLM) bundle enables only the remediation validating webhook.
Its ClusterServiceVersion (CSV) declares one `spec.webhookdefinitions` entry.
OLM creates the Service and admission configuration.
OLM generates the certificates, injects the CA bundle, and mounts the certificates at `/tmp/k8s-webhook-server/serving-certs`.
OLM rotates its certificates every two years and redeploys the operator.
The operator adds no certificate-management code for this installation.

Remediation admission uses `failurePolicy=Ignore`, so webhook failure does not stop API requests.
The controller Gate enforces namespace trust regardless of webhook health.
The config webhook stays disabled in production.
OLM manages certificates on any cluster where it runs.

Live verification must confirm the mounted certificate filename.
OLM documentation names it `tls.cert`, but the Kubebuilder server expects `tls.crt`.
The live OLM installation must confirm the actual filename before release.

## Admission development installation

The default deployment contains no admission resources and sets neither webhook flag.
Use the default deployment for gate-only tests:

```bash
make deploy IMG="$OPERATOR_IMG" AGENT_IMG="$AGENT_IMG"
export SBR_BOUNDARY_MAINTENANCE_APPROVED=true
make test-e2e LABEL_FILTER='authorization-boundary && boundary-shared'
```

The isolated overlay adds admission feedback.
It enables both webhook flags and retains script-managed certificates.
Config admission uses `failurePolicy=Fail`.
Remediation admission uses `failurePolicy=Ignore`.
The remediation gate still enforces authorization when its webhook is unavailable.

Before this target, create a valid trusted config on the gate-only installation.
Use storage that supports the selected mode.
Wait for its agents to become Ready.
The target requires those agents to check the substituted image and successful startup.

```bash
make deploy-webhook IMG="$OPERATOR_IMG" AGENT_IMG="$AGENT_IMG"
make deploy-webhook IMG="$OPERATOR_IMG" AGENT_IMG="$AGENT_IMG"
make test-e2e LABEL_FILTER='authorization-boundary && boundary-shared'
```

The target validates installed certificates before it changes their Secret.
It substitutes the agent image before it separates admission resources.
It checks the applied image, rollout, ready endpoints, and both TLS responses.
It registers admission last, after it checks the agent rollout.
It reuses valid certificate bytes on repeated deployments.
It can recover a missing Secret `ca.crt` only from one verified signing CA.
It preserves matching installed dual-CA bundles.
Different installed bundles require the manual procedure below.

An interrupted first installation can reuse its valid Secret.
If no agent config exists, the target stops before admission registration.
Create a valid trusted config on the running operator.
Repeat the target.
Never register the Fail-policy webhook with an empty CA bundle.

### Certificate rotation and recovery

Run certificate procedures only with administrator approval.
Save the installed Secret and both admission CA bundles securely.
Keep config policy `Fail` and remediation policy `Ignore` throughout each procedure.

For a planned rotation, require a valid old certificate, matching key, valid CA chain, and working config admission.

1. Generate a replacement certificate, key, and CA.
2. Add the old and new CAs to both installed bundles.
3. Check config admission through the old serving certificate.
4. Replace the Secret with the new `tls.crt`, `tls.key`, and `ca.crt`.
5. Restart `sbr-operator-controller-manager`.
6. Wait until every endpoint serves the new certificate.
7. Check config admission through the new certificate.
8. Remove the old CA only after every old endpoint disappears.

Use explicit generator inputs in a system temporary directory:

```bash
cert_dir=$(mktemp -d "${TMPDIR:-/tmp}/sbr-webhook-certs.XXXXXX")
env USE_LETSENCRYPT=false \
  NAMESPACE=sbr-operator-system \
  WEBHOOK_DOMAIN=sbr-operator-webhook-service.sbr-operator-system.svc \
  CERT_DIR="$cert_dir" \
  bash scripts/generate-webhook-certs.sh
```

These process inputs override inherited generator settings.
Check certificate dates, Service DNS names, the matching key, and the CA signature.
Keep temporary key files private.
Remove the temporary directory after secure installation and verification.

For an expired or incomplete installed certificate, ordinary deployment stops before Secret or admission changes.
The old-certificate admission check is expected to fail.
Do not require that failed check to pass before administrator-approved replacement.

1. Save the available Secret data and CA bundles securely.
2. Generate a complete replacement with the explicit inputs above.
3. Add its CA to both installed bundles.
4. Retain any available old CA while old endpoints remain.
5. Replace the Secret with the complete replacement.
6. Restart the Deployment.
7. Wait until every endpoint serves the replacement.
8. Check config admission through the replacement.
9. Remove the old CA only after every old endpoint disappears.

After an interrupted planned rotation, retain both CAs.
Check both certificate chains against the installed Secret.
Restart the Deployment while both CAs remain trusted.
Complete the rollout before removing either CA.
After interrupted failed-admission recovery, resume replacement without requiring a valid old certificate.

Rollback requires a valid saved certificate, matching key, and matching CA.
Restore that Secret while both CAs remain trusted.
Restart the Deployment.
Wait until every endpoint serves the saved certificate.
Restore the saved bundles last.
If no valid saved Secret exists, complete replacement recovery instead.
Never delete the active config webhook or change its policy to bypass a certificate failure.

### BlockPerNode authorization tests

Use an isolated cluster or an approved maintenance window.
Pause affected NHC checks.
Reserve two disposable workers with functioning probes.
The target must contain no application pods or application volume attachments.

```bash
export SBR_BOUNDARY_TARGET_NODE=<reserved-target>
export SBR_BOUNDARY_PEER_NODE=<reserved-peer>
export SBR_BOUNDARY_MAINTENANCE_APPROVED=true
make test-e2e LABEL_FILTER='authorization-boundary && boundary-block-per-node'
```

Repeat this run on the gate-only installation and the webhook overlay.
The case uses a test-owned trusted namespace for its request.
It checks acceptance, restrictions, normal release, and scheduler recovery.
Keep the config and peer available until request release completes.
A failed release requires node-operator review before another disruptive test.
The approval variable is test-only.
Set it only after the administrator confirms isolation or pauses affected NHC checks during the approved window.
Persisted shared-mode negative cases also require the reserved target worker.
The additional admission cases use fake node names.
The boundary suite uses request-first cleanup instead of the older suite's manual Node recovery.
Live verification of repeated deployment, certificate interruption, and both runtime modes remains required.

## Contributing

1. Follow Go best practices and project coding standards
2. Include comprehensive tests for new features
3. Update documentation for user-facing changes
4. Ensure all tests pass before submitting PRs

## Requirements

- Go 1.25+
- Kubernetes 1.34+
- Docker/Podman for container builds
- Make for build automation

## License

Licensed under the Apache License 2.0. See [LICENSE](LICENSE) for details.

## Support

For issues, questions, or contributions, please use the GitHub issue tracker.
