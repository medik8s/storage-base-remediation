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

### Trusted namespaces

SBR honors configs and remediation requests in these namespaces:

- The operator namespace.
- `openshift-workload-availability`.
- Names that start with `openshift-workload-availability-`.

The prefix does not include `openshift-workload-availabilityevil`.
Administrators must restrict access in every trusted namespace.
The default prefix assumes that the platform restricts namespace creation and access.
This fix does not check those platform restrictions.
NHC templates must create requests in a trusted namespace.
Administrators must check that additional config selectors do not overlap.

`DEPLOYMENT_NAMESPACE` supplies the operator identity.
The operator receives it through the downward API.
Generated agents and Jobs receive the resolved operator namespace as a literal value.
Agent `POD_NAMESPACE` still identifies the local config namespace.
Missing or invalid deployment identity stops startup, including agent `--init`.
No environment variable can expand the trusted set.

Both controllers watch their CR kinds across all namespaces.
Their Gates check namespace trust before they perform privileged actions.
Foreign objects receive `IgnoredUntrustedNamespace` warnings.
The Gate removes only SBR-owned finalizers from terminating foreign objects.
Startup preflight reports excluded objects without modifying them.
An API error during preflight does not disable the Gate.

The fix does not remove pre-existing foreign workloads or stale fence messages.
Those objects can retain their previous effects.
The administrator recovery procedure remains separate work.

### Deployment modes for boundary tests

The OLM bundle serves only the remediation webhook.
Its `Ignore` policy admits requests when the webhook cannot respond.
The controller Gates remain active regardless of admission availability.
The config webhook stays disabled in production.

The CSV declares one validating webhook through `spec.webhookdefinitions`.
OLM creates its Service and admission configuration.
OLM creates the self-signed certificates and injects the CA bundle.
It mounts the certificates at `/tmp/k8s-webhook-server/serving-certs` in the operator deployment.
OLM rotates certificates every two years and automatically redeploys the operator.
The operator adds no certificate-management code for this installation.
This certificate flow applies on any cluster that runs OLM.

The live OLM installation must confirm the mounted certificate filename.
The OLM documentation names `tls.cert`, while kubebuilder expects `tls.crt`.
The expected key filename is `tls.key`.

`config/default` omits admission resources and enables neither webhook.
`make deploy` uses this mode.
The flags `--enable-remediation-webhook` and `--enable-config-webhook` both default to false.

Use a disposable cluster for the webhook-enabled test installation:

```bash
make deploy-webhook IMG=<operator-image> AGENT_IMG=<agent-image>
```

The target uses `config/dev-webhook`.
It enables both webhook flags.
It creates the namespace before the certificate Secret.
It checks installed certificates before changing the Secret or admission configuration.
It checks the rendered and applied agent image.
It waits for the server rollout and Service endpoints.
It checks a TLS admission response before it applies admission configuration.
The config webhook uses `Fail`.
The remediation webhook uses `Ignore`.

Create a valid config in `sbr-operator-system` after deployment.
Use an available RWX StorageClass and supported watchdog settings.
Check the generated agents before the e2e run:

```bash
kubectl -n sbr-operator-system rollout status daemonset/sbr-agent-<config-name> --timeout=300s
kubectl -n sbr-operator-system get daemonset sbr-agent-<config-name> \
  -o jsonpath='{.spec.template.spec.containers[*].image}'
kubectl -n sbr-operator-system get pods -l app.kubernetes.io/component=sbr-agent -o wide
```

The displayed agent image must equal `AGENT_IMG`.
All expected agents must become Ready.
Run the complete suite on each deployment mode:

```bash
make test-e2e
make test-e2e LABEL_FILTER=authorization-boundary
```

The boundary tests inspect admission rules and Service readiness.
They report the active mode for each CR kind.
They require a disposable worker because positive controls perform real remediation.
The overlay tests temporarily exclude only their dedicated foreign namespace from admission.
They restore the selectors after each test.
This checks the Gate while the webhook server remains active.

### Webhook certificates and repeated deployment

The procedure below applies only to the development overlay.
OLM manages production certificates separately.

Run `make deploy-webhook` twice during live verification.
Valid installed certificate and key bytes must remain unchanged.
Config admission must continue during the second run.
An interrupted first installation can reuse its valid saved Secret.
The target can recover a missing `ca.crt` only when installed bundles identify one valid signing CA.
It retains installed CA certificates during an interrupted rotation.
It rejects expired, incomplete, or inconsistent certificates before changing the Secret or admission configuration.

Certificate rotation requires administrator approval.
Save the installed Secret and both CA bundles securely before any manual change.
Generate replacement files in a system temporary directory:

```bash
cert_dir=$(mktemp -d "${TMPDIR:-/tmp}/sbr-webhook-certs.XXXXXX")
env USE_LETSENCRYPT=false NAMESPACE=sbr-operator-system \
  WEBHOOK_DOMAIN=sbr-operator-webhook-service.sbr-operator-system.svc \
  CERT_DIR="$cert_dir" scripts/generate-webhook-certs.sh
```

For planned rotation, first check the old certificate, matching key, CA chain, and working config admission.
Then use this sequence:

1. Add the new CA beside the old CA in both installed webhook bundles.
2. Check config admission through the old certificate.
3. Replace the Secret with the new certificate, key, and CA.
4. Restart the Deployment.
5. Wait until every webhook endpoint serves the new certificate.
6. Check config admission through the new certificate.
7. Remove the old CA only after every old endpoint disappears.

Failed admission needs a different recovery sequence.
An expired certificate or missing certificate or key can cause this failure.
The old-certificate admission check will fail in these cases.
That expected failure does not block administrator-approved replacement.

1. Save the available Secret data and both CA bundles securely.
2. Generate a complete replacement certificate, key, and CA with the explicit command above.
3. Include the replacement CA in both installed bundles.
4. Retain any available old CA while old endpoints remain.
5. Replace the Secret with all three replacement files.
6. Restart the Deployment.
7. Wait until every endpoint serves the replacement certificate.
8. Check config admission through the replacement certificate.
9. Remove the old CA only after every old endpoint disappears.

Keep config `Fail` and remediation `Ignore` policies throughout both procedures.
Never delete the active Fail-policy webhook as a certificate recovery shortcut.

After an interrupted planned rotation, check both certificate chains.
Resume from the installed Secret while both CAs remain trusted.
Restart the Deployment before removing either CA.
After interrupted failed-admission recovery, resume the replacement sequence.
Do not require an expired or missing old certificate to validate.

Rollback requires a valid saved certificate, matching key, and CA.
Restore that Secret while both CAs remain trusted.
Restart the Deployment.
Wait until every endpoint serves the saved certificate.
Restore the saved CA bundles last.
Without a valid saved Secret, complete replacement recovery instead.

Live tests must cover interruptions after Secret creation and after the dual-CA update.
They must cover expired certificates, missing certificates, and missing keys.
The ordinary target must refuse each invalid state without changing the Secret or admission configuration.
Replacement recovery must restore admission without requiring the failed old-certificate check.
Repeat recovery without a valid saved Secret.
Remove temporary private keys after the checks.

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
