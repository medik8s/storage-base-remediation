# Admission Webhook Validation

The SBR Operator includes a ValidatingAdmissionWebhook that performs validation checks on StorageBasedRemediationConfig resources at admission time (when they are created or updated via the Kubernetes API).

## Features

### Node Selector Overlap Prevention

Neither the config controller nor its webhook checks whether node selectors overlap.
Administrators must check selectors before creating additional configs in any trusted namespace.
This security fix does not add overlap checks.

Overlapping configs can assign different storage slots to the same node.
They can also issue conflicting remediation actions.
Keep the selected node sets separate when you use multiple configs.

### Spec Validation

The CRD schema checks field types and configured ranges.
The config webhook also checks the StorageClass name and block-mode storage requirements.
It rejects changes to `sharedStorageVolumeMode`.

## Benefits of Admission-Time Validation

1. **Immediate Feedback**: Users get validation errors immediately when applying configurations
2. **Prevents Invalid State**: Invalid StorageBasedRemediationConfigs never enter the cluster
3. **Better UX**: Clear error messages via `kubectl apply` rather than checking controller logs
4. **API Consistency**: Validation happens before storage, maintaining data integrity

## Error Messages

The config webhook rejects `sharedStorageClass: INVALID_CLASS` with this spec validation error:

```text
StorageBasedRemediationConfig spec validation failed: shared storage PVC validation failed: shared storage class name must contain only lowercase letters, numbers, hyphens, and dots
```

## Configuration

The default deployment does not install webhooks.
The OLM bundle declares only remediation admission through CSV `spec.webhookdefinitions`.
OLM creates its Service, admission configuration, and certificates.
The `Ignore` policy admits requests when the webhook cannot respond.
The config webhook stays disabled in production.
Use `make deploy-webhook` for the separate test overlay.
The controller Gates enforce trusted namespaces with or without admission.
See [deployment modes and certificate recovery](../README.md#deployment-modes-for-boundary-tests).
The config webhook includes these settings:

- **Path**: `/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediationconfig`
- **Operations**: CREATE, UPDATE
- **Failure Policy**: Fail (rejects on webhook failures)
- **Side Effects**: None

The remediation webhook checks the same trusted namespaces.
Its path is `/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation`.
It uses `Ignore` for its failure policy.
Both validators permit updates to terminating old foreign objects for namespace validation.
Config spec and mode checks still apply to those updates.

## Certificates

Production OLM installations use OLM-managed self-signed certificates.
OLM injects the CA bundle and mounts the certificate files at `/tmp/k8s-webhook-server/serving-certs`.
It rotates the certificates every two years and automatically redeploys the operator.
The operator adds no certificate-management code for this installation.
The controller Gates enforce trusted namespaces regardless of webhook health.

The live installation must confirm the actual mounted certificate filename.
The OLM documentation names `tls.cert`, while kubebuilder expects `tls.crt`.
The expected key filename is `tls.key`.

The development overlay retains its script-managed certificates.
See the [README certificate procedure](../README.md#webhook-certificates-and-repeated-deployment) for repeated deployment and certificate recovery.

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

1. Verify webhook service exists:

   ```bash
    kubectl get service -n sbr-operator-system sbr-operator-webhook-service
   ```

2. Check certificate secret:

   ```bash
   kubectl get secret -n sbr-operator-system webhook-server-certs
   ```

### Certificate recovery

Follow the [certificate recovery procedures](../README.md#webhook-certificates-and-repeated-deployment).
Do not delete the active Fail-policy webhook to recover certificates.

## Implementation Details

The webhook is implemented in:
- `api/v1alpha1/storagebasedremediationconfig_webhook.go` - Webhook validation logic
- `config/webhook/` - Kubernetes webhook configuration
- `cmd/main.go` - Webhook registration with manager

The validation uses the same business logic as the SBR agent for consistent slot assignment behavior. 
