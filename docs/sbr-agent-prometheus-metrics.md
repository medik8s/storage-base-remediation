# SBR Agent Prometheus Metrics

The SBR Agent now exposes Prometheus metrics to provide observability into its health, performance, and cluster status.

> **⚠️ NetworkPolicy label requirement**: The operator creates a `NetworkPolicy`
> for the sbr-agent pods that only allows ingress to the metrics ports
> (`8080` and the agent metrics port) from namespaces labeled
> `metrics: enabled`. **Your Prometheus/monitoring namespace must carry this
> label or metrics scraping will fail silently** 
>
> - On **OpenShift**, this is normally the `openshift-monitoring` namespace.
>   The operator checks this automatically and emits a `Warning` event
>   on the `StorageBasedRemediationConfig` if the label is absent.
> - On **vanilla Kubernetes**, there is no single well-known monitoring
>   namespace, so you must label it yourself, for example:
>
>   ```bash
>   kubectl label namespace <your-monitoring-namespace> metrics=enabled
>   ```

## Metrics Configuration

### Command Line Flag

- `--metrics-port`: Port for Prometheus metrics endpoint (default: 8082)

### Environment Variables

The metrics port can also be configured through environment variables if needed in the deployment configuration.

## Available Metrics

### Agent Health Metrics

#### `sbr_agent_status_healthy` (Gauge)
- **Description**: Overall SBR Agent health status
- **Values**: 
  - `1` = Agent is healthy (watchdog accessible, SBD device working)
  - `0` = Agent is unhealthy (watchdog failures, SBD device issues)
- **Usage**: Monitor overall agent health for alerting

#### `sbr_watchdog_pets_total` (Counter)
- **Description**: Total number of successful watchdog pets
- **Usage**: Track watchdog activity and detect pet failures

#### `sbr_self_fenced_total` (Counter)
- **Description**: Total number of self-fence operations initiated by this agent
- **Usage**: Monitor critical self-fencing events

### SBR Device Metrics

#### `sbr_device_io_errors_total` (Counter)
- **Description**: Total I/O errors when interacting with the shared SBD device
- **Usage**: Monitor SBD device health and detect storage issues

### Cluster Status Metrics

#### `sbr_peer_status` (GaugeVec)
- **Description**: Current liveness status of peer nodes in the cluster
- **Labels**:
  - `node_id`: Numeric ID of the peer node (1-255)
  - `node_name`: Name of the peer node (e.g., "node-1", "node-2")
  - `status`: Status type ("alive" or "unhealthy")
- **Values**:
  - `1` = Node is in this status
  - `0` = Node is not in this status
- **Usage**: Monitor cluster membership and detect failed nodes

## Metrics Endpoint

The metrics are served over HTTPS at the default Service address.

```text
https://sbr-agent-metrics.sbr-system.svc:8082/metrics
```

### Example Output
```
# HELP sbr_agent_status_healthy SBR Agent health status (1 = healthy, 0 = unhealthy)
# TYPE sbr_agent_status_healthy gauge
sbr_agent_status_healthy 1

# HELP sbr_device_io_errors_total Total number of I/O errors encountered when interacting with the shared SBD device
# TYPE sbr_device_io_errors_total counter
sbr_device_io_errors_total 0

# HELP sbr_watchdog_pets_total Total number of times the local kernel watchdog has been successfully petted
# TYPE sbr_watchdog_pets_total counter
sbr_watchdog_pets_total 1547

# HELP sbr_peer_status Current liveness status of each peer node (1 = alive, 0 = unhealthy/down)
# TYPE sbr_peer_status gauge
sbr_peer_status{node_id="2",node_name="node-2",status="alive"} 1
sbr_peer_status{node_id="2",node_name="node-2",status="unhealthy"} 0
sbr_peer_status{node_id="3",node_name="node-3",status="alive"} 0
sbr_peer_status{node_id="3",node_name="node-3",status="unhealthy"} 1

# HELP sbr_self_fenced_total Total number of times the agent has initiated a self-fence
# TYPE sbr_self_fenced_total counter
sbr_self_fenced_total 0
```

## Kubernetes Deployment

### Deploy Metrics Service and ServiceMonitor

On OpenShift, adjust the namespace and TLS server name in the example to
match the agent namespace. The Service requests a serving certificate from
the service CA. The ServiceMonitor uses the same CA to verify the agent.

```bash
kubectl apply -f config/prometheus/sbr-agent-metrics.yaml
kubectl get service -n sbr-system sbr-agent-metrics
kubectl get servicemonitor -n sbr-system sbr-agent
```

The agent mounts the optional `sbr-agent-metrics-tls` Secret. If the
certificate is absent at startup, the agent uses a self-signed certificate.
In that case, restart the agents through your normal rollout process once
the Secret is ready. Outside OpenShift, supply a TLS Secret and configure
the scraper with the corresponding CA.

## Prometheus Configuration

### Manual Scrape Configuration
Add this to your Prometheus configuration to scrape SBR Agent metrics:

```yaml
scrape_configs:
  - job_name: 'sbr-agent'
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/service-ca.crt
      server_name: sbr-agent-metrics.sbr-system.svc
    static_configs:
      - targets: ['sbr-agent-metrics.sbr-system.svc:8082']
    scrape_interval: 15s
    metrics_path: /metrics
```

### Kubernetes ServiceMonitor
For Kubernetes deployments with the Prometheus Operator, the ServiceMonitor in `config/prometheus/sbr-agent-metrics.yaml` provides:

- **Automatic Discovery**: Prometheus automatically discovers SBR Agent pods
- **Label Enrichment**: Adds node, pod, and namespace labels

## Alerting Rules

### Recommended Alerts

```yaml
groups:
- name: sbr-agent
  rules:
  - alert: SBRAgentUnhealthy
    expr: sbr_agent_status_healthy == 0
    for: 30s
    labels:
      severity: critical
    annotations:
      summary: "SBR Agent is unhealthy on {{ $labels.instance }}"
      description: "SBR Agent on {{ $labels.instance }} has been unhealthy for more than 30 seconds"

  - alert: SBRDeviceIOErrors
    expr: increase(sbr_device_io_errors_total[5m]) > 0
    labels:
      severity: warning
    annotations:
      summary: "SBD Device I/O errors detected on {{ $labels.instance }}"
      description: "{{ $value }} I/O errors occurred in the last 5 minutes on {{ $labels.instance }}"

  - alert: SBRPeerNodeDown
    expr: sbr_peer_status{status="unhealthy"} == 1
    for: 1m
    labels:
      severity: warning
    annotations:
      summary: "SBR peer node {{ $labels.node_name }} is unhealthy"
      description: "Peer node {{ $labels.node_name }} (ID: {{ $labels.node_id }}) has been unhealthy for more than 1 minute"

  - alert: SBRSelfFenceEvent
    expr: increase(sbr_self_fenced_total[1m]) > 0
    labels:
      severity: critical
    annotations:
      summary: "SBR Agent initiated self-fence on {{ $labels.instance }}"
      description: "SBR Agent on {{ $labels.instance }} has initiated {{ $value }} self-fence event(s) in the last minute"
```

## Troubleshooting

### Check Metrics Availability

```bash
# Forward the Service in one terminal
kubectl port-forward -n sbr-system service/sbr-agent-metrics 8082:8082

# Verify the certificate and fetch metrics in another terminal
kubectl get configmap -n sbr-system openshift-service-ca.crt -o jsonpath='{.data.service-ca\.crt}' > service-ca.crt
curl --cacert service-ca.crt --resolve sbr-agent-metrics.sbr-system.svc:8082:127.0.0.1 \
  https://sbr-agent-metrics.sbr-system.svc:8082/metrics
```

### Verify ServiceMonitor Discovery

```bash
# Check if Prometheus discovered the ServiceMonitor
kubectl get servicemonitor -n sbr-system sbr-agent -o yaml

# Check Prometheus targets (if accessible)
# Look for sbr-agent job in Prometheus UI under Status > Targets
```

### Common Issues

1. **ServiceMonitor not discovered**: Ensure Prometheus Operator is installed and has proper RBAC
2. **No metrics scraped**: Verify SBR Agent is exposing metrics over HTTPS on port 8082
3. **Missing node labels**: Check that the Service selector matches the DaemonSet pod labels

## Implementation Details

### Metrics Updates

- **Agent Health**: Updated when watchdog pet succeeds/fails and SBD device operations succeed/fail
- **Watchdog Pets**: Incremented on each successful watchdog pet
- **I/O Errors**: Incremented on any SBD device read/write failure
- **Peer Status**: Updated when peer heartbeats are processed and liveness is checked
- **Self-Fence**: Incremented when self-fencing is initiated

### Thread Safety

All metrics are thread-safe and can be updated from multiple goroutines (watchdog loop, SBD device loop, heartbeat loop, peer monitor loop).

### Graceful Shutdown
The controller manager shuts down both HTTPS servers when the agent stops.
