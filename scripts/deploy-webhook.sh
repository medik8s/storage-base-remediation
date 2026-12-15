#!/usr/bin/env bash
set -euo pipefail

namespace=sbr-operator-system
service=sbr-operator-webhook-service
deployment=sbr-operator-controller-manager
dns="$service.$namespace.svc"
: "${KUSTOMIZE:?KUSTOMIZE is required}"
: "${KUBECTL:?KUBECTL is required}"
: "${ENVSUBST:?ENVSUBST is required}"
: "${AGENT_IMG:?AGENT_IMG must contain the agent image}"
case "$AGENT_IMG" in
  *'$'*|*[[:space:]]*) echo "AGENT_IMG contains an unresolved value" >&2; exit 1 ;;
esac
export AGENT_IMG

work=$(mktemp -d "${TMPDIR:-/tmp}/sbr-webhook.XXXXXX")
chmod 700 "$work"
forward_pid=
cleanup() {
  if [[ -n "$forward_pid" ]]; then
    kill "$forward_pid" 2>/dev/null || true
    wait "$forward_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
cert_dir="$work/certs"
mkdir "$cert_dir"

"$KUBECTL" create namespace "$namespace" --dry-run=client -o yaml | "$KUBECTL" apply -f -
"$KUBECTL" -n "$namespace" get secret webhook-server-certs --ignore-not-found -o json > "$work/secret.json"
"$KUBECTL" get validatingwebhookconfigurations -o json > "$work/installed.json"
yq -o=json -I=0 '.items[].webhooks[] | select(.name == "vstoragebasedremediation.kb.io" or
  .name == "vstoragebasedremediationconfig.kb.io" or
  (.clientConfig.service.name == "sbr-operator-webhook-service" and .clientConfig.service.namespace == "sbr-operator-system"))' \
  "$work/installed.json" > "$work/entries.jsonl"

installed_bundle=
index=0
while IFS= read -r entry; do
  [[ -n "$entry" ]] || continue
  bundle=$(printf '%s' "$entry" | yq -r '.clientConfig.caBundle // ""')
  if [[ -z "$bundle" ]]; then
    echo "Installed SBR admission has an empty CA bundle. Use the documented recovery procedure." >&2
    exit 1
  fi
  if [[ -n "$installed_bundle" && "$installed_bundle" != "$bundle" ]]; then
    echo "Installed CA bundles differ. Resume the documented dual-CA procedure before deployment." >&2
    exit 1
  fi
  installed_bundle="$bundle"
  index=$((index + 1))
  printf '%s' "$bundle" | openssl base64 -d -A > "$work/bundle-$index.pem"
done < "$work/entries.jsonl"

if [[ -s "$work/secret.json" ]]; then
  for name in tls.crt tls.key ca.crt; do
    value=$(KEY="$name" yq -r '.data[strenv(KEY)] // ""' "$work/secret.json")
    printf '%s' "$value" | openssl base64 -d -A > "$cert_dir/$name"
  done
  if [[ ! -s "$cert_dir/tls.crt" || ! -s "$cert_dir/tls.key" ]]; then
    echo "The installed certificate or key is missing. Use the documented recovery procedure." >&2
    exit 1
  fi
  if [[ ! -s "$cert_dir/ca.crt" ]]; then
    selected=
    fingerprint=
    for bundle in "$work"/bundle-*.pem; do
      [[ -f "$bundle" ]] || continue
      split="$bundle.parts"
      mkdir "$split"
      awk -v dir="$split" '/-----BEGIN CERTIFICATE-----/ {n++} n {print > (dir "/ca-" n ".pem")}' "$bundle"
      for candidate in "$split"/*.pem; do
        if openssl verify -CAfile "$candidate" -verify_hostname "$dns" "$cert_dir/tls.crt" >/dev/null 2>&1; then
          current=$(openssl x509 -in "$candidate" -noout -fingerprint -sha256)
          if [[ -n "$fingerprint" && "$current" != "$fingerprint" ]]; then
            echo "More than one installed CA signs the certificate. Recovery needs administrator review." >&2
            exit 1
          fi
          selected="$candidate"
          fingerprint="$current"
        fi
      done
    done
    if [[ -z "$selected" ]]; then
      echo "No unique valid installed CA can recover ca.crt." >&2
      exit 1
    fi
    cp "$selected" "$cert_dir/ca.crt"
  fi
else
  if [[ "$index" -ne 0 ]]; then
    echo "Admission is active without a certificate Secret. Use the documented recovery procedure." >&2
    exit 1
  fi
  env USE_LETSENCRYPT=false NAMESPACE="$namespace" WEBHOOK_DOMAIN="$dns" CERT_DIR="$cert_dir" \
    bash scripts/generate-webhook-certs.sh
fi

openssl x509 -in "$cert_dir/tls.crt" -pubkey -noout > "$work/cert-public.pem"
openssl pkey -in "$cert_dir/tls.key" -pubout > "$work/key-public.pem"
cmp "$work/cert-public.pem" "$work/key-public.pem"
for hostname in "$dns" "$dns.cluster.local"; do
  openssl verify -purpose sslserver -CAfile "$cert_dir/ca.crt" -verify_hostname "$hostname" "$cert_dir/tls.crt"
done
for bundle in "$work"/bundle-*.pem; do
  [[ -f "$bundle" ]] || continue
  openssl verify -purpose sslserver -CAfile "$bundle" -verify_hostname "$dns" "$cert_dir/tls.crt"
done

"$KUSTOMIZE" build config/dev-webhook | "$ENVSUBST" '${AGENT_IMG}' > "$work/rendered.yaml"
rendered_image=$(yq ea -r 'select(.kind == "Deployment" and .metadata.name == "sbr-operator-controller-manager") |
  .spec.template.spec.containers[] | select(.name == "manager") | .env[] |
  select(.name == "RELATED_IMAGE_AGENT") | .value' "$work/rendered.yaml")
[[ "$rendered_image" == "$AGENT_IMG" ]]
if grep -F '${AGENT_IMG}' "$work/rendered.yaml"; then
  echo "The rendered deployment contains an unresolved agent image." >&2
  exit 1
fi
yq ea 'select(.kind != "ValidatingWebhookConfiguration")' "$work/rendered.yaml" > "$work/resources.yaml"
yq ea 'select(.kind == "ValidatingWebhookConfiguration")' "$work/rendered.yaml" > "$work/admission.yaml"
CA_BUNDLE=${installed_bundle:-$(openssl base64 -A -in "$cert_dir/ca.crt")}
export CA_BUNDLE
yq -i '.webhooks[].clientConfig.caBundle = strenv(CA_BUNDLE)' "$work/admission.yaml"

"$KUBECTL" -n "$namespace" create secret generic webhook-server-certs --type=kubernetes.io/tls \
  --from-file="tls.crt=$cert_dir/tls.crt" --from-file="tls.key=$cert_dir/tls.key" --from-file="ca.crt=$cert_dir/ca.crt" \
  --dry-run=client -o yaml | "$KUBECTL" apply -f -
"$KUBECTL" apply -f "$work/resources.yaml"
actual_image=$("$KUBECTL" -n "$namespace" get deployment "$deployment" -o json |
  yq -r '.spec.template.spec.containers[] | select(.name == "manager") | .env[] |
    select(.name == "RELATED_IMAGE_AGENT") | .value')
[[ "$actual_image" == "$AGENT_IMG" ]]
"$KUBECTL" -n "$namespace" rollout status "deployment/$deployment" --timeout=180s
"$KUBECTL" -n "$namespace" get endpointslices -l "kubernetes.io/service-name=$service" -o json > "$work/endpoints.json"
yq -e '.items[].endpoints[] | select(.conditions.ready == true) | .addresses[0]' "$work/endpoints.json" >/dev/null

"$KUBECTL" -n "$namespace" port-forward --address 127.0.0.1 "service/$service" :443 > "$work/forward.log" 2>&1 &
forward_pid=$!
port=
for ((attempt=0; attempt<60; attempt++)); do
  port=$(sed -n 's/Forwarding from 127.0.0.1:\([0-9]*\) -> .*/\1/p' "$work/forward.log" | head -n 1)
  [[ -z "$port" ]] || break
  kill -0 "$forward_pid"
  sleep 1
done
[[ -n "$port" ]]
for kind in StorageBasedRemediation StorageBasedRemediationConfig; do
  resource=$(printf '%s' "$kind" | tr '[:upper:]' '[:lower:]')
  path="/validate-storage-based-remediation-medik8s-io-v1alpha1-$resource"
  curl --silent --show-error --fail --noproxy '*' --cacert "$cert_dir/ca.crt" \
    --resolve "$dns:$port:127.0.0.1" -H 'Content-Type: application/json' \
    --data "{\"apiVersion\":\"admission.k8s.io/v1\",\"kind\":\"AdmissionReview\",\"request\":{\"uid\":\"tls-check\",\"operation\":\"CREATE\",\"namespace\":\"$namespace\",\"object\":{\"apiVersion\":\"storage-based-remediation.medik8s.io/v1alpha1\",\"kind\":\"$kind\",\"metadata\":{\"name\":\"tls-check\",\"namespace\":\"$namespace\"},\"spec\":{\"sharedStorageClass\":\"tls-check\"}}}}" \
    "https://$dns:$port$path" > "$work/response.json"
  yq -e '.response.allowed == true' "$work/response.json" >/dev/null
done

"$KUBECTL" get daemonsets -A -l app=sbr-agent -o json > "$work/agents.json"
yq -r '.items[] | select(.metadata.namespace == "sbr-operator-system" or
  .metadata.namespace == "openshift-workload-availability" or
  (.metadata.namespace | test("^openshift-workload-availability-"))) |
  [.metadata.namespace, .metadata.name] | @tsv' "$work/agents.json" > "$work/agent-keys.tsv"
if [[ ! -s "$work/agent-keys.tsv" ]]; then
  echo "Create a valid trusted config before deploy-webhook can verify agent startup. Then repeat this target." >&2
  exit 1
fi
while IFS=$'\t' read -r agent_namespace agent_name; do
  "$KUBECTL" -n "$agent_namespace" rollout status "daemonset/$agent_name" --timeout=180s
  "$KUBECTL" -n "$agent_namespace" get daemonset "$agent_name" -o json > "$work/agent.json"
  agent_image=$(yq -r '.spec.template.spec.containers[] | select(.name == "sbr-agent") | .image' "$work/agent.json")
  [[ "$agent_image" == "$AGENT_IMG" ]]
  selector=$(yq -r '.spec.selector.matchLabels | to_entries | map(.key + "=" + .value) | join(",")' "$work/agent.json")
  "$KUBECTL" -n "$agent_namespace" get pods -l "$selector" -o json > "$work/agent-pods.json"
  yq -e '.items | length > 0' "$work/agent-pods.json" >/dev/null
  while IFS= read -r image; do
    [[ "$image" == "$AGENT_IMG" ]]
  done < <(yq -r '.items[].spec.containers[] | select(.name == "sbr-agent") | .image' "$work/agent-pods.json")
  "$KUBECTL" -n "$agent_namespace" wait --for=condition=Ready pod -l "$selector" --timeout=180s
done < "$work/agent-keys.tsv"

"$KUBECTL" apply -f "$work/admission.yaml"
