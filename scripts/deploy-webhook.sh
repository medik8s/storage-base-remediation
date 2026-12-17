#!/usr/bin/env bash
set -euo pipefail
umask 077

: "${AGENT_IMG:?AGENT_IMG must resolve to an image}"
[[ "$AGENT_IMG" != *'${'* ]] || { echo "AGENT_IMG contains an unresolved variable" >&2; exit 1; }
: "${KUBECTL:=kubectl}"
: "${KUSTOMIZE:=kustomize}"
: "${ENVSUBST:=envsubst}"
: "${YQ:=yq}"

namespace=sbr-operator-system
service=sbr-operator-webhook-service
deployment=sbr-operator-controller-manager
dns="$service.$namespace.svc"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/sbr-webhook.XXXXXX")
cert_dir="$tmp/certs"
mkdir -p "$cert_dir"
forward_pid=
cleanup() {
    if [[ -n "$forward_pid" ]]; then
        kill "$forward_pid" 2>/dev/null || true
        wait "$forward_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

fail() {
    echo "$*" >&2
    exit 1
}

check_chain() {
    openssl verify -CAfile "$1" -verify_hostname "$dns" "$cert_dir/tls.crt" >/dev/null 2>&1 &&
        openssl verify -CAfile "$1" -verify_hostname "$dns.cluster.local" "$cert_dir/tls.crt" >/dev/null 2>&1
}

"$KUBECTL" create namespace "$namespace" --dry-run=client -o yaml | "$KUBECTL" apply -f -
"$KUBECTL" -n "$namespace" get secret webhook-server-certs --ignore-not-found -o yaml > "$tmp/secret.yaml"
"$KUBECTL" get validatingwebhookconfigurations -o yaml > "$tmp/installed.yaml"
"$YQ" -r '.items[].webhooks[] | select([.rules[]?.apiGroups[]?] | contains(["storage-based-remediation.medik8s.io"])) | .clientConfig.caBundle // ""' \
    "$tmp/installed.yaml" > "$tmp/bundles"
active=false
[[ ! -s "$tmp/bundles" ]] || active=true

if [[ -s "$tmp/secret.yaml" ]]; then
    for file in tls.crt tls.key ca.crt; do
        FILE="$file" "$YQ" -r '.data[strenv(FILE)] // ""' "$tmp/secret.yaml" |
            openssl base64 -d -A > "$cert_dir/$file"
    done
    [[ -s "$cert_dir/tls.crt" && -s "$cert_dir/tls.key" ]] ||
        fail "Installed serving certificate or key is missing. Use administrator-approved recovery."
    cert_key=$(openssl x509 -in "$cert_dir/tls.crt" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256)
    private_key=$(openssl pkey -in "$cert_dir/tls.key" -pubout -outform DER | openssl dgst -sha256)
    [[ "$cert_key" == "$private_key" ]] || fail "Installed certificate and key do not match."
else
    [[ "$active" == false ]] || fail "Admission exists without a certificate Secret. Use administrator-approved recovery."
    env USE_LETSENCRYPT=false NAMESPACE="$namespace" WEBHOOK_DOMAIN="$dns" CERT_DIR="$cert_dir" \
        scripts/generate-webhook-certs.sh
fi

index=0
while IFS= read -r bundle; do
    [[ -n "$bundle" ]] || fail "An installed SBR webhook has an empty CA bundle."
    index=$((index + 1))
    printf '%s' "$bundle" | openssl base64 -d -A > "$tmp/bundle-$index.pem"
    check_chain "$tmp/bundle-$index.pem" ||
        fail "Installed SBR webhook CA bundle $index does not trust the serving certificate."
done < "$tmp/bundles"

if [[ ! -s "$cert_dir/ca.crt" ]]; then
    [[ "$active" == true ]] || fail "The installed Secret has no CA and no admission bundle can supply it."
    awk -v dir="$tmp" '
        /-----BEGIN CERTIFICATE-----/ { n++ }
        n { print > (dir "/candidate-" n ".pem") }
    ' "$tmp"/bundle-*.pem
    candidate_count=0
    fingerprints="$tmp/fingerprints"
    : > "$fingerprints"
    for candidate in "$tmp"/candidate-*.pem; do
        if check_chain "$candidate"; then
            fingerprint=$(openssl x509 -in "$candidate" -outform DER | openssl dgst -sha256)
            if ! grep -Fxq "$fingerprint" "$fingerprints"; then
                printf '%s\n' "$fingerprint" >> "$fingerprints"
                candidate_count=$((candidate_count + 1))
                cp "$candidate" "$cert_dir/ca.crt"
            fi
        fi
    done
    [[ "$candidate_count" == 1 ]] || fail "Installed bundles do not identify exactly one valid signing CA."
fi
check_chain "$cert_dir/ca.crt" ||
    fail "The serving certificate is expired, is not yet valid, has incorrect DNS names, or has an invalid CA chain."

# Retain all installed CAs during an interrupted rotation.
cat "$cert_dir/ca.crt" > "$tmp/all-cas.pem"
for ((bundle_index = 1; bundle_index <= index; bundle_index++)); do
    cat "$tmp/bundle-$bundle_index.pem" >> "$tmp/all-cas.pem"
done
awk '
    /-----BEGIN CERTIFICATE-----/ { cert = "" }
    { cert = cert $0 ORS }
    /-----END CERTIFICATE-----/ { if (!seen[cert]++) printf "%s", cert }
' "$tmp/all-cas.pem" > "$tmp/admission-ca.pem"

"$KUSTOMIZE" build config/dev-webhook | "$ENVSUBST" > "$tmp/rendered.yaml"
! grep -Fq '${AGENT_IMG}' "$tmp/rendered.yaml" || fail "The render contains an unresolved AGENT_IMG."
rendered_image=$("$YQ" -r 'select(.kind == "Deployment") | .spec.template.spec.containers[] | select(.name == "manager") | .env[] | select(.name == "RELATED_IMAGE_AGENT") | .value' "$tmp/rendered.yaml")
[[ "$rendered_image" == "$AGENT_IMG" ]] || fail "The rendered agent image does not equal AGENT_IMG."
"$YQ" 'select(.kind != "ValidatingWebhookConfiguration")' "$tmp/rendered.yaml" > "$tmp/resources.yaml"
"$YQ" 'select(.kind == "ValidatingWebhookConfiguration")' "$tmp/rendered.yaml" > "$tmp/admission.yaml"
CA_BUNDLE=$(openssl base64 -A < "$tmp/admission-ca.pem") \
    "$YQ" -i '.webhooks[].clientConfig.caBundle = strenv(CA_BUNDLE)' "$tmp/admission.yaml"

# All certificate and installed-CA checks precede changes to the Secret or admission.
"$KUBECTL" -n "$namespace" create secret generic webhook-server-certs --type=kubernetes.io/tls \
    --from-file="tls.crt=$cert_dir/tls.crt" --from-file="tls.key=$cert_dir/tls.key" \
    --from-file="ca.crt=$cert_dir/ca.crt" --dry-run=client -o yaml | "$KUBECTL" apply -f -
"$KUBECTL" apply -f "$tmp/resources.yaml"
applied_image=$("$KUBECTL" -n "$namespace" get deployment "$deployment" -o yaml |
    "$YQ" -r '.spec.template.spec.containers[] | select(.name == "manager") | .env[] | select(.name == "RELATED_IMAGE_AGENT") | .value')
[[ "$applied_image" == "$AGENT_IMG" ]] || fail "The applied agent image does not equal AGENT_IMG."
"$KUBECTL" -n "$namespace" rollout status "deployment/$deployment" --timeout=180s
"$KUBECTL" -n "$namespace" wait --for=jsonpath='{.subsets[0].addresses[0].ip}' "endpoints/$service" --timeout=120s
"$KUBECTL" -n "$namespace" port-forward --address 127.0.0.1 "service/$service" :443 > "$tmp/forward.log" 2>&1 &
forward_pid=$!
for ((attempt = 0; attempt < 30; attempt++)); do
    grep -q 'Forwarding from 127.0.0.1:' "$tmp/forward.log" && break
    kill -0 "$forward_pid" 2>/dev/null || { cat "$tmp/forward.log" >&2; fail "Webhook port forwarding failed."; }
    sleep 1
done
port=$(sed -n 's/.*127.0.0.1:\([0-9]*\).*/\1/p' "$tmp/forward.log" | head -n 1)
[[ -n "$port" ]] || fail "Webhook port forwarding did not start."
curl --silent --show-error --fail --retry 10 --retry-connrefused --retry-delay 1 \
    --noproxy '*' --resolve "$dns:$port:127.0.0.1" --cacert "$cert_dir/ca.crt" \
    -H 'Content-Type: application/json' \
    -d "{\"apiVersion\":\"admission.k8s.io/v1\",\"kind\":\"AdmissionReview\",\"request\":{\"uid\":\"deployment-check\",\"operation\":\"CREATE\",\"namespace\":\"$namespace\",\"object\":{\"apiVersion\":\"storage-based-remediation.medik8s.io/v1alpha1\",\"kind\":\"StorageBasedRemediationConfig\",\"metadata\":{\"name\":\"deployment-check\",\"namespace\":\"$namespace\"},\"spec\":{}}}}" \
    "https://$dns:$port/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediationconfig" > "$tmp/response.yaml"
"$YQ" -e '.response.allowed == true' "$tmp/response.yaml" >/dev/null || fail "Webhook TLS admission check failed."
"$KUBECTL" apply -f "$tmp/admission.yaml"
echo "Webhook deployment completed. Check a trusted config and its agent rollout as README.md describes."
