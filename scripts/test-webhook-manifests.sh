#!/usr/bin/env bash
set -euo pipefail

: "${KUSTOMIZE:?Set KUSTOMIZE to the kustomize executable}"
: "${YQ:?Set YQ to the yq executable}"

render_dir="$(mktemp -d)"
trap 'rm -f "$render_dir/default.yaml" "$render_dir/dev.yaml"; rmdir "$render_dir"' EXIT
"$KUSTOMIZE" build config/default > "$render_dir/default.yaml"
"$KUSTOMIZE" build config/dev-webhook > "$render_dir/dev.yaml"

"$YQ" eval-all --exit-status \
  '[select(.kind == "ValidatingWebhookConfiguration" or .kind == "MutatingWebhookConfiguration")] | length == 0' \
  "$render_dir/default.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "Service" and .metadata.name == "sbr-operator-webhook-service")] | length == 0' \
  "$render_dir/default.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "Deployment") | .spec.template.spec.containers[] | select(.name == "manager") |
    .args[] | select(test("enable-.*webhook"))] | length == 0' \
  "$render_dir/default.yaml" > /dev/null

"$YQ" eval-all --exit-status \
  '[select(.kind == "Deployment") | .spec.template.spec.containers[] | select(.name == "manager") | .args[]] |
   contains(["--enable-remediation-webhook=true", "--enable-config-webhook=true",
             "--metrics-bind-address=:8443", "--leader-elect", "--health-probe-bind-address=:8081"])' \
  "$render_dir/dev.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "Deployment") | .spec.template.spec.containers[] | select(.name == "manager") |
    .args[] | select(test("enable-webhooks"))] | length == 0' \
  "$render_dir/dev.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "Deployment") | .spec.template.spec.containers[] | select(.name == "manager") |
    .volumeMounts[] | select(.name == "webhook-cert" and
    .mountPath == "/tmp/k8s-webhook-server/serving-certs" and .readOnly == true)] | length == 1' \
  "$render_dir/dev.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "Deployment") | .spec.template.spec.volumes[] |
   select(.name == "webhook-cert" and .secret.secretName == "webhook-server-certs")] | length == 1' \
  "$render_dir/dev.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "ValidatingWebhookConfiguration")] | length == 1' \
  "$render_dir/dev.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "ValidatingWebhookConfiguration") | .webhooks[]] | length == 2' \
  "$render_dir/dev.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "ValidatingWebhookConfiguration") | .webhooks[] |
    select(.name == "vstoragebasedremediation.kb.io" and .failurePolicy == "Ignore")] | length == 1' \
  "$render_dir/dev.yaml" > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "ValidatingWebhookConfiguration") | .webhooks[] |
    select(.name == "vstoragebasedremediationconfig.kb.io" and .failurePolicy == "Fail")] | length == 1' \
  "$render_dir/dev.yaml" > /dev/null

echo "Default manifests contain no admission resources or webhook flags."
echo "Development manifests enable both validators and retain the certificate mount and admission policies."
