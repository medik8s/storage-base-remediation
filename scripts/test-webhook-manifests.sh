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

csv="bundle/manifests/storage-based-remediation.clusterserviceversion.yaml"
"$YQ" eval-all --exit-status \
  '[select(.kind == "ClusterServiceVersion")] | length == 1' \
  bundle/manifests/*.yaml > /dev/null
"$YQ" eval-all --exit-status \
  '[select(.kind == "ValidatingWebhookConfiguration" or .kind == "MutatingWebhookConfiguration")] | length == 0' \
  bundle/manifests/*.yaml > /dev/null
"$YQ" --exit-status \
  '.spec.webhookdefinitions[0] as $webhook |
   [(.spec.webhookdefinitions | length == 1),
    ($webhook.type == "ValidatingAdmissionWebhook"),
    ($webhook.failurePolicy == "Ignore"),
    ($webhook.deploymentName == "sbr-operator-controller-manager"),
    ($webhook.containerPort == 443),
    ($webhook.targetPort == 9443),
    ($webhook.admissionReviewVersions | length == 1),
    ($webhook.admissionReviewVersions[0] == "v1"),
    ($webhook.sideEffects == "None"),
    ($webhook.generateName == "vstoragebasedremediation.kb.io"),
    ($webhook.webhookPath == "/validate-storage-based-remediation-medik8s-io-v1alpha1-storagebasedremediation"),
    ($webhook.rules | length == 1),
    ($webhook.rules[0].apiGroups | length == 1),
    ($webhook.rules[0].apiGroups[0] == "storage-based-remediation.medik8s.io"),
    ($webhook.rules[0].apiVersions | length == 1),
    ($webhook.rules[0].apiVersions[0] == "v1alpha1"),
    ($webhook.rules[0].resources | length == 1),
    ($webhook.rules[0].resources[0] == "storagebasedremediations"),
    ($webhook.rules[0].operations | length == 2),
    ($webhook.rules[0].operations | contains(["CREATE", "UPDATE"]))] | all' \
  "$csv" > /dev/null
"$YQ" --exit-status \
  '.spec.webhookdefinitions[0].deploymentName as $deployment |
   [.spec.install.spec.deployments[] | select(.name == $deployment)] | length == 1' \
  "$csv" > /dev/null
"$YQ" --exit-status \
  '.spec.install.spec.deployments[] | select(.name == "sbr-operator-controller-manager") |
   (.spec.template.spec.volumes | length == 0)' \
  "$csv" > /dev/null
"$YQ" --exit-status \
  '.spec.install.spec.deployments[] | select(.name == "sbr-operator-controller-manager") |
   .spec.template.spec.containers[] | select(.name == "manager") |
   . as $manager |
   [($manager.args | contains(["--enable-remediation-webhook=true"])),
    ([$manager.args[] | select(test("enable-config-webhook|enable-webhooks"))] | length == 0),
    ($manager.volumeMounts | length == 0),
    ([$manager.ports[] | select(.name == "webhook-server" and .containerPort == 9443)] | length == 1)] | all' \
  "$csv" > /dev/null

echo "The bundle declares only remediation admission through OLM and has no manual certificate mount."
