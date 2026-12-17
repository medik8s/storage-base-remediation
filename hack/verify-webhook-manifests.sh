#!/usr/bin/env bash
set -euo pipefail

: "${KUSTOMIZE:?Set KUSTOMIZE to the kustomize executable}"

render_dir=$(mktemp -d)
trap 'rm -rf "$render_dir"' EXIT

for mode in default dev-webhook manifests; do
  "$KUSTOMIZE" build "config/$mode" > "$render_dir/$mode.yaml"
done

WEBHOOK_RENDER_DIR="$render_dir" go test ./config -count=1 -v
