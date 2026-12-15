#!/bin/bash -ex

# Usage: ./hack/build.sh -o <binary> <package>
#   e.g. ./hack/build.sh -o bin/manager ./cmd
#   e.g. ./hack/build.sh -o bin/sbr-agent ./cmd/sbr-agent

VERSION=${VERSION:-$(sed -n 's/^DEFAULT_VERSION := //p' Makefile)}
: "${VERSION:?Makefile must define DEFAULT_VERSION}"
GIT_VERSION=$(git describe --always --tags --dirty || true)
GIT_COMMIT=$(git rev-list -1 HEAD || true)
COMMIT=${CI_COMMIT:-${GIT_COMMIT}}
BUILD_DATE=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

mkdir -p bin

LDFLAGS_VALUE="-X github.com/medik8s/storage-based-remediation/v5/internal/version.GitCommit=${COMMIT} "
LDFLAGS_VALUE+="-X github.com/medik8s/storage-based-remediation/v5/internal/version.Version=${VERSION} "
LDFLAGS_VALUE+="-X github.com/medik8s/storage-based-remediation/v5/internal/version.GitDescribe=${GIT_VERSION} "
LDFLAGS_VALUE+="-X github.com/medik8s/storage-based-remediation/v5/internal/version.BuildDate=${BUILD_DATE} "
# allow override for debugging flags
LDFLAGS_DEBUG="${LDFLAGS_DEBUG:-" -s -w"}"
LDFLAGS_VALUE+="${LDFLAGS_DEBUG}"
# must be single quoted for use in GOFLAGS, and for more options see https://pkg.go.dev/cmd/link
LDFLAGS="'-ldflags=${LDFLAGS_VALUE}'"

export GOFLAGS+=" ${LDFLAGS}"
echo "goflags: ${GOFLAGS}"

# allow override and use zero by default (FIPS builds set CGO_ENABLED=1)
export CGO_ENABLED=${CGO_ENABLED:-0}
echo "cgo: ${CGO_ENABLED}"

# export in case it was set
export GOEXPERIMENT="${GOEXPERIMENT}"

# detect target arch from Go toolchain, default to amd64
GOARCH=$(go env GOARCH)
GOOS=linux GOARCH=${GOARCH:-amd64} go build "$@"
