# Build the manager binary
# podman search quay.io/konveyor/builder --list-tags --limit 200
FROM quay.io/konveyor/builder:ubi9-v1.26 AS builder
ARG TARGETOS
ARG TARGETARCH
ARG OPERATOR_VERSION=""

# Set GOTOOLCHAIN to auto to allow Go to download newer versions
# Set to local to avoid downloading newer versions of Go
ENV GOTOOLCHAIN=auto

WORKDIR /workspace

# Copy the Go Modules manifests
COPY go.mod go.sum Makefile ./

# Copy the go source and .git directory for version info
COPY cmd/main.go cmd/boundary_setup.go cmd/webhook_setup.go cmd/
COPY api/ api/
COPY internal/ internal/
COPY vendor/ vendor/
COPY hack/ hack/
COPY .git/ .git/

RUN go version

RUN git config --global --add safe.directory /workspace
RUN GOFLAGS=-buildvcs=false VERSION="${OPERATOR_VERSION}" ./hack/build.sh -o bin/manager ./cmd

# Use UBI minimal as base image to package the manager binary
FROM registry.access.redhat.com/ubi9/ubi-minimal:latest
WORKDIR /
COPY --from=builder /workspace/bin/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
