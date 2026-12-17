# IMAGE_REGISTRY used to indicate the registry/group for the operator, bundle and catalog
IMAGE_REGISTRY ?= quay.io/medik8s
export IMAGE_REGISTRY

# Quay registry configuration - primary image naming system
OPERATOR_NAME ?= storage-based-remediation
OPERATOR_NAMESPACE ?= openshift-workload-availability
AGENT_NAME ?= storage-based-remediation-agent
QUAY_OPERATOR_NAME ?= $(IMAGE_REGISTRY)/$(OPERATOR_NAME)-operator
QUAY_AGENT_IMG ?= $(IMAGE_REGISTRY)/$(AGENT_NAME)

# VERSION defines the project version for the bundle.
# Update this value when you upgrade the version of your project.
# To re-generate a bundle for another specific version without changing the standard setup, you can:
# - use the VERSION as arg of the bundle target (e.g make bundle VERSION=5.8.1)
# - use environment variables to overwrite this value (e.g export VERSION=5.8.1)
DEFAULT_VERSION := 99.9.9
VERSION ?= $(DEFAULT_VERSION)
# The version this build replaces in the upgrade graph. Defaults to the last GA release
# so the generated catalog always has a valid upgrade edge (override for point releases).
PREVIOUS_VERSION ?= 5.8.0
# Lower bound for the skipRange field, should be set to the oldest supported version.
SKIP_RANGE_LOWER ?= 0.3.0
export VERSION

# Use the selected version for operator and agent image tags.
IMAGE_TAG = v$(VERSION)
export IMAGE_TAG

.PHONY: print-image-tag
print-image-tag: ## Print the current default image tag.
	@printf '%s\n' '$(IMAGE_TAG)'

# Image URL to use all building/pushing image targets
IMG ?= $(QUAY_OPERATOR_NAME):$(IMAGE_TAG)

# BUNDLE_IMG defines the image:tag used for the bundle.
# You can use it as an arg. (E.g make bundle-build BUNDLE_IMG=<some-registry>/<project-name-bundle>:<tag>)
BUNDLE_IMG ?= $(QUAY_OPERATOR_NAME)-bundle:$(IMAGE_TAG)

# The image tag given to the resulting catalog image (e.g. make catalog-build CATALOG_IMG=example.com/operator-catalog:v0.2.0).
CATALOG_IMG ?= $(QUAY_OPERATOR_NAME)-catalog:$(IMAGE_TAG)
# NOTE: CATALOG_DIR and CATALOG_DOCKERFILE items won't be deleted in case of recipe's failure
CATALOG_DIR := catalog
CATALOG_DOCKERFILE := ${CATALOG_DIR}.Dockerfile
CATALOG_INDEX := $(CATALOG_DIR)/index.yaml

AGENT_IMG ?= $(IMAGE_REGISTRY)/$(AGENT_NAME):$(IMAGE_TAG)
export AGENT_IMG

OPERATOR_SHA=$$(podman inspect $(QUAY_OPERATOR_NAME):$(IMAGE_TAG) --format "{{.ID}}" )
AGENT_SHA=$$(podman inspect $(QUAY_AGENT_IMG):$(IMAGE_TAG) --format "{{.ID}}" )
TEST_ARGS ?= ""

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
CONTAINER_TOOL ?= $(shell \
	if command -v podman >/dev/null 2>&1; then echo podman; \
	elif command -v docker >/dev/null 2>&1; then echo docker; \
	else echo podman; \
	fi \
)
export CONTAINER_TOOL

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build build-agent

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen agent-rbac ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	GOFLAGS=-mod=mod $(CONTROLLER_GEN) rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: agent-rbac
agent-rbac: controller-gen ## Generate ClusterRole for SBR Agent with minimal permissions.
	GOFLAGS=-mod=mod $(CONTROLLER_GEN) rbac:roleName=sbr-agent-role,fileName=sbr_agent_generated_role.yaml paths="./cmd/sbr-agent/..." output:rbac:artifacts:config=config/rbac/

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	GOFLAGS=-mod=mod $(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."

.PHONY: fmt
fmt: goimports ## Run go goimports against code - goimports = go fmt + fixing imports.
	$(GOIMPORTS) -w ./api ./cmd ./config ./internal ./test ./tools/setup-shared-storage ./tools/validate-sbr-consistency ./tools/watchdog-demo

.PHONY: vet
vet: ## Run go vet against code.
	GOOS=linux go vet ./...

.PHONY: go-tidy
go-tidy: # Run go mod tidy - add missing and remove unused modules.
	go mod tidy

.PHONY: go-vendor
go-vendor:  # Run go mod vendor - make vendored copy of dependencies.
	go mod vendor

.PHONY: go-verify
go-verify: go-tidy go-vendor # Run go mod verify - verify dependencies have expected content
	go mod verify

.PHONY: test-imports
test-imports: sort-imports ## Check for sorted imports
	$(SORT_IMPORTS) .

.PHONY: test-webhook-manifests
test-webhook-manifests: kustomize ## Check webhook deployment modes and the generated bundle.
	KUSTOMIZE="$(KUSTOMIZE)" bash hack/verify-webhook-manifests.sh

.PHONY: fix-imports
fix-imports: sort-imports ## Sort imports
	$(SORT_IMPORTS) -w .

.PHONY: verify-unchanged
verify-unchanged: bundle-reset ## Verify there are no un-committed changes
	./hack/verify-unchanged.sh

.PHONY: test-all
test-all: test test-e2e ## Run all tests: unit and e2e

.PHONY: test-no-verify
test-no-verify: manifests generate fmt fix-imports vet envtest ## Generate and format code, and run tests
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test $$(go list ./... | grep -v -E '/e2e') -coverprofile cover.out

.PHONY: test
test: test-no-verify ## Generate and format code, run tests and verify there are no un-committed changes
	$(MAKE) bundle-reset verify-unchanged

# (for Mac users) run the tests in a Linux container since certain system calls are Linux-only
TEST_LINUX_IMAGE ?= golang:$(shell go list -m -f '{{.GoVersion}}')-bookworm

.PHONY: test-linux
test-linux: manifests generate fmt fix-imports ## Run unit tests in a Linux container (use this on macOS instead of 'test'; vet+build+test all run inside the container since blockdevice.go is Linux-only).
	$(CONTAINER_TOOL) run --rm \
		-v $(CURDIR):/workspace$(if $(filter podman,$(CONTAINER_TOOL)),:Z,) \
		-w /workspace \
		-e GOFLAGS=-mod=vendor \
		-e GOTOOLCHAIN=auto \
		$(TEST_LINUX_IMAGE) \
		sh -c 'go vet ./... && \
			ASSETS=$$(GOFLAGS=-mod=mod go run sigs.k8s.io/controller-runtime/tools/setup-envtest@$(ENVTEST_VERSION) use $(ENVTEST_K8S_VERSION) -p path) && \
			KUBEBUILDER_ASSETS=$$ASSETS go test $$(go list ./... | grep -v -E "/e2e") -coverprofile cover.out'

# Use := for immediate expansion to avoid TEST_ID changing at each evaluation
# This prevents race conditions where mkdir creates one directory but ginkgo uses another
TEST_ID:=$(shell date +'%s')
TEST_HOME=.tests
E2E_TEST_DIR = $(abspath $(TEST_HOME)/$(TEST_ID))

# Optional ginkgo label filter (e.g. LABEL_FILTER='fs && !block'). Quoted below so
# operators like && and ! survive shell parsing.
LABEL_FILTER ?=
GINKGO_LABEL_FILTER = $(if $(LABEL_FILTER),--label-filter='$(LABEL_FILTER)',)

.PHONY: test-e2e
test-e2e: ginkgo ## Run e2e tests again (assumes operator already deployed).
	@echo "Running e2e tests (operator must be already deployed)..."
	# Output goes to stdout (captured by CI). Aligns with other medik8s operators (FAR, MDR, SNR, NHC)
	# Avoids pipefail/PIPESTATUS complexity from tee - test success depends only on ginkgo's exit code
	mkdir -p "$(E2E_TEST_DIR)" && $(GINKGO) -v --timeout=90m --junit-report="$(E2E_TEST_DIR)/junit_e2e.xml" $(GINKGO_LABEL_FILTER) $(TEST_ARGS) test/e2e -- --test-id $(TEST_ID) --artifacts-dir "$(E2E_TEST_DIR)"


.PHONY: load-images
load-images:
	@echo "Loading images into CRC..."
	$(CONTAINER_TOOL) save --format docker-archive $(QUAY_OPERATOR_NAME):$(IMAGE_TAG) -o bin/$(OPERATOR_NAME).tar
	$(CONTAINER_TOOL) save --format docker-archive $(QUAY_AGENT_IMG):$(IMAGE_TAG) -o bin/$(AGENT_NAME).tar
	@eval $$(crc podman-env) && $(CONTAINER_TOOL) load -i bin/$(OPERATOR_NAME).tar
	@eval $$(crc podman-env) && $(CONTAINER_TOOL) load -i bin/$(AGENT_NAME).tar

.PHONY: test-smoke-reload
test-smoke-reload:
	@echo "Reloading operator deployment..."
	@eval $$(crc oc-env) && kubectl patch deployment sbr-operator-controller-manager -n sbr-operator-system -p '{"spec":{"template":{"spec":{"containers":[{"name":"manager","image":"$(QUAY_OPERATOR_NAME)@sha256:$$(podman inspect $(QUAY_AGENT_IMG):$(IMAGE_TAG) --format "{{.ID}}"| head -c 12 )","imagePullPolicy":"Never"}]}}}}'
	@eval $$(crc oc-env) && kubectl patch storagebasedremediationconfig test-config -n sbr-operator-system -p '{"spec":{"image":"$(QUAY_AGENT_IMG)@sha256:$$(podman inspect $(QUAY_AGENT_IMG):$(IMAGE_TAG) --format "{{.ID}}"| head -c 12 )"}}'
	#	OPERATOR_NAME="$(QUAY_OPERATOR_NAME)@sha256:$(OPERATOR_SHA)" \
	#	AGENT_IMG="$(QUAY_AGENT_IMG)@sha256:$(AGENT_SHA)" \

##@ OpenShift on AWS

# AWS OpenShift Cluster Configuration
# The provisioning script automatically downloads and installs required tools:
# - AWS CLI v2, openshift-install, oc CLI, and jq
# Prerequisites: AWS credentials configured, Red Hat pull secret
OCP_CLUSTER_NAME ?= beekhof-sbr-operator-test
AWS_REGION ?= us-east-1
OCP_WORKER_COUNT ?= 4
OCP_INSTANCE_TYPE ?= m5.large
OCP_VERSION ?= 4.18
OCP_BASE_DOMAIN ?= aws.validatedpatterns.io

.PHONY: provision-ocp-aws
provision-ocp-aws: ## Provision OpenShift cluster on AWS (auto-installs required tools)
	@echo "Provisioning OpenShift cluster on AWS with automatic tool installation..."
	@chmod +x scripts/provision-ocp-aws.sh
	@scripts/provision-ocp-aws.sh \
		--cluster-name $(OCP_CLUSTER_NAME) \
		--region $(AWS_REGION) \
		--workers $(OCP_WORKER_COUNT) \
		--instance-type $(OCP_INSTANCE_TYPE) \
		--ocp-version $(OCP_VERSION) \
		--base-domain $(OCP_BASE_DOMAIN)

.PHONY: destroy-ocp-aws
destroy-ocp-aws: ## Destroy OpenShift cluster on AWS
	@echo "Destroying OpenShift cluster $(OCP_CLUSTER_NAME) on AWS..."
	@if [ -d "cluster" ]; then \
		cd cluster && openshift-install destroy cluster --log-level=info; \
		cd .. && rm -rf cluster; \
	else \
		echo "No cluster directory found - cluster may already be destroyed"; \
	fi

.PHONY: provision-and-test-e2e
provision-and-test-e2e: ## Provision AWS cluster and run e2e tests
	@echo "Provisioning AWS cluster and running e2e tests..."
	@$(MAKE) provision-ocp-aws
	@echo "Waiting for cluster to be ready..."
	@sleep 60
	@echo "Setting up kubeconfig..."
	@export KUBECONFIG=$$(pwd)/cluster/auth/kubeconfig
	@$(MAKE) test-e2e
	@if [ "$(CLEANUP_AFTER_TEST)" = "true" ]; then \
		echo "Cleaning up AWS cluster..."; \
		$(MAKE) destroy-ocp-aws; \
	else \
		echo "Cluster preserved. Run 'make destroy-ocp-aws' to clean up manually."; \
	fi



destroy-crc:
	@echo "Deleting CRC cluster..."
	@crc delete -f || true

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	$(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	$(GOLANGCI_LINT) run --fix

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	$(GOLANGCI_LINT) config verify

.PHONY: bundle-run
bundle-run: operator-sdk create-ns ## Run bundle image. Default NS is "openshift-workload-availability", redefine OPERATOR_NAMESPACE to override it.
	$(OPERATOR_SDK) -n $(OPERATOR_NAMESPACE) run bundle $(BUNDLE_IMG)

.PHONY: bundle-run-update
bundle-run-update: operator-sdk ## Update bundle image.
# An older bundle image CSV should exist in the cluster, and in the same namespace,
# Default NS is "openshift-workload-availability", redefine OPERATOR_NAMESPACE to override it.
	$(OPERATOR_SDK) -n $(OPERATOR_NAMESPACE) run bundle-upgrade $(BUNDLE_IMG)

.PHONY: create-ns
create-ns: ## Create namespace
	$(KUBECTL) get ns $(OPERATOR_NAMESPACE) 2>&1> /dev/null || $(KUBECTL) create ns $(OPERATOR_NAMESPACE)

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	./hack/build.sh -o bin/manager ./cmd

.PHONY: manager
manager: build ## Alias for building the manager binary

.PHONY: build-agent
build-agent: manifests generate fmt vet ## Build SBR agent binary.
	./hack/build.sh -o bin/sbr-agent ./cmd/sbr-agent

##@ Tools

.PHONY: setup-odf-storage
setup-odf-storage: ## Build the OpenShift Data Foundation setup tool.
	@echo "🔨 Building setup-odf-storage tool..."
	@$(MAKE) -C tools/setup-odf-storage build

SETUP_ODF_STORAGE_BIN := bin/setup-odf-storage

# OLM Subscription channel for ODF (required for run-setup-odf-storage / run-setup-odf-storage-retry).
# Example: make run-setup-odf-storage-retry ODF_SUBSCRIPTION_CHANNEL=stable-4.21

.PHONY: require-odf-subscription-channel
require-odf-subscription-channel:
	@test -n "$(ODF_SUBSCRIPTION_CHANNEL)" || { echo >&2 "ODF_SUBSCRIPTION_CHANNEL is required (e.g. stable-4.21). Example: make run-setup-odf-storage ODF_SUBSCRIPTION_CHANNEL=stable-4.21"; exit 1; }

.PHONY: verify-setup-odf-storage
verify-setup-odf-storage: ## Verify setup-odf-storage binary was created under bin/setup-odf-storage.
	@test -f $(SETUP_ODF_STORAGE_BIN) || (echo "Binary $(SETUP_ODF_STORAGE_BIN) not found"; exit 1)
	@echo "✅ $(SETUP_ODF_STORAGE_BIN) exists"

.PHONY: run-setup-odf-storage
run-setup-odf-storage: verify-setup-odf-storage require-odf-subscription-channel ## Run setup-odf-storage (requires ODF_SUBSCRIPTION_CHANNEL).
	@echo "🚀 Running setup-odf-storage to set up storage..."
	@./$(SETUP_ODF_STORAGE_BIN) --odf-operator-channel=$(ODF_SUBSCRIPTION_CHANNEL)

.PHONY: run-setup-odf-storage-retry
run-setup-odf-storage-retry: verify-setup-odf-storage require-odf-subscription-channel ## Run setup-odf-storage with retries (requires ODF_SUBSCRIPTION_CHANNEL).
	@attempt=1; max=3; while [ $$attempt -le $$max ]; do \
		echo "🚀 Running setup-odf-storage (attempt $$attempt of $$max)..."; \
		./$(SETUP_ODF_STORAGE_BIN) --odf-operator-channel=$(ODF_SUBSCRIPTION_CHANNEL) && { echo "✅ setup-odf-storage succeeded"; exit 0; }; \
		echo "❌ Attempt $$attempt failed"; \
		if [ $$attempt -lt $$max ]; then \
			echo "⏳ Waiting 60s before retry..."; \
			sleep 60; \
		fi; \
		attempt=$$((attempt + 1)); \
	done; \
	echo "❌ All $$max attempts failed"; exit 1

.PHONY: setup-shared-storage  
setup-shared-storage: ## Build the shared storage setup tool.
	@echo "🔨 Building setup-shared-storage tool..."
	@$(MAKE) -C tools/setup-shared-storage build

.PHONY: validate-sbr-consistency
validate-sbr-consistency: ## Build the shared storage consistency validation tool.
	@echo "🔨 Building validate-sbr-consistency tool..."
	@$(MAKE) -C tools/validate-sbr-consistency build

.PHONY: build-tools
build-tools: setup-odf-storage setup-shared-storage validate-sbr-consistency

.PHONY: run
run: manifests generate fmt vet webhook-certs ## Run a controller from your host.
	go run ./cmd

.PHONY: run-dev
run-dev: manifests generate fmt vet webhook-certs-staging ## Run a controller from your host with staging certificates.
	@echo "Starting controller with Let's Encrypt staging certificates..."
	@echo "Set LETSENCRYPT_EMAIL environment variable for your email"
	go run ./cmd --leader-elect=false

.PHONY: run-prod
run-prod: manifests generate fmt vet webhook-certs-letsencrypt ## Run a controller from your host with production certificates.
	@echo "Starting controller with Let's Encrypt production certificates..."
	@echo "Set LETSENCRYPT_EMAIL environment variable for your email"
	go run ./cmd

.PHONY: webhook-certs
webhook-certs: ## Generate certificates for webhook development (uses Let's Encrypt by default).
	@echo "Generating webhook certificates for development..."
	@chmod +x scripts/generate-webhook-certs.sh
	@scripts/generate-webhook-certs.sh

.PHONY: webhook-certs-letsencrypt
webhook-certs-letsencrypt: ## Generate Let's Encrypt certificates for webhook development.
	@echo "Generating Let's Encrypt certificates for webhook development..."
	@echo "Using domain: sbr-webhook.aws.validatedpatterns.io"
	@chmod +x scripts/generate-webhook-certs.sh
	@USE_LETSENCRYPT=true \
	 WEBHOOK_DOMAIN=sbr-webhook.aws.validatedpatterns.io \
	 LETSENCRYPT_EMAIL=$(LETSENCRYPT_EMAIL) \
	 LETSENCRYPT_STAGING=false \
	 scripts/generate-webhook-certs.sh

.PHONY: webhook-certs-staging
webhook-certs-staging: ## Generate Let's Encrypt staging certificates for webhook development.
	@echo "Generating Let's Encrypt staging certificates for webhook development..."
	@echo "Using domain: sbr-webhook.aws.validatedpatterns.io"
	@chmod +x scripts/generate-webhook-certs.sh
	@USE_LETSENCRYPT=true \
	 WEBHOOK_DOMAIN=sbr-webhook.aws.validatedpatterns.io \
	 LETSENCRYPT_EMAIL=$(LETSENCRYPT_EMAIL) \
	 LETSENCRYPT_STAGING=true \
	 scripts/generate-webhook-certs.sh

.PHONY: webhook-certs-self-signed
webhook-certs-self-signed: ## Generate self-signed certificates for webhook development.
	@echo "Generating self-signed certificates for webhook development..."
	@chmod +x scripts/generate-webhook-certs.sh
	@USE_LETSENCRYPT=false scripts/generate-webhook-certs.sh

.PHONY: clean-webhook-certs
clean-webhook-certs: ## Clean up generated webhook certificates.
	@echo "Cleaning up webhook certificates..."
	@rm -rf /tmp/k8s-webhook-server/serving-certs
	@rm -rf /tmp/letsencrypt
	@echo "✅ Webhook certificates cleaned up."

##@ Container Images

# Primary build targets (Quay-first approach)
# Use these for standard development and CI/CD workflows
# Example: make build-images VERSION=5.8.1
# Example: make build-push IMAGE_REGISTRY=my-registry.io/myorg

# PLATFORMS defines the target platforms for multi-platform builds
PLATFORMS ?= linux/arm64,linux/amd64 # Others: linux/s390x,linux/ppc64le
# BUILD_PLATFORM sets the target platform for single-arch builds (build-images).
# Defaults to linux/amd64 so cross-compilation from macOS produces Linux images.
BUILD_PLATFORM ?= linux/amd64

.PHONY: build-operator-image
build-operator-image: manifests generate fmt vet ## Build operator container image.
	@echo "Building operator image: $(QUAY_OPERATOR_NAME):$(IMAGE_TAG)"
	@echo "Git version info will be calculated automatically during build"
	$(CONTAINER_TOOL) build --platform=$(BUILD_PLATFORM) --build-arg OPERATOR_VERSION=$(VERSION) -t ${IMG} .

.PHONY: build-agent-image
build-agent-image: manifests generate fmt vet ## Build agent container image.
	@echo "Building agent image: $(QUAY_AGENT_IMG):$(IMAGE_TAG)"
	@echo "Git version info will be calculated automatically during build"
	$(CONTAINER_TOOL) build --platform=$(BUILD_PLATFORM) --build-arg OPERATOR_VERSION=$(VERSION) -f cmd/sbr-agent/Dockerfile -t ${AGENT_IMG} .

.PHONY: build-multiarch-operator-image
build-multiarch-operator-image: manifests generate fmt vet ## Build multi-platform operator container image.
	@echo "Building multi-platform operator image: $(QUAY_OPERATOR_NAME):$(IMAGE_TAG)"
	@echo "Platforms: $(PLATFORMS)"
	@echo "Git version info will be calculated automatically during build"
	$(CONTAINER_TOOL) build --platform=$(PLATFORMS) --build-arg OPERATOR_VERSION=$(VERSION) -t $(QUAY_OPERATOR_NAME):$(IMAGE_TAG) .

.PHONY: build-multiarch-agent-image
build-multiarch-agent-image: manifests generate fmt vet ## Build multi-platform agent container image.
	@echo "Building multi-platform agent image: $(QUAY_AGENT_IMG):$(IMAGE_TAG)"
	@echo "Platforms: $(PLATFORMS)"
	@echo "Git version info will be calculated automatically during build"
	$(CONTAINER_TOOL) build --platform=$(PLATFORMS) --build-arg OPERATOR_VERSION=$(VERSION) -f cmd/sbr-agent/Dockerfile -t $(QUAY_AGENT_IMG):$(IMAGE_TAG) .

.PHONY: build-images
build-images: build-operator-image build-agent-image ## Build both operator and agent container images.
	@echo "Built SBR Operator images..."
	@echo "Operator: $(QUAY_OPERATOR_NAME):$(IMAGE_TAG)"
	@echo "Agent: $(QUAY_AGENT_IMG):$(IMAGE_TAG)"

.PHONY: build-multiarch-images
build-multiarch-images: build-multiarch-operator-image build-multiarch-agent-image ## Build both operator and agent multi-platform container images.
	@echo "Built multi-platform SBR Operator images..."
	@echo "Operator: $(QUAY_OPERATOR_NAME):$(IMAGE_TAG)"
	@echo "Agent: $(QUAY_AGENT_IMG):$(IMAGE_TAG)"
	@echo "Platforms: $(PLATFORMS)"

.PHONY: push-operator-image
push-operator-image: ## Push operator container image to registry.
	@echo "Pushing operator image: ${IMG}"
	$(CONTAINER_TOOL) push ${IMG}

.PHONY: push-agent-image
push-agent-image: ## Push agent container image to registry.
	@echo "Pushing agent image: ${AGENT_IMG}"
	$(CONTAINER_TOOL) push ${AGENT_IMG}

.PHONY: push-images
push-images: push-operator-image push-agent-image ## Push both operator and agent container images to registry.
	@echo "Pushed SBR images to registry..."

.PHONY: push-multiarch-operator-image
push-multiarch-operator-image: ## Push multi-platform operator container image to registry.
	@echo "Pushing multi-platform operator image: $(QUAY_OPERATOR_NAME):$(IMAGE_TAG)"
	$(CONTAINER_TOOL) manifest push $(QUAY_OPERATOR_NAME):$(IMAGE_TAG)

.PHONY: push-multiarch-agent-image
push-multiarch-agent-image: ## Push multi-platform agent container image to registry.
	@echo "Pushing multi-platform agent image: $(QUAY_AGENT_IMG):$(IMAGE_TAG)"
	$(CONTAINER_TOOL) manifest push $(QUAY_AGENT_IMG):$(IMAGE_TAG)

.PHONY: push-multiarch-images
push-multiarch-images: push-multiarch-operator-image push-multiarch-agent-image ## Push both operator and agent multi-platform container images to registry.
	@echo "Pushed multi-platform SBR images to registry..."

.PHONY: build-push
build-push: update-manifests build-images push-images ## Build and push both operator and agent images to registry.

.PHONY: build-push-multiarch
build-push-multiarch: update-manifests build-multiarch-images push-multiarch-images ## Build and push both operator and agent multi-platform images to registry.

.PHONY: buildx
buildx: build-push-multiarch ## Build and push multi-platform images to registry (alias for build-push-multiarch).
	@echo "✅ Successfully built and pushed multi-platform images!"

##@ Legacy Docker Aliases (Deprecated - Use build-* targets instead)

.PHONY: docker-build
docker-build: build-images ## Legacy alias with IMG support (deprecated - use build-images instead).
	@echo "⚠️  Warning: 'docker-build' is deprecated. Use 'make build-images' instead."

.PHONY: docker-push
docker-push: push-images ## Legacy alias for push-images (deprecated).
	@echo "⚠️  Warning: 'docker-push' is deprecated. Use 'make push-images' instead."

.PHONY: docker-buildx
docker-buildx: buildx ## Legacy alias for buildx (deprecated).
	@echo "⚠️  Warning: 'docker-buildx' is deprecated. Use 'make buildx' instead."

##@ Container (composite)

.PHONY: container-build
container-build: docker-build bundle-build ## Build operator, agent, and bundle images

.PHONY: container-push
container-push: docker-push bundle-push catalog-build catalog-push ## Push operator/agent, bundle, and catalog images

.PHONY: container-build-and-push
container-build-and-push: container-build container-push ## Build and push all images (operator, agent, bundle, catalog)


.PHONY: update-manifests
update-manifests: ## Update all manifests to use current QUAY image references (auto-runs with build-push).
	@echo "Updating manifests with image references..."
	@echo "Operator: $(QUAY_OPERATOR_NAME):$(IMAGE_TAG) aka. $(OPERATOR_SHA)"
	@echo "Agent: $(QUAY_AGENT_IMG):$(IMAGE_TAG)  aka. $(AGENT_SHA)"
	
	# Update agent daemonset manifests
	@for file in deploy/sbr-agent-daemonset*.yaml; do \
		if [ -f "$$file" ]; then \
			echo "Updating $$file..."; \
			sed -i.bak 's|image: quay\.io/medik8s/sbr-agent:.*|image: $(QUAY_AGENT_IMG):$(IMAGE_TAG)|g' "$$file"; \
			rm -f "$$file.bak"; \
		fi; \
	done
	
	# Update sample configs
	@for file in config/samples/*.yaml; do \
		if [ -f "$$file" ] && grep -q 'image:' "$$file"; then \
			echo "Updating $$file..."; \
			sed -i.bak 's|image: "quay\.io/medik8s/sbr-agent:.*"|image: "$(QUAY_AGENT_IMG):$(IMAGE_TAG)"|g' "$$file"; \
			rm -f "$$file.bak"; \
		fi; \
	done
	
	@echo "Manifests updated successfully!"

.PHONY: build-installer
build-installer: update-manifests manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	cd config/manager && $(KUSTOMIZE) edit set image controller=$(QUAY_OPERATOR_NAME):$(IMAGE_TAG)
	$(KUSTOMIZE) build config/default > dist/install.yaml

.PHONY: build-openshift-installer
build-openshift-installer: update-manifests manifests generate kustomize ## Generate a consolidated YAML with CRDs, deployment, and OpenShift SecurityContextConstraints.
	mkdir -p dist
	cd config/manager && $(KUSTOMIZE) edit set image controller=$(QUAY_OPERATOR_NAME):$(IMAGE_TAG)
	$(KUSTOMIZE) build config/openshift-default > dist/install.yaml



##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply -f -

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy
deploy: manifests kustomize envsubst ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && $(KUSTOMIZE) edit set image controller=${IMG}
	$(KUSTOMIZE) build config/default | $(ENVSUBST) | $(KUBECTL) apply -f -

.PHONY: deploy-webhook
deploy-webhook: manifests kustomize envsubst yq ## Deploy the separate webhook-enabled test installation.
	@test -n "$(AGENT_IMG)" && ! [[ '$(AGENT_IMG)' == *'$${'* ]] || { echo "AGENT_IMG must resolve to an image" >&2; exit 1; }
	cd config/manager && $(KUSTOMIZE) edit set image controller=${IMG}
	KUBECTL="$(KUBECTL)" KUSTOMIZE="$(KUSTOMIZE)" ENVSUBST="$(ENVSUBST)" YQ="$(YQ)" \
		bash scripts/deploy-webhook.sh

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/default | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

# Use kubectl, fallback to oc
KUBECTL ?= kubectl
ifeq (,$(shell which kubectl))
KUBECTL=oc
endif

KIND ?= kind

## Default Tool Binaries
ENVTEST_DIR ?= $(LOCALBIN)/setup-envtest
GINKGO_DIR ?= $(LOCALBIN)/ginkgo
YQ_DIR ?= $(LOCALBIN)/yq
KUSTOMIZE_DIR ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN_DIR ?= $(LOCALBIN)/controller-gen
SORT_IMPORTS_DIR ?= $(LOCALBIN)/sort-imports
GOIMPORTS_DIR ?= $(LOCALBIN)/goimports
ENVSUBST_DIR ?= $(LOCALBIN)/envsubst
OPERATOR_SDK ?= $(LOCALBIN)/operator-sdk
OPM ?= $(LOCALBIN)/opm
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint

## Specific Tool Binaries
ENVTEST = $(ENVTEST_DIR)/$(ENVTEST_VERSION)/setup-envtest
GINKGO = $(GINKGO_DIR)/$(GINKGO_VERSION)/ginkgo
KUSTOMIZE = $(KUSTOMIZE_DIR)/$(KUSTOMIZE_VERSION)/kustomize
CONTROLLER_GEN = $(CONTROLLER_GEN_DIR)/$(CONTROLLER_GEN_VERSION)/controller-gen
SORT_IMPORTS = $(SORT_IMPORTS_DIR)/$(SORT_IMPORTS_VERSION)/sort-imports
GOIMPORTS = $(GOIMPORTS_DIR)/$(GOIMPORTS_VERSION)/goimports
ENVSUBST = $(ENVSUBST_DIR)/$(ENVSUBST_VERSION)/envsubst

## Tool Versions
KUSTOMIZE_VERSION ?= v5@v5.8.1
CONTROLLER_GEN_VERSION ?= v0.20.1
#ENVTEST_VERSION is the version of controller-runtime release branch to fetch the envtest setup script (i.e. release-0.20)
ENVTEST_VERSION ?= $(shell go list -m -f "{{ .Version }}" sigs.k8s.io/controller-runtime | awk -F'[v.]' '{printf "release-%d.%d", $$2, $$3}')
#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell go list -m -f "{{ .Version }}" k8s.io/api | awk -F'[v.]' '{printf "1.%d", $$3}')
GOLANGCI_LINT_VERSION ?= v2.1.0
GINKGO_VERSION ?= v2.28.3
# See https://github.com/slintes/sort-imports/releases for the last version
SORT_IMPORTS_VERSION = v0.3.0
# See https://github.com/golang/tools/releases for goimports versions
GOIMPORTS_VERSION ?= v0.48.0
ENVSUBST_VERSION ?= v1.4.3

# OLM tooling versions (aligned with other operators)
OPERATOR_SDK_VERSION ?= v1.42.2
OPM_VERSION ?= v1.66.0

# OLM bundle channels/default (aligned defaults)
CHANNELS ?= stable
DEFAULT_CHANNEL ?= stable

# Validate DEFAULT_CHANNEL is in CHANNELS
# When CHANNELS contains comma-separated values (e.g., "stable,beta"), we need to convert
# commas to spaces for filter to match. We use a variable for the comma because Make treats
# commas as function argument delimiters, causing $(subst ,, ,$(CHANNELS)) to misparse.
comma := ,
ifneq (,$(DEFAULT_CHANNEL))
  ifeq (,$(filter $(DEFAULT_CHANNEL),$(subst $(comma), ,$(CHANNELS))))
    $(error DEFAULT_CHANNEL "$(DEFAULT_CHANNEL)" must be present in CHANNELS "$(CHANNELS)")
  endif
endif

# CSV patch helpers
YQ = $(YQ_DIR)/$(YQ_API_VERSION)-$(YQ_VERSION)/yq
YQ_API_VERSION = v4
YQ_VERSION ?= v4.53.2
# Icon configuration
BLUE_ICON_PATH = "./config/assets/medik8s_blue_icon.png"

DEFAULT_ICON_BASE64 := $(shell base64 < ${BLUE_ICON_PATH} | tr -d '\n')
export ICON_BASE64 ?= ${DEFAULT_ICON_BASE64}

# Derived bundle metadata opts
ifneq ($(origin CHANNELS), undefined)
BUNDLE_CHANNELS := --channels=$(CHANNELS)
endif
ifneq ($(origin DEFAULT_CHANNEL), undefined)
BUNDLE_DEFAULT_CHANNEL := --default-channel=$(DEFAULT_CHANNEL)
endif
BUNDLE_METADATA_OPTS ?= $(BUNDLE_CHANNELS) $(BUNDLE_DEFAULT_CHANNEL)

.PHONY: kustomize
kustomize: ## Download kustomize locally if necessary.
	$(call go-install-tool,$(KUSTOMIZE),$(KUSTOMIZE_DIR),sigs.k8s.io/kustomize/kustomize/$(KUSTOMIZE_VERSION))

.PHONY: envsubst
envsubst: ## Download envsubst locally if necessary.
	$(call go-install-tool,$(ENVSUBST),$(ENVSUBST_DIR),github.com/a8m/envsubst/cmd/envsubst@$(ENVSUBST_VERSION))

.PHONY: controller-gen
controller-gen: ## Download controller-gen locally if necessary.
	$(call go-install-tool,$(CONTROLLER_GEN),$(CONTROLLER_GEN_DIR),sigs.k8s.io/controller-tools/cmd/controller-gen@${CONTROLLER_GEN_VERSION})


.PHONY: envtest ## This library helps write integration tests for your controllers by setting up and starting an instance of etcd and the Kubernetes API server, without kubelet, controller-manager or other components.
envtest: ## Download envtest-setup locally if necessary.
ifneq ($(wildcard $(ENVTEST_DIR)),)
	chmod -R +w $(ENVTEST_DIR)
endif
	$(call go-install-tool,$(ENVTEST),$(ENVTEST_DIR),sigs.k8s.io/controller-runtime/tools/setup-envtest@${ENVTEST_VERSION})

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

.PHONY: ginkgo
ginkgo: ## Download ginkgo locally if necessary.
	$(call go-install-tool,$(GINKGO),$(GINKGO_DIR),github.com/onsi/ginkgo/v2/ginkgo@${GINKGO_VERSION})

.PHONY: sort-imports
sort-imports: ## Download sort-imports locally if necessary.
	$(call go-install-tool,$(SORT_IMPORTS),$(SORT_IMPORTS_DIR),github.com/slintes/sort-imports@$(SORT_IMPORTS_VERSION))

.PHONY: goimports
goimports: ## Download goimports locally if necessary.
	$(call go-install-tool,$(GOIMPORTS),$(GOIMPORTS_DIR),golang.org/x/tools/cmd/goimports@$(GOIMPORTS_VERSION))

# go-install-tool will delete old package $2, then 'go install' any package $3 to $1.
define go-install-tool
@[ -f $(1) ]|| { \
	set -e ;\
	rm -rf $(2) ;\
	TMP_DIR=$$(mktemp -d) ;\
	cd $$TMP_DIR ;\
	go mod init tmp ;\
	BIN_DIR=$$(dirname $(1)) ;\
	mkdir -p $$BIN_DIR ;\
	echo "Downloading $(3)" ;\
	GOBIN=$$BIN_DIR GOFLAGS='' go install $(3) ;\
	rm -rf $$TMP_DIR ;\
}
endef

##@ OLM Bundle & Catalog

# CSV path for post-generation edits if needed
CSV ?= ./bundle/manifests/$(OPERATOR_NAME).clusterserviceversion.yaml

.PHONY: bundle
bundle: manifests operator-sdk kustomize yq ## Generate OLM bundle manifests and metadata, then validate
	cd config/manager && $(KUSTOMIZE) edit set image controller=$(IMG)
	$(KUSTOMIZE) build config/manifests | envsubst '$$AGENT_IMG' | $(OPERATOR_SDK) generate bundle -q --manifests --metadata --overwrite --version $(VERSION) $(BUNDLE_METADATA_OPTS)
	# OLM creates the Service, so the SDK cannot infer the deployment and ports from a Service input.
	$(YQ) -i '.spec.install.spec.deployments[0].name as $$deployment | .spec.webhookdefinitions[] |= (.deploymentName = $$deployment | .containerPort = 443 | .targetPort = 9443)' $(CSV)
	$(MAKE) bundle-validate

.PHONY: bundle-validate
bundle-validate: operator-sdk ## Validate bundle directory
	$(OPERATOR_SDK) bundle validate ./bundle --select-optional suite=operatorframework

.PHONY: bundle-build
bundle-build: bundle ## Build bundle image
	$(MAKE) bundle-update
	@echo "Building bundle image: ${BUNDLE_IMG}"
	$(CONTAINER_TOOL) build --platform=$(BUILD_PLATFORM) -f bundle.Dockerfile -t ${BUNDLE_IMG} .

.PHONY: bundle-push
bundle-push: ## Push bundle image
	@echo "Pushing bundle image: ${BUNDLE_IMG}"
	$(CONTAINER_TOOL) push ${BUNDLE_IMG}

# Add olm.channel entries for each channel in CHANNELS.
# replaces and skipRange are emitted whenever their versions are set, so the generated catalog
# always has a valid upgrade edge from an older installed version
.PHONY: add_channel_entry_for_the_bundle
add_channel_entry_for_the_bundle:
	@for channel in $(shell echo ${CHANNELS} | tr ',' ' '); do \
		echo "---" >> ${CATALOG_INDEX}; \
		echo "schema: olm.channel" >> ${CATALOG_INDEX}; \
		echo "package: ${OPERATOR_NAME}" >> ${CATALOG_INDEX}; \
		echo "name: $$channel" >> ${CATALOG_INDEX}; \
		echo "entries:" >> ${CATALOG_INDEX}; \
		echo "  - name: ${OPERATOR_NAME}.v${VERSION}" >> ${CATALOG_INDEX}; \
		if [ -n "${PREVIOUS_VERSION}" ]; then \
			if [ "${PREVIOUS_VERSION}" = "${VERSION}" ]; then \
				echo "Error: PREVIOUS_VERSION must differ from VERSION"; \
				exit 1; \
			fi; \
			echo "    replaces: ${OPERATOR_NAME}.v${PREVIOUS_VERSION}" >> ${CATALOG_INDEX}; \
		fi; \
		if [ -n "${SKIP_RANGE_LOWER}" ]; then \
			if [ "${SKIP_RANGE_LOWER}" = "${VERSION}" ] || ! printf '%s\n' "${SKIP_RANGE_LOWER}" "${VERSION}" | sort -V -C 2>/dev/null; then \
				echo "Error: VERSION (${VERSION}) must be greater than SKIP_RANGE_LOWER (${SKIP_RANGE_LOWER})"; \
				exit 1; \
			fi; \
			echo "    skipRange: '>=${SKIP_RANGE_LOWER} <${VERSION}'" >> ${CATALOG_INDEX}; \
		fi; \
	done

.PHONY: catalog-build
catalog-build: opm ## Build a file-based catalog image.
	# Remove the catalog directory and Dockerfile
	-rm -r ${CATALOG_DIR} ${CATALOG_DOCKERFILE}
	@mkdir -p ${CATALOG_DIR}
	$(OPM) generate dockerfile ${CATALOG_DIR}
	$(OPM) init ${OPERATOR_NAME} \
		--default-channel=${DEFAULT_CHANNEL} \
		--description=./README.md \
		--icon=${BLUE_ICON_PATH} \
		--output yaml \
		> ${CATALOG_INDEX}
	$(OPM) render ${BUNDLE_IMG} --output yaml >> ${CATALOG_INDEX}
	$(MAKE) add_channel_entry_for_the_bundle
	$(OPM) validate ${CATALOG_DIR}
	$(CONTAINER_TOOL) build . -f ${CATALOG_DOCKERFILE} -t ${CATALOG_IMG}
	# Clean up the catalog directory and Dockerfile
	rm -r ${CATALOG_DIR} ${CATALOG_DOCKERFILE}

.PHONY: catalog-push
catalog-push: ## Push catalog image
	$(CONTAINER_TOOL) push ${CATALOG_IMG}

.PHONY: add-replaces-field
add-replaces-field: ## Add replaces to CSV for versioned builds
	@if [ -n "$(PREVIOUS_VERSION)" ] && [ "$(PREVIOUS_VERSION)" = "$(VERSION)" ]; then \
		echo "Error: PREVIOUS_VERSION must differ from VERSION"; \
		exit 1; \
	fi
	sed -i.bak '/^  replaces:.*/d' ${CSV} && rm -f ${CSV}.bak
	@if [ -n "$(PREVIOUS_VERSION)" ]; then \
		sed -i.bak -e "$$(printf '/^  version: $(VERSION)$$/a\\\n  replaces: $(OPERATOR_NAME).v$(PREVIOUS_VERSION)\n')" ${CSV} && rm -f ${CSV}.bak; \
	fi

.PHONY: bundle-reset
bundle-reset: ## Revert all version or build date related changes
	$(MAKE) bundle VERSION=$(DEFAULT_VERSION)
	$(MAKE) add-replaces-field VERSION=$(DEFAULT_VERSION)
	sed -i.bak "s|olm.skipRange: .*|olm.skipRange: '>=${SKIP_RANGE_LOWER} <$(DEFAULT_VERSION)'|;" ${CSV} && rm -f ${CSV}.bak
	@# empty creation date
	sed -i.bak 's|createdAt: .*|createdAt: ""|;' ${CSV} && rm -f ${CSV}.bak
	$(MAKE) bundle-validate VERSION=$(DEFAULT_VERSION)

.PHONY: operator-sdk
operator-sdk: $(OPERATOR_SDK) ## Download operator-sdk locally if necessary.
$(OPERATOR_SDK): | $(LOCALBIN)
	@{ \
	set -e ;\
	OS=$$(go env GOOS) && ARCH=$$(go env GOARCH) ;\
	URL="https://github.com/operator-framework/operator-sdk/releases/download/$(OPERATOR_SDK_VERSION)/operator-sdk_$${OS}_$${ARCH}"; \
	echo "Downloading $$URL"; \
	curl -sSLo $(OPERATOR_SDK) "$$URL"; \
	chmod +x $(OPERATOR_SDK); \
	}

.PHONY: opm
opm: $(OPM) ## Download opm locally if necessary.
$(OPM): $(LOCALBIN)
	@{ \
	set -e ;\
	OS=$$(go env GOOS) && ARCH=$$(go env GOARCH) ;\
	URL="https://github.com/operator-framework/operator-registry/releases/download/$(OPM_VERSION)/$${OS}-$${ARCH}-opm"; \
	echo "Downloading $$URL"; \
	curl -sSLo $(OPM) "$$URL"; \
	chmod +x $(OPM); \
	}

.PHONY: yq
yq: ## Download yq locally if necessary.
	$(call go-install-tool,$(YQ),$(YQ_DIR), github.com/mikefarah/yq/$(YQ_API_VERSION)@$(YQ_VERSION))

.PHONY: bundle-update
bundle-update: yq ## Patch CSV with image, icon and skipRange
	@echo "Patching CSV: ${CSV}"
	@# set container image annotation
	$(YQ) -i '.metadata.annotations.containerImage = "$(IMG)"' ${CSV}
	@# set icon
	$(YQ) -i '.spec.icon[0].base64data = "$(ICON_BASE64)"' ${CSV}
	@# set skipRange
	@if [ -n "${SKIP_RANGE_LOWER}" ]; then \
		if [ "${SKIP_RANGE_LOWER}" = "${VERSION}" ] || ! printf '%s\n' "${SKIP_RANGE_LOWER}" "${VERSION}" | sort -V -C 2>/dev/null; then \
			echo "Error: VERSION (${VERSION}) must be greater than SKIP_RANGE_LOWER (${SKIP_RANGE_LOWER})"; \
			exit 1; \
		fi; \
		$(YQ) -i '.metadata.annotations."olm.skipRange" = ">=$(SKIP_RANGE_LOWER) <$(VERSION)"' ${CSV}; \
	else \
		$(YQ) -i 'del(.metadata.annotations."olm.skipRange")' ${CSV}; \
	fi
	$(MAKE) add-replaces-field
	$(MAKE) bundle-validate

.PHONY: add-ocp-annotations
add-ocp-annotations: yq ## Add OCP annotations
	$(YQ) -i '.metadata.annotations."operators.openshift.io/valid-subscription" = "[\"OpenShift Kubernetes Engine\", \"OpenShift Container Platform\", \"OpenShift Platform Plus\"]"' ${CSV}
	# infrastructure annotations, see https://docs.engineering.redhat.com/display/CFC/Best_Practices
	$(YQ) -i '.metadata.annotations."features.operators.openshift.io/disconnected" = "true"' ${CSV}
	$(YQ) -i '.metadata.annotations."features.operators.openshift.io/fips-compliant" = "false"' ${CSV}
	$(YQ) -i '.metadata.annotations."features.operators.openshift.io/proxy-aware" = "false"' ${CSV}
	$(YQ) -i '.metadata.annotations."features.operators.openshift.io/tls-profiles" = "true"' ${CSV}
	$(YQ) -i '.metadata.annotations."features.operators.openshift.io/token-auth-aws" = "false"' ${CSV}
	$(YQ) -i '.metadata.annotations."features.operators.openshift.io/token-auth-azure" = "false"' ${CSV}
	$(YQ) -i '.metadata.annotations."features.operators.openshift.io/token-auth-gcp" = "false"' ${CSV}

.PHONY: bundle-k8s
bundle-k8s: bundle ## Build community bundle for Kubernetes
	$(MAKE) bundle-update
	$(MAKE) add-community-edition-to-display-name

.PHONY: bundle-okd
bundle-okd: bundle ## Build community bundle for OKD
	$(MAKE) bundle-update
	$(MAKE) add-community-edition-to-display-name
	$(MAKE) add-replaces-field
	echo -e "\n  # Annotations for OCP\n  com.redhat.openshift.versions: \"v$(OCP_VERSION)\"" >> bundle/metadata/annotations.yaml

.PHONY: bundle-ocp
bundle-ocp: bundle ## Build bundle for OCP
	$(MAKE) bundle-update
	$(MAKE) add-replaces-field
	$(MAKE) add-ocp-annotations
	echo -e "\n  # Annotations for OCP\n  com.redhat.openshift.versions: \"v$(OCP_VERSION)\"" >> bundle/metadata/annotations.yaml

.PHONY: add-community-edition-to-display-name
add-community-edition-to-display-name: ## Add community edition suffix to display name
	sed -i.bak 's|displayName: Storage-Based Remediation.*|displayName: Storage-Based Remediation - Community Edition|' ${CSV} && rm -f ${CSV}.bak

.PHONY: full-gen
full-gen: go-verify manifests  generate manifests fmt bundle fix-imports bundle-reset ## generates all automatically generated content

# Shared dev environment
# Uses a local sibling checkout if available (e.g. ../tools),
# otherwise downloads the tools repo into .tools/ on first dev-* target use.
TOOLS_DIR ?= $(shell cd .. && pwd)/tools
DEV_MK := $(TOOLS_DIR)/dev/dev.mk
ifeq ($(wildcard $(DEV_MK)),)
  TOOLS_DIR := $(shell pwd)/.tools
  DEV_MK := $(TOOLS_DIR)/dev/dev.mk
endif
-include $(DEV_MK)
ifeq ($(wildcard $(DEV_MK)),)
dev-%:
	@echo "Downloading medik8s/tools into $(TOOLS_DIR)..."
	@if [ -d $(TOOLS_DIR) ]; then \
		if [ -f $(TOOLS_DIR)/.managed-by-makefile ]; then \
			echo "  Removing stale $(TOOLS_DIR)..."; rm -rf $(TOOLS_DIR); \
		else \
			echo "Error: $(TOOLS_DIR) exists but was not created by this Makefile (missing .managed-by-makefile sentinel)."; \
			echo "       Remove it manually or set TOOLS_DIR to a valid medik8s/tools checkout."; exit 1; \
		fi; \
	fi
	@git clone --depth 1 https://github.com/medik8s/tools.git $(TOOLS_DIR)
	@touch $(TOOLS_DIR)/.managed-by-makefile
	@test -f $(DEV_MK) || { echo "Error: $(DEV_MK) not found after clone."; exit 1; }
	@$(MAKE) $@
endif
