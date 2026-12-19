# SPDX-License-Identifier: MIT
# `make lint test cover build` runs exactly what the ci workflow's go job runs; `make integration` and
# `make e2e` run its integration and e2e jobs, which need podman or docker (design §10).

GO      ?= go
# Stamp a version only on an exact release tag; otherwise Go records a VCS pseudo-version itself.
VERSION ?= $(shell git describe --tags --exact-match --match 'v*' 2>/dev/null)
LDFLAGS := -s -w $(if $(VERSION),-X main.version=$(VERSION))

GOFLAGS += -mod=readonly
export GOFLAGS

ENGINE     ?= $(or $(SESLMTP_CONTAINER_ENGINE),$(if $(shell command -v podman),podman,docker))
E2E_IMAGE  := localhost/ses-lmtp-bridge:e2e

.PHONY: all lint test cover build integration image e2e

all: lint test cover build

lint:
	$(GO) mod tidy -diff
	$(GO) vet -tags integration,e2e ./...
	$(GO) fix -diff -tags integration,e2e ./...
	scripts/golangci-lint fmt --diff ./...
	scripts/golangci-lint run --build-tags integration,e2e ./...
	scripts/lint-policy

test:
	mkdir -p bin
	$(GO) test -race -shuffle=on -count=1 -coverprofile=bin/cover.out ./...

# Checks the profile `make test` wrote against coverage-thresholds.txt (design §10).
cover:
	scripts/coverage bin/cover.out

integration:
	$(GO) test -tags integration -race -shuffle=on -count=1 ./...

build:
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags='$(LDFLAGS)' -o bin/ses-lmtp-bridge ./cmd/ses-lmtp-bridge
	./bin/ses-lmtp-bridge --version

# The image for this machine's architecture, loaded into the container engine as $(E2E_IMAGE).
image:
	VERSION='$(VERSION)' KO_DOCKER_REPO=localhost/ses-lmtp-bridge scripts/ko build --bare --tags e2e --platform linux/$$($(GO) env GOARCH) \
		--push=false --tarball bin/image.tar ./cmd/ses-lmtp-bridge
	$(ENGINE) load --input bin/image.tar

e2e: image
	SESLMTP_E2E_IMAGE=$(E2E_IMAGE) SESLMTP_CONTAINER_ENGINE=$(ENGINE) \
		$(GO) test -tags e2e -race -shuffle=on -count=1 ./test/e2e/...
