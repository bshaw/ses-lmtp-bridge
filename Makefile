# SPDX-License-Identifier: MIT
# `make lint test build` runs exactly what the ci workflow's go job runs.

GO      ?= go
# Stamp a version only on an exact release tag; otherwise Go records a VCS pseudo-version itself.
VERSION ?= $(shell git describe --tags --exact-match --match 'v*' 2>/dev/null)
LDFLAGS := -s -w $(if $(VERSION),-X main.version=$(VERSION))

GOFLAGS += -mod=readonly
export GOFLAGS

.PHONY: all lint test build

all: lint test build

lint:
	$(GO) mod tidy -diff
	$(GO) vet ./...
	$(GO) fix -diff ./...
	scripts/golangci-lint fmt --diff ./...
	scripts/golangci-lint run ./...
	scripts/lint-policy

test:
	$(GO) test -race -shuffle=on -count=1 ./...

build:
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags='$(LDFLAGS)' -o bin/ses-lmtp-bridge ./cmd/ses-lmtp-bridge
	./bin/ses-lmtp-bridge --version
