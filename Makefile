# SPDX-FileCopyrightText: 2026 Petr Vanek
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The same targets run locally and in CI, so a green `make check` here means
# a green build there.

BINARY  := bin/slonisko-mcp
PACKAGE := github.com/pvanek/slonisko-mcp
VERSION ?=
LDFLAGS := $(if $(VERSION),-X $(PACKAGE)/internal/version.Version=$(VERSION))
IMAGE   ?= slonisko-mcp:$(or $(VERSION),dev)

.PHONY: all build image test test-short vet fmt fmt-check check clean

all: check build

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/slonisko-mcp

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

# Tests that need a server start a postgres:18 container, so Docker must run.
test:
	go test -race ./...

# Everything that needs no server.
test-short:
	go test -race -short ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

# gofmt -l lists what it would change and still exits 0, so fail on output.
fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "Not gofmt'ed:"; echo "$$out"; exit 1; fi

check: fmt-check vet test

clean:
	rm -rf bin dist coverage.out
