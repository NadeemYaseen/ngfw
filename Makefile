# Gencore NGFW — top-level developer entry points
GO      ?= $(HOME)/.local/go/bin/go
PNPM    ?= pnpm
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/gencore/ngfw/agent/internal/version.Version=$(VERSION) \
           -X github.com/gencore/ngfw/agent/internal/version.Commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo none)

.PHONY: all tidy fmt lint test build appliance agent web web-build schema ch-validate sbom scan docs-check clean

all: fmt lint test build

tidy:
	$(GO) mod tidy

fmt:
	$(GO) fmt ./...

lint:
	$(GO) vet ./...

test:
	$(GO) test -race -count=1 ./...

build: agent

appliance: web-build agent ## agent binary with the web UI embedded (web/dist)

agent:
	mkdir -p bin && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/gencore-agent ./agent/cmd/gencore-agent

schema: ## regenerate committed JSON Schemas (policy, appliance config) and the agent OpenAPI document
	$(GO) run ./pkg/policy/cmd/policy-schema > pkg/policy/schema/policy.schema.json
	$(GO) run ./pkg/appconfig/cmd/appconfig-schema > pkg/appconfig/schema/config.schema.json
	$(GO) run ./agent/cmd/gencore-agent openapi > api/openapi/agent.v1.json

web:
	cd web && $(PNPM) install && $(PNPM) dev

web-build:
	cd web && $(PNPM) install --frozen-lockfile && $(PNPM) build

ch-validate: ## apply ClickHouse migrations against a throwaway container
	tools/ch-validate.sh

sbom: ## CycloneDX SBOM of the source tree (needs syft)
	syft dir:. -o cyclonedx-json > sbom.cdx.json

scan: sbom ## CVE scan of the SBOM with the CI policy (needs grype)
	grype sbom:sbom.cdx.json --config .grype.yaml

docs-check:
	@grep -rl "TODO(" docs && exit 1 || echo "docs ok"

clean:
	rm -rf bin web/dist

include tools/lab/Makefile.inc
