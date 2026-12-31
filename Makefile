# Gencore NGFW — top-level developer entry points
# go on PATH (CI's setup-go), else the local toolchain under ~/.local/go.
GO      ?= $(shell command -v go 2>/dev/null || echo $(HOME)/.local/go/bin/go)
PNPM    ?= pnpm
SITE    ?= site
DOCS_VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null || echo dev)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/gencore/ngfw/agent/internal/version.Version=$(VERSION) \
           -X github.com/gencore/ngfw/agent/internal/version.Commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo none)

.PHONY: all tidy fmt lint test fuzz build appliance agent central release-tool central-image pg-test web web-build schema ch-validate sbom scan docs-check remaining-work docsite oui clean live conformance conformance-v2 conformance-v2-enforce e2e

all: fmt lint test build

tidy:
	$(GO) mod tidy

fmt:
	$(GO) fmt ./...

lint:
	$(GO) vet ./...

test:
	$(GO) test -race -count=1 ./...

fuzz: ## every fuzz target, FUZZTIME each (default 60s); SEC-03
	GO=$(GO) tools/fuzz.sh $(or $(FUZZTIME),60s)

build: agent central release-tool

central: web-build ## Gencore Central binary with the web UI embedded
	mkdir -p bin && $(GO) build -trimpath -ldflags "-X main.version=$(VERSION)" -o bin/gencore-central ./central/cmd/gencore-central

release-tool: ## gencore-release (TUF repository and publishing; ADR-0022)
	mkdir -p bin && $(GO) build -trimpath -o bin/gencore-release ./central/cmd/gencore-release

central-image: ## Gencore Central container image
	docker build -f central/Dockerfile --build-arg VERSION=$(VERSION) -t gencore/central:$(VERSION) .

pg-test: ## Central tests against a throwaway PostgreSQL 18 container
	docker rm -f gencore-pg-it >/dev/null 2>&1 || true
	docker run -d --name gencore-pg-it -e POSTGRES_PASSWORD=it -e POSTGRES_DB=central -p 127.0.0.1:15432:5432 postgres:18-alpine >/dev/null
	until docker exec gencore-pg-it pg_isready -U postgres -d central >/dev/null 2>&1; do sleep 1; done; sleep 1
	GENCORE_PG_URL=postgres://postgres:it@127.0.0.1:15432/central $(GO) test -race -count=1 ./central/...; rc=$$?; docker rm -f gencore-pg-it >/dev/null; exit $$rc

live: ## data-plane tests against a disposable VPP (start it with tools/vpp-dev/vpp-dev.sh <debs>)
	GENCORE_VPP_CONTAINER=gc-vpp GENCORE_VPP_SOCKET=$$(tools/vpp-dev/vpp-dev.sh socket) $(GO) test -count=1 -run 'TestLive' ./agent/internal/vpprender/

conformance: ## firewall and NAT conformance suite (FW-07) against the disposable VPP
	GENCORE_VPP_CONTAINER=gc-vpp GENCORE_VPP_SOCKET=$$(tools/vpp-dev/vpp-dev.sh socket) $(GO) test -count=1 -v -run 'TestLiveConformance' ./agent/internal/vpprender/

conformance-v2: ## the conformance suite with gfw v2 judging in shadow mode (ADR-0130): no verdict may change
	GENCORE_CONFORMANCE_ENGINE=v2-shadow GENCORE_VPP_CONTAINER=gc-vpp GENCORE_VPP_SOCKET=$$(tools/vpp-dev/vpp-dev.sh socket) $(GO) test -count=1 -v -run 'TestLiveConformance' ./agent/internal/vpprender/

conformance-v2-enforce: ## the conformance suite with gfw v2 enforcing alone (FW-10, ADR-0139): stage 1's verdicts
	GENCORE_CONFORMANCE_ENGINE=v2 GENCORE_VPP_CONTAINER=gc-vpp GENCORE_VPP_SOCKET=$$(tools/vpp-dev/vpp-dev.sh socket) $(GO) test -count=1 -v -run 'TestLiveConformance' ./agent/internal/vpprender/

appliance: web-build agent ## agent binary with the web UI embedded (web/dist)

agent:
	mkdir -p bin && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/gencore-agent ./agent/cmd/gencore-agent

oui: ## download the IEEE MA-L listing and rebuild pkg/oui's table (ADR-0154; before each release)
	curl -fsSL -A "Mozilla/5.0 (compatible; gencore-build)" -o $${TMPDIR:-/tmp}/oui.csv https://standards-oui.ieee.org/oui/oui.csv
	$(GO) run ./tools/oui-gen -in $${TMPDIR:-/tmp}/oui.csv -out pkg/oui/ma-l.tsv.gz

schema: ## regenerate committed JSON Schemas (policy, appliance config) and the agent and Central OpenAPI documents
	$(GO) run ./pkg/policy/cmd/policy-schema > pkg/policy/schema/policy.schema.json
	$(GO) run ./pkg/appconfig/cmd/appconfig-schema > pkg/appconfig/schema/config.schema.json
	$(GO) run ./agent/cmd/gencore-agent openapi > api/openapi/agent.v1.json
	$(GO) run ./central/cmd/gencore-central openapi > api/openapi/central.v1.json

web:
	cd web && $(PNPM) install && $(PNPM) dev

e2e: appliance ## end-to-end UI tests in the Playwright container (UI-10); E2E_ARGS=--update-snapshots to refresh screenshots
	web/e2e/run.sh $(E2E_ARGS)

web-build:
	cd web && $(PNPM) install --frozen-lockfile && $(PNPM) build

ch-validate: ## apply ClickHouse migrations against a throwaway container
	tools/ch-validate.sh

sbom: ## CycloneDX SBOM of the source tree (needs syft)
	syft dir:. -o cyclonedx-json > sbom.cdx.json

scan: sbom ## CVE scan of the SBOM with the CI policy (needs grype)
	grype sbom:sbom.cdx.json --config .grype.yaml

docsite: ## build the versioned documentation site into $(SITE)/$(DOCS_VERSION) (DOC-01, ADR-0156)
	mkdir -p $(SITE)
	docker run --rm -v "$(CURDIR):/w:ro" -v "$(abspath $(SITE)):/out" -e VERSION=$(DOCS_VERSION) -e OUT=/out \
	  mcr.microsoft.com/playwright:v1.49.1-noble sh -c \
	  'cd /tmp && npm i --no-save marked@15.0.4 >/dev/null 2>&1 && cp /w/tools/docsite/build.mjs . && node build.mjs'

docs-check:
	@grep -rl "TODO(" docs && exit 1 || echo "docs ok"
	@python3 -I tools/plan/remaining-work.py --check

remaining-work: ## regenerate the counts and open tasks of docs/plan/12-remaining-work.md
	python3 -I tools/plan/remaining-work.py

clean:
	rm -rf bin web/dist

include tools/lab/Makefile.inc
