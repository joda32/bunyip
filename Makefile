GO      ?= go
BIN     := bin/bunyip
DB      ?= bunyip.sqlite
FIXTURE := testdata/fixtures/synthetic.json

.PHONY: all build test test-short cover bench vet fmt fixture-db real-db keygen bundle release clean

all: vet test build

# CGO is not needed (pure-Go SQLite driver), so the binary is static and
# cross-compiles with GOOS/GOARCH.
build:
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN) ./cmd/bunyip

test:
	$(GO) test ./...

# Skips the test that builds the binary.
test-short:
	$(GO) test -short ./...

cover:
	$(GO) test -cover ./...

# Builds a ~100k CVE / ~500k rule synthetic database first (takes ~30s).
bench:
	$(GO) test -run '^$$' -bench . -benchtime 20x ./internal/matcher/

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal schema data

# Create (or replace) a database loaded with the SYNTHETIC fixture.
fixture-db: build
	$(BIN) --db $(DB) db init --fixture $(FIXTURE) --force

# Build a REAL database from upstream sources (needs Internet access): NVD +
# CISA KEV + EPSS + exploits/Nuclei/GitHub-PoCs + OSV distros/packages +
# endoflife.date + CVEListV5 fallback + webappanalyzer. Sources are cached in
# .cache/feeds and only re-downloaded when they change.
real-db: build
	$(BIN) --db $(DB) update --cache .cache/feeds

# Signing key for transport bundles (once; keep the private key on the build machine).
KEY ?= bunyip-signing.key
PUB ?= bunyip-signing.pub
keygen: build
	$(BIN) bundle keygen --key $(KEY) --pub $(PUB)

# Signed transport bundle of $(DB) for the offline side (see docs/deployment.md).
BUNDLE ?= bunyip-$(shell date -u +%F).tar.gz
bundle: build
	$(BIN) --db $(DB) bundle create --key $(KEY) --out $(BUNDLE)

# Build release archives into dist/. Override VERSION (default: git describe)
# and PLATFORMS (space-separated GOOS/GOARCH list, default: host-ish linux/amd64).
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PLATFORMS ?= linux/amd64
release:
	scripts/release.sh "$(VERSION)" $(PLATFORMS)

clean:
	rm -rf bin dist
