.PHONY: all build install site site-serve test test-golden testdata record-cassette fmt lint vet clean release samples demo-gif demo-scan-gif docker

MODULE   := github.com/falc0n-researcher/depfuse-oss
BINARY   := depfuse
CMD      := ./cmd/depfuse
BIN_DIR  := bin
DIST_DIR := dist

VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0-dev")
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE     ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS  := -ldflags "-s -w \
	-X $(MODULE)/internal/version.Version=$(VERSION) \
	-X $(MODULE)/internal/version.Commit=$(COMMIT) \
	-X $(MODULE)/internal/version.Date=$(DATE)"

GO       := go
GOFLAGS  ?=

all: build

build:
	@mkdir -p $(BIN_DIR)
	$(GO) build $(GOFLAGS) $(LDFLAGS) -o $(BIN_DIR)/$(BINARY) $(CMD)

install:
	$(GO) install $(LDFLAGS) $(CMD)

test: testdata
	$(GO) test $(GOFLAGS) ./... -count=1 -race

test-golden: testdata
	$(GO) test $(GOFLAGS) ./internal/resolve/... ./internal/scan/... -run Golden -count=1 -race

testdata:
	@if [ ! -f testdata/intel.db ]; then \
		echo "Generating testdata/intel.db..."; \
		$(GO) run ./cmd/seed-testdata; \
	fi

# Re-record testdata/cassettes/seed.json.gz from live OSV and npm registry APIs.
# Tests replay this cassette, so they never touch the network.
record-cassette:
	rm -f testdata/cassettes/seed.json.gz testdata/intel.db
	DEPFUSE_CASSETTE=record $(GO) test ./... -count=1 -p 1
	rm -f testdata/intel.db

fmt:
	@gofmt -w -s $$(find . -name '*.go' -not -path './internal/third_party/*' -not -path './.git/*')

lint: fmt vet

vet:
	$(GO) vet ./...

# Website (docs + advisory coverage) -> site/_site. site-serve previews it locally.
site:
	$(GO) run ./cmd/build-site

site-serve:
	$(GO) run ./cmd/build-site -base-url http://localhost:8765
	cd site/_site && python3 -m http.server 8765

# SOURCE_DATE_EPOCH pins the scan clock so samples only change when output does.
samples: export SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct)
samples: build testdata
	DEPFUSE_OFFLINE=1 DEPFUSE_SKIP_AUTO_COLLECT=1 DEPFUSE_INTEL_DB=./testdata/intel.db \
		./bin/depfuse scan demo_package/ --format html --out-dir samples --quiet
	mv samples/report.html samples/scan.html
	DEPFUSE_OFFLINE=1 DEPFUSE_SKIP_AUTO_COLLECT=1 DEPFUSE_INTEL_DB=./testdata/intel.db \
		./bin/depfuse package next@15.1.0 --format html --out-dir samples --quiet
	mv samples/report-package.html samples/package.html
	DEPFUSE_OFFLINE=1 DEPFUSE_SKIP_AUTO_COLLECT=1 DEPFUSE_INTEL_DB=./testdata/intel.db \
		./bin/depfuse cve CVE-2025-29927 --format html --out-dir samples --quiet
	mv samples/report-cve.html samples/cve.html
	@rm -f samples/report.md samples/report-package.md samples/report-cve.md
	@echo "Samples updated in samples/"

demo-gif: build testdata
	@command -v asciinema >/dev/null || { echo "asciinema required: brew install asciinema"; exit 1; }
	@command -v agg >/dev/null || { echo "agg required: brew install agg"; exit 1; }
	asciinema rec --overwrite --command './scripts/record-package-demo.sh' \
		--title 'depfuse package express@4.17.1 --depth 2' --idle-time-limit 1 \
		--window-size 140x48 \
		assets/depfuse-package-express.cast
	agg --theme monokai --cols 140 --rows 48 --font-size 12 --speed 1 \
		--idle-time-limit 1 --fps-cap 20 --last-frame-duration 4 \
		assets/depfuse-package-express.cast \
		assets/depfuse-package-express.gif
	@echo "Demo GIF updated: assets/depfuse-package-express.gif"

# README recording: first run on the 23-version compromised test.
# Set DEPFUSE_BUNDLE_URL to a local bundle until a release publishes one.
demo-scan-gif: build
	@command -v asciinema >/dev/null || { echo "asciinema required: brew install asciinema"; exit 1; }
	@command -v agg >/dev/null || { echo "agg required: brew install agg"; exit 1; }
	asciinema rec --overwrite --command './scripts/record-scan-demo.sh' \
		--title 'depfuse scan testdata/compromised-23' --idle-time-limit 3 \
		--window-size 140x48 \
		assets/depfuse-scan-compromised.cast
	agg --theme monokai --cols 140 --rows 48 --font-size 12 --speed 1 \
		--idle-time-limit 3 --fps-cap 20 --last-frame-duration 5 \
		assets/depfuse-scan-compromised.cast \
		assets/depfuse-scan-compromised.gif
	@echo "Demo GIF updated: assets/depfuse-scan-compromised.gif"

clean:
	rm -rf $(BIN_DIR)/ $(DIST_DIR)/ site/_site

docker:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg DATE=$(DATE) \
		-t depfuse:$(VERSION) \
		-t depfuse:latest .

# Real releases are built by .github/workflows/release.yml on a v* tag.
# This builds the same archives locally without signing or publishing.
release:
	@command -v goreleaser >/dev/null || { echo "goreleaser v2 required: https://goreleaser.com/install/"; exit 1; }
	goreleaser check
	goreleaser release --snapshot --clean --skip=publish,sign,sbom,docker

.DEFAULT_GOAL := build
