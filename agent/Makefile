# Zenstier agent build.
# Go is not required on the host: everything runs in the golang container.

VERSION ?= 0.1.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GOIMAGE ?= golang:alpine
# Base64 ed25519 public key that signs releases (pnpm agent:release keygen).
# Empty builds an agent that refuses every remote self-update.
UPDATE_PUBKEY ?= $(shell cat keys/agent-release.pub 2>/dev/null)

LDFLAGS = -s -w \
  -X github.com/zenstier/agent/internal/buildinfo.Version=$(VERSION) \
  -X github.com/zenstier/agent/internal/buildinfo.Commit=$(COMMIT) \
  -X github.com/zenstier/agent/internal/buildinfo.Date=$(DATE) \
  -X github.com/zenstier/agent/internal/buildinfo.UpdatePublicKey=$(UPDATE_PUBKEY)

DOCKER_RUN = docker run --rm \
  -v $(CURDIR):/src -w /src \
  -v zenstier-gomod:/go/pkg/mod \
  -v zenstier-gocache:/root/.cache/go-build \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  $(GOIMAGE)

# The race detector needs cgo: gcc is added to the image when missing.
RACEIMAGE ?= $(GOIMAGE)
# Packages with goroutines sharing state; the pty manager especially.
RACEPKGS ?= ./internal/pty/... ./internal/dispatch/... ./internal/executor/... ./internal/logs/... ./internal/spool/...

.PHONY: all build build-all test test-race vet tidy fmt fmt-check clean checksums

all: build-all checksums

tidy:
	$(DOCKER_RUN) go mod tidy

vet:
	$(DOCKER_RUN) go vet ./...

fmt:
	$(DOCKER_RUN) gofmt -w .

# Fails listing the files that gofmt would change.
fmt-check:
	$(DOCKER_RUN) sh -c 'out=$$(gofmt -l .); [ -z "$$out" ] || { echo "$$out"; exit 1; }'

test:
	$(DOCKER_RUN) go test ./...

test-race:
	docker run --rm -v $(CURDIR):/src -w /src \
	  -v zenstier-gomod:/go/pkg/mod -v zenstier-gocache-race:/root/.cache/go-build \
	  -e CGO_ENABLED=1 -e GOFLAGS=-buildvcs=false \
	  $(RACEIMAGE) sh -c 'command -v gcc >/dev/null || apk add --no-cache gcc musl-dev >/dev/null; go test -race $(RACEPKGS)'

build:
	$(DOCKER_RUN) sh -c 'GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/zenstier-linux-amd64 ./cmd/zenstier'
	echo $(VERSION) > dist/zenstier-linux-amd64.version

# Go cross-compiles natively, so one amd64 container builds both arches.
build-all:
	$(DOCKER_RUN) sh -c 'for a in amd64 arm64; do \
	    GOOS=linux GOARCH=$$a go build -trimpath -ldflags "$(LDFLAGS)" \
	      -o dist/zenstier-linux-$$a ./cmd/zenstier || exit 1; \
	  done'
	for a in amd64 arm64; do echo $(VERSION) > dist/zenstier-linux-$$a.version; done

checksums:
	$(DOCKER_RUN) sh -c 'cd dist && sha256sum zenstier-linux-* > SHA256SUMS'

clean:
	rm -rf dist
