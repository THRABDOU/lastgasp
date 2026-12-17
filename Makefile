GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)
LDFLAGS := -s -w -X github.com/lanpus/lastgasp/internal/version.Version=$(VERSION)

.PHONY: build test vet fmt check cross soak clean

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o bin/lastgasp ./cmd/lastgasp

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w ./cmd ./internal ./lab

check: vet test
	@test -z "$$(gofmt -l ./cmd ./internal ./lab)" || (echo "gofmt needed:"; gofmt -l ./cmd ./internal ./lab; exit 1)

cross:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -ldflags "$(LDFLAGS)" -o bin/lastgasp-linux-amd64 ./cmd/lastgasp
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -ldflags "$(LDFLAGS)" -o bin/lastgasp-linux-arm64 ./cmd/lastgasp

# Soak run: make soak SOAK_ARGS="--duration 30m --out /tmp/soak"
soak:
	LASTGASP_BIN="$(CURDIR)/bin/lastgasp" bash ./scripts/soak.sh $(SOAK_ARGS)

clean:
	rm -rf bin dist
