VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/encodia/wpatrol/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)

# Static binaries: no dependency on the server's C library.
export CGO_ENABLED=0

.PHONY: build build-linux test lint clean

## build: compile for the current machine into ./bin/wpatrol
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/wpatrol ./cmd/wpatrol

## build-linux: cross-compile the Linux binaries used on servers
build-linux:
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/wpatrol-linux-amd64 ./cmd/wpatrol
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/wpatrol-linux-arm64 ./cmd/wpatrol

## test: run the test suite
test:
	go test ./...

## lint: check formatting and run go vet
lint:
	@test -z "$$(gofmt -l .)" || (echo "Files need gofmt:"; gofmt -l .; exit 1)
	go vet ./...

clean:
	rm -rf bin
