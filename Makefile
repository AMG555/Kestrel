# Kestrel — Development Makefile
# Requires: Go 1.26+, a C compiler (CGO for SQLite), Node 22+ only to rebuild the web UI

BINARY      := kestrel
BUILD_DIR   := build
WEB_DIR     := web
GO_CMD      := go
NPM_CMD     := npm

.PHONY: all build build-web test test-js test-all test-short vet lint clean run run-http run-https dev web-dev help

## all: Build backend binary + frontend (default target)
all: build-web build

## build: Compile the Go binary (uses the embedded web/dist already in the tree)
build:
	@echo "Building $(BINARY)..."
	@mkdir -p $(BUILD_DIR)
	$(GO_CMD) build -o $(BUILD_DIR)/$(BINARY) ./cmd/server

## build-web: Rebuild the React SPA into web/dist (needs Node 22+ and npm)
build-web:
	@echo "Building frontend..."
	@cd $(WEB_DIR) && $(NPM_CMD) install --silent && $(NPM_CMD) run build

## run: Run the server following config.yaml (shipped default: HTTPS self-signed on :8080)
run:
	$(GO_CMD) run ./cmd/server

## run-http: Run the server with plain HTTP (overrides TLS in config.yaml)
run-http:
	$(GO_CMD) run ./cmd/server --http

## run-https: Run the server with HTTPS (configured cert/key, or self-signed if none)
run-https:
	$(GO_CMD) run ./cmd/server --https

## test: Run all Go unit tests (CGO_ENABLED=1 required for SQLite-backed tests)
test:
	CGO_ENABLED=1 $(GO_CMD) test ./... -v -count=1 -timeout 60s

## test-js: Run frontend build check
test-js:
	@echo "React SPA builds via Vite; running build verification..."
	@cd $(WEB_DIR) && $(NPM_CMD) run build

## test-all: Run Go tests
test-all: test

## test-short: Run tests without network calls
test-short:
	$(GO_CMD) test ./... -v -short -count=1 -timeout 30s

## vet: Run go vet
vet:
	$(GO_CMD) vet ./...

## fmt: Format Go source
fmt:
	$(GO_CMD) fmt ./...

## lint: Run golangci-lint (install separately: https://golangci-lint.run)
lint:
	golangci-lint run ./...

## clean: Remove build artifacts (keeps the tracked, embedded web/dist bundle)
clean:
	rm -rf $(BUILD_DIR)
	rm -rf $(WEB_DIR)/node_modules

## dev: Run backend with hot-reload (requires 'air': go install github.com/air-verse/air@latest)
dev:
	air

## web-dev: Run Vite dev server (proxy to backend on :8080)
web-dev:
	@cd $(WEB_DIR) && $(NPM_CMD) run dev

## help: Show this help message
help:
	@echo "Kestrel development targets:"
	@grep -E '^## ' Makefile | sed 's/## /  /'
