SHELL := /bin/sh
GO ?= go
BIN ?= rc

# Build stamp injected via -ldflags so `rc version`, `rc status`
# and the web dashboard show exactly which build is installed:
# short git SHA (+dirty when the tree was dirty) and UTC date.
BUILD_COMMIT ?= $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
BUILD_DIRTY := $(shell git status --porcelain=v1 2>/dev/null)
BUILD_STAMP := $(BUILD_COMMIT)$(if $(BUILD_DIRTY),+dirty)
LDFLAGS := -X main.BuildCommit=$(BUILD_STAMP) -X main.BuildDate=$(BUILD_DATE)

.DEFAULT_GOAL := help

.PHONY: help build test race vet fmt fmt-check deps-check check coverage fuzz browser-test blackbox-test install uninstall start stop restart status doctor pair run clean

help: ## Show available targets
	@printf 'rc — common commands\n\n'
	@printf '  make build      Build ./rc (CGO_ENABLED=0, trimpath, no vcs stamp)\n'
	@printf '  make test       Run unit/integration tests\n'
	@printf '  make race       Run tests with the race detector\n'
	@printf '  make vet        Run go vet\n'
	@printf '  make fmt        Format Go sources\n'
	@printf '  make check      fmt-check + vet + test + race\n'
	@printf '  make coverage   Print statement coverage summary\n'
	@printf '  make fuzz       Run bounded fuzz targets (2s each)\n'
	@printf '  make browser-test  Optional Chrome/CDP ANSI regression test (dev-only)\n'
	@printf '  make install    Build and run ./rc install (macOS launchd)\n'
	@printf '  make uninstall  Run ./rc uninstall (keeps ~/.rc state)\n'
	@printf '  make start|stop|restart|status|doctor\n'
	@printf '  make pair       Print a one-time device enrollment link\n'
	@printf '  make run CMD="opencode"   Build, create/share session and attach\n'
	@printf '  make clean      Remove local build/coverage artifacts\n'

build: ## Build ./rc
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN) .

test: ## Run tests
	$(GO) test ./...

race: ## Run tests with race detector
	$(GO) test -race ./...

vet: ## Run go vet
	$(GO) vet ./...

fmt: ## Format Go sources
	gofmt -w .

fmt-check: ## Fail if Go sources need formatting
	@files="$$(gofmt -l .)"; if [ -n "$$files" ]; then echo "gofmt needed:"; echo "$$files"; exit 1; fi

coverage: ## Run tests with coverage summary
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

fuzz: ## Bounded fuzz runs
	$(GO) test -run='^$$' -fuzz='^FuzzValidatePasteText$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzSessionID$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzValidKey$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzParsePublicURL$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzDecodeEnv$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzVTWrite$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzReadFrame$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzParseDevicePublicKey$$' -fuzztime=2s .

browser-test: ## Optional dev-only Chrome/CDP ANSI regression test (python3 stdlib + local Chrome; not part of check)
	python3 tools/ansi_browser_test.py

blackbox-test: ## Black-box PTY onboarding gate: dashboard/setup/attach/remote journey in isolated RC_HOMEs (CI job `blackbox`; ~5 min)
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -o rc .
	RC_BIN=$(CURDIR)/rc python3 tools/blackbox_pty_test.py

deps-check: ## Fail if the Go module set differs from the pinned allowlist
	@actual=$$( { echo rc; grep -E 'v[0-9]+\.[0-9]+' go.mod | sed -E 's/^[[:space:]]*(require[[:space:]]+)?//; s/[[:space:]]*\/\/.*$$//' | awk '{print $$1, $$2}'; } | sort ); \
	expected=$$(printf '%s\n' rc 'github.com/coder/websocket v1.8.14' 'github.com/flynn/noise v1.1.0' 'golang.org/x/crypto v0.52.0' 'golang.org/x/sys v0.45.0' | sort); \
	if [ "$$actual" != "$$expected" ]; then echo "Go modules differ from pinned allowlist (deliberate updates only):"; echo "--- actual"; echo "$$actual"; echo "--- expected"; echo "$$expected"; exit 1; fi

check: fmt-check vet deps-check test race ## Full local validation

install: deps-check build ## Install binary and start launchd agent (macOS)
	./$(BIN) install

uninstall: build ## Uninstall LaunchAgent/binary (preserve state)
	./$(BIN) uninstall

start: build ## Start installed daemon
	./$(BIN) start

stop: build ## Stop installed daemon
	./$(BIN) stop

restart: build ## Restart installed daemon
	./$(BIN) restart

status: build ## Show daemon status
	./$(BIN) status

doctor: build ## Run local diagnostics
	./$(BIN) doctor

pair: build ## Print one-time pairing link
	./$(BIN) pair

run: build ## Create/share a session and attach locally: make run CMD="opencode"
	@test -n "$(CMD)" || { echo 'usage: make run CMD="opencode"'; exit 2; }
	./$(BIN) run $(CMD)

clean: ## Remove local build/coverage artifacts
	rm -f $(BIN) coverage.out
