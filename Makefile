SHELL := /bin/sh
GO ?= go
BIN ?= rc

.DEFAULT_GOAL := help

.PHONY: help build test race vet fmt fmt-check deps-check check coverage fuzz browser-test install uninstall start stop restart status doctor pair run clean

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
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -o $(BIN) .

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
	$(GO) test -run='^$$' -fuzz='^FuzzParsePCPResponse$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzReadRelayLine$$' -fuzztime=2s .
	$(GO) test -run='^$$' -fuzz='^FuzzParseDevicePublicKey$$' -fuzztime=2s .

browser-test: ## Optional dev-only Chrome/CDP ANSI regression test (python3 stdlib + local Chrome; not part of check)
	python3 tools/ansi_browser_test.py

deps-check: ## Fail if any external Go module crept in (zero-dependency invariant)
	@test "$$(go list -m all)" = "rc" || { echo "unexpected external Go modules:"; go list -m all; exit 1; }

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
