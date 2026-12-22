SHELL := bash
.SHELLFLAGS := -e -o pipefail -c
.DEFAULT_GOAL := help
.NOTPARALLEL:
.SILENT: # use set -v to print commands executed
.ONESHELL:

ifndef VERBOSE
MAKEFLAGS += --no-print-directory
endif

ifneq (,$(wildcard ./.env))
    include .env
    export
endif

CARGO ?= cargo

# release (default) or debug
PROFILE ?= release
CARGO_FLAGS = $(if $(filter release,$(PROFILE)),--release,)
EXE ?= ./target/$(PROFILE)/vigilctl

##@ Setup

.PHONY: setup
setup: ## Install rustup (if missing) and the pinned toolchain
	if ! command -v rustup >/dev/null; then \
		curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none; \
		. "$$HOME/.cargo/env"; \
	fi
	rustup show active-toolchain || rustup toolchain install

##@ Build

.PHONY: build
build: ## Build workspace crates
	$(CARGO) build --workspace $(CARGO_FLAGS)

.PHONY: clean
clean: ## Clean build artifacts
	$(CARGO) clean

.PHONY: run
run: build ## Build and run vigilctl
	$(EXE) --help

.PHONY: test
test: ## Run workspace unit and integration tests
	$(CARGO) test --workspace

##@ Dependencies

.PHONY: deps
deps: ## Download workspace dependencies
	$(CARGO) fetch --locked

.PHONY: upgrade
upgrade: ## Upgrade dependencies
	$(CARGO) update

##@ Code Quality

.PHONY: check
check: ## Run clippy (warnings denied) and rustfmt check across workspace
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) fmt --all -- --check

.PHONY: format
format: ## Format all workspace crates
	$(CARGO) fmt --all

.PHONY: format-check
format-check: ## Check formatting across all workspace crates
	$(CARGO) fmt --all -- --check

.PHONY: check/attribution
check/attribution: ## Check a pull request carries no Claude attribution (PR=number)
	./scripts/check-attribution.bash "$(PR)"

##@ Helpers

.PHONY: help
help: ## Display this help
	awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_\/-]+:.*?##/ { printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

env-%: ## Check if env var is defined
	if [ -z "$($*)" ]; then \
		echo "Error: Environment variable '$*' is not set."; \
		exit 1; \
	fi
