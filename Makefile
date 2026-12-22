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
SITE_CERT := /etc/letsencrypt/live/vigil.exokomodo.com/fullchain.pem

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

##@ Site deployment (run on the web server, see docs/site-deployment.md)

.PHONY: deploy
deploy: ## Update this checkout to main, then publish the homepage
	git fetch --depth 1 origin main
	git reset --hard FETCH_HEAD
	# Re-invoked so the freshly pulled Makefile runs the rest.
	$(MAKE) deploy/doctor
	$(MAKE) deploy/publish
	$(MAKE) deploy/nginx

.PHONY: deploy/publish
deploy/publish: ## Copy site/ to the web root
	test -s site/index.html || { echo "Error: site/index.html is missing; refusing to publish." >&2; exit 1; }
	sudo install -d -m 0755 /var/www/vigil
	sudo rsync -a --delete --delay-updates --chown=root:root --chmod=D755,F644 site/ /var/www/vigil/

.PHONY: deploy/nginx
deploy/nginx: ## Install the nginx site (HTTPS once a certificate exists) and reload nginx
	conf=/etc/nginx/sites-available/vigil.conf
	enabled=/etc/nginx/sites-enabled/vigil.conf
	source=etc/nginx/vigil.conf
	if sudo test -f $(SITE_CERT); then
		source=etc/nginx/vigil-tls.conf
	else
		echo "No certificate yet, serving HTTP only. Run 'make deploy/tls' to issue one."
	fi
	backup="$$(mktemp)"
	trap 'rm -f "$$backup"' EXIT
	if [[ -f "$$conf" ]]; then cp "$$conf" "$$backup"; fi
	sudo install -d -m 0755 /var/www/certbot
	sudo install -m 0644 "$$source" "$$conf"
	sudo ln -sfn "$$conf" "$$enabled"
	# A rejected config must not stay behind, or the next reload of any site fails.
	if ! sudo nginx -t; then
		echo "Error: nginx rejected $$source; restoring the previous config." >&2
		if [[ -s "$$backup" ]]; then
			sudo install -m 0644 "$$backup" "$$conf"
		else
			sudo rm -f "$$conf" "$$enabled"
		fi
		exit 1
	fi
	sudo systemctl reload nginx

.PHONY: deploy/tls
deploy/tls: ## Issue the Let's Encrypt certificate (once; it renews itself), then switch to HTTPS
	$(MAKE) deploy/nginx
	sudo certbot certonly --webroot --webroot-path /var/www/certbot \
		--domain vigil.exokomodo.com \
		--agree-tos --register-unsafely-without-email --non-interactive \
		--keep-until-expiring --deploy-hook 'systemctl reload nginx'
	$(MAKE) deploy/nginx

.PHONY: deploy/doctor
deploy/doctor: ## Check this server has what a deploy needs
	failed=0
	for package in git rsync nginx certbot; do
		if ! dpkg -s "$$package" >/dev/null 2>&1; then
			echo "Missing $$package. Run: sudo apt-get install -y $$package" >&2
			failed=1
		fi
	done
	if ! sudo -n true 2>/dev/null; then
		echo "$$USER needs passwordless sudo to deploy." >&2
		failed=1
	fi
	exit $$failed

##@ Helpers

.PHONY: help
help: ## Display this help
	awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_\/-]+:.*?##/ { printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

env-%: ## Check if env var is defined
	if [ -z "$($*)" ]; then \
		echo "Error: Environment variable '$*' is not set."; \
		exit 1; \
	fi
