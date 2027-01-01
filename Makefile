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

SITE_PORT ?= 8000
UNAME_S := $(shell uname -s)
CHROMIUM ?= chromium
FIREFOX ?= firefox
CHROME ?= google-chrome

##@ Setup

.PHONY: setup
setup: setup/rust setup/hooks setup/node ## Set up the development environment

.PHONY: setup/rust
setup/rust: ## Install rustup (if missing) and the pinned toolchain
	if ! command -v rustup >/dev/null; then \
		curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none; \
		. "$$HOME/.cargo/env"; \
	fi
	rustup show active-toolchain || rustup toolchain install

.PHONY: setup/hooks
setup/hooks: ## Install the git hooks in git/hooks
	# Relative, so every worktree runs the hooks of its own checkout.
	git config core.hooksPath git/hooks
	echo "Git hooks installed."

.PHONY: setup/node
setup/node: ## Install the Node.js version from .nvmrc via nvm (unless it is active)
	wanted="$$(<.nvmrc)"
	if [[ "$$(node --version 2>/dev/null)" == "v$$wanted."* ]]; then
		echo "Node.js $$(node --version) is active."
		exit 0
	fi
	nvm_script="$${NVM_DIR:-$$HOME/.nvm}/nvm.sh"
	if [[ ! -s "$$nvm_script" ]]; then
		echo "Error: Node.js $$wanted is not active and nvm is not installed. See https://github.com/nvm-sh/nvm#installing-and-updating" >&2
		exit 1
	fi
	. "$$nvm_script" --no-use
	nvm install
	echo "Run 'nvm use' to activate it in this shell."

##@ Build

# The server embeds web/dist, so the console is built before the crates.
.PHONY: build
build: build/web build/browser-ext build/rust ## Build the web console, browser extension and workspace crates

.PHONY: build/rust
build/rust: ## Build workspace crates (PROFILE=debug for debug builds)
	$(CARGO) build --workspace $(CARGO_FLAGS)

.PHONY: build/web
build/web: web/node_modules/.package-lock.json ## Compile web/src into web/dist
	npm --prefix web run --silent build

.PHONY: build/browser-ext
build/browser-ext: browser-ext/node_modules/.package-lock.json ## Compile browser-ext/src into browser-ext/dist
	npm --prefix browser-ext run --silent build

.PHONY: build/deb
build/deb: ## Package vigil-daemon and vigilctl as a .deb in target/deb (Linux only)
	$(CARGO) build -p vigil-daemon -p vigil-cli $(CARGO_FLAGS)
	scripts/build-deb.bash "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/deb

.PHONY: build/deb/server
build/deb/server: ## Package vigil-server as a .deb in target/deb-server (Linux only)
	$(CARGO) build -p vigil-server $(CARGO_FLAGS)
	scripts/build-server-deb.bash "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/deb-server

.PHONY: build/arch
build/arch: ## Package the same for Arch Linux in target/arch (Linux with makepkg only)
	$(CARGO) build -p vigil-daemon -p vigil-cli $(CARGO_FLAGS)
	scripts/build-arch.bash "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/arch

.PHONY: build/arch/server
build/arch/server: ## Package vigil-server for Arch Linux in target/arch-server (Linux with makepkg only)
	$(CARGO) build -p vigil-server $(CARGO_FLAGS)
	scripts/build-arch.bash --server "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/arch-server

# No program can finish an exit yet, so a unit test writes what one leaves behind.
.PHONY: build/exit-states
build/exit-states: ## Write the state of a person who leaves alone for the package tests, in target/exit-states
	rm -rf target/exit-states
	VIGIL_EXIT_STATES="$(CURDIR)/target/exit-states" $(CARGO) test -p vigil-daemon --lib -- --ignored --exact \
		agent::solo_exit::tests::write_the_states_for_the_package_tests

.PHONY: build/rpm
build/rpm: ## Package the same for Fedora in target/rpm (Linux with rpmbuild only)
	$(CARGO) build -p vigil-daemon -p vigil-cli $(CARGO_FLAGS)
	scripts/build-rpm.bash "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/rpm

.PHONY: build/rpm/server
build/rpm/server: ## Package vigil-server as a .rpm in target/rpm-server (Linux with rpmbuild only)
	$(CARGO) build -p vigil-server $(CARGO_FLAGS)
	scripts/build-rpm.bash --server "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/rpm-server

.PHONY: build/licenses
build/licenses: ## Write the licence texts of the packages compiled into the programs (needs Node.js)
	node scripts/third-party-licenses.mjs --output "$${CARGO_TARGET_DIR:-target}/THIRD-PARTY-LICENSES.txt"

.PHONY: build/shims/apple
build/shims/apple: ## Build the Swift package (macOS only)
ifeq ($(UNAME_S),Darwin)
	swift build --package-path shims/apple
else
	echo "Error: the Swift package builds only on macOS (found $(UNAME_S))." >&2
	exit 1
endif

IOS_SIMULATOR ?= iPhone 16
IOS_XCODEBUILD = xcodebuild -project shims/apple/ios/Vigil.xcodeproj -scheme Vigil -derivedDataPath shims/apple/.build/ios

# Needs Xcode 16 or later, not just its command line tools, and no signing identity: the simulator asks for none, and the
# build for phones is not signed, so no phone installs it.
.PHONY: build/shims/apple/ios
build/shims/apple/ios: ## Build the iPhone app with its extensions, for the simulator and for phones (macOS with Xcode only)
ifeq ($(UNAME_S),Darwin)
	CARGO="$(CARGO)" scripts/build-apple-ffi.bash
	$(IOS_XCODEBUILD) -destination 'generic/platform=iOS Simulator' build
	$(IOS_XCODEBUILD) -destination 'generic/platform=iOS' -configuration Release CODE_SIGNING_ALLOWED=NO build
	scripts/check-ios-app.bash shims/apple/.build/ios/Build/Products/Release-iphoneos/Vigil.app
else
	echo "Error: the iPhone app builds only on macOS (found $(UNAME_S))." >&2
	exit 1
endif

.PHONY: build/shims/android
build/shims/android: ## Build the Android app with vigil-ffi in it (needs JDK 17, an Android SDK and its NDK)
	if [[ -z "$${ANDROID_HOME:-}" && ! -f shims/android/local.properties ]]; then
		echo "Error: set ANDROID_HOME to an Android SDK." >&2
		exit 1
	fi
	$(MAKE) build/shims/android/ffi
	./shims/android/gradlew -p shims/android :app:assembleDebug

.PHONY: build/shims/android/ffi
build/shims/android/ffi: ## Build vigil-ffi for Android (needs the Android NDK and the Rust targets)
	scripts/build-android-ffi.bash

.PHONY: generate
generate: build/web build/browser-ext ## Rebuild the committed web/dist and browser-ext/dist scripts

.PHONY: generate/upgrade-fixtures
generate/upgrade-fixtures: ## Write the upgrade fixtures of a release with its own code (RELEASE=v0.2.0)
	@test -n "$(RELEASE)" || { echo 'Name the release: make generate/upgrade-fixtures RELEASE=v0.2.0' >&2; exit 2; }
	scripts/generate-upgrade-fixtures.bash $(RELEASE)

node_modules/.package-lock.json: package.json package-lock.json
	npm ci --no-audit --no-fund
	touch $@

%/node_modules/.package-lock.json: %/package.json %/package-lock.json
	npm --prefix $* ci --no-audit --no-fund
	touch $@

.PHONY: clean
clean: ## Clean build artifacts
	$(CARGO) clean

.PHONY: run
run: build/rust ## Build and run vigilctl
	$(EXE) --help

.PHONY: serve/site
serve/site: ## Serve the homepage on localhost (SITE_PORT=8000)
	python3 -m http.server --bind 127.0.0.1 --directory site $(SITE_PORT)

##@ Test

.PHONY: test
test: test/unit test/integration ## Run every unit and integration test

.PHONY: test/unit
test/unit: test/unit/rust test/unit/browser-ext test/unit/web test/unit/desktop test/unit/licenses ## Run unit tests

.PHONY: test/unit/rust
test/unit/rust: ## Run workspace unit and documentation tests
	$(CARGO) test --workspace --lib --bins
	$(CARGO) test --workspace --doc

.PHONY: test/unit/browser-ext
test/unit/browser-ext: ## Run browser extension filter tests
	node --test browser-ext/tests/*.test.mjs

# Downloads the pages in scripts/text-judge/samples.json into target/, which takes some minutes the first time because
# Wikimedia allows few requests a minute. SET=tune measures the pages that the weights were chosen with.
.PHONY: test/text-judge
test/text-judge: build/browser-ext ## Measure how often the text judge is wrong, and what it costs (needs the network, WEBSITES=1 for more)
	node --expose-gc scripts/text-judge/measure.mjs $(or $(SET),report) $(if $(WEBSITES),--websites)
	$(CARGO) test --release -p vigil-core --lib -- --ignored --nocapture the_samples_are_judged_like_in_the_extension

# Opens the addresses in a file of yours and prints only numbers. Read docs/text-judge.md first: it says who must not do
# this. LIST is not put into the command, and a crash leaves no copy of the memory behind.
.PHONY: test/text-judge/adult
test/text-judge/adult: export LIST := $(LIST)
test/text-judge/adult: export CHROMIUM := $(CHROMIUM)
test/text-judge/adult: build/browser-ext ## Measure on your own list how many adult pages the text judge finds. NOT for anybody who uses Vigil for this (LIST=file, CHROMIUM=path)
	ulimit -c 0
	node scripts/text-judge/adult-pages.mjs

.PHONY: test/unit/web
test/unit/web: ## Run web console tests
	node --test web/tests/*.test.mjs

.PHONY: test/unit/desktop
test/unit/desktop: ## Run the tests of the KWin script, the GNOME Shell extension, the Plasma widget, the Cinnamon applet and the commands for the Xfce panel and for Waybar
	node --test crates/vigil-daemon/desktop/tests/*.test.mjs

.PHONY: test/unit/licenses
test/unit/licenses: ## Run the tests of the script that collects licence texts
	node --test scripts/third-party-licenses.test.mjs

# The tests call the vigil-ffi of this computer through JNA.
.PHONY: test/unit/shims/android
test/unit/shims/android: ## Run the Android unit tests on this computer (needs JDK 17 and an Android SDK)
	$(CARGO) build -p vigil-ffi
	./shims/android/gradlew -p shims/android :app:testDebugUnitTest

# The test bundle links vigil-ffi, which `swift build` of the package does not. Needs Xcode for XCTest.
.PHONY: test/unit/shims/apple
test/unit/shims/apple: ## Run the Swift shim tests (macOS with Xcode only)
ifeq ($(UNAME_S),Darwin)
	$(CARGO) build -p vigil-ffi
	swift test --package-path shims/apple -Xlinker "-L$(CURDIR)/target/debug"
else
	echo "Error: the Swift shim tests run only on macOS (found $(UNAME_S))." >&2
	exit 1
endif

.PHONY: test/integration
test/integration: ## Run workspace integration tests
	$(CARGO) test --workspace --test '*'

# SUDO=sudo is for machines that do not let an ordinary account create a user namespace. Only the test runs
# with it, not the build.
.PHONY: test/e2e/linux
test/e2e/linux: ## Run server, daemon and vigilctl with real nftables in a namespace (Linux only, SUDO=sudo to run as root)
	$(CARGO) build -p vigil-server -p vigil-daemon -p vigil-cli
	$(SUDO) scripts/e2e/linux.bash "$${CARGO_TARGET_DIR:-target}/debug"

# There are no namespaces on a Mac: this installs the service, and removes it at the end. It calls sudo by itself.
.PHONY: test/e2e/macos
test/e2e/macos: ## Run the daemon under launchd, with a server and the menu bar app (macOS only, refuses if Vigil is installed)
ifeq ($(UNAME_S),Darwin)
	$(CARGO) build -p vigil-server -p vigil-daemon -p vigil-cli
	swift build --package-path shims/apple --product vigil-menubar
	scripts/e2e/macos.bash "$${CARGO_TARGET_DIR:-target}/debug" shims/apple/.build/debug/vigil-menubar
else
	echo "Error: this test runs only on macOS (found $(UNAME_S))." >&2
	exit 1
endif

# SUDO=sudo is for machines that do not let an ordinary account create a user namespace.
.PHONY: test/e2e/browser-ext test/e2e/browser-ext/chromium test/e2e/browser-ext/firefox
test/e2e/browser-ext: test/e2e/browser-ext/chromium test/e2e/browser-ext/firefox ## Run the extension in real browsers with managed settings (Linux only, SUDO=sudo)

test/e2e/browser-ext/chromium: ## The same in Chromium only (CHROMIUM=path)
	$(SUDO) scripts/e2e/extension.bash chromium "$(CHROMIUM)" browser-ext

test/e2e/browser-ext/firefox: ## The same in Firefox only (FIREFOX=path)
	$(SUDO) scripts/e2e/extension.bash firefox "$(FIREFOX)" browser-ext

.PHONY: test/e2e/text-judge
test/e2e/text-judge: ## Check with stand-in pages that test/text-judge/adult gives away nothing but numbers (Linux only, CHROMIUM=path)
	CHROMIUM="$(CHROMIUM)" node --test scripts/text-judge/adult-pages.test.mjs

# SUDO=sudo is as for test/e2e/linux.
.PHONY: test/e2e/browser-daemon test/e2e/browser-daemon/chromium test/e2e/browser-daemon/firefox
test/e2e/browser-daemon: test/e2e/browser-daemon/chromium test/e2e/browser-daemon/firefox ## Run the extension in real browsers with the real daemon and server (Linux only, SUDO=sudo)

test/e2e/browser-daemon/chromium: ## The same in Chromium only (CHROMIUM=path)
	$(CARGO) build -p vigil-server -p vigil-daemon -p vigil-cli
	$(SUDO) scripts/e2e/browser-daemon.bash "$${CARGO_TARGET_DIR:-target}/debug" chromium "$(CHROMIUM)" browser-ext

test/e2e/browser-daemon/firefox: ## The same in Firefox only (FIREFOX=path)
	$(CARGO) build -p vigil-server -p vigil-daemon -p vigil-cli
	$(SUDO) scripts/e2e/browser-daemon.bash "$${CARGO_TARGET_DIR:-target}/debug" firefox "$(FIREFOX)" browser-ext

.PHONY: test/e2e/ios
test/e2e/ios: ## Start the iPhone app in a simulator and read its first screen (macOS with Xcode only, IOS_SIMULATOR=name)
ifeq ($(UNAME_S),Darwin)
	CARGO="$(CARGO)" scripts/build-apple-ffi.bash
	$(IOS_XCODEBUILD) -destination 'platform=iOS Simulator,name=$(IOS_SIMULATOR)' test
else
	echo "Error: the iPhone app runs only on macOS (found $(UNAME_S))." >&2
	exit 1
endif

# With VIGIL_E2E_LOGS=path the logs of a run that failed are kept there.
.PHONY: test/e2e/android
test/e2e/android: build/shims/android ## Run the Android app in an emulator (Linux with KVM, needs the SDK's emulator, see scripts/e2e/android.bash)
	$(CARGO) build -p vigil-server -p vigil-cli
	./shims/android/gradlew -p shims/android :app:assembleDebugAndroidTest
	scripts/e2e/android.bash "$${CARGO_TARGET_DIR:-target}/debug" shims/android/app/build/outputs/apk/debug/app-debug.apk \
		shims/android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk

# SUDO=sudo runs only the test as root, not the build. Needs debootstrap and systemd-nspawn, so `test` leaves it out.
.PHONY: test/deb
test/deb: build/deb build/exit-states ## Install, upgrade and remove the .deb in a container (Linux only, SUDO=sudo unless root)
	$(CARGO) build -p vigil-server $(CARGO_FLAGS)
	newest="$$(ls -t target/deb/*.deb | sed -n 1p)"
	$(SUDO) scripts/test-deb.bash "$$newest" "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/exit-states

# Podman needs no root here.
.PHONY: test/deb/server
test/deb/server: build/deb/server ## Install, upgrade, remove and purge the server's .deb in a container (Linux with podman only)
	$(CARGO) build -p vigil-cli $(CARGO_FLAGS)
	newest="$$(ls -t target/deb-server/*.deb | sed -n 1p)"
	$(SUDO) scripts/test-server-deb.bash "$$newest" "$${CARGO_TARGET_DIR:-target}/$(PROFILE)"

# Podman needs no root here. With SUDO=sudo the test also covers a file that is marked as unchangeable.
.PHONY: test/arch
test/arch: build/arch build/exit-states ## Install, upgrade and remove the Arch Linux package in a container (Linux with podman only)
	$(CARGO) build -p vigil-server $(CARGO_FLAGS)
	newest="$$(ls -t target/arch/*.pkg.tar.zst | sed -n 1p)"
	$(SUDO) scripts/test-arch.bash "$$newest" "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/exit-states

.PHONY: test/arch/server
test/arch/server: build/arch/server ## Install, upgrade and remove the server's Arch Linux package in a container (Linux with podman only)
	$(CARGO) build -p vigil-cli $(CARGO_FLAGS)
	newest="$$(ls -t target/arch-server/*.pkg.tar.zst | sed -n 1p)"
	$(SUDO) scripts/test-server-arch.bash "$$newest" "$${CARGO_TARGET_DIR:-target}/$(PROFILE)"

# The same goes for this one.
.PHONY: test/rpm
test/rpm: build/rpm build/exit-states ## Install, upgrade and remove the .rpm in a container of Fedora (Linux with podman and rpmbuild only)
	$(CARGO) build -p vigil-server $(CARGO_FLAGS)
	newest="$$(ls -t target/rpm/*.rpm | sed -n 1p)"
	$(SUDO) scripts/test-rpm.bash "$$newest" "$${CARGO_TARGET_DIR:-target}/$(PROFILE)" target/exit-states

.PHONY: test/rpm/server
test/rpm/server: build/rpm/server ## Install, upgrade and remove the server's .rpm in a container of Fedora (Linux with podman and rpmbuild only)
	$(CARGO) build -p vigil-cli $(CARGO_FLAGS)
	newest="$$(ls -t target/rpm-server/*.rpm | sed -n 1p)"
	$(SUDO) scripts/test-server-rpm.bash "$$newest" "$${CARGO_TARGET_DIR:-target}/$(PROFILE)"

##@ Dependencies

.PHONY: deps
deps: node_modules/.package-lock.json web/node_modules/.package-lock.json browser-ext/node_modules/.package-lock.json ## Download workspace and npm dependencies
	$(CARGO) fetch --locked

.PHONY: upgrade
upgrade: ## Upgrade dependencies
	$(CARGO) update

##@ Code Quality

.PHONY: check
check: check/rust check/web check/browser-ext check/shims check/spelling check/markdown ## Run every check

.PHONY: check/rust
check/rust: check/format check/lint ## Run the Rust format and lint checks

.PHONY: check/format
check/format: ## Check formatting across all workspace crates
	$(CARGO) fmt --all -- --check

.PHONY: check/lint
check/lint: ## Run clippy across the workspace (warnings denied)
	$(CARGO) clippy --workspace --all-targets -- -D warnings

.PHONY: check/web
check/web: web/node_modules/.package-lock.json ## Type-check the web console
	npm --prefix web run --silent build -- --noEmit

.PHONY: check/browser-ext
check/browser-ext: browser-ext/node_modules/.package-lock.json ## Type-check the browser extension
	npm --prefix browser-ext run --silent build -- --noEmit

# Needs Chrome, so `check` leaves it out.
.PHONY: check/browser-ext/package
check/browser-ext/package: node_modules/.package-lock.json build/browser-ext ## Check that Firefox and Chrome accept the extension (CHROME=path)
	# Neither browser's check follows every reference, so look for each file the manifest names.
	files="$$(node -p '
		const files = new Set();
		JSON.parse(fs.readFileSync("browser-ext/manifest.json", "utf8"), (_, value) => {
			if (typeof value === "string" && /^[\w./-]+\.(js|json|html|css|png|svg)$$/.test(value)) files.add(value);
			return value;
		});
		[...files].join("\n");
	')"
	missing=0
	while IFS= read -r file; do
		if [[ ! -f "browser-ext/$$file" ]]; then
			echo "Error: manifest.json names '$$file', which does not exist." >&2
			missing=1
		fi
	done <<<"$$files"
	if (( missing )); then exit 1; fi
	npm run --silent check:extension
	if ! command -v "$(CHROME)" >/dev/null; then
		echo "Error: Chrome is not installed. Set CHROME to a Chrome or Chromium binary." >&2
		exit 1
	fi
	# Packing makes Chrome validate the manifest, the policy schema and the scripts. It writes
	# the package and a new signing key beside the directory, hence the copy.
	copy="$$(mktemp -d)"
	mkdir "$$copy/browser-ext"
	cp -R browser-ext/manifest.json browser-ext/managed_schema.json browser-ext/blocked.html browser-ext/pictures.css browser-ext/dist "$$copy/browser-ext/"
	"$(CHROME)" --headless --user-data-dir="$$copy/profile" --pack-extension="$$copy/browser-ext"
	test -s "$$copy/browser-ext.crx"
	echo "Chrome accepts the extension."

.PHONY: check/spelling
check/spelling: node_modules/.package-lock.json ## Check spelling in Markdown and TypeScript sources
	npm run --silent check:spelling

.PHONY: check/markdown
check/markdown: node_modules/.package-lock.json ## Lint the Markdown files and check that feature IDs are unique
	npm run --silent check:markdown
	scripts/check-feature-ids.bash

.PHONY: fix/markdown
fix/markdown: node_modules/.package-lock.json ## Apply safe Markdown lint fixes
	npm run --silent fix:markdown

.PHONY: check/shims
check/shims: ## Compile the Swift package (skipped off macOS)
ifeq ($(UNAME_S),Darwin)
	$(MAKE) build/shims/apple
else
	echo "Skipping the Swift package, which builds only on macOS."
endif

.PHONY: check/fast
check/fast: ## Check staged files only: rustfmt, and types when TypeScript is staged
	failed=0
	while IFS= read -r -d '' file; do
		# The staged blob, not the working copy. On stdin rustfmt ignores submodules, and
		# its --check exits 0 there even when the formatting differs, hence the diff.
		if ! git show ":$$file" | rustfmt | diff -u --label "$$file" --label "$$file (formatted)" <(git show ":$$file") -; then
			echo "Not formatted: $$file" >&2
			failed=1
		fi
	done < <(git diff --cached --name-only --diff-filter=ACMR -z -- '*.rs')
	for package in web browser-ext; do
		if ! git diff --cached --quiet -- "$$package/*.ts" "$$package/*.json"; then
			$(MAKE) "check/$$package" || failed=1
		fi
	done
	exit $$failed

.PHONY: fix
fix: ## Apply safe clippy fixes, then format
	$(CARGO) clippy --fix --workspace --all-targets --allow-dirty --allow-staged
	$(MAKE) format

.PHONY: format
format: ## Format all workspace crates
	$(CARGO) fmt --all

.PHONY: format-check
format-check: check/format ## Alias of check/format

.PHONY: check/attribution
check/attribution: ## Check a pull request carries no Claude attribution (PR=number)
	./scripts/check-attribution.bash "$(PR)"

##@ Security

# These need network access and, for Rust, cargo-deny, so `check` leaves them out.
CARGO_DENY_VERSION := 0.22.3
NPM_AUDIT_LEVEL ?= moderate

.PHONY: setup/cargo-deny
setup/cargo-deny: ## Install the pinned cargo-deny version
	if [[ "$$($(CARGO) deny --version 2>/dev/null)" == "cargo-deny $(CARGO_DENY_VERSION)" ]]; then
		echo "cargo-deny $(CARGO_DENY_VERSION) is installed."
		exit 0
	fi
	$(CARGO) install cargo-deny --version $(CARGO_DENY_VERSION) --locked

.PHONY: check/vuln
check/vuln: check/vuln/rust check/vuln/npm ## Check dependencies for known vulnerabilities

.PHONY: check/vuln/rust
check/vuln/rust: ## Check crates against the RustSec advisory database
	$(CARGO) deny check advisories

.PHONY: check/vuln/npm
check/vuln/npm: ## Run npm audit for web/ and browser-ext/
	failed=0
	for package in web browser-ext; do
		npm --prefix "$$package" audit --package-lock-only --audit-level=$(NPM_AUDIT_LEVEL) || failed=1
	done
	exit $$failed

.PHONY: check/licenses
check/licenses: ## Check crate licences, banned crates and sources
	$(CARGO) deny check licenses bans sources

##@ Demo

SERVER_PORT ?= 8080
DEMO_URL = http://127.0.0.1:$(SERVER_PORT)
# Written by serve/server and read by demo/seed.
DEMO_TOKEN_FILE = target/bootstrap-token-$(SERVER_PORT)
DEMO = $(CARGO) run --quiet --package vigil-server --example demo --

.PHONY: demo
demo: ## Run a seeded server and print how to sign in (SERVER_PORT=8080)
	$(DEMO) up --port $(SERVER_PORT)

.PHONY: demo/seed
demo/seed: ## Seed the server started by serve/server (SERVER_PORT=8080)
	$(DEMO) seed --url $(DEMO_URL) --bootstrap-token-file $(DEMO_TOKEN_FILE)

.PHONY: demo/device
demo/device: ## Send heartbeats from a simulated device until stopped (TAMPER=1 reports tampering)
	$(DEMO) device --url $(DEMO_URL) $(if $(TAMPER),--tamper)

.PHONY: serve/server
serve/server: ## Run vigil-server on localhost with a new temporary database (SERVER_PORT=8080)
	directory="$$(mktemp -d)"
	mkdir -p target
	(umask 077 && openssl rand -hex 32 > $(DEMO_TOKEN_FILE))
	exec $(CARGO) run --quiet --package vigil-server -- \
		--listen 127.0.0.1:$(SERVER_PORT) --db "$$directory/vigil.db" --sweep-interval-sec 5 \
		--bootstrap-token-file $(DEMO_TOKEN_FILE) --fetch-lists false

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
