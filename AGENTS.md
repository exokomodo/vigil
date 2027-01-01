# `AGENTS.md`

## Purpose

These instructions tell coding agents how to work in this repository. [`CLAUDE.md`](CLAUDE.md) imports this file,
so this is the one place to edit. Never write a second copy of a rule somewhere else.

Vigil is a self-hosted accountability and content-filtering suite. A person (the user) agrees to have their devices
filtered and watched for tampering. Someone they trust (the moderator, also called an ally) signs the rules and is
told when protection stops working. The people whose data passes through here are in a vulnerable position, and the
software is only worth running if it cannot be switched off quietly. Both facts shape the rules below.

### Repo map

```text
crates/vigil-core/     canonical JSON, signatures, policy evaluation, DNS/TLS parsing, offline codes, clock checks
crates/vigil-server/   control plane: HTTP API, SQLite, dead-man's switch, alerts, DNS over HTTPS, Apple MDM, console
crates/vigil-daemon/   desktop agent; its `run` command is a working client on Linux only
crates/vigil-cli/      `vigilctl`: keys, signing policies and grants, offline codes, configuration profiles
crates/vigil-ffi/      C ABI over vigil-core for the Swift and Kotlin shims
crates/vigil-relay/    carries allowed TCP connections and UDP from a VPN tunnel to the internet, for Android
crates/vigil-ai/       on-device classifier library; no client uses it yet
web/                   the web console: TypeScript source, and the dist/ files the server embeds
browser-ext/           Manifest V3 extension that filters URL paths and search terms
shims/apple/           Swift package: network extension shims and the macOS menu bar app; ios/ has the iPhone app
shims/android/         Kotlin app module: enrollment, heartbeats, and Device Owner, VPN and accessibility shims
site/                  the static homepage, deployed as it stands
data/                  SafeSearch map, search-term lists and starter profiles (CC0), compiled into vigil-core
docs/                  architecture pages, onboarding, hardening guides (CC0)
etc/nginx/             nginx config for the homepage
git/hooks/             pre-commit and commit-msg hooks
scripts/               scripts that the Makefile and the hooks call
third-party/licenses/  licence texts of packages that come without one
```

### Nested guides

Each area with rules of its own has a guide beside the code. Read it before changing anything there.

| Guide | Covers |
| --- | --- |
| [`crates/vigil-core/AGENTS.md`](crates/vigil-core/AGENTS.md) | Signing, canonical JSON, wire-format changes |
| [`crates/vigil-server/AGENTS.md`](crates/vigil-server/AGENTS.md) | Schema, authentication, audit log, what the operator may see |
| [`crates/vigil-ffi/AGENTS.md`](crates/vigil-ffi/AGENTS.md) | The C ABI contract and `unsafe` |
| [`shims/AGENTS.md`](shims/AGENTS.md) | The Swift and Kotlin shims |
| [`web/AGENTS.md`](web/AGENTS.md) | The console **and the homepage** (`web/` and `site/`) |

Never put a guide, or any other file that is not part of the product, inside `site/` or `browser-ext/`. Everything
in `site/` is copied to the public web server and into the macOS and Linux release archives, and a browser loads
`browser-ext/` as it stands.

### Where to read next

- [`ARCHITECTURE.md`](ARCHITECTURE.md): the short version, with a table of where each kind of change starts.
- [`docs/architecture/`](docs/architecture/README.md): protocol, trust and keys, server, platforms, and a glossary.
- [`docs/architecture/features.md`](docs/architecture/features.md): the feature inventory. Each feature is
  implemented, partial or planned. Check it before claiming that Vigil does something. Several parts exist as code
  that no client runs.
- [`docs/dev-onboarding.md`](docs/dev-onboarding.md): running the server, CLI and Linux daemon by hand.
- [`docs/demo.md`](docs/demo.md): a seeded server to look at.
- Product direction is in the epics: [#18](https://github.com/exokomodo/vigil/issues/18) no dark periods,
  [#19](https://github.com/exokomodo/vigil/issues/19) two-key release,
  [#20](https://github.com/exokomodo/vigil/issues/20) time-use reporting,
  [#21](https://github.com/exokomodo/vigil/issues/21) an operator who cannot read user data,
  [#43](https://github.com/exokomodo/vigil/issues/43) a hosted service and
  [#53](https://github.com/exokomodo/vigil/issues/53) on-device content understanding. They describe where the
  product is going, not what the code does.

## Working in this repository

### Model selection

Do not use Claude 5.6 (including Opus 5.6) in this repository, whether directly or for subagents. If using Claude,
use Claude 5.5 only.

### Use Makefile targets (always)

Use the existing targets instead of composing your own shell commands. CI runs the same targets, so a target that
passes locally tests what CI tests. If an action is worth repeating, add a target. `make help` lists everything;
these matter day to day.

| Target | What it does |
| --- | --- |
| `make setup` | Rust toolchain, git hooks and the Node.js version in `.nvmrc` (through nvm) |
| `make check` | rustfmt, clippy with warnings denied, both TypeScript type checks, spelling, Markdown lint, and the Swift package on macOS |
| `make check/fast` | rustfmt on staged Rust files, and type checks when TypeScript is staged. The pre-commit hook runs it |
| `make fix` | Safe clippy fixes, then `cargo fmt` |
| `make check/spelling` | Spelling in Markdown and the TypeScript sources |
| `make check/markdown` | Markdown lint, and unique feature IDs (`make fix/markdown` applies the safe fixes) |
| `make test` | Unit, documentation, web console, browser extension and integration tests, without the Swift ones |
| `make test/unit/rust` | Workspace unit and documentation tests |
| `make test/integration` | The `tests/` directories of the crates |
| `make test/unit/browser-ext` | The extension's filter tests |
| `make test/unit/web` | The console's unit tests |
| `make test/text-judge` | How often the [text judge](docs/text-judge.md) is wrong on innocent pages, and what it costs. Downloads the pages. Not part of `make test` |
| `make test/unit/desktop` | The KWin script, the GNOME Shell extension, the Cinnamon applet, the commands for the Xfce panel and for Waybar and the logic of the Plasma widget, against stand-ins for the desktops. Needs Node.js |
| `make test/unit/licenses` | The script that collects licence texts. Needs Node.js |
| `make test/e2e/linux` | The server, daemon and `vigilctl` with real `nftables` rules, in namespaces that leave your machine alone. Needs Linux with `nft`, `ip`, `jq` and Node.js. Not part of `make test` |
| `make test/e2e/macos` | The daemon as the `LaunchDaemon` that it generates, under the real `launchd`, with the server and the menu bar app. **Installs Vigil on your Mac** and removes it at the end, and refuses to run where Vigil is installed. Needs a Mac with Swift, `jq` and Node.js, a person signed in at the screen, and `sudo`. Not part of `make test` |
| `make test/e2e/browser-ext` | The extension in a real Chromium and a real Firefox with managed settings, in a namespace that leaves your browsers' settings alone. Needs Linux, both browsers and Node.js; add `/chromium` or `/firefox` for one of them. Not part of `make test` |
| `make test/e2e/browser-daemon` | The extension in a real Chromium and a real Firefox with the real daemon, helper, server and `vigilctl`, in namespaces that leave your machine alone. Needs what the two above need; add `/chromium` or `/firefox` for one browser. Not part of `make test` |
| `make test/e2e/android` | The Android app in an emulator, as Device Owner, with the real server and `vigilctl`. Needs Linux with KVM, what `make build/shims/android` needs, and the emulator with its Android 14 image. Not part of `make test` |
| `make build/licenses` | The licence texts of the compiled-in packages, in `target/`. Run it after a dependency change: [`CONTRIBUTING.md`](CONTRIBUTING.md#licences-of-dependencies) |
| `make build/deb` | The Debian package of the daemon and `vigilctl`, in `target/deb/`. Needs Node.js |
| `make test/deb` | Builds that package, then installs, upgrades and removes it in a container. Needs root (`SUDO=sudo`), `debootstrap` and `systemd-nspawn`. Not part of `make test` |
| `make build/deb/server` | The Debian package of the server, in `target/deb-server/`. Needs Node.js |
| `make test/deb/server` | Builds that package, then installs, upgrades, removes and purges it in a container. Needs `podman`, with or without root, and a network to build the container. Not part of `make test` |
| `make build/arch` | The same as a package for Arch Linux, in `target/arch/`. Needs `makepkg` and Node.js |
| `make test/arch` | Builds that package and tests it in the same way. Needs `podman`, with or without root, and a network to build the container. Not part of `make test` |
| `make build/arch/server` | The package of the server for Arch Linux, in `target/arch-server/`. Needs `makepkg` and Node.js |
| `make test/arch/server` | Builds that package, then installs, upgrades and removes it in a container. Needs the same as `make test/arch`. Not part of `make test` |
| `make build/rpm` | The same as a package for Fedora, in `target/rpm/`. Needs `rpmbuild` and Node.js |
| `make test/rpm` | Builds that package and tests it in the same way, without SELinux. Needs `podman`, with or without root, `rpmbuild`, and a network to build the container. Not part of `make test` |
| `make build/rpm/server` | The package of the server for Fedora, in `target/rpm-server/`. Needs `rpmbuild` and Node.js |
| `make test/rpm/server` | Builds that package, then installs, upgrades and removes it in a container, without SELinux. Needs the same as `make test/rpm`. Not part of `make test` |
| `make generate` | Recompiles `web/dist/*.js` and `browser-ext/dist/` |
| `make build` | Console, extension, then the crates in release mode (`PROFILE=debug` for a debug build) |
| `make demo` | A seeded server on loopback; prints how to sign in (`SERVER_PORT=8080`) |
| `make demo/device` | A simulated device sending heartbeats to that server (`TAMPER=1` reports tampering) |
| `make serve/site` | The homepage on loopback (`SITE_PORT=8000`) |
| `make test/unit/shims/apple` | The Swift shim tests. Needs a Mac with Xcode |
| `make check/browser-ext/package` | Whether Firefox and Chrome accept the extension as shipped |
| `make build/shims/apple/ios` | The iPhone app with its extensions, for the simulator and for phones, without signing it. Needs a Mac with an Apple chip, Xcode 16 and the Rust targets for iOS |
| `make test/e2e/ios` | The iPhone app in a simulator: its first screen. Needs the same. Not part of `make test` |
| `make build/shims/android` | The Android debug app, with `vigil-ffi` for three ABIs. Needs JDK 17, an Android SDK with its NDK, and the Rust targets for Android |
| `make test/unit/shims/android` | The Android unit tests, which call the `vigil-ffi` of your computer. Needs JDK 17 and an Android SDK |
| `make check/vuln` | Known vulnerabilities in crates and npm packages |
| `make check/licenses` | Crate licences, banned crates and sources, from `deny.toml` |

`make check` leaves out the last seven because they need more than it can assume: Chrome, Xcode, an Android SDK, or
network access and `make setup/cargo-deny`.

GNU make 3.82 or later is needed. The `make` that ships with macOS is too old for this Makefile, so use `gmake`
there.

A new target follows the existing naming: `build/...`, `check/...`, `test/...`, `serve/...`. Give it a `##`
comment, or `make help` will not list it. The `deploy` targets are for the web server only. `make deploy` resets
the checkout it runs in, so never run it in a working copy.

### What the checks enforce

**Hooks.** `make setup/hooks` points git at `git/hooks/`:

- `pre-commit` runs `make check/fast` on what is staged.
- `commit-msg` rejects AI attribution in the message, and an author or committer address at `anthropic.com`. The
  patterns are in [`scripts/check-attribution.bash`](scripts/check-attribution.bash).

Do not skip a hook with `--no-verify`. CI applies the same rules later and the fix is the same.

**CI.** These jobs run on a pull request that targets `main`:

| Job | What it runs |
| --- | --- |
| Format, Clippy, Build & Test | `check/format`, `check/lint`, a debug build, unit and integration tests, `test/unit/desktop`, `test/unit/licenses` and `test/e2e/linux` |
| Rust Tests (macOS), Rust Tests (Windows) | The same unit, documentation and integration tests |
| Browser WebExtension Tests | `test/unit/browser-ext`, `test/e2e/browser-ext` and `test/e2e/text-judge` |
| Browser With Daemon And Server | `test/e2e/browser-daemon` |
| TypeScript Build & Generated Files | Both type checks, then `make generate`, and fails if that changes a file. Then `test/unit/web` and `check/browser-ext/package` |
| Spelling & Markdown | `check/spelling`, `check/markdown` and `test/unit/desktop` |
| Swift Package Build | `build/shims/apple`, `build/shims/apple/ios`, `test/e2e/ios` and `test/unit/shims/apple`, on macOS |
| macOS Service | `test/e2e/macos` |
| Android Shim Build | Checks the Gradle wrapper jar against Gradle's published checksums, then `build/shims/android` and `test/unit/shims/android` |
| Android Emulator | `test/e2e/android` |
| Release Build | The release binaries for macOS, Linux and Windows, and the licence texts of their dependencies |
| Debian Package | `test/deb` and `test/deb/server` |
| Arch Linux Package | `test/arch` and `test/arch/server` |
| Fedora Package | `test/rpm` and `test/rpm/server` |
| Analyze | CodeQL for Rust, TypeScript and the workflows |
| Rust Advisories & Licences | `check/licenses` and `check/vuln/rust` |
| npm Audit | `check/vuln/npm` |
| Check for AI attribution | `check/attribution` on the title, description and commits |

- **Only CI covers** the Windows build and tests, CodeQL, the check that generated files are committed, and, unless
  you are on a Mac, anything Swift. `make check` prints a skip message for the Swift package off macOS. That is not
  a pass. It never compiles the Kotlin, for which you need `make build/shims/android` or CI.
- **Nothing runs** the Apple network and Screen Time extensions. CI proves that they build, tests a few Swift helpers, and reads the first screen of the iPhone app in a simulator. It runs the Android app in an emulator, but not on a phone.
  [`platforms.md`](docs/architecture/platforms.md#what-ci-covers) lists the gaps for each platform.
- **Jobs are filtered by path.** `.github/path-filters.yml` lists what each job in `ci.yml` reads. When a job
  starts reading a new path, for example through `include_str!`, add the path there. Otherwise a pull request that
  breaks the job merges green and fails on `main`.
- **A real word that the spelling check rejects** goes in `words` in [`cspell.json`](cspell.json). Correct a
  misspelling instead of listing it. British and American spellings both pass.
- **All checks must be green**, including any that GitHub would let you merge without.
- **A skipped matrix job reports one check under its unexpanded name**, such as `Rust Tests (${{ matrix.platform }})`.
  Do not make "Rust Tests" or "Release Build" a required check while the whole job can be skipped: the expanded name
  never reports and the pull request cannot merge. A skipped job without a matrix keeps its name and counts as passed.
- **Workflow actions are pinned to a commit**, with the version in a comment. Keep new ones that way.

### Scope discipline

- **Advice is not a request for edits.** When asked to review, explain or advise, answer and touch no files.
- **Filing an issue is not implementing it.** When asked to write up an issue or a plan, stop there.
- **Build what the ticket names.** No configuration options, abstractions or refactors that nobody requested.
  Mention other problems you find; do not fix them in the same change.
- **Ask before a large change.** A new dependency, a new abstraction layer, a wire-format change or a wide edit
  gets two or three options with tradeoffs before any code is written.
- **Never fork or vendor a dependency without approval.** Propose a workaround, a pinned version or an upstream fix
  first.

### Root cause over symptom

- **State the causal chain before writing a fix:** what happened, the line responsible, and how you will prove it.
  Where practical, start with a failing test.
- **Sweep for siblings.** Many rules here have several enforcement points: the daemon, the FFI, the DNS gateway,
  the browser extension. A device route often has an alias under `/api/v1/device/`. Look for the same defect in
  each.
- **Fix the shared source of truth**, usually `vigil-core`, not one caller of it.
- **If a symptom persists after a fix, check the environment before the code.** The console is compiled into the
  server, so an edit to `web/src` does nothing until `make build/web` and a new server build.

### Say it once

Each rule and each fact has one home. Link to it instead of restating it, because copies drift.

| Fact | Home |
| --- | --- |
| How to work here | This file and the nested guides |
| Whether a feature works | `docs/architecture/features.md` |
| What is signed, and the message formats | `docs/architecture/protocol.md` |
| Tables, routes and how each route authenticates | `docs/architecture/server.md` |
| What each platform enforces, and its gaps | `docs/architecture/platforms.md` |
| Policy, crypto and parsing logic | `crates/vigil-core` |
| Dependency versions | `[workspace.dependencies]` in `Cargo.toml` |
| Commands | The `Makefile` |

The architecture pages describe the code as it is today. Update the page, and the status in `features.md`, in the
same change that alters the behaviour.

In code, when every branch of an `if` or `match` ends with the same statements, move them after the branch.

These known duplicates exist, because the extension does not call Rust. `browser-ext/src/filter.ts` reimplements
`crates/vigil-core/src/url_filter.rs`, both are tested with `search_addresses.json` and `url_paths.json` in
`crates/vigil-core/testdata/`, and it copies the terms in `data/explicit-terms.toml`. `browser-ext/src/usage.ts`
reimplements `RegistrableDomain::from_host` in `crates/vigil-core/src/content.rs` and the record shape in
`crates/vigil-core/src/usage.rs`. `browser-ext/src/grants.ts` reimplements `verify_grant` and
`verify_policy_with_unlisted_sites` in `crates/vigil-core/src/crypto.rs` and `verify_server_time` in `protocol.rs`, and both sides are tested with
`browser_grants_kat.json` and `unlisted_sites_kat.json` in `crates/vigil-core/testdata/`. `browser-ext/src/daemon-link.ts`
has the rules of `crates/vigil-core/src/grant_use.rs` and the names of `PageHost` in `unlisted_sites.rs` and
`PictureHost` in `hidden_pictures.rs` there.
`browser-ext/src/findings.ts` has the categories of the lists in `data/explicit-terms.toml`, which a test compares, and
`SAME_SECS` of `crates/vigil-daemon/src/browser_findings.rs`.
`browser-ext/src/page-exclusions.ts` reimplements `crates/vigil-core/src/page_exclusions.rs`, both are tested with
`page_exclusions_kat.json` there, and `browser-ext/src/private-sites.ts` is a copy of `data/page-exclusions.toml`.
`browser-ext/src/text-judge.ts` reimplements `crates/vigil-core/src/text_judge.rs`, both are tested with
`text_judge_kat.json` there, and `browser-ext/src/page-words.ts` is a copy of `data/page-words.toml`, which a test compares.
`browser-ext/src/interrupts.ts` reads the prompts of a policy like `Interrupts` and `check_interrupts` in
`crates/vigil-core/src/interrupts.rs`, and both are tested with `interrupts_kat.json` there.
`PICTURE_RULES` in `browser-ext/src/pictures.ts` has the rules for unknown sites of `browser-ext/pictures.css`, and a test compares them.
The `:root` blocks of `browser-ext/blocked.html` and `NOTICE_COLORS` in `browser-ext/src/content.ts` have values of `web/dist/styles.css`, and a test compares them.
`web/src/prompt-rules.ts` reads the same section and is tested with the same file. Its words for a prompt are those of
`steps_text` in `crates/vigil-core/src/policy_changes.rs`.
Change each pair together.

### Verification before claiming done

- **Report exactly what was run**, by command, and what it printed if it failed. Never write "tested manually" or
  tick "Manually tested by author" in the pull request template unless that happened in this session.
- **Say "tested by CI" when that is the truth**, and name what nobody tested. A Swift change made on Linux has not
  been compiled, and neither has an Android change made without an Android SDK.
- **Look at console and API changes.** Run `make demo`, sign in with the details it prints, and use the page you
  changed. `make demo/device` in a second terminal gives you a device that goes dark when you stop it.
  [`docs/demo.md`](docs/demo.md) lists the seeded data.
- **Look at homepage changes** with `make serve/site`, at a phone width as well as a desktop one.
- Use the smallest target that covers the change while you work. Run `make check` and `make test` before you push.

### Generated and committed build output

Some build output is committed, because `vigil-server` embeds it and browsers load it without a build step.

| Files | Produced by |
| --- | --- |
| `web/dist/*.js` | `make build/web`, from `web/src/` |
| `browser-ext/dist/*.js` | `make build/browser-ext`, from `browser-ext/src/` |
| `Cargo.lock` | Cargo |
| `package-lock.json`, `web/package-lock.json`, `browser-ext/package-lock.json` | npm |

Never edit these by hand. For the compiled scripts, change the source, run `make generate`, and commit the output
in the same commit. Lock files change through their package manager.

**`web/dist/*.html`, `web/dist/styles.css` and `web/dist/favicon.svg` are the exception.** They sit beside generated output but are
written by hand, and no target recreates them. Edit them directly and never clear out `web/dist/`.

## Product invariants

These hold for every change. Some are goals the code does not fully meet yet, and the open issue is named. In those
places a change may close the gap or leave it alone, but never widen it. If a ticket seems to need one broken, stop
and ask.

1. **No screenshot or image data is ever stored or transmitted**, not even blurred or reduced. Images of this kind
   would harm the user if they leaked, and holding them is a legal risk for whoever runs the server. A frame lives
   only in `VolatileFrame` (`crates/vigil-ai/src/frame.rs`), which cannot be serialized or cloned and is zeroed on
   drop. Do not add those abilities. [`no-image-data.md`](docs/no-image-data.md) lists the tests that hold
   this and what they do not cover. A new column or serialized field that can hold text fails one of them
   until it is added to the reviewed list. Add it only after checking that no image can end up in it.
2. **Content analysis reports labels only.** A finding may say what kind of thing, when, on which kind of surface,
   at which registrable domain, how confident, and what the device did. `ContentFinding` in
   `crates/vigil-core/src/content.rs` is the only shape, and the server empties anything else sent as one. Never
   include the text, the image, or an excerpt or hash of either. The metadata of every other event kind is
   free-form JSON, so the compiler will not catch a leak there.
3. **Sensitive apps are never analysed.** Password managers, banking, health, lock screens and secure fields are
   excluded before a frame is captured. Policy can add exclusions but cannot remove these.
4. **A device obeys only what it has verified itself**: policy and grants signed by the moderator key it pinned at
   enrollment, and releases signed by at least two of the key holders it pinned. The server relays them and is not
   trusted to have checked them, so a server that is compromised must not be able to loosen a device. Today's
   exceptions are the offline codes that pause filtering, and Apple devices that only MDM manages.
5. **Missing data is never "nothing happened".** Silence, a skipped sequence number, a failed read and an absent
   field are findings to record and show. Never default an unknown to healthy, never swallow an error in a
   reporting path, and in the console show "unknown" and not zero. A switched-off client looks exactly like a quiet
   one otherwise. Silent periods go into the permanent gap ledger, and the Linux daemon measures its health flags
   and reports what it cannot measure as not healthy.
6. **A pause may relax blocking, never reporting.** Heartbeats, events and gap detection continue throughout.
   Otherwise asking for a pause becomes a way to go dark. A travel window only raises the grace of the dead-man's
   switch, to a fixed limit. Never let anything suspend it.
7. **The server operator must not gain read access to user data.** Whoever keeps a church or group server running
   is not thereby someone's moderator. Much of this data is still stored in the clear (#38). An operator
   account shows only the state of the server, and must not show a record (#39). Do not add to it: no user content in server logs, no new way to read across users.
8. **`unsafe` is allowed only in `crates/vigil-ffi`.** The workspace forbids it. Do not relax that lint in another
   crate.
9. **Never weaken a check, a test or a tamper signal to make something pass.** That covers deleting an assertion,
   lowering an event's severity, widening a grace window, adding a lint `allow` or a `deny.toml` exception, and
   excluding a path from a scan. If a check is wrong, fix the check, and say so in the pull request as its own
   point.

## Security-sensitive changes

Resisting tampering is what Vigil is for, so a bypass is a vulnerability.

- **Report an exploitable weakness privately**, through the advisory form in [`SECURITY.md`](SECURITY.md). Never
  describe one in a public issue, pull request, commit message, code comment or test name. If you find one while
  doing something else, tell the person you are working for and stop there. The public "Security Issue" form is
  only for hardening that cannot be exploited.
- **Anything touching signatures, authentication, enrollment, release or tamper reporting needs tests for the
  refusals**: the wrong key, an expired or replayed message, another user's ID, no credentials.
  `crates/vigil-server/tests/user_route_auth.rs` and `unenroll_authorization.rs` in the same directory are the
  pattern.
- **Fail closed on enforcement, fail loud on reporting.** When a decision cannot be made, block. When a report
  cannot be sent, keep it or raise it. Do not drop it.
- **Never commit a real key, token, password or person's data.** The keys in the demo are public by design, which
  is why it refuses to talk to a server that is not on loopback. Keep that restriction.
- **A new ignored advisory in `deny.toml` needs an issue** that tracks its removal, named in the entry.

## Rust

- **Put decisions in `vigil-core`.** Policy, parsing and cryptography go there, where every client can share them.
  The daemon, server, CLI and FFI do input and output.
- **Clippy `all` and `pedantic` are on, and warnings fail the build.** Fix the warning. If an `#[allow]` is
  justified, put it on the one item that needs it, not on the module or crate.
- **Document public items** with `///`, with an `# Errors` section on anything that returns `Result`. Pedantic
  clippy asks for the latter.
- **Library errors are `thiserror` enums**, so callers can tell a rollback from a bad signature. Do not flatten
  them to strings below the HTTP or FFI boundary.
- **Pass time in.** `vigil-core` takes the current time as an argument, and the server reads it through
  `ServerClock`. A direct clock call makes expiry and grace windows untestable. In tests, use `ManualServerClock`
  instead of sleeping.
- **Declare dependency versions once** in `[workspace.dependencies]` and use `workspace = true` in the crate. A new
  crate must pass `make check/licenses`; the project is MIT-0, so copyleft licences are not accepted.
- **Unit tests sit beside the code** in a `tests` module. Tests that start a server or a daemon go in the crate's
  `tests/` directory.

## TypeScript

- **No runtime dependencies.** `typescript` is the only package in `web/` and `browser-ext/`, and it is used only
  to compile. The console runs with a moderator's session and the extension sees every page the user opens, so each
  dependency is one more party to trust.
- **`strict` stays on.** Do not use `any` or a cast to silence the compiler. Data from the server or from page
  content is untrusted input.
- **Run `make generate` after every source change**, and commit the output with it.
- **The extension tests import both `browser-ext/src/filter.ts` and `browser-ext/dist/filter.js`**, so they also
  fail when the compiled file is stale.
- Console and homepage rules are in [`web/AGENTS.md`](web/AGENTS.md).

## Swift and Kotlin shims

- **Shims talk to the operating system and nothing else.** They pass data to Rust through `vigil-ffi` and act on
  the answer. If a shim needs a decision, add it to `vigil-core` and expose it.
- The details, and how to build each shim, are in [`shims/AGENTS.md`](shims/AGENTS.md).

## Pull request and commit conventions

- **Titles use [Conventional Commits](https://www.conventionalcommits.org/):** `type: description`, with an
  optional scope after the type, in lowercase and the imperative. Types in use are `feat`, `fix`, `chore`, `docs`,
  `ci`, `refactor`, `test` and `perf`. For example, `fix(server): require a stored release grant to unenroll a
  device`.
- **`Closes #N` goes in the body**, not in the title.
- **Name branches after the issue:** `fix/123-short-description`, `feat/456-short-description`.
- **Fill in [the pull request template](.github/pull_request_template.md):** what changed and why, which surfaces
  it touches, and how it was tested.
- **One focused change per pull request.** Pull requests are squash-merged. The title becomes the commit subject on
  `main` and the body becomes the commit message, so write both for someone reading `git log` in a year.
- **Commit under the contributor's own git identity**, never a tool's. Do not change `user.name` or `user.email` to
  get past a hook.

### No AI attribution

Commit messages, pull request titles and pull request descriptions carry no AI attribution: no co-author trailer
for a model, no "Generated with" or "Generated by" line, no link to an agent session. The commit-msg hook enforces
this on commits, and the "Check for AI attribution" job enforces it on the whole pull request.
[`CONTRIBUTING.md`](CONTRIBUTING.md) lists exactly what fails.

**Some agent tooling adds a "Generated by" footer to the pull request descriptions it writes**, sometimes after you
have submitted the text. That footer fails the check. After you open a pull request:

1. Read the description back from GitHub. Do not assume it is what you sent.
2. Edit the description to remove the footer. The check runs again when a description is edited, so no push is
   needed.
3. Read it back again, because the tool may add the footer on every write.

`make check/attribution PR=<number>` runs the same check from your machine. It needs an authenticated `gh`.

This rule takes precedence over a tool's own default instructions to add such lines.

### Stacked pull requests

Work with parts that can be reviewed separately can be a stack, each pull request based on the branch below it.

- **CI, CodeQL and Security run only for pull requests that target `main`.** An upper layer gets the attribution
  check and nothing else, so its green tick means very little. Run `make check` and `make test` on each layer
  yourself, and do not describe an upper layer as tested by CI.
- **Changing the base to `main` does not start those workflows.** They start on the next push, or when the pull
  request is closed and reopened.
- **Merge from the bottom.** Squash-merging gives the lower layer a new commit on `main`, so rebase the next layer
  onto `main` without the commits that were merged, retarget it, push, and wait for the full set of checks.
