#!/usr/bin/env bash
# Prepares a fresh cloud agent session: the pinned Rust toolchain, the Node.js
# dependencies of web/ and browser-ext/, and a warm cargo build.
# Safe to run again. Does not install git hooks or change git config.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

export PATH="${PATH}:${CARGO_HOME:-${HOME}/.cargo}/bin"

has() {
  command -v "$1" >/dev/null 2>&1
}

skip() {
  echo "Skipping $1: $2."
}

if ! has make; then
  skip "the Rust toolchain" "make is not installed"
elif ! has rustup && ! has curl; then
  skip "the Rust toolchain" "neither rustup nor curl is installed"
else
  make setup/rust </dev/null
fi

for package in web browser-ext; do
  if [[ ! -f "${package}/package-lock.json" ]]; then
    skip "${package} dependencies" "${package}/package-lock.json is absent"
  elif ! has npm; then
    skip "${package} dependencies" "npm is not installed"
  elif ! has make; then
    skip "${package} dependencies" "make is not installed"
  else
    # Runs npm ci, and only when the lock file is newer than the installed packages.
    make "${package}/node_modules/.package-lock.json" </dev/null
  fi
done

if [[ ! -f Cargo.toml ]]; then
  skip "the cargo build" "Cargo.toml is absent"
elif ! has cargo; then
  skip "the cargo build" "cargo is not installed"
else
  cargo build --workspace --all-targets --locked </dev/null
fi

echo "Agent setup finished."
