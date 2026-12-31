#!/usr/bin/env bash
# Builds libvigil_ffi.a for the Xcode project of the iPhone app, for phones and for the simulator, into
# shims/apple/.build/ffi/. Vigil.xcconfig looks for it there.
#
# Needs a Mac with Xcode and the Rust targets below (rustup target add).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# As in shims/apple/ios/Vigil.xcconfig
export IPHONEOS_DEPLOYMENT_TARGET=16.0

# Only the static library. Next to a .dylib the linker would take that, and the app would not start.
build() {
  local target=$1 out=shims/apple/.build/ffi/$2
  "${CARGO:-cargo}" rustc --release --locked -p vigil-ffi --crate-type staticlib --target "${target}"
  mkdir -p "${out}"
  cp "${CARGO_TARGET_DIR:-target}/${target}/release/libvigil_ffi.a" "${out}/"
}
build aarch64-apple-ios iphoneos
build aarch64-apple-ios-sim iphonesimulator
