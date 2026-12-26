#!/usr/bin/env bash
# Builds libvigil_ffi.so for each ABI of the Android app, into shims/android/app/src/main/jniLibs/.
#
# Needs the Rust targets below (rustup target add) and an Android NDK: ANDROID_NDK_HOME, or the newest one in
# $ANDROID_HOME/ndk.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# minSdk in shims/android/app/build.gradle.kts
api=33
out=shims/android/app/src/main/jniLibs

ndk=${ANDROID_NDK_HOME:-}
if [[ -z $ndk ]]; then
  ndk=$(find "${ANDROID_HOME:-/nonexistent}/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -n 1)
fi
tools=$(find "${ndk:-/nonexistent}/toolchains/llvm/prebuilt" -mindepth 2 -maxdepth 2 -name bin 2>/dev/null | head -n 1)
[[ -n $tools ]] || {
  echo "Error: no Android NDK found. Set ANDROID_NDK_HOME, or install one with sdkmanager." >&2
  exit 1
}

linker() {
  local name=${1//-/_}
  export "CARGO_TARGET_${name^^}_LINKER=${tools}/${2}${api}-clang"
}
linker aarch64-linux-android aarch64-linux-android
linker armv7-linux-androideabi armv7a-linux-androideabi
linker x86_64-linux-android x86_64-linux-android

"${CARGO:-cargo}" build --release --locked -p vigil-ffi \
  --target aarch64-linux-android --target armv7-linux-androideabi --target x86_64-linux-android

copy() {
  install -D -m 644 "${CARGO_TARGET_DIR:-target}/${1}/release/libvigil_ffi.so" "${out}/${2}/libvigil_ffi.so"
}
copy aarch64-linux-android arm64-v8a
copy armv7-linux-androideabi armeabi-v7a
copy x86_64-linux-android x86_64
