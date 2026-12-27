#!/usr/bin/env bash
# Packages vigil-daemon and vigilctl for Arch Linux, with the files and scripts of the Debian package. It needs what
# build-deb.bash needs, and makepkg. On Debian and Ubuntu that takes the packages makepkg and pacman-package-manager.
#
#   scripts/build-arch.bash <directory with the binaries> <output directory>
set -euo pipefail
umask 022

[[ $# -eq 2 && -d $1 ]] || {
  echo "usage: $0 <directory with the binaries> <output directory>" >&2
  exit 2
}
fail() {
  echo "Error: $1" >&2
  exit 1
}
command -v makepkg >/dev/null || fail "this needs makepkg."
bin=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
cd "$(dirname "${BASH_SOURCE[0]}")/.."
name=vigil-daemon
package=crates/vigil-daemon/arch

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
scripts/build-deb.bash --files "${bin}" "${work}"
. scripts/deb-without-purge.bash

# Pacman sorts 0.3.0rc.1 before 0.3.0. It allows neither a hyphen nor a tilde.
version=${version/\~/}
case ${machine} in
  "Advanced Micro Devices X86-64") arch=x86_64 ;;
  AArch64) arch=aarch64 ;;
  RISC-V) arch=riscv64 ;;
  *) fail "no Arch Linux architecture is known for '${machine}'." ;;
esac
sed -e "s/@VERSION@/${version}/" -e "s/@ARCH@/${arch}/" -e "s/@GLIBC@/${glibc}/" \
  -e "s#@BACKUP@#$(printf "'%s' " "${conffiles[@]#/}" | sed 's/ $//')#" "${package}/PKGBUILD.in" >"${work}/PKGBUILD"
scripts_without_purge 'pacman -R vigil-daemon' .pacsave >"${work}/vigil-daemon.install"
! grep -n '@[A-Z0-9_]*@' "${work}/PKGBUILD" || fail "a placeholder was not filled in."

# Settings of its own, so that those of this computer change nothing in the package.
cat >"${work}/makepkg.conf" <<EOF
CARCH="${arch}"
PACKAGER="ExoKomodo <https://github.com/exokomodo/vigil/issues>"
BUILDENV=(!distcc !color !ccache !check !sign)
INTEGRITY_CHECK=(sha256)
COMPRESSZST=(zstd -c -T0 -)
PKGEXT=".pkg.tar.zst"
SRCEXT=".src.tar.gz"
PKGDEST="${out}"
BUILDDIR="${work}"
EOF
# --nodeps: what the package depends on is not needed to build it.
(cd "${work}" && env -u PKGDEST -u BUILDDIR -u PKGEXT -u PACKAGER makepkg --config "${work}/makepkg.conf" --nodeps --force)
