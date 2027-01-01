#!/usr/bin/env bash
# Packages vigil-daemon and vigilctl, or with --server vigil-server, for Arch Linux, with the files and scripts of the
# Debian package. It needs what build-deb.bash needs, and makepkg. On Debian and Ubuntu that takes the packages makepkg and pacman-package-manager.
#
#   scripts/build-arch.bash [--server] <directory with the binaries> <output directory>
set -euo pipefail
umask 022

name=vigil-daemon layout=scripts/build-deb.bash
[[ ${1:-} != --server ]] || { name=vigil-server layout=scripts/build-server-deb.bash && shift; }
[[ $# -eq 2 && -d $1 ]] || {
  echo "usage: $0 [--server] <directory with the binaries> <output directory>" >&2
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
package="crates/${name}/arch"

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
"${layout}" --files "${bin}" "${work}"
. scripts/deb-without-purge.bash
[[ ${name} != vigil-server ]] ||
  install -D -m 0644 -t "${work}/files/usr/share/libalpm/hooks" "${package}/vigil-server-backup.hook"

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
scripts_without_purge "pacman -R ${name}" .pacsave >"${work}/${name}.install"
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
