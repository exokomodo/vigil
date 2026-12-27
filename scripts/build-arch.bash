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
debian=crates/vigil-daemon/deb
package=crates/vigil-daemon/arch

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
scripts/build-deb.bash --files "${bin}" "${work}"
# Sets version, machine, glibc, conffiles, firefox_policies, firefox and earlier.
version='' machine='' glibc='' conffiles=() firefox_policies='' firefox='' earlier=''
# shellcheck source=/dev/null
. "${work}/values"

# Pacman sorts 0.3.0rc.1 before 0.3.0. It allows neither a hyphen nor a tilde.
version=${version/\~/}
case ${machine} in
  "Advanced Micro Devices X86-64") arch=x86_64 ;;
  AArch64) arch=aarch64 ;;
  RISC-V) arch=riscv64 ;;
  *) fail "no Arch Linux architecture is known for '${machine}'." ;;
esac
licenses="${work}/files/usr/share/licenses"
mkdir -p "${licenses}"
mv "${work}/files/usr/share/doc/vigil-daemon" "${licenses}/"
mv "${licenses}/vigil-daemon/copyright" "${licenses}/vigil-daemon/LICENSE"
rmdir "${work}/files/usr/share/doc"

# What the scripts of the Debian package tell people to run, for pacman.
for script in postinst prerm postrm; do
  sed -e 's/apt purge vigil-daemon/pacman -R vigil-daemon/' -e 's/purge the package first/remove the package first/' \
    "${debian}/${script}" >"${work}/${script}"
done
! grep -nE '^[^#]*(\<(apt|apt-get|dpkg)\>|purge the package)' "${work}"/{postinst,prerm,postrm} ||
  fail "a script tells people to use a tool of Debian. Translate it here."

chromium_sha256=$(cd "${work}/files" && sha256sum "${conffiles[@]#/}" | cut -d ' ' -f 1 | sort -u | paste -sd ' ')
settings_sha256=$(sha256sum "${debian}/daemon.env" | cut -d ' ' -f 1)
sed -e "s/@VERSION@/${version}/" -e "s/@ARCH@/${arch}/" -e "s/@GLIBC@/${glibc}/" \
  -e "s#@BACKUP@#$(printf "'%s' " "${conffiles[@]#/}" | sed 's/ $//')#" "${package}/PKGBUILD.in" >"${work}/PKGBUILD"
sed -e "/^@POSTINST@\$/{r ${work}/postinst" -e 'd}' -e "/^@PRERM@\$/{r ${work}/prerm" -e 'd}' \
  -e "/^@POSTRM@\$/{r ${work}/postrm" -e 'd}' "${package}/vigil-daemon.install.in" |
  sed -e "s/@FIREFOX_SHA256@/${firefox}/" -e "s/@FIREFOX_EARLIER_SHA256@/${earlier}/" \
    -e "s#@FIREFOX_POLICIES@#${firefox_policies}#" -e "s#@CHROMIUM_POLICIES@#${conffiles[*]}#" \
    -e "s/@CHROMIUM_SHA256@/${chromium_sha256}/" -e "s/@SETTINGS_SHA256@/${settings_sha256}/" \
    >"${work}/vigil-daemon.install"
! grep -n '@[A-Z0-9_]*@' "${work}/PKGBUILD" "${work}/vigil-daemon.install" || fail "a placeholder was not filled in."
bash -n "${work}/vigil-daemon.install"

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
