#!/usr/bin/env bash
# Packages vigil-server as a .deb, for the architecture and C library it was built for. Needs Node.js, for the licence
# texts of the dependencies.
#
#   scripts/build-server-deb.bash [--files] <directory with vigil-server> <output directory>
#
# With --files it packages nothing. It writes what every package installs to files/ in the output directory, and what
# a package has to know about them to values, for build-arch.bash and build-rpm.bash.
set -euo pipefail
umask 022

files_only=
[[ ${1:-} != --files ]] || { files_only=yes && shift; }
[[ $# -eq 2 && -x $1/vigil-server ]] || {
  echo "usage: $0 [--files] <directory with vigil-server> <output directory>" >&2
  exit 2
}
binaries=("$(realpath "$1")/vigil-server")
mkdir -p "$2"
out=$(realpath "$2")
cd "$(dirname "${BASH_SOURCE[0]}")/.."
package=crates/vigil-server/deb

fail() {
  echo "Error: $1" >&2
  exit 1
}
export LC_ALL=C
version='' machine='' arch='' glibc=''
. scripts/deb-common.bash

root=$(mktemp -d)
trap 'rm -rf "${root}"' EXIT
chmod 755 "${root}"
install -D -m 0755 -t "${root}/usr/bin" "${binaries[@]}" "${package}/vigil-backup"
# Release builds have none. Debug builds would make the package ten times as large.
if grep -q '\.debug_info' <<<"$(readelf --sections --wide "${binaries[@]}")"; then
  strip --strip-debug "${root}/usr/bin/vigil-server"
fi
install -D -m 0644 -t "${root}/usr/lib/systemd/system" "${package}"/*.service "${package}"/*.timer
install -D -m 0644 -t "${root}/usr/share/vigil-server" "${package}/server.env"
install -D -m 0644 LICENSE "${root}/usr/share/doc/vigil-server/copyright"
# A release builds the others in the same command.
node scripts/third-party-licenses.mjs --output "${root}/usr/share/doc/vigil-server/THIRD-PARTY-LICENSES.txt" \
  --package vigil-server --built-with vigil-daemon --built-with vigil-cli

if [[ -n ${files_only} ]]; then
  cp -r --preserve=mode "${root}" "${out}/files"
  declare -p version machine glibc >"${out}/values"
  exit
fi
size=$(du --summarize --block-size=1K "${root}" | cut -f 1)
mkdir "${root}/DEBIAN"
(cd "${root}" && find usr -type f -print0 | sort -z | xargs -0 md5sum) >"${root}/DEBIAN/md5sums"
sed -e "s/@VERSION@/${version}/" -e "s/@ARCH@/${arch}/" -e "s/@GLIBC@/${glibc}/" -e "s/@INSTALLED_SIZE@/${size}/" \
  "${package}/control.in" >"${root}/DEBIAN/control"
install -m 0755 "${package}/postinst" "${package}/prerm" "${package}/postrm" "${root}/DEBIAN/"
! grep -r '@[A-Z0-9_]*@' "${root}/DEBIAN" || fail "a placeholder was not filled in."

# Not zstd, Ubuntu's default, which older versions of Debian cannot unpack.
dpkg-deb --root-owner-group -Zxz --build "${root}" "${out}/vigil-server_${version}_${arch}.deb"
