#!/usr/bin/env bash
# Packages vigil-daemon and vigilctl, or with --server vigil-server, for Fedora, with the files and scripts of the
# Debian package. It needs what build-deb.bash needs, and rpmbuild. That is in the package rpm-build on Fedora, and rpm on Debian and Ubuntu.
#
#   scripts/build-rpm.bash [--server] <directory with the binaries> <output directory>
#
# It also puts files.tar there, with the files and the spec, from which test-rpm.bash and test-server-rpm.bash
# make other versions.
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
command -v rpmbuild >/dev/null || fail "this needs rpmbuild."
bin=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
cd "$(dirname "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
"${layout}" --files "${bin}" "${work}"
. scripts/deb-without-purge.bash

case ${machine} in
  "Advanced Micro Devices X86-64") arch=x86_64 ;;
  AArch64) arch=aarch64 ;;
  RISC-V) arch=riscv64 ;;
  *) fail "no Fedora architecture is known for '${machine}'." ;;
esac

# rpm deletes only the directories that the package names. These belong to the system.
system='^/(etc(/opt)?|usr(/(bin|libexec|lib|lib/systemd|lib/systemd/system|share|share/(applications|icons|icons/hicolor|icons/hicolor/scalable|icons/hicolor/scalable/apps|licenses|mime|mime/packages|polkit-1|polkit-1/rules\.d)))?|var(/lib)?)$'
(cd "${work}/files" && find . -mindepth 1 -type d -printf '/%P\n') | grep -vE "${system}" | sort |
  sed 's/.*/%dir "&"/' >"${work}/files.list"
(cd "${work}/files" && find . -type f -printf '/%P\n') | sort | while read -r file; do
  case " ${conffiles[*]} " in
    *" ${file} "*) echo "%config(noreplace) \"${file}\"" ;;
    *) echo "\"${file}\"" ;;
  esac
done | sed 's#^"/usr/share/licenses/#%license &#' >>"${work}/files.list"

# In a spec, a percent sign starts a macro.
scripts_without_purge "dnf remove ${name}" .rpmsave | sed 's/%/%%/g' >"${work}/scripts.spec"
sed 's/%/%%/g' crates/vigil-server/deb/vigil-backup >"${work}/backup.spec"
sed -e "s/@VERSION@/${version}/" -e "/^@SCRIPTS@\$/{r ${work}/scripts.spec" -e 'd}' \
  -e "/^@BACKUP@\$/{r ${work}/backup.spec" -e 'd}' "crates/${name}/rpm/${name}.spec.in" >"${work}/${name}.spec"
! grep -n '@[A-Z0-9_]*@' "${work}/${name}.spec" || fail "a placeholder was not filled in."

# A home of its own, so that the settings of this account change nothing in the package.
mkdir -p "${work}/home"
HOME="${work}/home" rpmbuild -bb --quiet --target "${arch}-linux" --define "_topdir ${work}/build" --define "_rpmdir ${out}" \
  --define '_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm' --define "files_dir ${work}/files" \
  "${work}/${name}.spec"

package="${out}/${name}-${version}-1.${arch}.rpm"
rpm --query --package --requires "${package}" | grep -F "libc.so.6(GLIBC_${glibc})" >/dev/null ||
  fail "the package does not name the C library that the programs need."
tar -cf "${out}/files.tar" -C "${work}" files files.list home "${name}.spec"
