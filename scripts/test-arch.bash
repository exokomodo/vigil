#!/usr/bin/env bash
# Installs, upgrades and removes the Arch Linux package on a small system of its own, with the checks of the Debian
# package and a few for what pacman does differently.
#
#   scripts/test-arch.bash <package> <directory with vigil-server> <directory from make build/exit-states>
#
# The system is a container without a network: this machine gets no package, account or firewall rule. Needs podman,
# root or not, and a mirror of Arch Linux to build the image from.
set -euo pipefail
here=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
# shellcheck source=scripts/test-deb-podman.bash
. "${here}/test-deb-podman.bash"

# --- On this machine ---

# Packs the files in a directory again, under a higher version.
repack() {
  local version
  version=$(sed -n 's/^pkgver = \(.*\)-1$/\1/p' "$1/.PKGINFO")
  sed "s/^pkgver = .*/pkgver = ${version}+$2-1/" "$1/.PKGINFO" >"$1/.PKGINFO.new"
  mv "$1/.PKGINFO.new" "$1/.PKGINFO"
  (cd "$1" && bsdtar --uid 0 --gid 0 -cf "$3" .PKGINFO .INSTALL etc usr var)
  sed -i "s/^pkgver = .*/pkgver = ${version}-1/" "$1/.PKGINFO"
}

# Makes the packages that test-deb-podman.bash asks for.
make_packages() {
  local policy
  cp "$1" "$3/first.pkg"
  mkdir "$2/files"
  bsdtar -xf "$1" -C "$2/files"
  repack "$2/files" next "$3/next.pkg"
  repack "$2/files" next2 "$3/next2.pkg"
  repack "$2/files" next3 "$3/next3.pkg"
  cp -r "$2/files" "$2/before"
  remove_helper "$2/before"
  repack "$2/before" before "$3/before.pkg"
  for policy in "${other_policies[@]}"; do
    echo ' ' >>"$2/files${policy}"
  done
  repack "$2/files" next4 "$3/policies.pkg"
}
tools=(bsdtar)
# -Syu, because Arch Linux supports no other way to add packages to an older system.
image='FROM docker.io/archlinux/archlinux:base
RUN pacman -Syu --noconfirm --needed desktop-file-utils diffutils e2fsprogs glib2 iproute2 jq nftables perl polkit shared-mime-info && pacman -Scc --noconfirm'

# --- In the container ---

# Turns what the checks ask of apt-get into commands for pacman, which has no purge.
packages() {
  local file=${*: -1}
  case $1 in
    install) pacman -U --noconfirm "${file%.deb}.pkg" ;;
    remove | purge) pacman -R --noconfirm vigil-daemon ;;
  esac 2>&1 | tee /test/output
  # Pacman carries on when a script fails.
  ! grep -qF 'command failed to execute correctly' /test/output || fail "a script of the package failed"
}
verify_files() { pacman -Qkk vigil-daemon; }
installed_version() { pacman -Q vigil-daemon | sed 's/.* \(.*\)-1$/\1/'; }
licences=/usr/share/licenses/vigil-daemon
new=.pacnew
kept=.pacsave

main "$@"
