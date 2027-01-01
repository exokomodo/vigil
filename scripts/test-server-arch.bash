#!/usr/bin/env bash
# Installs, upgrades and removes the Arch Linux package of the server on a small system of its own, with the checks of the
# Debian package.
#
#   scripts/test-server-arch.bash <package> <directory with vigilctl>
#
# The system is a container without a network: this machine gets no package or account. Needs podman, root or not, and a
# mirror of Arch Linux to build the image from.
set -euo pipefail
# shellcheck source=scripts/test-server-deb.bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test-server-deb.bash"

# --- On this machine ---

make_packages() {
  cp "$1" "$3/first.pkg"
  mkdir "$2/files"
  bsdtar -xf "$1" -C "$2/files"
  sed -i 's/^\(pkgver = .*\)-1$/\1+next-1/' "$2/files/.PKGINFO"
  (cd "$2/files" && bsdtar --uid 0 --gid 0 -cf "$3/next.pkg" .PKGINFO .INSTALL usr)
}
tools=(bsdtar)
# -Syu, because Arch Linux supports no other way to add packages to an older system.
# The container has no network, so waiting for one to come online only stalls vigil-server for two minutes.
image='FROM docker.io/archlinux/archlinux:base
RUN pacman -Syu --noconfirm --needed diffutils iproute2 jq sqlite && pacman -Scc --noconfirm \
  && systemctl mask systemd-networkd-wait-online.service'

# --- In the container ---

# Turns what the checks ask of apt-get into commands for pacman.
packages() {
  local action=(-R vigil-server)
  [[ $1 != install ]] || action=(-U "${2%.deb}.pkg")
  pacman --noconfirm "${action[@]}" 2>&1 | tee /test/output || return
  # Pacman carries on when a script fails.
  ! grep -qF 'command failed to execute correctly' /test/output
}
verify_files() { pacman -Qkk vigil-server; }
installed_version() { pacman -Q vigil-server | sed 's/.* \(.*\)-1$/\1/'; }
licences=/usr/share/licenses/vigil-server
can_purge=
# The hook lets vigil-backup speak for itself.
copied="saved ${backups}/"
refused() {
  said "failed to commit transaction"
  [[ $(installed_version) != *+next ]] && runs_packaged_binary || fail "a part of the package was upgraded"
}
upgrade_again() { packages install /test/next.deb; }

main "$@"
