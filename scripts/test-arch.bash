#!/usr/bin/env bash
# Installs, upgrades and removes the Arch Linux package on a small system of its own, with the checks of the Debian
# package and a few for what pacman does differently.
#
#   scripts/test-arch.bash <package> <directory with vigil-server>
#
# The system is a container without a network: this machine gets no package, account or firewall rule. Needs podman,
# root or not, and a mirror of Arch Linux to build the image from.
set -euo pipefail
here=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
# shellcheck source=scripts/test-deb.bash
. "${here}/test-deb.bash"

# --- On this machine: build the system, start it, and run the checks in it ---

# Packs the files in a directory again, under a higher version.
repack() {
  local version
  version=$(sed -n 's/^pkgver = \(.*\)-1$/\1/p' "$1/.PKGINFO")
  sed "s/^pkgver = .*/pkgver = ${version}+$2-1/" "$1/.PKGINFO" >"$1/.PKGINFO.new"
  mv "$1/.PKGINFO.new" "$1/.PKGINFO"
  (cd "$1" && bsdtar --uid 0 --gid 0 -cf "$3" .PKGINFO .INSTALL etc usr var)
  sed -i "s/^pkgver = .*/pkgver = ${version}-1/" "$1/.PKGINFO"
}

start() {
  local work name="vigil-arch-$$"
  for tool in podman bsdtar; do
    command -v "${tool}" >/dev/null || fail "this test needs ${tool}"
  done
  work=$(mktemp -d /var/tmp/vigil-arch.XXXXXX)
  # shellcheck disable=SC2064
  trap "podman rm --force --time 2 --ignore '${name}' >/dev/null; podman rmi --force --ignore '${name}' >/dev/null
    rm -rf --one-file-system '${work}'" EXIT

  step "Build a system to test on"
  # -Syu, because Arch Linux supports no other way to add packages to an older system.
  podman build --quiet --tag "${name}" - >"${work}/build.log" 2>&1 <<'EOF' || {
FROM docker.io/archlinux/archlinux:base
RUN pacman -Syu --noconfirm --needed diffutils e2fsprogs jq nftables perl polkit && pacman -Scc --noconfirm
EOF
    tail -n 25 "${work}/build.log" >&2
    fail "podman could not build the system"
  }
  ok "Arch Linux is ready"

  mkdir "${work}/test" "${work}/files"
  cp "$1" "${work}/test/first.pkg"
  cp "$2/vigil-server" "${here}/test-arch.bash" "${here}/test-deb.bash" "${work}/test/"
  cp -r "${here}/../crates/vigil-daemon/templates/earlier" "${work}/test/"
  # The same files under higher versions stand in for the next two releases.
  bsdtar -xf "$1" -C "${work}/files"
  repack "${work}/files" next "${work}/test/next.pkg"
  repack "${work}/files" next2 "${work}/test/next2.pkg"
  cp -r "${work}/files" "${work}/before"
  remove_helper "${work}/before"
  repack "${work}/before" before "${work}/test/before.pkg"
  # Another release has other policies.
  for policy in brave chromium vivaldi; do
    echo ' ' >>"${work}/files/etc/${policy}/policies/managed/vigil.json"
  done
  repack "${work}/files" next3 "${work}/test/policies.pkg"

  # --privileged lets systemd, nftables and the sandbox of the unit work. Without root it gives no more than the
  # rights of the account that runs this.
  podman run --detach --name "${name}" --privileged --systemd=always --network none \
    "${name}" /usr/lib/systemd/systemd >/dev/null
  podman cp "${work}/test" "${name}:/test"
  # Services of the first boot, such as ldconfig, must not run while pacman does.
  booted() { [[ $(podman exec "${name}" systemctl is-system-running --wait) =~ ^(running|degraded)$ ]]; }
  wait_for "it has started" 60 booted
  podman exec --env LC_ALL=C.UTF-8 --env HOME=/root "${name}" \
    timeout --kill-after=10 600 /test/test-arch.bash --inside </dev/null
}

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
can_purge=
# Only the root of the computer may mark a file as unchangeable.
chattr() { command chattr "$@" 2>/dev/null || printf '   NOT COVERED without root: a resolver file with chattr +i\n'; }

what_pacman_does() {
  local brave=/etc/brave/policies/managed/vigil.json vivaldi=/etc/vivaldi/policies/managed/vigil.json
  local plain=/etc/chromium/policies/managed/vigil.json before

  step "Keep changed policies on an upgrade"
  packages install /test/first.deb
  [[ $(stat --format '%a %U:%G' /usr/share/polkit-1/rules.d) == "755 root:root" ]] || fail "the package changed the directory of Polkit"
  echo '{"DnsOverHttpsMode": "off", "BookmarkBarEnabled": true}' >"${brave}"
  rm "${vivaldi}"
  before=$(sha256sum "${brave}" "${settings}")
  packages install /test/policies.deb
  [[ $(sha256sum "${brave}" "${settings}") == "${before}" ]] || fail "a changed file was replaced"
  [[ -s ${brave}.pacnew ]] || fail "the new policy is not beside the changed one"
  [[ $(tail -n 1 "${plain}") == ' ' && ! -e ${plain}.pacnew ]] || fail "an untouched policy was not replaced"
  [[ -s ${vivaldi} ]] || fail "a policy that was deleted did not come back"
  ok "an untouched policy is replaced, a changed one stays, and a deleted one comes back"

  step "Remove the package from an enrolled device with changed policies"
  touch "${state}"
  before=$(sha256sum "${brave}" "${brave}.pacnew" "${chromium[@]}")
  packages remove vigil-daemon
  said "removing the package does not release it"
  [[ $(sha256sum "${brave}" "${brave}.pacnew" "${chromium[@]}") == "${before}" ]] || fail "a policy changed"
  [[ -z $(find /etc /var/lib/flatpak -name '*.pacsave' -o -name '*.vigil-kept') ]] || fail "copies were left"
  ok "all policies stay under their names"
  rm "${state}" "${brave}.pacnew"
  packages install /test/policies.deb
  ok "the package installs over them"

  step "Remove the package without a device"
  echo '# a line of the administrator' >>"${settings}"
  packages remove vigil-daemon
  said "${settings}.pacsave"
  [[ $(mode "${settings}.pacsave") == "600 root:root" ]] || fail "the kept settings are $(mode "${settings}.pacsave")"
  none_exists "${settings}" /var/lib/vigil "${chromium[@]}" "${firefox_based[@]}" "${firefox}" || fail "files were left"
  grep -q BookmarkBarEnabled "${brave}.pacsave" || fail "the changed policy is gone"
  ok "only the changed settings and the changed policy are kept"
  rm -r /etc/vigil /etc/brave
}

if [[ ${1:-} == --inside ]]; then
  # Podman puts a file of its own there, which could not be replaced.
  ! mountpoint --quiet /etc/resolv.conf || umount /etc/resolv.conf
  what_pacman_does
  inside
elif [[ $# -eq 2 && -f $1 && -x $2/vigil-server ]]; then
  start "$@"
else
  echo "usage: $0 <package> <directory with vigil-server>" >&2
  exit 2
fi
