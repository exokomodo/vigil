# Runs the checks of the Debian package on a small system of its own in podman, with a few for package managers that have no
# purge. test-arch.bash and test-rpm.bash read it, and set or define:
#
#   image          the Containerfile of the system
#   tools          what this machine needs besides podman
#   make_packages  makes the packages first, next, next2, before and policies
#   new, kept      the endings of new and of kept configuration files
#   packages, verify_files, installed_version and licences, as in test-deb.bash
# shellcheck shell=bash disable=SC2154
here=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
# shellcheck source=scripts/test-deb.bash
. "${here}/test-deb.bash"

script=$(basename "$0")
can_purge=
# Another release has other policies.
other_policies=(/etc/{brave,chromium,vivaldi}/policies/managed/vigil.json)

# --- On this machine: build the system, start it, and run the checks in it ---

start() {
  local work tool name="vigil-${script//[^a-z]/-}-$$"
  for tool in podman "${tools[@]}"; do
    command -v "${tool}" >/dev/null || fail "this test needs ${tool}"
  done
  work=$(mktemp -d /var/tmp/vigil-package.XXXXXX)
  # shellcheck disable=SC2064
  trap "podman rm --force --time 2 --ignore '${name}' >/dev/null; podman rmi --force --ignore '${name}' >/dev/null
    rm -rf --one-file-system '${work}'" EXIT

  step "Build a system to test on"
  podman build --quiet --tag "${name}" - <<<"${image}" >"${work}/build.log" 2>&1 || {
    tail -n 25 "${work}/build.log" >&2
    fail "podman could not build the system"
  }
  ok "the system is ready"

  mkdir "${work}/test"
  cp "$2/vigil-server" "${here}/${script}" "${here}/test-deb-podman.bash" "${here}/test-deb.bash" "${work}/test/"
  cp -r "${here}/../crates/vigil-daemon/templates/earlier" "${work}/test/"
  # The same files under higher versions stand in for the next releases, and without the helper for an earlier one.
  make_packages "$1" "${work}" "${work}/test"

  # --privileged lets systemd, nftables and the sandbox of the unit work. Without root it gives no more than the
  # rights of the account that runs this.
  podman run --detach --name "${name}" --privileged --systemd=always --network none \
    "${name}" /usr/lib/systemd/systemd >/dev/null
  podman cp "${work}/test" "${name}:/test"
  # Services of the first boot, such as ldconfig, must not run while packages are installed.
  booted() { [[ $(podman exec "${name}" systemctl is-system-running --wait) =~ ^(running|degraded)$ ]]; }
  wait_for "it has started" 60 booted
  podman exec --env LC_ALL=C.UTF-8 --env HOME=/root "${name}" \
    timeout --kill-after=10 600 "/test/${script}" --inside </dev/null
}

# --- In the container ---

# Only the root of the computer may mark a file as unchangeable.
chattr() { command chattr "$@" 2>/dev/null || printf '   NOT COVERED without root: a resolver file with chattr +i\n'; }

changed_files() {
  local brave=/etc/brave/policies/managed/vigil.json vivaldi=/etc/vivaldi/policies/managed/vigil.json
  local plain=/etc/chromium/policies/managed/vigil.json before polkit

  step "Keep changed policies on an upgrade"
  polkit=$(mode /usr/share/polkit-1/rules.d)
  packages install /test/first.deb
  [[ $(mode /usr/share/polkit-1/rules.d) == "${polkit}" ]] || fail "the package changed the directory of Polkit"
  echo '{"DnsOverHttpsMode": "off", "BookmarkBarEnabled": true}' >"${brave}"
  rm "${vivaldi}"
  before=$(sha256sum "${brave}" "${settings}")
  packages install /test/policies.deb
  [[ $(sha256sum "${brave}" "${settings}") == "${before}" ]] || fail "a changed file was replaced"
  [[ -s ${brave}${new} ]] || fail "the new policy is not beside the changed one"
  [[ $(tail -n 1 "${plain}") == ' ' && ! -e ${plain}${new} ]] || fail "an untouched policy was not replaced"
  [[ -s ${vivaldi} ]] || fail "a policy that was deleted did not come back"
  ok "an untouched policy is replaced, a changed one stays, and a deleted one comes back"

  step "Remove the package from an enrolled device with changed policies"
  touch "${state}"
  before=$(sha256sum "${brave}" "${brave}${new}" "${chromium[@]}")
  packages remove vigil-daemon
  said "removing the package does not release it"
  [[ $(sha256sum "${brave}" "${brave}${new}" "${chromium[@]}") == "${before}" ]] || fail "a policy changed"
  [[ -z $(find /etc /var/lib/flatpak -name "*${kept}" -o -name '*.vigil-kept') ]] || fail "copies were left"
  ok "all policies stay under their names"
  rm "${state}" "${brave}${new}"
  packages install /test/policies.deb
  ok "the package installs over them"

  step "Remove the package without a device"
  echo '# a line of the administrator' >>"${settings}"
  packages remove vigil-daemon
  said "${settings}${kept}"
  [[ $(mode "${settings}${kept}") == "600 root:root" ]] || fail "the kept settings are $(mode "${settings}${kept}")"
  none_exists "${settings}" /var/lib/vigil "${chromium[@]}" "${firefox_based[@]}" "${firefox}" || fail "files were left"
  grep -q BookmarkBarEnabled "${brave}${kept}" || fail "the changed policy is gone"
  ok "only the changed settings and the changed policy are kept"
  rm -r /etc/vigil /etc/brave
}

main() {
  if [[ ${1:-} == --inside ]]; then
    # Podman puts a file of its own there, which could not be replaced.
    ! mountpoint --quiet /etc/resolv.conf || umount /etc/resolv.conf
    changed_files
    inside
  elif [[ $# -eq 2 && -f $1 && -x $2/vigil-server ]]; then
    start "$@"
  else
    echo "usage: $0 <package> <directory with vigil-server>" >&2
    exit 2
  fi
}
