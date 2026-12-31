#!/usr/bin/env bash
# Installs, upgrades and removes the .rpm on a small Fedora system of its own, with the checks of the Debian package and
# a few for what rpm does differently.
#
#   scripts/test-rpm.bash <package> <directory with vigil-server> <directory from make build/exit-states>
#
# The system is a container without a network: this machine gets no package, account or firewall rule. Needs podman,
# root or not, rpmbuild, the files.tar that build-rpm.bash left beside the package, and a mirror of Fedora to build the
# image from.
#
# A container does not enforce SELinux, so this test cannot notice that SELinux refuses something.
set -euo pipefail
here=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
# shellcheck source=scripts/test-deb-podman.bash
. "${here}/test-deb-podman.bash"

# --- On this machine ---

# Packs the files of build-rpm.bash again, under another version.
repack() {
  sed -e "s/^Version: .*/&$2/" "$1/vigil-daemon.spec" >"$1/$2.spec"
  HOME="$1/home" rpmbuild -bb --quiet --target "$(uname -m)-linux" --define "_topdir $1/build" --define "_rpmdir $1" \
    --define "_build_name_fmt $2.rpm" --define '_binary_payload w1.gzdio' --define "files_dir $1/files" "$1/$2.spec"
  mv "$1/$2.rpm" "$3"
}

# Makes the packages that test-deb-podman.bash asks for.
make_packages() {
  local policy
  cp "$1" "$3/first.rpm"
  mkdir "$2/rpm"
  tar -xf "$(dirname "$1")/files.tar" -C "$2/rpm"
  repack "$2/rpm" +next "$3/next.rpm"
  repack "$2/rpm" +next2 "$3/next2.rpm"
  repack "$2/rpm" +next3 "$3/next3.rpm"
  cp -r "$2/rpm" "$2/before"
  remove_helper "$2/before/files"
  sed -i '/vigil-closer/d; /vigil-rights-check/d; /vigil-rules/d' "$2/before/files.list"
  repack "$2/before" '~before' "$3/before.rpm"
  for policy in "${other_policies[@]}"; do
    echo ' ' >>"$2/rpm/files${policy}"
  done
  repack "$2/rpm" +next4 "$3/policies.rpm"
}
tools=(rpmbuild)
image='FROM registry.fedoraproject.org/fedora:latest
RUN dnf -q -y install desktop-file-utils diffutils e2fsprogs glib2 iproute jq nftables perl-interpreter perl-IO polkit procps-ng shadow-utils shared-mime-info systemd util-linux && dnf clean all'

# --- In the container ---

# Turns what the checks ask of apt-get into commands for dnf, which has no purge.
packages() {
  local file=${*: -1} action=(install --allow-downgrade)
  case $1 in
    install)
      file=${file%.deb}.rpm
      # dnf calls it a reinstallation when the version is the same, and installs nothing otherwise.
      [[ $(rpm --query --package --nosignature "${file}") != "$(rpm --query vigil-daemon)" ]] || action=(reinstall)
      dnf --assumeyes --disablerepo='*' "${action[@]}" "${file}"
      ;;
    remove | purge) dnf --assumeyes --disablerepo='*' remove vigil-daemon ;;
  esac 2>&1 | tee /test/output
  ! grep -qiE 'scriptlet failed|error in .* scriptlet' /test/output || fail "a script of the package failed"
}
verify_files() { rpm --verify vigil-daemon; }
installed_version() { rpm --query --queryformat '%{VERSION}' vigil-daemon; }
licences=/usr/share/licenses/vigil-daemon
new=.rpmnew
kept=.rpmsave

main "$@"
