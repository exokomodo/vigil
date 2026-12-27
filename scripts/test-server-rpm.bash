#!/usr/bin/env bash
# Installs, upgrades and removes the .rpm of the server on a small Fedora system of its own, with the checks of the Debian
# package.
#
#   scripts/test-server-rpm.bash <package> <directory with vigilctl>
#
# The system is a container without a network: this machine gets no package or account. Needs podman, root or not,
# rpmbuild, the files.tar that build-rpm.bash left beside the package, and a mirror of Fedora to build the image from.
#
# A container does not enforce SELinux, so this test cannot notice that SELinux refuses something.
set -euo pipefail
# shellcheck source=scripts/test-server-deb.bash
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test-server-deb.bash"

# --- On this machine ---

make_packages() {
  cp "$1" "$3/first.rpm"
  mkdir "$2/rpm"
  tar -xf "$(dirname "$1")/files.tar" -C "$2/rpm"
  sed -i 's/^Version: .*/&+next/' "$2/rpm/vigil-server.spec"
  HOME="$2/rpm/home" rpmbuild -bb --quiet --target "$(uname -m)-linux" --define "_topdir $2/rpm/build" \
    --define "_rpmdir $3" --define '_build_name_fmt next.rpm' --define '_binary_payload w1.gzdio' \
    --define "files_dir $2/rpm/files" "$2/rpm/vigil-server.spec"
}
tools=(rpmbuild)
image='FROM registry.fedoraproject.org/fedora:latest
RUN dnf -q -y install diffutils findutils iproute jq procps-ng shadow-utils sqlite systemd util-linux && dnf clean all'

# --- In the container ---

# Turns what the checks ask of apt-get into commands for dnf.
packages() {
  local action=(remove vigil-server)
  [[ $1 != install ]] || action=(install --allow-downgrade "${2%.deb}.rpm")
  dnf --assumeyes --disablerepo='*' "${action[@]}" 2>&1 | tee /test/output || return
  ! grep -qiE 'scriptlet failed|error in .* scriptlet' /test/output
}
verify_files() { rpm --verify vigil-server; }
installed_version() { rpm --query --queryformat '%{VERSION}' vigil-server; }
licences=/usr/share/licenses/vigil-server
can_purge=
refused() {
  said "could not be copied"
  [[ $(installed_version) != *+next ]] && runs_packaged_binary || fail "a part of the package was upgraded"
}
upgrade_again() { packages install /test/next.deb; }

main "$@"
