#!/usr/bin/env bash
# Loads browser-ext/ into a real Chromium with managed settings.
#
#   scripts/e2e/extension.bash <chromium> <directory of the extension>
#
# Chromium reads managed settings only from /etc/chromium/policies. A new mount namespace puts a temporary
# directory there, so the policies of this machine are neither used nor changed.
set -euo pipefail

if [[ -z ${VIGIL_E2E_ISOLATED:-} ]]; then
  [[ $# -eq 2 && -f $2/manifest.json ]] || {
    echo "usage: $0 <chromium> <directory of the extension>" >&2
    exit 2
  }
  for tool in "$1" node setpriv unshare; do
    command -v "${tool}" >/dev/null || {
      echo "This test needs ${tool}." >&2
      exit 1
    }
  done
  [[ -d /etc/chromium ]] || {
    echo "This test needs a directory /etc/chromium to mount its policies over. An empty one is enough." >&2
    exit 1
  }
  user_namespace=()
  ((EUID == 0)) || user_namespace=(--user --map-root-user)
  VIGIL_E2E_ISOLATED=1 exec unshare "${user_namespace[@]}" --mount --pid --fork --kill-child --mount-proc \
    "${BASH_SOURCE[0]}" "$@"
fi

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/etc/policies/managed" "${work}/home"
mount --bind "${work}/etc" /etc/chromium

# Under sudo, the browser runs as the account that called it.
as_caller=()
if [[ -n ${SUDO_UID:-} ]]; then
  chown -R "${SUDO_UID}:${SUDO_GID}" "${work}"
  as_caller=(setpriv --reuid="${SUDO_UID}" --regid="${SUDO_GID}" --clear-groups)
fi
CHROMIUM=$1 EXTENSION=$(realpath "$2") POLICIES=${work}/etc/policies/managed \
  NATIVE_HOSTS=${work}/etc/native-messaging-hosts WORK=${work} HOME=${work}/home \
  XDG_CONFIG_HOME=${work}/home "${as_caller[@]}" node "$(dirname "${BASH_SOURCE[0]}")/extension.mjs"
