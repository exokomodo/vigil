#!/usr/bin/env bash
# Loads browser-ext/ into a real browser with managed settings.
#
#   scripts/e2e/extension.bash <chromium|firefox> <path of the browser> <directory of the extension>
#
# Browsers read managed settings only from a fixed directory. A new mount namespace puts a temporary directory
# there.
set -euo pipefail

usage() {
  echo "usage: $0 <chromium|firefox> <path of the browser> <directory of the extension>" >&2
  exit 2
}
[[ $# -eq 3 && $1 =~ ^(chromium|firefox)$ && -f $3/manifest.json ]] || usage

if [[ -z ${VIGIL_E2E_ISOLATED:-} ]]; then
  for tool in "$2" node setpriv unshare; do
    command -v "${tool}" >/dev/null || {
      echo "This test needs ${tool}." >&2
      exit 1
    }
  done
  user_namespace=()
  ((EUID == 0)) || user_namespace=(--user --map-root-user)
  VIGIL_E2E_ISOLATED=1 exec unshare "${user_namespace[@]}" --mount --pid --fork --kill-child --mount-proc \
    "${BASH_SOURCE[0]}" "$@"
fi

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/home"
# shellcheck source=scripts/e2e/extension.settings.bash
source "$(dirname "${BASH_SOURCE[0]}")/extension.settings.bash"
use_own_settings "$1"

# Under sudo, the browser runs as the account that called it.
as_caller=()
if [[ -n ${SUDO_UID:-} ]]; then
  chown -R "${SUDO_UID}:${SUDO_GID}" "${work}"
  as_caller=(setpriv --reuid="${SUDO_UID}" --regid="${SUDO_GID}" --clear-groups)
fi
DRIVER=$1 BROWSER=$2 EXTENSION=$(realpath "$3") SETTINGS_DIR=${work}/settings WORK=${work} HOME=${work}/home \
  XDG_CONFIG_HOME=${work}/home "${as_caller[@]}" node "$(dirname "${BASH_SOURCE[0]}")/extension.mjs"
