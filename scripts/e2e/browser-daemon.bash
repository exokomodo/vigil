#!/usr/bin/env bash
# Runs the extension in a real browser together with the real vigil-server, vigil-daemon, vigil-browser-helper and
# vigilctl. Nothing stands in for a part of Vigil here.
#
#   scripts/e2e/browser-daemon.bash <directory with the binaries> <chromium|firefox> <path of the browser>
#     <directory of the extension>
#
# Everything happens in new namespaces, as in linux.bash, and the browser finds its settings as in extension.bash. The
# browser runs as an ordinary account and gets every address from the daemon. browser-daemon.mjs does what the person
# does with it, and asks this script for what an ally or an administrator does.
set -euo pipefail

[[ $# -eq 4 && -x $1/vigil-browser-helper && $2 =~ ^(chromium|firefox)$ && -f $4/manifest.json ]] || {
  echo "usage: $0 <directory with vigil-server, vigilctl, vigil-daemon and vigil-browser-helper> <chromium|firefox>" \
    "<path of the browser> <directory of the extension>" >&2
  exit 2
}
browser_path=$(command -v "$3") || {
  echo "This test needs $3." >&2
  exit 1
}

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/e2e/vigil.bash
source "${scripts}/vigil.bash"
# shellcheck source=scripts/e2e/extension.settings.bash
source "${scripts}/extension.settings.bash"
isolate "${BASH_SOURCE[0]}" "$@"
make_work_directory

step "Set up the networks, the service account and the settings of the browser"
extension=$(realpath "$4")
# Before the networks, because it can hide what they change in /etc.
use_own_settings "$2"
set_up_networks "$1"/{vigil-server,vigilctl,vigil-daemon,vigil-browser-helper}
cp "${scripts}"/{browser-daemon,extension.shared,extension.chromium,extension.firefox}.mjs "${work}/"
mkdir "${work}/extension"
cp -r "${extension}"/{manifest.json,managed_schema.json,blocked.html,pictures.css,dist} "${work}/extension/"
chmod -R a+rX "${work}/extension" "${work}/settings" "${work}"/*.mjs
node "${work}/browser-daemon.mjs" websites "${answer}" "${work}/visits.log" >"${work}/websites.log" 2>&1 &

# --- What the ally does ---

step "Sign a policy that blocks every site that nobody listed"
start_server
set_up_moderator
printf '%s\n' known.test search.test search.yahoo.co.jp >known-sites.txt
vigilctl compile-lists --input known-site=known-sites.txt --out known-sites.blk >known-sites.json
vigilctl init-policy --profile standard --user-id "${user}" --out policy.toml >/dev/null
sed -i -e '/^\[domains\]/,/^\[/ s/^deny = \[\]/deny = ["denied.test", "*.denied.test"]/' \
  -e '/^\[local_ai\]/,/^\[/ s/^enabled = false/enabled = true/' \
  -e '/^\[safesearch\]/a block_video_search = true' policy.toml
[[ $(grep -cE '"denied\.test"|^enabled = true|^block_video_search = true' policy.toml) == 3 ]] ||
  fail "the policy template changed, so this script has to"
printf '\n[unlisted_sites]\nmode = "known_sites"\nlist_sha256 = "%s"\n' "$(jq -r .payload_sha256 known-sites.json)" >>policy.toml
vigilctl sign-policy --policy policy.toml --key moderator.key --known-sites known-sites.blk --out policy.json >/dev/null 2>signing.log
api "mod/users/${user}/category-lists" --data-binary @known-sites.blk >/dev/null
[[ $(api mod/policies -d @policy.json | jq .policy.version) == 1 ]] || fail "the policy was not stored"
ok "the server has the policy and its list"

# Sign the next version, with `some` search words and an address blocked, or with `no` words and addresses at all.
rules_version=1
sign_words() {
  local lists='' paths=''
  if [[ $1 == some ]]; then
    lists='"cc0-gambling-terms-v1"' paths='"/casino"'
  fi
  rules_version=$((rules_version + 1))
  sed -i -e "s/^policy_version = .*/policy_version = ${rules_version}/" \
    -e "s/^policy_id = .*/policy_id = \"pol_words_${rules_version}\"/" \
    -e "s|^search_query_deny_lists = .*|search_query_deny_lists = [${lists}]|" \
    -e "s|^url_path_deny = .*|url_path_deny = [${paths}]|" policy.toml
  [[ $(grep -cxF -e "search_query_deny_lists = [${lists}]" -e "url_path_deny = [${paths}]" policy.toml) == 2 ]] ||
    fail "the policy template changed, so this script has to"
  vigilctl sign-policy --policy policy.toml --key moderator.key --known-sites known-sites.blk --out policy.json >/dev/null 2>signing.log
  [[ $(api mod/policies -d @policy.json | jq .policy.version) == "${rules_version}" ]] || fail "the policy was not stored"
}

# The answer to an order goes into `reply` as JSON.
requests() { reply=$(api mod/requests | jq -c .); }
findings() { reply=$(api mod/events | jq -c '[.[] | select(.kind == "LOCAL_AI_FLAGGED")]'); }
# Takes the ID of a request. It approves what was asked for, as it was asked for.
approve() {
  local request scope
  request=$(api mod/requests | jq -e --arg id "$1" '.[] | select(.id == $id)')
  scope=$(jq -r .requested_scope <<<"${request}")
  vigilctl sign-grant --device-id "$(jq -r .device_id <<<"${request}")" --scope "${scope}" --ttl-secs 600 \
    --reason "end-to-end test" --key moderator.key --out grant.json >/dev/null
  jq '{approve: true, grant_envelope: .}' grant.json | api "mod/requests/$1/resolve" -d @- >/dev/null
}

# --- What an administrator does ---

browser_socket=${work}/run/browser.sock
daemon_options=(--browser-socket "${browser_socket}" --learning-account nobody --learning-socket "${work}/run/learning.sock"
  --usage-socket "${work}/run/usage.sock")
# Everything that the daemon can write down, because the log is searched at the end.
export RUST_LOG=vigil_daemon=trace,vigil_core=trace NO_COLOR=1

step "Enroll the device and connect the extension"
start_new_device
uses_policy() { [[ $(device active_policy_version) == 1 ]]; }
wait_for "the device uses the policy" 30 uses_policy

# Chromium makes the ID of an extension that is loaded from a directory from the path.
extension_id=$(printf %s "${work}/extension" | sha256sum | head -c 32 | tr 0-9a-f a-p)
# Writes the files where the daemon says that they belong.
connect_extension() {
  local file
  vigil-daemon print-extension-setup --browser "$1" --extension-id "${extension_id}" \
    --helper-path "${work}/bin/vigil-browser-helper" --state-dir "${work}/state" >setup.txt
  sed -n 's/^=== \(.*\) ===$/\1/p' setup.txt | while read -r file; do mkdir -p "$(dirname "${file}")"; done
  awk '/^=== .* ===$/ { file = $2; next } { print > file }' setup.txt
  chmod -R a+rX "${work}/settings"
}
connect_extension "$2"
# A key can begin with a dash.
grep -rqF -- "$(cat moderator.pub)" "${work}/settings" || fail "the browser does not read the files from there"
ok "the files are where this browser reads them"

stop_daemon() {
  kill -TERM "${daemon}"
  wait "${daemon}" || true
}
stop_server() {
  kill -KILL "${server_process}"
  wait "${server_process}" 2>/dev/null || true
}
note_heartbeat() { arrived_with=$(device last_heartbeat_seq); }
visits() { reply=$(sort -u visits.log | jq -Rnc '[inputs]'); }

# --- What the person does ---

# Run a part of browser-daemon.mjs with a new browser as the account with this number, and do what it asks for.
use_browser() {
  local part=$1 account=$2 home from to pid order argument reply
  home=${work}/home-${part}
  install -d -m 700 -o "${account}" -g "${account}" "${home}"
  coproc person {
    exec env -i PATH="${PATH}" LANG=C.UTF-8 TZ="${TZ}" HOME="${home}" XDG_CONFIG_HOME="${home}" WORK="${home}" TMPDIR="${home}" \
      DRIVER="${driver}" BROWSER="${browser_path}" EXTENSION="${work}/extension" SETTINGS_DIR="${work}/settings" \
      VIGIL_BROWSER_SOCKET="${browser_socket}" setpriv --reuid "${account}" --regid "${account}" --clear-groups \
      node "${work}/browser-daemon.mjs" "${part}"
  }
  pid=${person_PID}
  # These stay when it has ended, and those of bash do not.
  exec {from}<&"${person[0]}" {to}>&"${person[1]}"
  while read -r order argument <&"${from}"; do
    reply=null
    case ${order} in
      ok | sign_words | requests | findings | approve | visits | stop_daemon | start_daemon | stop_server | start_server | note_heartbeat)
        "${order}" "${argument}"
        ;;
      *) fail "there is no order ${order}" ;;
    esac
    printf '%s\n' "${reply}" >&"${to}"
  done
  exec {from}<&- {to}>&-
  wait "${pid}" || fail "the browser did not do what it should"
}
driver=$2

step "Use the browser as the account that was named"
use_browser person 65534

step "Use it as another account"
use_browser another-account 65533

step "Use it with the key of somebody else"
sign_words some
uses_newest_policy() { [[ $(device active_policy_version) == "${rules_version}" ]]; }
wait_for "the device uses rules with search words" 60 uses_newest_policy
vigilctl keygen --out other.key --pub-out other.pub >/dev/null
grep -rlF -- "$(cat moderator.pub)" "${work}/settings" | while read -r file; do
  sed -i "s/$(cat moderator.pub)/$(cat other.pub)/" "${file}"
done
chmod -R a+rX "${work}/settings"
use_browser another-key 65534

step "Look whether the request that waited was sent again"
# The daemon sends what waits after each heartbeat, so the one after the next one says that it was done.
wait_for "the device goes on reporting" 60 heartbeat_after "$((arrived_with + 1))"
# An approved request is not in this list any more.
api mod/requests | jq -e 'map(.requested_scope) == ["domain:*.later.test"]' >/dev/null ||
  fail "not exactly one request waits for the ally: $(api mod/requests | jq -c 'map(.requested_scope)')"
ok "the ally got it once"

step "Look for what is private"
# What browser-daemon.mjs typed, and the sites.
! grep -E '(known|denied|asked|later|other|search)\.test|yahoo|lighthouse|online.casino|a-private-path|For my exam|For a friend' daemon.log ||
  fail "the log of the daemon has it"
[[ $(grep -cE ' (TRACE|DEBUG) ' daemon.log) -gt 0 ]] || fail "the daemon did not log everything"
ok "neither a site, a search nor a reason is in the log of the daemon"
! grep -rE 'lighthouse|online.casino|a-private-path|For my exam|For a friend' state || fail "the daemon keeps it"
ok "the daemon forgot the reasons, and never kept the search"
! grep -E 'asked\.test|later\.test|lighthouse|online.casino|a-private-path|For my exam|For a friend' server.log ||
  fail "the log of the server has it"
! grep -aE 'lighthouse|online.casino|a-private-path' vigil.db* || fail "the server has it"
ok "the server has neither the search nor the address of a page, and its log has no site and no reason"

printf '\nAll checks of the browser with the daemon and the server passed.\n'
