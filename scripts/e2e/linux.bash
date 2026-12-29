#!/usr/bin/env bash
# Runs vigil-server, vigilctl and vigil-daemon together with real nftables rules.
#
#   scripts/e2e/linux.bash <directory with the three binaries>
#
# Everything happens in new network, mount and process namespaces, so the rules, the interfaces and the
# service account disappear with the script and never reach this machine. Without root it also uses a user
# namespace, for which the account needs a range in /etc/subuid and /etc/subgid.
set -euo pipefail

[[ $# -eq 1 && -x $1/vigil-daemon ]] || {
  echo "usage: $0 <directory with vigil-server, vigilctl and vigil-daemon>" >&2
  exit 2
}

if [[ -z ${VIGIL_E2E_ISOLATED:-} ]]; then
  for tool in curl jq ip nft node setpriv unshare nsenter; do
    command -v "${tool}" >/dev/null || {
      echo "This test needs ${tool}." >&2
      exit 1
    }
  done
  user_namespace=()
  ((EUID == 0)) || user_namespace=(--user --map-root-user --map-auto)
  VIGIL_E2E_ISOLATED=1 exec unshare "${user_namespace[@]}" --net --mount --pid --fork --kill-child --mount-proc \
    "${BASH_SOURCE[0]}" "$1"
fi

# It is about noon here at any time of the day. Opened apps and used time are counted anew at midnight, which must not
# come in the middle of a test.
TZ="UTC$(($(date -u +%-H) - 12))"
export TZ

# --- Helpers ---

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
finish() {
  local status=$?
  if ((status != 0)); then
    echo "FAILED. The last lines of each log:" >&2
    tail -n 25 "${work}"/*.log >&2 || true
  fi
  rm -rf "${work}"
}
trap finish EXIT

step() { printf '\n== %s\n' "$1"; }
ok() { printf '   ok: %s\n' "$1"; }
fail() {
  printf '   NOT OK: %s\n' "$1" >&2
  exit 1
}

# Try a command every half second until it succeeds.
wait_for() {
  local what=$1 seconds=$2 deadline
  shift 2
  deadline=$((SECONDS + seconds))
  until "$@" >/dev/null 2>&1; do
    ((SECONDS < deadline)) || fail "${what} (waited ${seconds} s)"
    sleep 0.5
  done
  ok "${what}"
}

server=http://127.0.0.1:8080
api() { curl -fsS --max-time 10 -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' "${server}/api/v1/$1" "${@:2}"; }

# Look a name up as an ordinary user, who is neither root nor the daemon's account.
lookup() { setpriv --reuid 65534 --regid 65534 --clear-groups node "${work}/dns.mjs" lookup "$@"; }
upstream=192.0.2.53
proxy=127.0.0.1:53
answer=198.51.100.7
resolves() { [[ $(lookup "$1" "$2" "${3:-udp}") == "${answer}" ]]; }

# Ask the outside resolver directly, and check that the question never arrived there.
direct_dns_is_blocked() {
  local name="$1.direct.test" transport
  for transport in udp tcp; do
    ! resolves "${upstream}:53" "${transport}.${name}" "${transport}" || return 1
  done
  ! grep -qF "${name}" "${work}/queries.log"
}

# --- Two networks: this machine, and the outside with a resolver ---

step "Set up the networks and the service account"
mkdir "${work}/bin"
cp "$1"/{vigil-server,vigilctl,vigil-daemon} "${work}/bin/"
cp "${scripts}"/{dns,session}.mjs "${work}/"
chmod 755 "${work}" "${work}/bin"
PATH="${work}/bin:${PATH}"

{ grep -v '^_vigil:' /etc/passwd; echo '_vigil:x:900:900::/nonexistent:/usr/sbin/nologin'; } >"${work}/passwd"
{ grep -v '^_vigil:' /etc/group; echo '_vigil:x:900:'; } >"${work}/group"
chmod 644 "${work}/passwd" "${work}/group"
mount --bind "${work}/passwd" /etc/passwd
mount --bind "${work}/group" /etc/group

# As on a computer that had Vigil before: lookups go to the daemon's proxy, whether it runs yet or not.
printf 'nameserver 127.0.0.1\noptions edns0\n' >"${work}/resolv.conf"
echo 'hosts: files dns' >"${work}/nsswitch.conf"
chmod 644 "${work}/resolv.conf" "${work}/nsswitch.conf"
mount --bind "${work}/resolv.conf" /etc/resolv.conf
mount --bind "${work}/nsswitch.conf" /etc/nsswitch.conf

unshare --net sleep infinity &
outside=$!
outside_ready() { [[ $(readlink "/proc/${outside}/ns/net") != "$(readlink /proc/self/ns/net)" ]]; }
wait_for "there is an outside network" 5 outside_ready
ip link set lo up
# The outside resolver gives this address for every name, so the server has it.
ip address add "${answer}/32" dev lo
ip link add veth0 type veth peer name veth1 netns "${outside}"
ip address add 192.0.2.1/24 dev veth0
ip link set veth0 up
nsenter --target "${outside}" --net ip address add "${upstream}/24" dev veth1
nsenter --target "${outside}" --net ip link set veth1 up
touch "${work}/queries.log"
nsenter --target "${outside}" --net node "${work}/dns.mjs" serve "${upstream}" "${answer}" "${work}/queries.log" \
  >"${work}/resolver.log" 2>&1 &

# Without this, a resolver that nobody can reach would look like a block.
wait_for "before Vigil runs, anybody can use the outside resolver over UDP" 10 resolves "${upstream}:53" before.test
wait_for "and over TCP" 10 resolves "${upstream}:53" before.test tcp

# --- Server, moderator, user, policy ---

step "Start the server and publish a signed policy"
cd "${work}"
bootstrap=$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')
printf '%s\n' "${bootstrap}" >bootstrap
chmod 600 bootstrap
start_server() {
  vigil-server --listen 0.0.0.0:8080 --db vigil.db --bootstrap-token-file bootstrap --sweep-interval-sec 1 --fetch-lists false >>server.log 2>&1 &
  server_process=$!
  wait_for "the server is healthy" 20 curl -fsS "${server}/api/v1/health"
}
start_server

vigilctl keygen --out moderator.key --pub-out moderator.pub >/dev/null
password=$(node -e 'console.log(require("crypto").randomBytes(16).toString("hex"))')
curl -fsS "${server}/api/v1/mod/register" -H 'Content-Type: application/json' \
  -H "X-Bootstrap-Token: ${bootstrap}" -d "$(jq -n --arg pk "$(cat moderator.pub)" --arg pw "${password}" \
    '{email: "mod@example.test", display_name: "Moderator", password: $pw, signing_pk_b64: $pk}')" >/dev/null
token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg pw "${password}" '{email: "mod@example.test", password: $pw}')" | jq -r .token)
user=$(api mod/users -d '{"display_name": "Sam"}' | jq -r .id)
vigilctl keygen --out second.key --pub-out second.pub >/dev/null
second=$(jq -n --arg pk "$(cat second.pub)" --arg pw "${password}" \
  '{email: "second@example.test", display_name: "Second", password: $pw, signing_pk_b64: $pk}' |
  api mod/register -d @- | jq -r .moderator.id)
jq -n --arg m "${second}" --arg u "${user}" '{moderator_id: $m, user_id: $u, role: "quorum_cosigner"}' |
  api mod/assignments -d @- >/dev/null
second_token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg pw "${password}" '{email: "second@example.test", password: $pw}')" | jq -r .token)

vigilctl init-policy --profile standard --user-id "${user}" --out policy.toml >/dev/null
sed -i '/^\[domains\]/,/^\[/ s/^deny = \[\]/deny = ["denied.test", "*.denied.test"]/' policy.toml
grep -q 'denied.test' policy.toml || fail "the policy template changed, so this script has to"
printf '\n[[apps.limits]]\nid = "games"\napps = ["quiet-game"]\nmax_opens_per_day = 1\nmode = "strict"\n' >>policy.toml
printf '\n[[apps.limits]]\nid = "reading"\napps = ["quiet-reader"]\ndaily_budget_minutes = 1\nmode = "strict"\n' >>policy.toml
vigilctl sign-policy --policy policy.toml --key moderator.key --out policy.json >/dev/null
[[ $(api mod/policies -d @policy.json | jq .policy.version) == 1 ]] || fail "the policy was not stored"
ok "the server stored policy version 1"

# --- Daemon ---

install -d -m 700 -o _vigil -g _vigil "${work}/state"
install -d -m 755 -o _vigil -g _vigil "${work}/run"
# The account and the capabilities of the bundled systemd unit.
start_daemon() {
  setpriv --reuid _vigil --regid _vigil --clear-groups --no-new-privs \
    --inh-caps -all,+net_admin,+net_bind_service --ambient-caps -all,+net_admin,+net_bind_service \
    --bounding-set -all,+net_admin,+net_bind_service \
    vigil-daemon run --server-url "http://vigil.home.test:${server_port:-8080}" --moderator-pk "$(cat moderator.pub)" --heartbeat-secs 2 \
    --release-holders "$(cat second.pub)" --dns-bind "${proxy}" --upstream-dns "${upstream}:53" --state-dir "${work}/state" \
    --usage-account nobody --usage-socket "${work}/run/usage.sock" --learning-socket "${work}/run/learning.sock" --closer-socket "${work}/run/closer.sock" \
    --leave-socket "${work}/run/leave.sock" \
    --foreground-socket "${work}/run/foreground.sock" --notice-socket "${work}/run/notices.sock" >>daemon.log 2>&1 &
  daemon=$!
}
device() { api mod/devices | jq -r ".[0].$1"; }
event() { api mod/events | jq -e --arg kind "$1" 'any(.[]; .kind == $kind)'; }
heartbeat_after() { api mod/devices | jq -e --argjson after "$1" 'any(.[]; .last_heartbeat_seq > $after)'; }

# What the unit runs as root whenever the daemon ended, on a directory in place of the system's files.
system="${work}/system"
after_stop() {
  local command
  command=$(vigil-daemon print-templates --kind systemd | sed -n 's#^ExecStopPost=+/usr/local/bin/##p')
  [[ ${command} == *"--state-dir /var/lib/vigil"* ]] || fail "the unit has no step that restores the system"
  # shellcheck disable=SC2086
  ${command/\/var\/lib\/vigil/${work}\/state} --root "${system}" >>restore.log 2>&1
}

step "Enroll a device"
! getent hosts vigil.home.test || fail "the system finds the server without the daemon"
VIGIL_ENROLLMENT_TOKEN=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
export VIGIL_ENROLLMENT_TOKEN VIGIL_DEVICE_NAME="Sam's computer 1"
start_daemon
unset VIGIL_ENROLLMENT_TOKEN VIGIL_DEVICE_NAME
wait_for "the server accepts its heartbeats" 30 heartbeat_after 1
ok "it found its server by name, although no other program could"
[[ $(device active_policy_version) == 1 ]] || fail "the device does not report policy version 1"
ok "it reports the signed policy as active"
[[ $(device name) == "Sam's computer 1" ]] || fail "the device does not have the name from its settings"
device_id=$(device id)

step "Enforce the policy"
nft list table inet vigil >/dev/null || fail "there is no inet vigil table"
wait_for "the proxy resolves an ordinary name" 10 resolves "${proxy}" ordinary.test
! resolves "${proxy}" denied.test || fail "the proxy resolved a denied name"
! resolves "${proxy}" www.denied.test || fail "the proxy resolved a name below a denied one"
! resolves "${proxy}" dns.google || fail "the proxy resolved a DNS over HTTPS host"
! grep -qE 'denied\.test|dns\.google' queries.log || fail "a denied name was sent to the resolver"
ok "it refuses denied names and does not pass them on"
direct_dns_is_blocked first || fail "an ordinary user can go around the proxy"
ok "nobody else can ask the outside resolver"

step "Report the browsers without Vigil's settings"
browsers() { api mod/dashboard | jq -ec '.browser_coverage[0].not_covered | objects'; }
wait_for "the device says which browsers are not covered" 40 browsers
printf '   on this machine: %s\n' "$(browsers)"

step "Report the denied categories that nothing blocks"
categories() { api mod/dashboard | jq -e '.category_coverage[0].report | .list == "not_named" and (.not_blocked | index("adult"))'; }
wait_for "the device says that no list blocks them" 40 categories

step "Report that a strict limit is not enforced"
limits() { api mod/dashboard | jq -e '.limit_enforcement[0].report == {policy_version: 1, problem: "helper_missing"}'; }
wait_for "the device says that nothing can close an app" 40 limits

# The daemon asks again for the next policy. Nothing here can end programs as systemd starts the real helper to do, which
# `make test/deb` tests.
node session.mjs helper "${work}/run/closer.sock" "${work}/orders.log" &
wait_for "there is a helper now" 5 test -S "${work}/run/closer.sock"
chown _vigil:_vigil "${work}/run/closer.sock"

step "Deliver a category list through the server"
echo 'listed.test' >adult.txt
vigilctl compile-lists --input adult=adult.txt --out lists.blk >lists.json
sed -i -e 's/^policy_version = 1$/policy_version = 2/' -e 's/^policy_id = .*/policy_id = "pol_with_list"/' \
  -e "/^\[categories\]/a list_bundle_sha256 = \"$(jq -r .payload_sha256 lists.json)\"" policy.toml
vigilctl sign-policy --policy policy.toml --key moderator.key --category-list lists.blk --out policy.json >/dev/null 2>&1
resolves "${proxy}" listed.test || fail "the listed name was blocked before there was a list"
[[ $(api mod/policies -d @policy.json | jq .policy.version) == 2 ]] || fail "the second policy was not stored"
seq=$(device last_heartbeat_seq)
wait_for "the device goes on reporting" 30 heartbeat_after "$((seq + 1))"
[[ $(device active_policy_version) == 1 ]] || fail "the device applied a policy without its list"
resolves "${proxy}" ordinary.test || fail "the device blocks everything while it waits for the list"
ok "it keeps the old policy until the list is there"
api "mod/users/${user}/category-lists" --data-binary @lists.blk >/dev/null
blocks_listed() { [[ $(device active_policy_version) == 2 ]] && ! resolves "${proxy}" listed.test; }
wait_for "it fetches the list and applies the new policy" 90 blocks_listed
resolves "${proxy}" ordinary.test || fail "the list blocks a name that it does not have"

step "Notice and repair removed firewall rules"
nft delete table inet vigil
wait_for "the server has a FIREWALL_RULE_TAMPER event" 15 event FIREWALL_RULE_TAMPER
wait_for "the table is back" 10 nft list table inet vigil
direct_dns_is_blocked repaired || fail "the repaired rules do not block"
ok "the repaired rules block again"

step "Count connections that no lookup explains"
connections() { vigil-daemon status --json --state-dir "${work}/state" --usage-socket "${work}/run/usage.sock" || true; }
counted() { connections | jq -e --argjson tcp "$1" --argjson udp "$2" '[.unnamed_connections, .unnamed_udp] == [$tcp, $udp]'; }
connect() { setpriv --reuid 65534 --regid 65534 --clear-groups timeout 1 bash -c "echo >/dev/$1/$2" 2>/dev/null || true; }
wait_for "there are none yet" 30 counted 0 0
[[ $(lookup "${proxy}" outside.test udp) == "${upstream}" ]] || fail "the proxy does not say where the outside is"
connect tcp "${upstream}/9000"
connect udp "${upstream}/9000"
connect tcp "192.168.77.1/9000"
seq=$(device last_heartbeat_seq)
wait_for "the device goes on reporting" 30 heartbeat_after "$((seq + 1))"
counted 0 0 >/dev/null || fail "it counts a connection that a lookup explains, or a private address: $(connections)"
ok "a connection that a lookup explains is not counted"
connect tcp 192.0.2.77/9000
connect udp 192.0.2.77/9000
wait_for "a connection to an address that no lookup gave is counted" 30 counted 1 1
nft delete table inet vigil_connections
wait_for "the rules that count are back after somebody removed them" 30 nft list table inet vigil_connections
removed_counter() { api mod/events | jq -e 'any(.[]; .metadata_json | contains("inet vigil_connections"))'; }
wait_for "the server knows that they were removed" 30 removed_counter
counted 1 1 >/dev/null || fail "the count was lost: $(connections)"
! grep -F 192.0.2.77 daemon.log state/state.json || fail "an address was written down"
ok "no address is in the log or in the saved state"

step "Apply a temporary grant"
vigilctl sign-grant --device-id "${device_id}" --scope domain:denied.test --ttl-secs 600 --reason "end-to-end test" \
  --key moderator.key --out grant.json >/dev/null
api "mod/devices/${device_id}/grants" -d @grant.json >/dev/null
wait_for "the granted name resolves" 15 resolves "${proxy}" denied.test

step "Show the screen time of today to one account"
usage_today() { setpriv --reuid "$1" --regid 65534 --clear-groups vigil-daemon usage-today --json --socket "${work}/run/usage.sock"; }
# Nobody is signed in here, or their desktop cannot be read. Either way no app was in use.
no_use_yet() { usage_today nobody | jq -e '.total_secs == 0 and .firewall_enforced and .last_heartbeat_ack_at > 0'; }
wait_for "the account that was named gets the numbers and the state of the protection" 30 no_use_yet
refusal=$(usage_today 65533 2>&1) && fail "another account got them too"
[[ ${refusal} == *"another account"* ]] || fail "it was not refused: ${refusal}"
ok "another account is refused"

step "Say on the computer whether Vigil works"
# There is no systemd here, so the service is unknown or stopped, whatever this machine has.
run_status() { setpriv --reuid "$1" --regid 65534 --clear-groups vigil-daemon status "${@:2}" --state-dir "${work}/state" --usage-socket "${work}/run/usage.sock"; }
# It ends with 3 if it does not say that Vigil works, which it never does here.
status() {
  local code=0
  run_status "$@" || code=$?
  ((code == 3))
}
sees_all() {
  status 0 --json | jq -e '.platform == "linux" and .state != "working" and .lookups_answered and .policy_version == 2
    and .last_heartbeat_ack_age_secs < 60 and .firewall_enforced and .release == "none"'
}
wait_for "root sees the rules, the lookups and the last heartbeat" 30 sees_all
status 65533 --json | jq -e '.lookups_answered and .release == "unknown" and
  ([.policy_version, .last_heartbeat_ack_at, .firewall_enforced] | all(. == null))' >/dev/null ||
  fail "another account does not see what is unknown to it"
for account in 0 65533; do
  ! status "${account}" | grep -E "${device_id}|denied\.test|adult|macOS" || fail "it shows too much"
done
ok "another account sees that the rest is unknown, and nobody sees a name or a key"
status 0 --json | jq -e '.paused == false' >/dev/null || fail "it does not say that no pause runs"
vigilctl sign-grant --device-id "${device_id}" --scope pause_filtering --ttl-secs 60 --reason "a private reason" \
  --key moderator.key --out pause.json >/dev/null
end=$(jq -r '.payload_jcs | fromjson | .expires_at' pause.json)
api "mod/devices/${device_id}/grants" -d @pause.json >/dev/null
is_paused() { status 0 --json | jq -e --argjson end "${end}" '.paused and .paused_until == $end'; }
wait_for "root sees that an ally paused blocking, and until when" 40 is_paused
! status 0 | grep "private reason" || fail "it shows the reason of the pause"
status 65533 --json | jq -e '.paused == null' >/dev/null || fail "another account does not see that this is unknown to it"
no_pause() { status 0 --json | jq -e '.paused == false'; }
wait_for "and that the pause is over" 100 no_pause

step "Close an app that is opened too often"
# A session of the account `nobody` at the screen. What loginctl says of this machine is not asked for.
cat >"${work}/bin/loginctl" <<'END'
#!/bin/sh
case $1 in
show-seat) echo 1 ;;
show-session) printf 'Type=wayland\nClass=user\nUser=65534\nActive=yes\nIdleHint=no\nLockedHint=no\n' ;;
esac
END
chmod 755 "${work}/bin/loginctl"
# Copies of bash that wait, because a copy of `sleep` does not run where one program is all the coreutils.
mkfifo --mode 666 "${work}/never"
echo "read -r _ <>'${work}/never'" >"${work}/wait.bash"
cp /bin/bash "${work}/bin/quiet-game"
cp /bin/bash "${work}/bin/quiet-editor"
cp /bin/bash "${work}/bin/quiet-reader"
# Not a function, because $! would be the shell that runs it.
as_person=(setpriv --reuid 65534 --regid 65534 --clear-groups)
in_front() { echo "$1" >"${work}/front"; }
in_front ""
touch "${work}/asked.log"
chmod 666 "${work}/asked.log"
"${as_person[@]}" node "${work}/session.mjs" report "${work}/run/foreground.sock" "${work}/front" "${work}/asked.log" \
  "${work}/obeys" &
is_running() { [[ $(cut -d " " -f 3 "/proc/$1/stat" 2>/dev/null) == [^Z] ]]; }
is_closed() { ! is_running "$1"; }
"${as_person[@]}" quiet-editor "${work}/wait.bash" &
editor=$!
"${as_person[@]}" quiet-game "${work}/wait.bash" &
game=$!
in_front "${game}"
enforced() { api mod/dashboard | jq -e '.limit_enforcement[0].report == {policy_version: 2}'; }
wait_for "the device says that it enforces the limit" 180 enforced
in_front "${editor}"
sleep 25 # longer than between two looks, also on a slow machine
in_front "${game}"
sleep 25
is_running "${game}" || fail "an app was closed because somebody came back to its window"
ok "coming back to the window closes nothing"
kill "${game}"
in_front "${editor}"
sleep 25
"${as_person[@]}" quiet-game "${work}/wait.bash" &
game=$!
in_front "${game}"
wait_for "the app closes when it is opened again" 90 is_closed "${game}"
is_running "${editor}" || fail "another app was closed too"
# The helper writes the order down only after it has seen that the app is gone.
is_logged() { grep '"close"' orders.log; }
wait_for "the helper wrote the order down" 10 is_logged
[[ $(grep -c '"close"' orders.log) == 1 ]] || fail "there was not exactly one order: $(cat orders.log)"
[[ $(cat asked.log) == "${game}" ]] || fail "its window was not asked to close just once: $(cat asked.log)"
wait_for "the device still says that it enforces the limit" 5 enforced
in_front "${editor}"
sleep 25
touch "${work}/obeys"
"${as_person[@]}" quiet-game "${work}/wait.bash" &
game=$!
in_front "${game}"
wait_for "the app closes itself when its window is asked to" 90 is_closed "${game}"
sleep 12 # longer than a program has before the order
[[ $(grep -c '"close"' orders.log) == 1 && $(tail -n 1 asked.log) == "${game}" ]] ||
  fail "there was an order for an app that had closed: $(cat orders.log)"
enforced >/dev/null || fail "the device no longer says that it enforces the limit"
ok "there was no order for it"

step "Close an app whose time is used up while it runs"
rm "${work}/obeys"
notices_of() { setpriv --reuid "$1" --regid 65534 --clear-groups node "${work}/session.mjs" notices "${work}/run/notices.sock"; }
"${as_person[@]}" quiet-reader "${work}/wait.bash" &
reader=$!
in_front "${reader}"
has_notice() { notices_of 65534 | jq -e 'any(.[]; .kind == "closing" and .app == "quiet-reader" and .secs_left <= 60)'; }
wait_for "the user gets a notice" 150 has_notice
for other in 65533 0; do
  [[ $(notices_of "${other}") == "[]" ]] || fail "another account got the notice too"
done
ok "other accounts hear nothing"
is_running "${reader}" || fail "the app was closed before its notice was over"
in_front "${editor}"
sleep 25
is_running "${reader}" || fail "the app was closed before its notice was over"
wait_for "the app closes after its notice, behind another window" 90 is_closed "${reader}"
is_running "${editor}" || fail "another app was closed too"
is_told() { notices_of 65534 | jq -e 'length == 1 and .[0].kind == "closed" and .[0].app == "quiet-reader" and .[0].asks_ally'; }
wait_for "the user hears that it was closed" 30 is_told
[[ $(notices_of 65533) == "[]" ]] || fail "another account heard that an app was closed"
check_ins() { api "mod/users/${user}/check-ins"; }
[[ $(check_ins | jq length) == 0 ]] || fail "the ally was asked to get in touch without a press"
ask_ally() { setpriv --reuid 65534 --regid 65534 --clear-groups node "${work}/session.mjs" ask-ally "${work}/run/notices.sock"; }
ask_ally | jq -e '.state == "sent" and .is_new' >/dev/null || fail "the request to the ally was not sent"
ask_ally | jq -e '.state == "sent" and (.is_new | not)' >/dev/null || fail "a second press was not told of the first"
check_ins | jq -e 'length == 1 and .[0].mood == "tempted"' >/dev/null || fail "the ally did not get exactly one request"
! check_ins | grep 'quiet-' || fail "the request names an app"
ok "a press on the message asks the ally once, and does not say what was closed"
two_orders() { [[ $(grep -c '"close"' orders.log) == 2 ]]; }
wait_for "the helper wrote the order down" 10 two_orders
wait_for "the device still says that it enforces the limits" 5 enforced
! grep -E 'quiet-(game|editor|reader)' daemon.log || fail "the log names an app"
ok "the log names no app"
rm "${work}/bin/loginctl"

step "Start to leave alone, look and cancel"
# As the account in $1, with what it types in $2. The output is in ${said}, without its line breaks.
leave() {
  local result=0
  said=$(setpriv --reuid "$1" --regid 65534 --clear-groups vigil-daemon leave "$3" --socket "${work}/run/leave.sock" <<<"$2" 2>&1) || result=$?
  said=$(tr -s ' \n' ' ' <<<"${said}")
  return "${result}"
}
says() { [[ ${said} == *"$1"* ]] || fail "it does not say \"$1\": ${said}"; }
notices() { api "mod/users/${user}/solo-exits" | jq -c --arg d "${device_id}" '[.devices[] | select(.device_id == $d) | .exits[].steps[].step]'; }
for command in start status cancel confirm; do
  ! leave 65533 leave "${command}" || fail "another account can use leave ${command}"
  says "This account cannot do that"
done
[[ $(notices) == "[]" ]] || fail "the refused account started something"
ok "another account can neither start nor look, cancel or confirm"
leave 65534 "" start || fail "the first screen fails: ${said}"
says "Nothing has started"
says "All your allies are told"
says "You went back. Nothing has changed."
leave 65534 yes start || fail "going back fails: ${said}"
says "You went back"
[[ $(notices) == "[]" ]] || fail "reading the first screen started something"
leave 65534 "" status || fail "nobody can look: ${said}"
says "Nobody is leaving Vigil on this computer"
ok "the named account can read what happens, and reading it starts nothing"
! leave 65534 end confirm || fail "it ended without a start"
says "There is nothing to confirm"
leave 65534 leave start || fail "it was not started: ${said}"
says "The server has confirmed the start. The wait is 14 days."
[[ $(notices) == '["declared"]' ]] || fail "the server does not have the notice: $(notices)"
says "in about 14 days"
leave 65534 "" status || fail "nobody can look: ${said}"
says "in about 14 days"
leave 0 "" status || fail "root cannot look: ${said}"
ok "it starts, the server has the notice, and the end is in 14 days"
! leave 65534 leave start || fail "it was started twice"
says "It was started already"
! leave 65534 end confirm || fail "it ended before the wait was over"
says "You cannot confirm it yet"
! resolves "${proxy}" www.denied.test || fail "filtering stopped with the start"
seq=$(device last_heartbeat_seq)
wait_for "the device goes on filtering and reporting" 30 heartbeat_after "$((seq + 1))"
leave 65534 cancel cancel || fail "it was not cancelled: ${said}"
says "You have cancelled it. Protection goes on. The server has it, and tells your allies."
[[ $(notices) == '["declared","cancelled"]' ]] || fail "the server does not know of the cancellation: $(notices)"
! leave 65534 leave start || fail "it was started again within a day"
says "Leaving can be started once in 24 hours"
ok "it can be cancelled, and not be started again on the same day"

step "Survive a killed daemon"
kill -KILL "${daemon}"
wait "${daemon}" 2>/dev/null || true
direct_dns_is_blocked killed || fail "the rules did not outlive the daemon"
ok "direct DNS stays blocked while the daemon is dead"
! resolves "${proxy}" ordinary.test || fail "something else answers for the proxy"
seq=$(device last_heartbeat_seq)
start_daemon
wait_for "it reports again" 30 heartbeat_after "${seq}"
wait_for "the server has a DAEMON_KILLED_RESTARTED event" 15 event DAEMON_KILLED_RESTARTED
[[ $(api mod/devices | jq length) == 1 && $(device id) == "${device_id}" ]] || fail "it enrolled as another device"
ok "it is still the same device"

step "Survive being told to stop"
kill -TERM "${daemon}"
status=0
wait "${daemon}" || status=$?
((status == 143)) || fail "it ended with ${status}, so systemd would take the stop for a release"
direct_dns_is_blocked stopped || fail "stopping the daemon removed the rules"
ok "it ends with 143 and leaves the rules in place"
# As if a day had passed, so that the next start reports the number.
jq -c '.connection_count.count.since -= 86400' state/state.json >later.json
cat later.json >state/state.json

step "Leave the system alone without a release"
enabled="${system}/etc/systemd/system/multi-user.target.wants/vigil-daemon.service"
chromium_policy="${system}/etc/chromium/policies/managed/vigil.json"
set_up_system() {
  mkdir -p "${system}"/etc/{vigil,chromium/policies/managed,polkit-1/rules.d} "${enabled%/*}" "${system}/var/log"
  ln -s /etc/systemd/system/vigil-daemon.service "${enabled}"
  echo 'nameserver 192.0.2.1' >"${system}/etc/vigil/resolv.conf.before"
  printf 'nameserver 127.0.0.1\noptions edns0\n' >"${system}/etc/resolv.conf"
  vigil-daemon print-templates --kind chromium >"${chromium_policy}"
  vigil-daemon print-templates --kind polkit >"${system}/etc/polkit-1/rules.d/50-vigil-lockdown.rules"
}
set_up_system
after_stop || fail "the step fails after an ordinary stop"
device_record="${system}/etc/vigil/enrolled-device.json"
jq --exit-status --slurpfile state state/state.json \
  '. == ($state[0] | {device_id, server_pk_b64})' "${device_record}" >/dev/null || fail "root did not note which device this is"
[[ $(stat -c '%a %u' "${device_record}") == "600 0" ]] || fail "others can read or change the record of the device"
ok "root noted which device this is"
before=$(find "${system}" -type f -exec sha256sum {} + | sort)
unchanged() { [[ $(find "${system}" -type f -exec sha256sum {} + | sort) == "${before}" ]]; }
after_stop || fail "the step fails after an ordinary stop"
! vigil-daemon restore-system --state-dir "${work}/state" --root "${system}" 2>>restore.log ||
  fail "it was restored by hand without a release"
mv state/state.json state.json
after_stop || fail "the step fails without a device"
! vigil-daemon restore-system --state-dir "${work}/state" --root "${system}" 2>>restore.log ||
  fail "a lost state was taken for a release"
echo '{}' >state/solo-exit.json
! after_stop || fail "a damaged proof of an exit was passed over"
! vigil-daemon restore-system --state-dir "${work}/state" --root "${system}" 2>>restore.log ||
  fail "a damaged proof of an exit restored something"
rm state/solo-exit.json
mv state.json state/state.json
unchanged || fail "the settings of the system changed without a release"
[[ -L ${enabled} ]] || fail "the service would not start at the next boot, without a release"
direct_dns_is_blocked unreleased || fail "the rules were removed without a release"
ok "neither a stop, nor a lost state, nor a damaged proof of an exit restores anything"

step "Release the device and restore the system"
start_daemon
seq=$(device last_heartbeat_seq)
wait_for "it reports again" 30 heartbeat_after "${seq}"
unnamed() { api mod/dashboard | jq -e '.unnamed_connections[0].report | .connections == 1 and .udp == 1 and .days == 1'; }
wait_for "the ally gets the number of connections that no lookup explains, once a day" 30 unnamed
release_device() {
  local request
  vigilctl sign-release --device-id "${device_id}" --holders-version 1 --reason "end-to-end test" \
    --key moderator.key --out release.json >/dev/null
  request=$(jq '{envelope: .}' release.json | api "mod/devices/${device_id}/unenroll-quorum" -d @- | jq -r .quorum.id)
  vigilctl cosign --envelope release.json --key second.key --out release.both.json >/dev/null
  jq '{envelope: .}' release.both.json | token=${second_token} api "mod/quorum/${request}/approve" -d @- >/dev/null
}
release_device
ended() { ! kill -0 "${daemon}"; }
wait_for "the daemon ends" 30 ended
status=0
wait "${daemon}" || status=$?
((status == 0)) || fail "it ended with ${status}, so systemd would start it again"
event CLEAN_UNENROLL >/dev/null || fail "the server has no CLEAN_UNENROLL event"
! nft list table inet vigil >/dev/null 2>&1 || fail "the firewall rules are still there"
! nft list table inet vigil_connections >/dev/null 2>&1 || fail "connections are still counted"
resolves "${upstream}:53" released.test || fail "direct DNS is still blocked"
ok "the server knows, and the firewall rules are gone"
status 0 --json | jq -e '.state == "released" and .release == "reported"' >/dev/null || fail "it does not say that it was released"
ok "the status says that the computer was released"
after_stop || fail "the system was not restored"
[[ $(cat "${system}/etc/resolv.conf") == "nameserver 192.0.2.1" ]] || fail "the resolver was not restored"
[[ -z $(find "${system}/etc" -name '*vigil*' -type f) ]] || fail "files of Vigil were left"
[[ ! -L ${enabled} ]] || fail "the service would start at the next boot"
record="${system}/var/log/vigil-releases.jsonl"
jq --exit-status --arg d "${device_id}" '.device_id == $d' "${record}" >/dev/null || fail "there is no record"
ok "the resolver, the browser policy and the Polkit rule are as before, the service is disabled, and that is recorded"
after_stop && [[ $(wc -l <"${record}") == 1 ]] || fail "the release was handled twice"
printf 'nameserver 127.0.0.1\n' >"${system}/etc/resolv.conf"
! vigil-daemon restore-system --state-dir "${work}/state" --root "${system}" >>restore.log 2>&1 ||
  fail "a resolver without an earlier file was called restored"
tail -n 1 "${record}" | jq --exit-status 'any(.steps[]; .what == "/etc/resolv.conf" and .outcome == "not_restored")' \
  >/dev/null || fail "the record does not say what was not restored"
ok "what cannot be restored is reported and recorded"

step "Release a device whose server takes no report"
rm "${system}/etc/resolv.conf"
set_up_system
# Passes everything on but the reports, until there is a file that says so.
node -e '
  const { createServer, request } = require("http");
  createServer((asked, answer) => {
    if (asked.url.startsWith("/api/v1/events") && !require("fs").existsSync("takes-reports")) return asked.socket.destroy();
    const { url: path, method, headers } = asked;
    const passed = request({ host: "127.0.0.1", port: 8080, path, method, headers }, (got) => {
      answer.writeHead(got.statusCode, got.headers);
      got.pipe(answer);
    });
    asked.pipe(passed);
  }).listen(8081);
' >lossy.log 2>&1 &
server_port=8081
wait_for "something loses the reports on their way" 10 curl -fsS "http://127.0.0.1:${server_port}/api/v1/health"
VIGIL_ENROLLMENT_TOKEN=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
export VIGIL_ENROLLMENT_TOKEN
start_daemon
unset VIGIL_ENROLLMENT_TOKEN
second_device() { device_id=$(jq -er .device_id state/state.json) && api mod/devices | jq -e --arg d "${device_id}" 'any(.[]; .id == $d and .last_heartbeat_seq > 1)'; }
wait_for "a second device reports" 30 second_device
device_id=$(jq -r .device_id state/state.json)
release_device
wait_for "the daemon ends, so that root can restore the system" 60 ended
status=0
wait "${daemon}" || status=$?
((status == 143)) || fail "it ended with ${status}, so systemd would not start it again"
status 0 --json | jq -e '.release == "reporting"' >/dev/null || fail "the status does not say that the report is still to be sent"
after_stop || fail "the system was not restored"
[[ $(cat "${system}/etc/resolv.conf") == "nameserver 192.0.2.1" ]] || fail "the resolver was not restored"
[[ ! -e ${chromium_policy} ]] || fail "the browser policy was left"
[[ -L ${enabled} && -e state/state.json ]] || fail "the report would not be sent after the next boot"
grep -q 'NOT SENT' restore.log || fail "root does not say that the report was not sent"
last_record() { tail -n 1 "${record}" | jq --exit-status --arg d "${device_id}" ".device_id == \$d and $1" >/dev/null; }
last_record '.report_is_pending == true' || fail "the record does not say that the report was not sent"
ok "the system is restored, and the report is kept"
lines=$(wc -l <"${record}")
start_daemon
wait_for "the daemon passes every lookup on" 20 resolves "${proxy}" denied.test
sleep 10
! ended || fail "it ended again"
kill -TERM "${daemon}"
wait "${daemon}" || true
# As after an upgrade of the package.
vigil-daemon print-templates --kind chromium >"${chromium_policy}"
after_stop && [[ ! -e ${chromium_policy} ]] || fail "a browser policy that came back was left"
after_stop && [[ $(wc -l <"${record}") == $((lines + 1)) ]] || fail "a stop that changed nothing was recorded"
ok "it goes on without ending again, and a policy that comes back is removed"
touch takes-reports
start_daemon
wait_for "the daemon ends once the server takes the report" 30 ended
status=0
wait "${daemon}" || status=$?
((status == 0)) || fail "it ended with ${status}, so systemd would start it again"
reported() { api mod/events | jq -e --arg d "${device_id}" 'any(.[]; .kind == "CLEAN_UNENROLL" and .device_id == $d)'; }
reported >/dev/null || fail "the server has no CLEAN_UNENROLL event of the second device"
after_stop && [[ ! -L ${enabled} && ! -e state/state.json ]] || fail "the service was not disabled"
last_record '.report_is_pending == null' || fail "the record does not say that the report was sent"
ok "the server knows, and the service is disabled"

step "Leave alone without the server"
# Another device, on a system of its own.
unset server_port
mv state released-state
install -d -m 700 -o _vigil -g _vigil state
system="${work}/another-system"
mkdir -p "${system}"/etc/{vigil,chromium/policies/managed} "${system}/var/log"
echo 'nameserver 192.0.2.1' >"${system}/etc/vigil/resolv.conf.before"
printf 'nameserver 127.0.0.1\noptions edns0\n' >"${system}/etc/resolv.conf"
vigil-daemon print-templates --kind chromium >"${system}/etc/chromium/policies/managed/vigil.json"
VIGIL_ENROLLMENT_TOKEN=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
export VIGIL_ENROLLMENT_TOKEN
start_daemon
unset VIGIL_ENROLLMENT_TOKEN
next_reports() {
  device_id=$(jq -r .device_id state/state.json) &&
    api mod/devices | jq -e --arg d "${device_id}" 'any(.[]; .id == $d and .last_heartbeat_seq > 1)'
}
wait_for "another device reports" 30 next_reports
device_id=$(jq -r .device_id state/state.json)
kill -TERM "${server_process}"
wait "${server_process}" 2>/dev/null || true
leave 65534 leave start || fail "it needs the server to start: ${said}"
says "has not confirmed it yet, so the wait has not begun"
says "for about 30 days more"
! leave 65534 end confirm || fail "it ended at once without the server"
says "You cannot confirm it yet"
ok "it starts without the server, and says that nobody has confirmed it"
stop_daemon() {
  kill -TERM "${daemon}"
  status=0
  wait "${daemon}" || status=$?
  ((status == 143)) || fail "it ended with ${status}"
}
stop_daemon
after_stop || fail "the step fails after an ordinary stop"
# The program has no way to shorten the 30 days, so this changes the time that this device has counted.
jq -c '.solo_exits.latest.in_phase.total_secs = 30 * 86400' state/state.json >later.json
cat later.json >state/state.json
start_daemon
can_leave() { leave 65534 "" status && [[ ${said} == *"You can leave Vigil on this computer now, without the server"* ]]; }
wait_for "after 30 days it can be confirmed" 30 can_leave
leave 65534 "" confirm || fail "going back fails: ${said}"
says "You went back. Nothing has changed."
nft list table inet vigil >/dev/null || fail "going back ended the protection"
leave 65534 end confirm || fail "it could not be confirmed: ${said}"
says "Its protection has ended."
says "your allies may not know"
wait_for "the daemon ends" 30 ended
status=0
wait "${daemon}" || status=$?
((status == 143)) || fail "it ended with ${status}, so root would restore nothing or the report would be lost"
! nft list table inet vigil >/dev/null 2>&1 || fail "the firewall rules are still there"
: >restore.log
after_stop || fail "the system was not restored"
[[ $(cat "${system}/etc/resolv.conf") == "nameserver 192.0.2.1" ]] || fail "the resolver was not restored"
[[ ! -e ${system}/etc/chromium/policies/managed/vigil.json ]] || fail "the browser policy was not removed"
grep -q "NOT SENT" restore.log || fail "it does not say that the report was not sent"
ok "the person leaves, the daemon ends with 143, and root restores the system"
start_daemon
sleep 3
! ended || fail "it gave up the report"
start_server
wait_for "the daemon ends once the server is back" 90 ended
status=0
wait "${daemon}" || status=$?
((status == 0)) || fail "it ended with ${status}, so systemd would start it again"
# For the server the last answer was a moment ago, and not 30 days. So it must not take this for a proper exit.
refused() { api mod/events | jq -e --arg d "${device_id}" 'any(.[]; .device_id == $d and .kind == "UNINSTALL_ATTEMPT")'; }
wait_for "the server tells the allies that this was no proper exit" 15 refused
after_stop || fail "the step fails after the report"
ok "the report goes out when the server is back, and the server does not accept the changed time"

printf '\nAll end-to-end checks passed.\n'
