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
  for tool in curl jq ip nft node setpriv systemd-analyze unshare nsenter; do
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
proxy=127.0.0.1:5353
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
cp "${scripts}/dns.mjs" "${work}/"
chmod 755 "${work}" "${work}/bin"
PATH="${work}/bin:${PATH}"

{ grep -v '^_vigil:' /etc/passwd; echo '_vigil:x:900:900::/nonexistent:/usr/sbin/nologin'; } >"${work}/passwd"
{ grep -v '^_vigil:' /etc/group; echo '_vigil:x:900:'; } >"${work}/group"
chmod 644 "${work}/passwd" "${work}/group"
mount --bind "${work}/passwd" /etc/passwd
mount --bind "${work}/group" /etc/group

unshare --net sleep infinity &
outside=$!
outside_ready() { [[ $(readlink "/proc/${outside}/ns/net") != "$(readlink /proc/self/ns/net)" ]]; }
wait_for "there is an outside network" 5 outside_ready
ip link set lo up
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
vigil-server --db vigil.db --bootstrap-token-file bootstrap --sweep-interval-sec 1 >server.log 2>&1 &
wait_for "the server is healthy" 20 curl -fsS "${server}/api/v1/health"

vigilctl keygen --out moderator.key --pub-out moderator.pub >/dev/null
password=$(node -e 'console.log(require("crypto").randomBytes(16).toString("hex"))')
curl -fsS "${server}/api/v1/mod/register" -H 'Content-Type: application/json' \
  -H "X-Bootstrap-Token: ${bootstrap}" -d "$(jq -n --arg pk "$(cat moderator.pub)" --arg pw "${password}" \
    '{email: "mod@example.test", display_name: "Moderator", password: $pw, signing_pk_b64: $pk}')" >/dev/null
token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg pw "${password}" '{email: "mod@example.test", password: $pw}')" | jq -r .token)
vigilctl keygen --out cosigner.key --pub-out cosigner.pub >/dev/null
cosigner=$(api mod/register -d "$(jq -n --arg pk "$(cat cosigner.pub)" --arg pw "${password}" \
  '{email: "cosigner@example.test", display_name: "Cosigner", password: $pw, signing_pk_b64: $pk}')" | jq -r .moderator.id)
user=$(api mod/users -d '{"display_name": "Sam"}' | jq -r .id)
api mod/assignments -d "$(jq -n --arg m "${cosigner}" --arg u "${user}" \
  '{moderator_id: $m, user_id: $u, role: "quorum_cosigner"}')" >/dev/null

vigilctl init-policy --profile standard --user-id "${user}" --out policy.toml >/dev/null
sed -i '/^\[domains\]/,/^\[/ s/^deny = \[\]/deny = ["denied.test", "*.denied.test"]/' policy.toml
grep -q 'denied.test' policy.toml || fail "the policy template changed, so this script has to"
vigilctl sign-policy --policy policy.toml --key moderator.key --out policy.json >/dev/null
[[ $(api mod/policies -d @policy.json | jq .policy.version) == 1 ]] || fail "the policy was not stored"
ok "the server stored policy version 1"

# --- Daemon ---

install -d -m 700 -o _vigil -g _vigil "${work}/state"
# The account and the capabilities of the bundled systemd unit.
start_daemon() {
  setpriv --reuid _vigil --regid _vigil --clear-groups --no-new-privs \
    --inh-caps -all,+net_admin,+net_bind_service --ambient-caps -all,+net_admin,+net_bind_service \
    --bounding-set -all,+net_admin,+net_bind_service \
    vigil-daemon run --server-url "${server}" --moderator-pk "$(cat moderator.pub)" --heartbeat-secs 2 \
    --release-holders "$(cat cosigner.pub)" \
    --dns-bind "${proxy}" --upstream-dns "${upstream}:53" --state-dir "${work}/state" >>daemon.log 2>&1 &
  daemon=$!
}
device() { api mod/devices | jq -r ".[0].$1"; }
event() { api mod/events | jq -e --arg kind "$1" 'any(.[]; .kind == $kind)'; }
# Whether systemd would start the unit, going by its conditions and what is in the state directory.
unit_would_start() {
  local conditions
  mapfile -t conditions < <(vigil-daemon print-templates --kind systemd |
    sed -n "s#/var/lib/vigil#${work}/state#; /^Condition/p")
  ((${#conditions[@]} > 0)) || fail "the unit has no conditions"
  systemd-analyze condition "${conditions[@]}" >>conditions.log 2>&1
}
heartbeat_after() { api mod/devices | jq -e --argjson after "$1" 'any(.[]; .last_heartbeat_seq > $after)'; }

step "Enroll a device"
VIGIL_ENROLLMENT_TOKEN=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
export VIGIL_ENROLLMENT_TOKEN
start_daemon
unset VIGIL_ENROLLMENT_TOKEN
wait_for "the server accepts its heartbeats" 30 heartbeat_after 1
[[ $(device active_policy_version) == 1 ]] || fail "the device does not report policy version 1"
ok "it reports the signed policy as active"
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

step "Notice and repair removed firewall rules"
nft delete table inet vigil
wait_for "the server has a FIREWALL_RULE_TAMPER event" 15 event FIREWALL_RULE_TAMPER
wait_for "the table is back" 10 nft list table inet vigil
direct_dns_is_blocked repaired || fail "the repaired rules do not block"
ok "the repaired rules block again"

step "Apply a temporary grant"
vigilctl sign-grant --device-id "${device_id}" --scope domain:denied.test --ttl-secs 600 --reason "end-to-end test" \
  --key moderator.key --out grant.json >/dev/null
api "mod/devices/${device_id}/grants" -d @grant.json >/dev/null
wait_for "the granted name resolves" 15 resolves "${proxy}" denied.test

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
unit_would_start || fail "the unit would not start an enrolled device"
ok "it ends with 143, leaves the rules in place and starts at the next boot"

step "Release the device"
start_daemon
vigilctl sign-release --device-id "${device_id}" --holders-version 1 --reason "end-to-end test" \
  --key moderator.key --out release.json >/dev/null
quorum=$(api "mod/devices/${device_id}/unenroll-quorum" -d "$(jq '{envelope: .}' release.json)" | jq -r .quorum.id)
vigilctl cosign --envelope release.json --key cosigner.key --out cosigned.json >/dev/null
moderator_token=${token}
token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg pw "${password}" '{email: "cosigner@example.test", password: $pw}')" | jq -r .token)
api "mod/quorum/${quorum}/approve" -d "$(jq '{envelope: .}' cosigned.json)" >/dev/null
token=${moderator_token}
daemon_ended() { ! kill -0 "${daemon}"; }
wait_for "the daemon ends" 30 daemon_ended
status=0
wait "${daemon}" || status=$?
((status == 0)) || fail "it ended with ${status}, so systemd would start it again"
wait_for "the server has a CLEAN_UNENROLL event" 5 event CLEAN_UNENROLL
! nft list table inet vigil >/dev/null 2>&1 || fail "the firewall rules are still there"
! unit_would_start || fail "the unit would start again at the next boot"
ok "nothing starts at the next boot"
rm "${work}/state/released"
unit_would_start || fail "a state that is missing without a release would go unnoticed"
status=0
start_daemon
wait "${daemon}" || status=$?
((status == 1)) || fail "without a state or a release it ended with ${status}"
ok "a state that is missing without a release is still a failure"

printf '\nAll end-to-end checks passed.\n'
