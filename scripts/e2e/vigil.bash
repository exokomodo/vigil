# shellcheck shell=bash
# What linux.bash and browser-daemon.bash share: namespaces of their own, two networks, and the real vigil-server,
# vigilctl and vigil-daemon in them. They source this file. macos.bash does too, for the helpers and the server only, so
# those have to run with bash 3.2.

# Run the calling script, given with its arguments, again in new network, mount and process namespaces. Goes on if it
# runs in them already.
isolate() {
  local tool user_namespace=()
  [[ -z ${VIGIL_E2E_ISOLATED:-} ]] || return 0
  for tool in curl jq ip nft node setpriv unshare nsenter; do
    command -v "${tool}" >/dev/null || {
      echo "This test needs ${tool}." >&2
      exit 1
    }
  done
  ((EUID == 0)) || user_namespace=(--user --map-root-user --map-auto)
  VIGIL_E2E_ISOLATED=1 exec unshare "${user_namespace[@]}" --net --mount --pid --fork --kill-child --mount-proc "$@"
}

# --- Helpers ---

# Make the directory of this run, which is gone when it ends. If it fails, the end of each log is shown.
make_work_directory() {
  # It is about noon here at any time of the day. Opened apps and used time are counted anew at midnight, which must not
  # come in the middle of a test.
  TZ="UTC$(($(date -u +%-H) - 12))"
  export TZ
  work=$(mktemp -d)
  trap finish EXIT
}

finish() {
  local status=$?
  if ((status != 0)); then
    echo "FAILED. The last lines of each log:" >&2
    tail -n 25 "${work}"/*.log >&2 || true
  fi
  end_all_processes
  rm -rf "${work}"
}

# The daemon, the server and what a browser leaves behind still write into the directory while it is removed, which then
# fails. The script is the first process of its namespace, so the signal reaches no process outside.
end_all_processes() {
  local tries
  [[ $$ -eq 1 ]] || return 0
  for ((tries = 0; tries < 50; tries++)); do
    kill -KILL -1 2>/dev/null || return 0
    sleep 0.1
  done
}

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

# --- Two networks: this machine, and the outside with a resolver ---

# Takes the programs to run, which every account here can reach afterwards.
set_up_networks() {
  mkdir "${work}/bin"
  cp "$@" "${work}/bin/"
  cp "$(dirname "${BASH_SOURCE[0]}")/dns.mjs" "${work}/"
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
}

# --- Server, moderator, user ---

# Runs in the directory of this run, and again with the same database after it ended.
start_server() {
  cd "${work}" || exit
  if [[ ! -e bootstrap ]]; then
    bootstrap=$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')
    printf '%s\n' "${bootstrap}" >bootstrap
    chmod 600 bootstrap
  fi
  vigil-server --listen "${server_address:-0.0.0.0}:8080" --db vigil.db --bootstrap-token-file bootstrap --sweep-interval-sec 1 --fetch-lists false >>server.log 2>&1 &
  # shellcheck disable=SC2034 # For the scripts that stop it.
  server_process=$!
  wait_for "the server is healthy" 20 curl -fsS "${server}/api/v1/health"
}

# Prints the secret of an invitation, which the operator of `set_up_moderator` makes.
invite() {
  curl -fsS "${server}/api/v1/operator/invitations" -H "Authorization: Bearer ${operator}" \
    -H 'Content-Type: application/json' -d '{}' | jq -r .secret
}

# Creates the account of a moderator with an invitation, and prints its ID.
accept_invitation() { # <email> <name> <file with the public key>
  jq -n --arg email "$1" --arg name "$2" --arg pk "$(cat "$3")" --arg pw "${password}" --arg secret "$(invite)" \
    '{secret: $secret, email: $email, display_name: $name, password: $pw, signing_pk_b64: $pk}' |
    curl -fsS "${server}/api/v1/invitations/accept" -H 'Content-Type: application/json' -d @- | jq -r .moderator_id
}

# Sets `operator` to a session of whoever runs the server, `token` to one of the moderator, and `user` to the person they
# are the moderator of.
set_up_moderator() {
  vigilctl keygen --out moderator.key --pub-out moderator.pub >/dev/null
  password=$(node -e 'console.log(require("crypto").randomBytes(16).toString("hex"))')
  jq -n --arg pw "${password}" '{name: "robin", password: $pw}' >operator.json
  curl -fsS "${server}/api/v1/operator/register" -H 'Content-Type: application/json' \
    -H "X-Bootstrap-Token: ${bootstrap}" -d @operator.json >/dev/null
  operator=$(curl -fsS "${server}/api/v1/operator/login" -H 'Content-Type: application/json' -d @operator.json | jq -r .token)
  accept_invitation mod@example.test Moderator moderator.pub >/dev/null
  token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg pw "${password}" '{email: "mod@example.test", password: $pw}')" | jq -r .token)
  user=$(api mod/users -d '{"display_name": "Sam"}' | jq -r .id)
}

# --- Daemon ---

# What a script adds to the options of the daemon.
daemon_options=()

# The account and the capabilities of the bundled systemd unit.
start_daemon() {
  install -d -m 700 -o _vigil -g _vigil "${work}/state"
  install -d -m 755 -o _vigil -g _vigil "${work}/run"
  setpriv --reuid _vigil --regid _vigil --clear-groups --no-new-privs \
    --inh-caps -all,+net_admin,+net_bind_service --ambient-caps -all,+net_admin,+net_bind_service \
    --bounding-set -all,+net_admin,+net_bind_service \
    vigil-daemon run --server-url "http://vigil.home.test:${server_port:-8080}" --moderator-pk "$(cat moderator.pub)" --heartbeat-secs 2 \
    --dns-bind "${proxy}" --upstream-dns "${upstream}:53" --state-dir "${work}/state" "${daemon_options[@]}" >>daemon.log 2>&1 &
  # shellcheck disable=SC2034 # For the scripts that stop it.
  daemon=$!
}

# Start the daemon with a new token, and so as a device of `user`, which can have a name.
start_new_device() {
  VIGIL_ENROLLMENT_TOKEN=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
  export VIGIL_ENROLLMENT_TOKEN
  [[ -z ${1:-} ]] || export VIGIL_DEVICE_NAME=$1
  start_daemon
  unset VIGIL_ENROLLMENT_TOKEN VIGIL_DEVICE_NAME
}

device() { api mod/devices | jq -r ".[0].$1"; }
event() { api mod/events | jq -e --arg kind "$1" 'any(.[]; .kind == $kind)'; }
heartbeat_after() { api mod/devices | jq -e --argjson after "$1" 'any(.[]; .last_heartbeat_seq > $after)'; }
