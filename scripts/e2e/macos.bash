#!/usr/bin/env bash
# Runs vigil-daemon as the LaunchDaemon that it generates, under the launchd of this Mac, with a real vigil-server. Checks
# that it never holds up a restart, that it comes back as the same device, that nothing hangs on the menu bar app, that
# a policy blocks with pf and the DNS settings of macOS until a release restores both, and that time in an app is measured
# and shown in the menu bar.
#
#   scripts/e2e/macos.bash <directory with the three binaries> <vigil-menubar>
#
# Run it as the person who is signed in at the screen, because the menu bar app needs one. It asks for sudo. launchd has
# no namespaces, so this installs Vigil on this Mac and removes it at the end. It refuses to run where Vigil is installed.
#
# While the policy is in force, the lookups of the whole Mac go through Vigil to 9.9.9.9, and direct DNS, known resolvers
# for DNS over HTTPS, QUIC and VPN ports are blocked. It keeps every other connection. At the end, also after a failure, the
# DNS servers and pf are as before.
#
# macOS comes with bash 3.2, so this has to run there.
set -euo pipefail

[[ $# -eq 2 && -x $1/vigil-daemon && -x $2 ]] || {
  echo "usage: $0 <directory with vigil-server, vigilctl and vigil-daemon> <vigil-menubar>" >&2
  exit 2
}
refuse() {
  echo "$1" >&2
  exit 1
}
[[ $(uname -s) == Darwin ]] || refuse "This test runs only on macOS."
((EUID != 0)) || refuse "Run this test as the person who is signed in, not as root. It asks for sudo."
for tool in curl jq node swiftc; do
  command -v "${tool}" >/dev/null || refuse "This test needs ${tool}."
done

label=com.exokomodo.vigil.daemon
service="system/${label}"
plist="/Library/LaunchDaemons/${label}.plist"
agent_label=com.exokomodo.vigil.menubar
agent_service="gui/$(id -u)/${agent_label}"
agent_plist="/Library/LaunchAgents/${agent_label}.plist"
release_log=/var/log/vigil-releases.jsonl
program=/usr/local/bin/vigil-daemon
settings=/etc/vigil/daemon.env
state=/var/db/vigil
logs=/var/log/vigil

! pgrep -xq Calculator || refuse "Quit Calculator first. This test opens and ends it."
for path in "${plist}" "${agent_plist}" "${release_log}" "${program}" /etc/vigil "${state}" "${logs}"; do
  [[ ! -e ${path} && ! -L ${path} ]] || refuse "Vigil is or was installed here: there is ${path}. This test would remove it."
done
! launchctl print "${service}" >/dev/null 2>&1 || refuse "Vigil runs here. This test would remove it."
! launchctl print "${agent_service}" >/dev/null 2>&1 || refuse "Vigil menu bar runs here. This test would remove it."
! curl -s --max-time 2 -o /dev/null http://127.0.0.1:8080 || refuse "Something else answers on port 8080, which this test needs."

bin=$(cd "$1" && pwd)
menubar=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/e2e/vigil.bash
source "${scripts}/vigil.bash"
PATH="${bin}:${PATH}"
# shellcheck disable=SC2034 # vigil.bash reads it. Nobody else has to reach this server.
server_address=127.0.0.1

work=$(mktemp -d)
made_program_directory=
made_group=
anchor=com.apple/000.com.exokomodo.vigil

# --- The network settings of this Mac ---

network_services() { networksetup -listallnetworkservices | sed -e 1d -e 's/^\*//'; }
# One line for each service: its name, a tab, and its DNS servers with spaces between them.
dns_settings() {
  local service servers
  while IFS= read -r service; do
    servers=$(networksetup -getdnsservers "${service}")
    [[ ${servers} != "There aren't any"* ]] || servers=Empty
    printf '%s\t%s\n' "${service}" "$(tr '\n' ' ' <<<"${servers}" | sed 's/ $//')"
  done < <(network_services)
}
set_dns_as_before() {
  local service servers
  while IFS=$'\t' read -r service servers; do
    # shellcheck disable=SC2086 # One argument for each server.
    sudo networksetup -setdnsservers "${service}" ${servers}
  done <"${work}/dns-before"
}
pf() { sudo pfctl "$@" 2>/dev/null; }
pf_is_on() { [[ $(pf -s info) == *"Status: Enabled"* ]]; }
pf_state() { if pf_is_on; then echo on; else echo off; fi; }
# Everything that is loaded beside the rules of Vigil.
other_rules() {
  local kind
  for kind in rules nat dummynet; do
    echo "${kind}:"
    pf -s "${kind}" || true
  done
}
dns_settings >"${work}/dns-before"
other_rules >"${work}/pf-before"
pf_before=$(pf_state)
printf 'Before: pf is %s, and %s network services\n' "${pf_before}" "$(wc -l <"${work}/dns-before")"

clean_up() {
  local status=$? job path
  trap - EXIT
  set +e
  if ((status != 0)); then
    {
      echo "FAILED. What launchd says, and the last lines of each log:"
      launchctl print "${service}"
      sudo sh -c "tail -n 40 ${logs}/*.log"
      echo "pf and DNS:"
      sudo pfctl -s info | head -n 3
      sudo pfctl -s References
      sudo pfctl -s rules
      sudo pfctl -a "${anchor}" -s rules
      scutil --dns
      dns_settings
      tail -n 25 "${work}"/*.log
      echo "Usage and time use at the server:"
      api "mod/users/${user:-}/usage"
      echo
      api "mod/users/${user:-}/time-use"
      echo
      echo "In front, and what macOS says of the screen:"
      lsappinfo info -only bundleid "$(lsappinfo front)"
      ioreg -a -n Root -d 1 | grep -A 1 -E 'OnConsole|UserIDKey|ScreenIsLocked'
      ioreg -a -r -c IOHIDSystem -d 1 | grep -A 1 HIDIdleTime
      pmset -g assertions | grep 'PreventUserIdleDisplaySleep  '
    } >&2
  fi
  pkill -x Calculator
  sudo launchctl bootout "${agent_service}" 2>/dev/null
  sudo launchctl bootout "${service}" 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    launchctl print "${service}" >/dev/null 2>&1 || break
    sleep 1
  done
  if [[ $(dns_settings) != "$(cat "${work}/dns-before")" ]]; then
    set_dns_as_before
  fi
  pf -a "${anchor}" -F rules
  if sudo test -s "${state}/pf-token"; then
    pf -X "$(sudo cat "${state}/pf-token")"
  fi
  # A test that failed in the middle can leave the main ruleset empty. This is what macOS does when it starts.
  [[ $(other_rules) == "$(cat "${work}/pf-before")" ]] || pf -f /etc/pf.conf
  if [[ $(dns_settings) != "$(cat "${work}/dns-before")" || -n $(pf -a "${anchor}" -s rules) || $(pf_state) != "${pf_before}" ]]; then
    echo "This test could not restore the DNS servers or pf." >&2
    status=1
  fi
  [[ -z ${made_group} ]] || sudo dseditgroup -o delete _vigil
  sudo rm -rf "${plist}" "${agent_plist}" "${release_log}" "${program}" /etc/vigil "${state}" "${logs}"
  [[ -z ${made_program_directory} ]] || sudo rmdir "$(dirname "${program}")"
  [[ ! -s ${work}/asked ]] || kill -KILL "$(cat "${work}/asked")" 2>/dev/null
  for job in $(jobs -p); do
    kill -KILL "${job}" 2>/dev/null
  done
  rm -rf "${work}"
  for path in "${plist}" "${agent_plist}" "${release_log}" "${program}" /etc/vigil "${state}" "${logs}"; do
    [[ -e ${path} ]] || continue
    echo "This test could not remove ${path}." >&2
    status=1
  done
  if launchctl print "${service}" >/dev/null 2>&1; then
    echo "This test could not remove the service ${label}." >&2
    status=1
  fi
  if launchctl print "${agent_service}" >/dev/null 2>&1; then
    echo "This test could not remove the agent ${agent_label}." >&2
    status=1
  fi
  exit "${status}"
}
trap clean_up EXIT
trap 'exit 130' INT TERM

# --- Helpers ---

# Whether a process, of any account, has not ended.
is_alive() { [[ $(ps -o stat= -p "$1") == [^Z]* ]]; }
has_ended() { ! is_alive "$1"; }

# What launchd says of the service in the line `<name> = <value>`.
service_says() { launchctl print "${service}" 2>/dev/null | sed -n "s/^[[:space:]]$1 = //p" | head -n 1; }
is_unloaded() { ! launchctl print "${service}"; }
runs_again() { # <process ID from before>
  local pid
  pid=$(service_says pid)
  [[ -n ${pid} && ${pid} != "$1" ]]
}

# How often the server heard that the daemon started again after it ended with its state saved, or without.
restarts() { # <true or false>
  api mod/events | jq --argjson clean "$1" \
    '[.[] | select(.kind == "DAEMON_KILLED_RESTARTED" and (.metadata_json | fromjson | .stopped_cleanly) == $clean)] | length'
}
has_restarts() { [[ $(restarts "$1") == "$2" ]]; }

start_service() { sudo launchctl bootstrap system "${plist}"; }

# How long the daemon may take to end. launchd kills it only later, which `stop_service` makes sure of.
ends_within=3

# Stop the service as macOS does when it shuts down or restarts: launchd asks it to end, and kills it if it does not.
stop_service() { # <when>
  local pid kills_after began
  pid=$(service_says pid)
  [[ -n ${pid} ]] || fail "the service does not run"
  kills_after=$(service_says "exit timeout")
  [[ -n ${kills_after} ]] || fail "launchd does not say when it would kill the service"
  ((kills_after > ends_within)) || fail "launchd kills after ${kills_after} s, so this test cannot tell who ended it"
  began=${SECONDS}
  sudo launchctl bootout "${service}" || echo "   launchctl bootout ended with $?"
  until has_ended "${pid}"; do
    ((SECONDS - began < ends_within)) || fail "the daemon still runs ${ends_within} s after launchd asked it to end $1"
    sleep 0.1
  done
  ((SECONDS - began < ends_within)) || fail "the daemon took more than ${ends_within} s to end $1"
  ok "it ends within ${ends_within} s $1, and launchd would kill it after ${kills_after} s"
  [[ $(sudo jq .stopped_cleanly "${state}/state.json") == true ]] || fail "it did not save its state before it ended"
  ok "its state is saved"
  wait_for "launchd has let go of it" 15 is_unloaded
}

is_same_device() {
  [[ $(api mod/devices | jq length) == 1 && $(device id) == "${device_id}" ]] || fail "it is another device now"
  ok "it is still the same device"
}

# Ask the app `pid` to quit, as macOS does when somebody signs out, and wait until it has.
quits_when_asked() { # <when>
  local began status=0
  "${work}/quit-app" "${pid}" || fail "the request to quit could not be sent $1"
  began=${SECONDS}
  until has_ended "${pid}"; do
    ((SECONDS - began <= 5)) || fail "the menu bar app does not quit $1"
    sleep 0.1
  done
  wait "${pid}" || status=$?
  ((status == 0)) || fail "the menu bar app ended with ${status} $1"
  ok "it quits by itself $1"
}

# Tell the app `pid` to end with SIGTERM, as launchd does after a sign-out or at a restart, and wait until it has.
ends_on_sigterm() { # <when>
  local began status=0
  kill -TERM "${pid}" || fail "SIGTERM could not be sent $1"
  began=${SECONDS}
  until has_ended "${pid}"; do
    ((SECONDS - began <= 5)) || fail "the menu bar app does not end on SIGTERM $1"
    sleep 0.1
  done
  wait "${pid}" || status=$?
  # 0 if it quit by itself, 143 if the signal ended it. Nothing else sends it a signal here.
  ((status == 0 || status == 143)) || fail "the menu bar app ended with ${status} on SIGTERM $1"
  ok "it ends on SIGTERM $1"
}

# --- Server and service ---

step "Start the server"
sudo -v
start_server
set_up_moderator
vigilctl keygen --out second.key --pub-out second.pub >/dev/null

step "Install the generated LaunchDaemon and enroll this Mac"
enrollment=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
(
  umask 077
  cat >daemon.env <<SETTINGS
VIGIL_SERVER_URL=${server}
VIGIL_MODERATOR_PK=$(cat moderator.pub)
VIGIL_RELEASE_HOLDERS=$(cat second.pub)
VIGIL_DEVICE_NAME='Test Mac'
VIGIL_ENROLLMENT_TOKEN=${enrollment}
VIGIL_USAGE_ACCOUNT=$(id -un)
SETTINGS
)
vigil-daemon print-macos-templates --kind launchdaemon >daemon.plist
plutil -lint -s daemon.plist || fail "the LaunchDaemon is not a valid property list"
vigil-daemon print-macos-templates --kind launchagent --menubar-path "${menubar}" --binary-path "${program}" >menubar.plist
plutil -lint -s menubar.plist || fail "the LaunchAgent is not a valid property list"
if [[ ! -d $(dirname "${program}") ]]; then
  sudo install -d -m 755 -o root -g wheel "$(dirname "${program}")"
  made_program_directory=1
fi
# The group and the directories that the generated install script makes.
if ! dscl . -read /Groups/_vigil >/dev/null 2>&1; then
  sudo dseditgroup -o create -r "Vigil daemon" _vigil
  made_group=1
fi
sudo install -d -m 755 -o root -g wheel /etc/vigil "${state}" "${logs}"
sudo install -m 755 -o root -g wheel "${bin}/vigil-daemon" "${program}"
sudo install -m 600 -o root -g wheel daemon.env "${settings}"
sudo install -m 644 -o root -g wheel daemon.plist "${plist}"
start_service
wait_for "launchd runs it, and the server accepts its heartbeats" 60 heartbeat_after 0
device_id=$(device id)
[[ $(device name) == "Test Mac" && $(device platform) == macos ]] || fail "the device does not have the name from its settings"
says_running() { sudo "${program}" status --json --state-dir "${state}" | jq -e '.operational.service_state == "running"'; }
wait_for "vigil-daemon status says that the service runs" 10 says_running
# It is needed for the first start only.
sudo sed -i '' '/^VIGIL_ENROLLMENT_TOKEN=/d' "${settings}"

step "Come back after the process is killed"
pid=$(service_says pid)
seq=$(device last_heartbeat_seq)
sudo kill -KILL "${pid}"
wait_for "launchd starts it again" 30 runs_again "${pid}"
wait_for "it reports again" 60 heartbeat_after "${seq}"
is_same_device
wait_for "the server knows that it was killed" 30 has_restarts false 1

step "Come back after the process is told to end"
pid=$(service_says pid)
seq=$(device last_heartbeat_seq)
sudo kill -TERM "${pid}"
wait_for "launchd starts it again" 30 runs_again "${pid}"
[[ $(service_says "last exit code") == 143* ]] || fail "it did not end by itself with 143"
ok "it had ended by itself, with 143"
wait_for "it reports again" 60 heartbeat_after "${seq}"
is_same_device
wait_for "the server knows that its state was saved" 30 has_restarts true 1

# --- What a restart of the Mac does to it ---

step "Stop and start with the system"
seq=$(device last_heartbeat_seq)
stop_service "while the server answers"
start_service
wait_for "it reports again" 60 heartbeat_after "${seq}"
is_same_device
wait_for "the server knows that its state was saved" 30 has_restarts true 2

step "Stop while the server does not answer"
# A stopped process still gets connections, and never says anything.
seq=$(device last_heartbeat_seq)
stop_service "once more"
kill -STOP "${server_process}"
start_service
waits_for_server() { sudo lsof -nP -a -p "$(service_says pid)" -iTCP@127.0.0.1:8080 -sTCP:ESTABLISHED; }
wait_for "the daemon waits for an answer to its heartbeat" 30 waits_for_server
stop_service "while it waits for the server"

step "Stop while there is no server"
kill -KILL "${server_process}"
wait "${server_process}" 2>/dev/null || true
failures() { sudo sh -c "cat ${logs}/*.log" | grep -c "heartbeat failed" || true; }
before=$(failures)
start_service
has_failed() { (($(failures) > before)); }
wait_for "the daemon cannot reach the server" 30 has_failed
stop_service "while there is no server"
start_server
start_service
wait_for "it reports again once the server is back" 60 heartbeat_after "${seq}"
is_same_device
[[ $(restarts false) == 1 ]] || fail "the server heard of a daemon that ended without saving its state"
ok "the server heard of no other kill"

# --- The menu bar app ---

step "Quit the menu bar app when macOS asks"
"${menubar}" --once --daemon-bin "${program}" >once.log 2>&1 || fail "the menu bar app cannot read the status"
grep -q '^Platform: macos' once.log || fail "the menu bar app shows another platform"
ok "it can read what the daemon says"
swiftc -o "${work}/quit-app" "${scripts}/quit-app.swift"
"${menubar}" --daemon-bin "${program}" >menubar.log 2>&1 &
pid=$!
quits_when_asked "after it was opened"

# In place of vigil-daemon, a program that never answers the status. It has no numbers of today either.
printf '#!/bin/sh\n[ "$1" != usage-today ] || exit 1\necho $$ >"%s/asked"\nexec sleep 600\n' "${work}" >silent-daemon
chmod 755 silent-daemon
"${menubar}" --daemon-bin "${work}/silent-daemon" >menubar.log 2>&1 &
pid=$!
wait_for "it asks a daemon that does not answer" 20 test -s asked
quits_when_asked "while it waits for that answer"
kill -KILL "$(cat asked)" 2>/dev/null || true
rm asked
"${menubar}" --daemon-bin "${work}/silent-daemon" >menubar.log 2>&1 &
pid=$!
wait_for "it asks a daemon that does not answer again" 20 test -s asked
ends_on_sigterm "while it waits for that answer"
kill -KILL "$(cat asked)" 2>/dev/null || true
rm asked

step "Say that the state is not known when the daemon stops answering"
# It says once that all is well. After that it hangs, ignores the first signal, and something that it started keeps the
# pipe open.
"${program}" status --json | jq '.overall_healthy = true' >healthy.json
cat >hanging-daemon <<EOF
#!/bin/sh
[ "\$1" != usage-today ] || exit 1
if [ ! -e "${work}/answered" ]; then
  touch "${work}/answered"
  exec cat "${work}/healthy.json"
fi
trap '' TERM
sleep 600 &
echo "\$\$ \$!" >>"${work}/asked"
while :; do wait; sleep 1; done
EOF
chmod 755 hanging-daemon
"${menubar}" --daemon-bin "${work}/hanging-daemon" --print-title >menubar.log 2>&1 &
pid=$!
last_shows() { [[ $(grep '^Shows: ' menubar.log | tail -n 1) == "Shows: $1" ]]; }
wait_for "it shows that all is well" 20 last_shows "Vigil ✓"
says_unknown() { grep -q '^Ring: Screen time today: unknown$' menubar.log; }
wait_for "its ring says that the time of today is unknown" 15 says_unknown
! grep -q '^Ring: Measured' menubar.log || fail "the ring shows numbers that nobody gave"
wait_for "it asks again, and gets no answer" 45 test -s asked
last_shows "Vigil ✓" || fail "it did not wait for the answer"
wait_for "it no longer shows its last state" 30 last_shows "Vigil ?"
[[ $(wc -l <asked) -eq 1 ]] || fail "it asked again before the first question had ended"
read -r hanging started <asked
wait_for "the command that hung is gone" 5 has_ended "${hanging}"
wait_for "what the command started is gone too" 5 has_ended "${started}"
# It asks every 30 seconds.
asked_again() { [[ $(wc -l <asked) -ge 2 ]]; }
wait_for "it goes on asking" 45 asked_again
quits_when_asked "while it asks a daemon that hung before"
while read -r hanging started; do
  kill -KILL "${hanging}" "${started}" 2>/dev/null || true
done <asked
rm asked answered

# Only somebody who chooses the menu item to quit gets a question, and even then a sign-out or a restart must not wait for it.
swiftc -o "${work}/has-window" "${scripts}/has-window.swift"
"${menubar}" --daemon-bin "${program}" --choose-quit >menubar.log 2>&1 &
pid=$!
wait_for "the menu item to quit asks first" 20 "${work}/has-window" "${pid}"
quits_when_asked "while that question is open"

# --- What a policy blocks ---

# Look a name up as every program does, through the resolver of macOS.
system_finds() { [[ $(dscacheutil -q host -a name "$1") == *ip_address:* ]]; }
system_does_not_find() { ! system_finds "$1"; }
# Ask a resolver directly, as somebody who goes around Vigil.
asks_directly() { # <resolver> <name> <+tcp or +notcp> [command before it]
  "${@:4}" dig "@$1" "$2" A "$3" +short +time=2 +tries=1 | grep -Eq '^[0-9.]+$'
}
direct_dns_is_blocked() { # <name> [command before it]
  ! asks_directly 9.9.9.9 "$1" +notcp "${@:2}" && ! asks_directly 9.9.9.9 "$1" +tcp "${@:2}" &&
    ! asks_directly 8.8.8.8 "$1" +notcp "${@:2}"
}
connects() { nc -z -w 3 "$1" "$2" >/dev/null 2>&1; }
all_go_to_vigil() { dns_settings | awk -F '\t' '$2 != "127.0.0.1" { other = 1 } END { exit other }'; }
rules_are_loaded() { [[ -n $(pf -a "${anchor}" -s rules) ]]; }
# How often the server heard of a change of the firewall or of the DNS settings.
tampering() { # <target>
  api mod/events | jq --arg target "$1" \
    '[.[] | select(.kind == "FIREWALL_RULE_TAMPER" and (.metadata_json | fromjson | .target) == $target)] | length'
}
has_more_tampering() { (($(tampering "$1") > $2)); }
# Which also needs a clock that the server confirmed.
is_healthy() { [[ $(device deadman_state) == healthy ]]; }

step "Before there is a policy"
[[ $(dns_settings) == "$(cat dns-before)" ]] || fail "the DNS servers changed without a policy"
! rules_are_loaded || fail "there are firewall rules without a policy"
ok "the DNS servers and the firewall are as before"
# Without these, a network that is broken would look like a block.
for name in example.com example.net; do
  system_finds "${name}" || fail "this Mac does not find ${name}"
done
# One lookup over UDP is one packet, which can get lost.
wait_for "9.9.9.9 answers over UDP, which Vigil needs" 20 asks_directly 9.9.9.9 example.org +notcp
asks_directly 9.9.9.9 example.org +tcp || fail "9.9.9.9 does not answer over TCP"
connects 1.1.1.1 443 || fail "1.1.1.1 does not answer on port 443"
ok "names are found, and anybody can use another resolver"

step "Publish a policy"
second=$(accept_invitation second@example.test Second second.pub)
jq -n --arg m "${second}" --arg u "${user}" '{moderator_id: $m, user_id: $u, role: "quorum_cosigner"}' |
  api mod/assignments -d @- >/dev/null
second_token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg pw "${password}" '{email: "second@example.test", password: $pw}')" | jq -r .token)
vigilctl init-policy --profile standard --user-id "${user}" --out policy.toml >/dev/null
sed -i '' -e '/^\[domains\]/,/^\[/ s/^deny = \[\]/deny = ["example.net", "*.example.net"]/' \
  -e 's/^heartbeat_interval_sec = .*/heartbeat_interval_sec = 3/' policy.toml
[[ $(grep -cE '^deny = \["example.net"|^heartbeat_interval_sec = 3$' policy.toml) == 2 ]] ||
  fail "the policy template changed, so this script has to"
vigilctl sign-policy --policy policy.toml --key moderator.key --out policy.json >/dev/null
[[ $(api mod/policies -d @policy.json | jq .policy.version) == 1 ]] || fail "the policy was not stored"
# It would ask for it with a later heartbeat too.
sudo launchctl kickstart -k "${service}"
applies_policy() { [[ $(device active_policy_version) == 1 ]]; }
wait_for "the device applies it" 60 applies_policy
wait_for "every network service sends its lookups to Vigil" 40 all_go_to_vigil
wait_for "it reports that lookups and firewall are as they have to be" 30 is_healthy
pf -a "${anchor}" -s rules | sed 's/^/   | /'
printf '   the daemon runs as: %s\n' "$(ps -o user=,group= -p "$(service_says pid)")"

step "Enforce it"
system_finds www.example.com || fail "an allowed name is not found"
ok "macOS finds an allowed name"
wait_for "macOS does not find a denied name" 10 system_does_not_find example.net
system_does_not_find www.example.net || fail "macOS finds a name below a denied one"
curl -fsS --max-time 15 -o /dev/null https://example.com || fail "a page of an allowed site does not open"
! curl -fsS --max-time 10 -o /dev/null https://example.net 2>/dev/null || fail "a page of a denied site opens"
ok "a page of an allowed site opens, and one of a denied site does not"
direct_dns_is_blocked example.org || fail "somebody can ask another resolver"
direct_dns_is_blocked example.org sudo || fail "a program of root can ask another resolver"
ok "nobody can ask another resolver, and neither can root without the group of the daemon"
! connects 1.1.1.1 443 || fail "a known resolver for DNS over HTTPS can be reached"
! connects 1.1.1.1 853 || fail "DNS over TLS can be reached"
connects example.com 443 || fail "an ordinary connection is blocked"
ok "known encrypted resolvers cannot be reached, and other servers can"
other_rules >pf-now
diff pf-before pf-now || fail "the rules of others changed"
ok "all other rules of pf are as before"

step "Put back what somebody changes"
service_name=$(network_services | head -n 1)
before=$(tampering "DNS settings of macOS")
sudo networksetup -setdnsservers "${service_name}" 8.8.8.8
wait_for "the changed DNS server is Vigil again" 25 all_go_to_vigil
wait_for "the server knows" 20 has_more_tampering "DNS settings of macOS" "${before}"
before=$(tampering "pf anchor of Vigil")
pf -a "${anchor}" -F rules
wait_for "the flushed rules are back" 25 rules_are_loaded
wait_for "the server knows" 20 has_more_tampering "pf anchor of Vigil" "${before}"
before=$(tampering "pf anchor of Vigil")
pf -d
wait_for "pf is on again" 25 pf_is_on
wait_for "the server knows" 20 has_more_tampering "pf anchor of Vigil" "${before}"
before=$(tampering "pf anchor of Vigil")
pf -F rules
wait_for "the server knows that the main ruleset was emptied" 30 has_more_tampering "pf anchor of Vigil" "${before}"
direct_dns_is_blocked example.org || fail "the repaired rules do not block"
ok "the repaired rules block again"
before=$(tampering "pf anchor of Vigil")
pf -f /etc/pf.conf
direct_dns_is_blocked example.org || fail "loading the rules of macOS again switched off those of Vigil"
seq=$(device last_heartbeat_seq)
wait_for "it reports again" 30 heartbeat_after "$((seq + 1))"
[[ $(tampering "pf anchor of Vigil") == "${before}" ]] || fail "loading the rules of macOS again was taken for tampering"
ok "the rules hold when macOS loads its own again"

step "Cover a network service that is added later"
added="Vigil test"
hardware=$(networksetup -listnetworkserviceorder | sed -n 's/^(Hardware Port: \(.*\), Device: .*)$/\1/p' | head -n 1)
sudo networksetup -createnetworkservice "${added}" "${hardware}"
wait_for "it sends its lookups to Vigil too" 25 all_go_to_vigil
sudo networksetup -removenetworkservice "${added}"

step "Stay in force while the daemon is killed or stopped"
stop_service "with a policy in force"
all_go_to_vigil || fail "a stop restored the DNS servers"
direct_dns_is_blocked example.org || fail "a stop removed the rules"
ok "the rules and the DNS servers stay"
seq=$(device last_heartbeat_seq)
start_service
wait_for "it reports again" 60 heartbeat_after "${seq}"
pid=$(service_says pid)
seq=$(device last_heartbeat_seq)
sudo kill -KILL "${pid}"
direct_dns_is_blocked example.org || fail "the rules did not outlive the daemon"
all_go_to_vigil || fail "the DNS servers did not outlive the daemon"
wait_for "it reports again after it was killed" 60 heartbeat_after "${seq}"
system_finds www.example.com || fail "an allowed name is not found after the start"
is_same_device

step "Force the menu bar app to quit"
# Here, because the policy asks for a heartbeat every 3 s. Without one, the daemon reports every 15 minutes.
service_pid=$(service_says pid)
"${menubar}" --daemon-bin "${program}" >menubar.log 2>&1 &
pid=$!
sleep 3
is_alive "${pid}" || fail "the menu bar app ended before anybody asked"
seq=$(device last_heartbeat_seq)
kill -KILL "${pid}"
wait "${pid}" 2>/dev/null || true
sleep 5 # longer than launchd waits before it would start a service again
[[ $(service_says state) == running && $(service_says pid) == "${service_pid}" ]] || fail "the service did not go on"
ok "the service runs as before, and never stopped"
wait_for "it goes on reporting" 60 heartbeat_after "${seq}"
[[ $(service_says pid) == "${service_pid}" ]] || fail "the service was started again while it reported"
is_same_device

# --- Time in apps ---

# What the server has for the app that this test opens, and for how long it knows that nobody could tell.
calculator_time() {
  api "mod/users/${user}/usage" |
    jq '[.apps[] | select(.app_id == "com.apple.calculator") | .foreground_seconds] | add // 0'
}
time_not_measured() { api "mod/users/${user}/time-use" | jq '[.days[].unread_seconds // 0] | add // 0'; }
# Opened again each time, because another window may come up.
calculator_counts() {
  open -a Calculator
  (($(calculator_time) >= 30))
}
is_not_measured() { (($(time_not_measured) >= missing + 30)); }

step "Measure the time in an app"
# Nobody types here, so without this the Mac would count as left alone. A video that plays does the same.
caffeinate -d &
"${menubar}" --daemon-bin "${program}" --print-title >menubar.log 2>&1 &
pid=$!
wait_for "the server has 30 s for Calculator, under its bundle ID" 100 calculator_counts
measured_today() { "${program}" usage-today --json | jq -e '.total_secs >= 30' >/dev/null; }
wait_for "usage-today has that time for the account that the settings name" 30 measured_today
! sudo -u nobody "${program}" usage-today --json >/dev/null 2>&1 || fail "another account gets the numbers"
ok "another account gets no numbers"
shows_time() { grep -Eq '^Ring: Measured today: ([1-9]|[0-9]+ h)' menubar.log; }
wait_for "the ring in the menu bar shows that time" 60 shows_time

step "Say that the time is not measured once the menu bar app is gone"
quits_when_asked "while it says which app is in front"
used=$(calculator_time)
missing=$(time_not_measured)
wait_for "30 s more count as not measured, with Calculator still in front" 100 is_not_measured
more=$(($(calculator_time) - used))
# The last word of the app counts for 20 s, and the daemon looks every 15 s.
((more <= 45)) || fail "${more} s more count for Calculator, although nobody said that it was in front"
ok "only ${more} s more count for Calculator"

step "Start the menu bar app with its generated LaunchAgent"
sudo install -m 644 -o root -g wheel menubar.plist "${agent_plist}"
launchctl bootstrap "gui/$(id -u)" "${agent_plist}"
agent_says() { launchctl print "${agent_service}" 2>/dev/null | sed -n "s/^[[:space:]]$1 = //p" | head -n 1; }
agent_has_pid() { [[ -n $(agent_says pid) ]]; }
wait_for "launchd starts the menu bar app" 20 agent_has_pid
agent_pid=$(agent_says pid)
kill -KILL "${agent_pid}"
agent_runs_again() {
  local pid
  pid=$(agent_says pid)
  [[ -n ${pid} && ${pid} != "${agent_pid}" ]]
}
wait_for "launchd restarts the menu bar app after it is killed" 30 agent_runs_again

step "Refuse restore-system before a release"
! sudo "${program}" restore-system --state-dir "${state}" >/dev/null 2>&1 ||
  fail "restore-system ran while the Mac is still enrolled"
[[ -f ${plist} && -f ${agent_plist} ]] || fail "restore-system removed a plist before a release"
all_go_to_vigil || fail "restore-system changed DNS before a release"
direct_dns_is_blocked example.org || fail "restore-system weakened pf before a release"
ok "restore-system refused to touch an enrolled Mac"

step "Release the Mac"
vigilctl sign-release --device-id "${device_id}" --holders-version 1 --reason "end-to-end test" \
  --key moderator.key --out release.json >/dev/null
request=$(jq '{envelope: .}' release.json | api "mod/devices/${device_id}/unenroll-quorum" -d @- | jq -r .quorum.id)
vigilctl cosign --envelope release.json --key second.key --out release.both.json >/dev/null
jq '{envelope: .}' release.both.json | token=${second_token} api "mod/quorum/${request}/approve" -d @- >/dev/null
wait_for "the server knows of the release" 60 event CLEAN_UNENROLL
dns_is_as_before() { [[ $(dns_settings) == "$(cat dns-before)" ]]; }
wait_for "every network service has its earlier DNS servers" 30 dns_is_as_before
! rules_are_loaded || fail "the firewall rules are still there"
[[ $(pf_state) == "${pf_before}" ]] || fail "pf is not ${pf_before}, as it was before"
other_rules >pf-now
diff pf-before pf-now || fail "the rules of others changed"
ok "the firewall is as before"
wait_for "macOS finds the name that was denied" 20 system_finds example.net
# A lost packet does not count here either. What is still blocked stays blocked.
wait_for "another resolver can be asked again" 20 asks_directly 9.9.9.9 example.org +notcp
connects 1.1.1.1 443 || fail "1.1.1.1 is still blocked"
ok "nothing is blocked any more"

step "Restore the Mac with restore-system after the release"
state_is_cleared() { ! sudo test -e "${state}/state.json"; }
wait_for "the daemon has cleared its state" 30 state_is_cleared
sudo "${program}" restore-system --state-dir "${state}"
[[ ! -e ${plist} ]] || fail "restore-system left ${plist} behind"
[[ ! -e ${agent_plist} ]] || fail "restore-system left ${agent_plist} behind"
wait_for "launchd has let go of the daemon" 15 is_unloaded
agent_is_unloaded() { ! launchctl print "${agent_service}" >/dev/null 2>&1; }
wait_for "launchd has let go of the menu bar app" 15 agent_is_unloaded
sudo test -s "${release_log}" || fail "restore-system did not write ${release_log}"
sudo jq -e --arg d "${device_id}" '.device_id == $d and (.release_id | type == "string")' "${release_log}" >/dev/null ||
  fail "the release log does not record this device's release"
ok "restore-system unloaded and removed the plists and recorded the release"
