#!/usr/bin/env bash
# Runs vigil-daemon as the LaunchDaemon that it generates, under the launchd of this Mac, with a real vigil-server. Checks
# that it never holds up a restart, that it comes back as the same device, and that nothing hangs on the menu bar app.
#
#   scripts/e2e/macos.bash <directory with the three binaries> <vigil-menubar>
#
# Run it as the person who is signed in at the screen, because the menu bar app needs one. It asks for sudo. launchd has
# no namespaces, so this installs Vigil on this Mac and removes it at the end. It refuses to run where Vigil is installed.
#
# It publishes no policy. `vigil-daemon run` loads no firewall rules on a Mac, so nothing here is blocked or tested to be.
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
program=/usr/local/bin/vigil-daemon
settings=/etc/vigil/daemon.env
state=/var/db/vigil
logs=/var/log/vigil

for path in "${plist}" "${program}" /etc/vigil "${state}" "${logs}"; do
  [[ ! -e ${path} && ! -L ${path} ]] || refuse "Vigil is or was installed here: there is ${path}. This test would remove it."
done
! launchctl print "${service}" >/dev/null 2>&1 || refuse "Vigil runs here. This test would remove it."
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
clean_up() {
  local status=$? job path
  trap - EXIT
  set +e
  if ((status != 0)); then
    {
      echo "FAILED. What launchd says, and the last lines of each log:"
      launchctl print "${service}"
      sudo sh -c "tail -n 40 ${logs}/*.log"
      tail -n 25 "${work}"/*.log
    } >&2
  fi
  sudo launchctl bootout "${service}" 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    launchctl print "${service}" >/dev/null 2>&1 || break
    sleep 1
  done
  sudo rm -rf "${plist}" "${program}" /etc/vigil "${state}" "${logs}"
  [[ -z ${made_program_directory} ]] || sudo rmdir "$(dirname "${program}")"
  [[ ! -s ${work}/asked ]] || kill -KILL "$(cat "${work}/asked")" 2>/dev/null
  for job in $(jobs -p); do
    kill -KILL "${job}" 2>/dev/null
  done
  rm -rf "${work}"
  for path in "${plist}" "${program}" /etc/vigil "${state}" "${logs}"; do
    [[ -e ${path} ]] || continue
    echo "This test could not remove ${path}." >&2
    status=1
  done
  if launchctl print "${service}" >/dev/null 2>&1; then
    echo "This test could not remove the service ${label}." >&2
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
SETTINGS
)
vigil-daemon print-macos-templates --kind launchdaemon >daemon.plist
plutil -lint -s daemon.plist || fail "the LaunchDaemon is not a valid property list"
if [[ ! -d $(dirname "${program}") ]]; then
  sudo install -d -m 755 -o root -g wheel "$(dirname "${program}")"
  made_program_directory=1
fi
# The directories that the generated install script makes.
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
service_pid=$(service_says pid)
"${menubar}" --daemon-bin "${program}" >menubar.log 2>&1 &
pid=$!
quits_when_asked "after it was opened"

# In place of vigil-daemon, a program that never answers.
printf '#!/bin/sh\necho $$ >"%s/asked"\nexec sleep 600\n' "${work}" >silent-daemon
chmod 755 silent-daemon
"${menubar}" --daemon-bin "${work}/silent-daemon" >menubar.log 2>&1 &
pid=$!
wait_for "it asks a daemon that does not answer" 20 test -s asked
quits_when_asked "while it waits for that answer"
kill -KILL "$(cat asked)" 2>/dev/null || true
rm asked

step "Force the menu bar app to quit"
"${menubar}" --daemon-bin "${program}" >menubar.log 2>&1 &
pid=$!
sleep 3
is_alive "${pid}" || fail "the menu bar app ended before anybody asked"
kill -KILL "${pid}"
wait "${pid}" 2>/dev/null || true
sleep 5 # longer than launchd waits before it would start a service again
[[ $(service_says state) == running && $(service_says pid) == "${service_pid}" ]] || fail "the service did not go on"
ok "the service runs as before, and never stopped"
