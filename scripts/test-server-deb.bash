#!/usr/bin/env bash
# Installs, upgrades, removes and purges the .deb of the server on a small system of its own, with systemd and real
# databases, one of them from release 0.2.0.
#
#   scripts/test-server-deb.bash <package> <directory with vigilctl>
#
# The system is a container without a network: this machine gets no package or account. Needs podman, root or not, and a
# mirror of Debian to build the image from.
set -euo pipefail
here=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
script=$(basename "$0")

step() { printf '\n== %s\n' "$1"; }
ok() { printf '   ok: %s\n' "$1"; }
fail() {
  printf '   NOT OK: %s\n' "$1" >&2
  exit 1
}
wait_for() {
  local what=$1 deadline=$((SECONDS + $2))
  shift 2
  until "$@" >/dev/null 2>&1; do
    ((SECONDS < deadline)) || fail "${what} (waited too long)"
    sleep 0.5
  done
  ok "${what}"
}

# --- On this machine: build the system, start it, and run the checks in it. test-server-arch.bash and
# test-server-rpm.bash replace what is only true of a .deb, here and below ---

image='FROM docker.io/library/debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends curl dbus iproute2 jq sqlite3 systemd systemd-sysv \
  && rm -f /usr/sbin/policy-rc.d'
tools=(dpkg-deb)

# Puts the package in a directory as first.deb, and the same files under a higher version, which stands in for a later
# release, as next.deb.
#
#   make_packages <package> <directory to work in> <that directory>
make_packages() {
  cp "$1" "$3/first.deb"
  dpkg-deb --raw-extract "$1" "$2/next"
  sed -i 's/^Version: .*/&+next/' "$2/next/DEBIAN/control"
  dpkg-deb --root-owner-group -Znone --build "$2/next" "$3/next.deb" >/dev/null
}

outside() {
  local work tool name="vigil-${script//[^a-z]/-}-$$"
  for tool in podman "${tools[@]}"; do
    command -v "${tool}" >/dev/null || fail "this test needs ${tool}"
  done
  work=$(mktemp -d /var/tmp/vigil-server-package.XXXXXX)
  # shellcheck disable=SC2064
  trap "podman rm --force --time 2 --ignore '${name}' >/dev/null; podman rmi --force --ignore '${name}' >/dev/null
    rm -rf --one-file-system '${work}'" EXIT

  step "Build a system to test on"
  podman build --quiet --tag "${name}" - <<<"${image}" >"${work}/build.log" 2>&1 || {
    tail -n 25 "${work}/build.log" >&2
    fail "podman could not build the system"
  }
  ok "the system is ready"

  mkdir "${work}/test"
  make_packages "$1" "${work}" "${work}/test"
  cp "$2/vigilctl" "${here}/${script}" "${here}"/../crates/vigil-server/tests/fixtures/v0.2.0/vigil.db "${work}/test/"
  # The others read this one.
  cp "${here}/test-server-deb.bash" "${work}/test/"

  podman run --detach --name "${name}" --privileged --systemd=always --network none \
    "${name}" /usr/lib/systemd/systemd >/dev/null
  podman cp "${work}/test" "${name}:/test"
  booted() { [[ $(podman exec "${name}" systemctl is-system-running --wait) =~ ^(running|degraded)$ ]]; }
  wait_for "it has started" 60 booted
  podman exec --env DEBIAN_FRONTEND=noninteractive --env LC_ALL=C.UTF-8 --env HOME=/root "${name}" \
    timeout --kill-after=10 600 "/test/${script}" --inside </dev/null
}

# --- In the container ---

unit=vigil-server.service
data=/var/lib/vigil-server
db=${data}/vigil.db
keys=${data}/vigil.db.keys
settings=/etc/vigil-server
backups=/var/backups/vigil-server
server=http://127.0.0.1:8080

# Runs apt-get, shows what it printed, and keeps it for `said`.
packages() { apt-get -qq -o Dpkg::Use-Pty=0 --yes "$@" 2>&1 | sed '/^(Reading database/d' | tee /test/output; }
verify_files() { dpkg --verify vigil-server; }
installed_version() { dpkg-query --show --showformat '${Version}' vigil-server; }
licences=/usr/share/doc/vigil-server
can_purge=yes
# What a package says after it copied the database for an upgrade.
copied="is a copy of the database from before this version"
# What it says when it could not, and where that leaves the system.
refused() {
  said "could not be copied"
  said "dpkg --configure -a"
}
# Continues the upgrade once there is room.
upgrade_again() { dpkg --configure -a 2>&1 | tee /test/output; }
said() { grep -qF -- "$1" /test/output || fail "the package did not say: $1"; }

property() { systemctl show --property "$1" --value "${unit}"; }
running() { systemctl --quiet is-active "${unit}"; }
runs_packaged_binary() { [[ $(readlink "/proc/$(property MainPID)/exe") == /usr/bin/vigil-server ]]; }
lists_failed() { grep -q "a list of sites was not renewed.*unreachable" <(journalctl --no-pager --unit "${unit}"); }
ready() { [[ $(curl -fsS --max-time 5 "${server}/api/v1/health/ready" | jq -r .status) == ok ]]; }
mode() { stat --format '%a %U:%G' "$1"; }
query() { runuser -u vigil-server -- sqlite3 -readonly "$1" "$2"; }
copies() { find "${backups}" -name 'vigil-*.db' | wc -l; }
newest_copy() { find "${backups}" -name 'vigil-*.db' | sort | tail -n 1; }
last_backup() { curl -fsS "${server}/api/v1/mod/last-backup" -H "Authorization: Bearer $1" | jq -er .state; }
login() {
  curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg pw "${password}" '{email: "mod@example.test", password: $pw}')" | jq -er .token
}

# A disk without room for a backup.
fill_backups() { mount -t tmpfs -o "size=64k,mode=700,uid=$(id -u vigil-server),gid=$(id -g vigil-server)" none "${backups}"; }

# What only a package manager with a purge does.
purge() {
  local kept dir
  step "Purge"
  packages remove vigil-server
  echo "password" >"${settings}/mail-account"
  kept=$(find "${data}" "${backups}" -type f -exec sha256sum {} + | sort)
  packages purge vigil-server
  for dir in "${data}" "${backups}" "${settings}"; do
    said "${dir} is not empty"
  done
  [[ $(find "${data}" "${backups}" -type f -exec sha256sum {} + | sort) == "${kept}" ]] || fail "a database, a key file or a backup changed"
  [[ $(ls -A "${settings}") == mail-account ]] || fail "the settings hold $(ls -A "${settings}")"
  ! systemctl --quiet is-enabled "${unit}" 2>/dev/null || fail "the unit is still enabled"
  getent passwd vigil-server >/dev/null || fail "the account was deleted"
  ok "the database, the key file and the backups stay, and the package says where"
  packages install /test/first.deb
  said "has a database, and no server runs with it"
  ! running || fail "it was started"
  [[ ! -e ${settings}/bootstrap-token ]] || fail "it made a bootstrap token for a server that has moderators"
  systemctl enable --now "${unit}"
  wait_for "a server starts with them again" 30 ready
  login >/dev/null || fail "the moderator cannot sign in"
  ok "with the same moderator"

  step "Keep the server's keys if they are in the settings"
  packages remove vigil-server
  echo "VIGIL_SERVER_KEYS='$(cat "${keys}")'" >>"${settings}/server.env"
  packages purge vigil-server
  grep -q VIGIL_SERVER_KEYS "${settings}/server.env" || fail "the keys were deleted"
  ok "a purge leaves them"
}

# What the others do instead: removing the package keeps everything, and so installing it goes on where it stopped.
remove_without_purge() {
  local kept
  step "Install over a database without room for a backup"
  packages remove vigil-server
  fill_backups
  ! packages install /test/next.deb || fail "nothing says that there is no backup"
  said "could not be copied"
  ! running || fail "the server was started without a backup"
  umount "${backups}"
  packages install /test/next.deb
  said "${copied}"
  wait_for "with room for it, the server goes on" 30 ready
  login >/dev/null || fail "the moderator cannot sign in"

  step "Remove a server that is turned off"
  systemctl disable --now "${unit}" vigil-backup.timer
  kept=$(find "${data}" "${backups}" "${settings}" -type f -exec sha256sum {} + | sort)
  packages remove vigil-server
  said "they are in ${data}, ${settings} and ${backups}"
  [[ $(find "${data}" "${backups}" "${settings}" -type f -exec sha256sum {} + | sort) == "${kept}" ]] || fail "a file changed"
  getent passwd vigil-server >/dev/null || fail "the account was deleted"
  ok "every file and the account stay"
  packages install /test/next.deb
  said "has a database, and no server runs with it"
  ! running || fail "it was started"
  [[ ! -e ${settings}/bootstrap-token ]] || fail "it made a bootstrap token for a server that has moderators"
  ok "installed again, it is not started"
  packages remove vigil-server
}

inside() {
  local password pid token before kept count started operator invitation
  finish() {
    local status=$?
    ((status == 0)) || journalctl --no-pager --lines 40 --unit "${unit}" --unit vigil-backup
  }
  trap finish EXIT

  step "Install"
  packages install /test/first.deb
  said "systemctl enable --now ${unit}"
  [[ $(getent passwd vigil-server) == vigil-server:*:/usr/sbin/nologin ]] || fail "there is no account without a login"
  [[ $(mode "${data}") == "700 vigil-server:vigil-server" ]] || fail "the data directory is $(mode "${data}")"
  [[ $(mode "${backups}") == "700 vigil-server:vigil-server" ]] || fail "the backups are $(mode "${backups}")"
  [[ $(mode "${settings}") == "750 root:vigil-server" ]] || fail "the settings are $(mode "${settings}")"
  for file in server.env bootstrap-token metrics-token; do
    [[ $(mode "${settings}/${file}") == "640 root:vigil-server" ]] || fail "${file} is $(mode "${settings}/${file}")"
  done
  [[ $(mode "${backups%/*}") == "755 root:root" ]] || fail "the directory above the backups is $(mode "${backups%/*}")"
  ok "the account, the data and the settings are private"
  grep -qE '^[0-9a-f]{64}$' "${settings}/bootstrap-token" || fail "the bootstrap token is not one"
  ! cmp --silent "${settings}/bootstrap-token" "${settings}/metrics-token" || fail "both tokens are the same"
  ! grep -qF -f "${settings}/bootstrap-token" /test/output || fail "the package printed a token"
  ok "the tokens are made, and not printed"
  ! systemctl --quiet is-enabled "${unit}" vigil-backup.timer || fail "something is enabled"
  [[ $(property ActiveState) == inactive && ! -e ${db} ]] || fail "the server was started"
  ok "nothing is started"
  systemd-analyze verify "${unit}" vigil-backup.service vigil-backup.timer
  verify_files
  grep -q 'disclaims copyright' "${licences}/THIRD-PARTY-LICENSES.txt" || fail "the licence texts are missing"
  ok "systemd accepts the units, and the files are as packaged"

  step "Start, set up the server and invite the first moderator"
  sed -i 's#https://vigil.example.org#https://vigil.example.test#' "${settings}/server.env"
  systemctl enable --now "${unit}"
  wait_for "the server is ready" 30 ready
  tr '\0' '\n' <"/proc/$(property MainPID)/cmdline" | grep -qx https://vigil.example.test || fail "it does not use the address"
  # Other programs of the system may listen too, such as systemd-resolved on Fedora.
  [[ $(ss --no-header --listening --numeric --tcp --udp --processes | awk '/"vigil-server"/ {print $5}') == 127.0.0.1:8080 ]] || fail "it listens elsewhere: $(ss -lntup)"
  ok "it uses the settings and listens on this computer only"
  [[ $(mode "${keys}") == "600 vigil-server:vigil-server" ]] || fail "the key file is $(mode "${keys}")"
  curl -fsS -H @<(printf 'Authorization: Bearer %s\n' "$(cat "${settings}/metrics-token")") "${server}/api/v1/metrics" >/dev/null
  ok "the metrics token works"
  # It fetches the lists of sites by default, and nothing in this container has a network.
  wait_for "it says in the log that no list could be fetched" 30 lists_failed
  running && ready || fail "it does not go on without the lists"
  password=$(head -c 16 /dev/urandom | sha256sum | cut -d ' ' -f 1)
  /test/vigilctl keygen --out /test/moderator.key --pub-out /test/moderator.pub >/dev/null
  jq -n --arg pw "${password}" '{name: "robin", password: $pw}' >/test/operator.json
  curl -fsS "${server}/api/v1/operator/register" -H 'Content-Type: application/json' \
    -H "X-Bootstrap-Token: $(cat "${settings}/bootstrap-token")" -d @/test/operator.json >/dev/null
  operator=$(curl -fsS "${server}/api/v1/operator/login" -H 'Content-Type: application/json' -d @/test/operator.json | jq -r .token)
  invitation=$(curl -fsS "${server}/api/v1/operator/invitations" -H "Authorization: Bearer ${operator}" \
    -H 'Content-Type: application/json' -d '{}' | jq -r .secret)
  jq -n --arg pk "$(cat /test/moderator.pub)" --arg pw "${password}" --arg secret "${invitation}" \
    '{secret: $secret, email: "mod@example.test", display_name: "Moderator", password: $pw, signing_pk_b64: $pk}' |
    curl -fsS "${server}/api/v1/invitations/accept" -H 'Content-Type: application/json' -d @- >/dev/null
  token=$(login)
  curl -fsS "${server}/api/v1/mod/users" -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' \
    -d '{"display_name": "Samantha Quill"}' >/dev/null
  cp "${settings}/bootstrap-token" /test/used-token
  rm "${settings}/bootstrap-token"
  systemctl restart "${unit}"
  wait_for "it starts again without the used token" 30 ready

  step "Back up every day"
  # A new server has no backup, and says so.
  [[ $(last_backup "${token}") == none_found ]] || fail "it knows of a backup that nobody made"
  echo old >"${backups}/vigil-20200101T000000Z.db"
  touch --date '40 days ago' "${backups}/vigil-20200101T000000Z.db"
  [[ $(last_backup "${token}") == old ]] || fail "it does not say that the last backup is old"
  systemctl enable --now vigil-backup.timer
  systemctl start vigil-backup.service
  [[ $(query "$(newest_copy)" 'SELECT display_name FROM users') == "Samantha Quill" ]] || fail "the copy is not complete"
  [[ $(copies) == 1 ]] || fail "the copy from 40 days ago is still there"
  ok "the copy is complete, and old ones go"
  [[ $(last_backup "${token}") == recent ]] || fail "the server does not know of the new backup"
  ok "the server knows of no backup at first, then of an old one, then of the new one"

  step "Upgrade without room for a backup"
  sleep 1
  pid=$(property MainPID)
  fill_backups
  ! packages install /test/next.deb || fail "the upgrade went on without a backup"
  refused
  [[ $(property MainPID) == "${pid}" ]] && ready || fail "the old server was stopped"
  [[ -z $(ls -A "${backups}") ]] || fail "a part of a copy was left"
  ok "the package says so, and the old server goes on"
  umount "${backups}"

  step "Upgrade"
  touch --date '40 days ago' "${backups}/vigil-20200101T000000Z.db"
  before=$(sha256sum "${keys}" "${settings}/server.env" "${settings}/metrics-token")
  count=$(copies)
  upgrade_again
  said "${copied}"
  said "$(newest_copy)"
  ! grep -qE "DOES NOT RUN|does not answer" /test/output || fail "it does not notice that the server runs"
  [[ $(copies) == $((count + 1)) ]] || fail "there is no new copy, or an old one was deleted"
  [[ $(query "$(newest_copy)" 'SELECT display_name FROM users') == "Samantha Quill" ]] || fail "the copy is not complete"
  ok "the database was copied first, and no copy was deleted"
  [[ $(property MainPID) != "${pid}" ]] && runs_packaged_binary || fail "the old server still runs"
  [[ $(installed_version) == *+next ]] || fail "it was not upgraded"
  wait_for "the new server is ready" 30 ready
  login >/dev/null || fail "the moderator cannot sign in"
  [[ $(sha256sum "${keys}" "${settings}/server.env" "${settings}/metrics-token") == "${before}" ]] || fail "the keys or settings changed"
  [[ ! -e ${settings}/bootstrap-token ]] || fail "it made another bootstrap token"
  ok "the moderator can sign in, and the keys and settings are the same"

  step "Remove"
  kept=$(find "${backups}" -type f -exec sha256sum {} + | sort)
  packages remove vigil-server
  said "no device can report"
  [[ -z $(pidof vigil-server) && ! -e /usr/bin/vigil-server ]] || fail "the server is still there"
  ! systemctl --quiet is-active vigil-backup.timer || fail "the timer still runs"
  [[ $(sha256sum "${keys}" "${settings}/server.env" "${settings}/metrics-token") == "${before}" && -s ${db} ]] || fail "files were deleted"
  [[ $(find "${backups}" -type f -exec sha256sum {} + | sort) == "${kept}" ]] || fail "a backup changed"
  ok "the server stops, and the database, the keys, the settings and the backups stay"
  packages install /test/next.deb
  wait_for "installed again, it goes on by itself" 30 ready
  login >/dev/null || fail "the moderator cannot sign in"
  systemctl --quiet is-active vigil-backup.timer || fail "the daily backup is off"
  ok "with the same moderator and the daily backup"

  if [[ -n ${can_purge} ]]; then purge; else remove_without_purge; fi
  rm -r "${settings}"

  step "Take over a server that was set up by hand, with a database of release 0.2.0"
  mv "${data}" /test/earlier-data
  install -d -m 0700 -o vigil-server -g vigil-server "${data}"
  install -m 0600 -o vigil-server -g vigil-server /test/vigil.db "${db}"
  before=$(record "${db}")
  touch "/etc/systemd/system/${unit}"
  # The backup script of the guide deletes old copies, so the package must use its own.
  install -m 0755 /dev/stdin /usr/local/bin/vigil-backup <<<'#!/bin/false'
  packages install /test/first.deb
  said "/etc/systemd/system/${unit} overrides"
  said "$(newest_copy) is a copy"
  [[ $(query "$(newest_copy)" 'PRAGMA user_version') == 0 ]] || fail "the copy is not of the old database"
  rm "/etc/systemd/system/${unit}"
  systemctl daemon-reload
  ok "it copies the database, and names the unit that overrides its own"
  systemctl enable "${unit}"
  # As on a slow computer.
  install -D -m 0644 /dev/stdin "/etc/systemd/system/${unit}.d/late.conf" <<EOF
[Service]
ExecStart=
ExecStart=/bin/sh -c 'sleep 8; exec /usr/bin/vigil-server --db ${db}'
EOF
  # Another program on its port is no answer.
  systemd-run --quiet --unit other-program systemd-socket-activate --listen 127.0.0.1:8080 /bin/true
  wait_for "another program has the port" 10 grep -q ' 0100007F:1F90 .* 0A ' /proc/net/tcp
  packages install /test/next.deb
  systemctl stop other-program
  said "THE SERVER DOES NOT RUN"
  # Not a pipe: grep -q stops at the first match, and journalctl then fails while it still writes.
  grep -q "did not store its keys" <(journalctl --no-pager --unit "${unit}") || fail "it does not say why"
  [[ $(record "${db}") == "${before}" ]] || fail "the refused database was changed"
  ok "a server that refuses its database is reported, also when it does so late, and leaves it alone"
  systemctl stop "${unit}"
  systemctl revert "${unit}"
  runuser -u vigil-server -- vigil-server replace-lost-keys --db "${db}"
  systemctl start "${unit}"
  wait_for "with new keys, as docs/upgrades.md says, it is ready" 30 ready
  systemctl stop "${unit}"
  # It may have added some, such as the event that a device went silent.
  [[ -n ${before} && -z $(comm -23 <(sort <<<"${before}") <(record "${db}" | sort)) ]] || fail "records of 0.2.0 were lost"
  [[ $(query "${db}" 'PRAGMA user_version') -gt 0 ]] || fail "the database was not upgraded"
  ok "the database is upgraded and has every record"

  step "Upgrade a server that listens on another port"
  packages remove vigil-server
  sed -i '/^VIGIL_SERVER_OPTIONS=/s/"$/ --listen 127.0.0.1:8099"/' "${settings}/server.env"
  packages install /test/first.deb
  started=${SECONDS}
  packages install /test/next.deb
  # The package gives up after a minute.
  ((SECONDS - started < 45)) || fail "the upgrade took $((SECONDS - started)) s"
  ! grep -qE "DOES NOT RUN|does not answer" /test/output || fail "it does not notice that the server runs"
  server=http://127.0.0.1:8099
  wait_for "the server answers there, and the package did not wait in vain" 5 ready

  step "Look for people's data in the log"
  journalctl --no-pager --unit "${unit}" --unit vigil-backup >/test/journal
  for text in "Samantha Quill" mod@example.test "${password}" "${token}" "$(cat /test/used-token)"; do
    ! grep -qF -- "${text}" /test/journal || fail "the log has a name, an address, a password or a token"
  done
  ok "it has no names, addresses, passwords or tokens"

  printf '\nAll package checks passed.\n'
}

# What release 0.2.0 recorded and people rely on.
record() {
  for table in users moderators devices policies heartbeats tamper_events; do
    query "$1" "SELECT '${table}', id FROM ${table} ORDER BY id"
  done
}

main() {
  if [[ ${1:-} == --inside ]]; then
    inside
  elif [[ $# -eq 2 && -f $1 && -x $2/vigilctl ]]; then
    outside "$@"
  else
    echo "usage: $0 <package> <directory with vigilctl>" >&2
    exit 2
  fi
}

[[ ${BASH_SOURCE[0]} != "$0" ]] || main "$@"
