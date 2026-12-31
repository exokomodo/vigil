#!/usr/bin/env bash
# Installs, upgrades, removes and purges the .deb on a small system of its own, with systemd, Polkit, nftables
# and a real server. While a device is enrolled, it restarts that system twice.
#
#   scripts/test-deb.bash <package> <directory with vigil-server> <directory from make build/exit-states>
#
# The system is a container without a network, in a temporary directory: this machine gets no package, account
# or firewall rule. Needs root, debootstrap, systemd-nspawn, and a mirror of the distribution this runs on.
set -euo pipefail

step() { printf '\n== %s\n' "$1"; }
ok() { printf '   ok: %s\n' "$1"; }
fail() {
  printf '   NOT OK: %s\n' "$1" >&2
  exit 1
}

# --- On this machine: build the system, start it, and wait for its verdict ---

# Takes the helpers with a socket and the unit that loads the saved rules out of the files of a package.
remove_helper() {
  local units="$1/usr/lib/systemd/system"
  rm "$1"/usr/libexec/vigil-{closer,rights-check} "${units}"/vigil-{closer,rights-check}{.socket,@.service} "${units}/vigil-rules.service"
  sed -i '/vigil-closer/d; /vigil-rights-check/d; /vigil-rules/d; /^Wants=network-online.target$/i After=network-online.target' "${units}/vigil-daemon.service"
}

outside() {
  local work root next later version suite status=0 options=()
  for tool in debootstrap systemd-nspawn dpkg-deb; do
    command -v "${tool}" >/dev/null || fail "this test needs ${tool}"
  done
  ((EUID == 0)) || fail "this test needs root"

  # Neither /tmp, which may be mounted without devices, nor a directory that cargo looks after.
  work=$(mktemp -d /var/tmp/vigil-deb.XXXXXX)
  # shellcheck disable=SC2064
  trap "rm -rf --one-file-system '${work}'" EXIT
  root="${work}/root"

  step "Build a system to test on"
  suite=$(. /etc/os-release && echo "${VERSION_CODENAME}")
  debootstrap --variant=minbase \
    --include=systemd,systemd-sysv,dbus,libpam-systemd,polkitd,nftables,e2fsprogs,iproute2,shared-mime-info,desktop-file-utils,libglib2.0-bin,pkexec,curl,jq "${suite}" "${root}" \
    >"${work}/debootstrap.log" 2>&1 || {
    tail -n 25 "${work}/debootstrap.log" >&2
    fail "debootstrap could not build ${suite}"
  }
  ok "${suite} is ready"

  mkdir "${root}/test"
  cp "$1" "${root}/test/first.deb"
  cp "$2/vigil-server" "${root}/test/"
  cp -r "$3" "${root}/test/exit"
  cp "${BASH_SOURCE[0]}" "${root}/test/test-deb.bash"
  cp -r "$(dirname "${BASH_SOURCE[0]}")/../crates/vigil-daemon/templates/earlier" "${root}/test/"

  # The same files under higher versions stand in for the next three releases.
  next="${work}/next"
  dpkg-deb --raw-extract "$1" "${next}"
  version=$(dpkg-deb --field "$1" Version)
  for later in next next2 next3; do
    sed -i "s/^Version: .*/Version: ${version}+${later}/" "${next}/DEBIAN/control"
    dpkg-deb --root-owner-group -Znone --build "${next}" "${root}/test/${later}.deb" >/dev/null
  done

  # And without the helper that ends programs, it stands in for the versions from before there was one.
  remove_helper "${next}"
  sed -i "s/^Version: .*/Version: ${version}~before/" "${next}/DEBIAN/control"
  dpkg-deb --root-owner-group -Znone --build "${next}" "${root}/test/before.deb" >/dev/null

  cat >"${root}/etc/systemd/system/vigil-deb-test.service" <<'EOF'
[Unit]
SuccessAction=exit
FailureAction=exit
After=multi-user.target

[Service]
Type=exec
ExecStart=/test/test-deb.bash --inside
Environment=DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 HOME=/root
StandardOutput=append:/test/log
StandardError=append:/test/log
EOF
  mkdir -p "${root}/etc/systemd/system/default.target.wants"
  ln -s ../vigil-deb-test.service "${root}/etc/systemd/system/default.target.wants/"

  # So that a failure after a restart shows what happened before it.
  mkdir -p "${root}/var/log/journal"

  # Without systemd on this machine there is nobody to register the container with.
  [[ -d /run/systemd/system ]] || options=(--register=no --keep-unit)
  while :; do
    status=0
    timeout --kill-after=10 900 systemd-nspawn --quiet --boot --private-network --machine="vigil-deb-$$" \
      --directory="${root}" "${options[@]}" </dev/null >>"${work}/console.log" 2>&1 || status=$?
    # With --keep-unit it ends with this status when the system restarts, and does not start it again itself.
    ((status == 133)) || break
  done
  if [[ ! -e ${root}/test/log ]]; then
    tail -n 25 "${work}/console.log" >&2
    fail "the system did not start the test (status ${status})"
  fi
  cat "${root}/test/log"
  # What systemd says before there is a journal.
  ! grep -i 'ordering cycle' "${work}/console.log" >&2 || fail "units wait for each other in a circle"
  ((status == 0)) || fail "the test ended with status ${status}"
  grep -qx 'All package checks passed.' "${root}/test/log" || fail "the test did not finish"
}

# --- In the container. test-arch.bash and test-rpm.bash replace what is only true of a .deb ---

unit=vigil-daemon.service
rules_unit=vigil-rules.service
state=/var/lib/vigil/state.json
exit_proof=/var/lib/vigil/solo-exit.json
release_proof=/var/lib/vigil/release.json
settings=/etc/vigil/daemon.env
firefox=/etc/firefox/policies/policies.json
chromium=()
for browser in chromium opt/chrome brave opt/edge vivaldi opt/opera opt/whale; do
  chromium+=("/etc/${browser}/policies/managed/vigil.json")
done
firefox_based=()
for browser in librewolf zen waterfox floorp; do
  firefox_based+=("/etc/${browser}/policies/policies.json")
done
# What the Flatpak packages of Chromium and Firefox read.
flatpak=/var/lib/flatpak/extension
chromium+=("${flatpak}/org.chromium.Chromium.Policy.vigil/$(uname -m)/1/policies/managed/vigil.json")
flatpak_firefox="${flatpak}/org.mozilla.firefox.systemconfig/$(uname -m)/stable/policies/policies.json"
releases=/var/log/vigil-releases.jsonl
closer=/run/vigil-closer.sock
rights_check=/run/vigil-rights-check.sock
server=http://127.0.0.1:8080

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

# Runs apt-get, shows what it printed, and keeps it for `said`.
packages() { apt-get -qq -o Dpkg::Use-Pty=0 --yes "$@" 2>&1 | sed '/^(Reading database/d' | tee /test/output; }
verify_files() { dpkg --verify vigil-daemon; }
installed_version() { dpkg-query --show --showformat '${Version}' vigil-daemon; }
licences=/usr/share/doc/vigil-daemon
can_purge=yes
said() { grep -qF -- "$1" /test/output || fail "the package did not say: $1"; }
# The key in the file $1, as the setup shows it.
in_groups() { sed 's/..../& /g; s/ $//' "$1"; }

property() { systemctl show --property "$1" --value "${unit}"; }
running() { systemctl --quiet is-active "${unit}"; }
enabled_link=/etc/systemd/system/multi-user.target.wants/${unit}
enabled() { systemctl --quiet is-enabled "${unit}" 2>/dev/null; }
runs_packaged_binary() { [[ $(readlink "/proc/$(property MainPID)/exe") == /usr/bin/vigil-daemon ]]; }
rules() { nft list table inet vigil >/dev/null 2>&1; }
rules_unit_ran() { systemctl --quiet is-active "${rules_unit}"; }
# systemd leaves a unit out of the start of the system when units wait for each other in a circle, and says so.
no_ordering_cycle() {
  local said
  said=$(systemd-analyze verify default.target "${unit}" "${rules_unit}" 2>&1 || true)
  said+=$(journalctl --no-pager --boot)
  ! grep -i 'ordering cycle' <<<"${said}" || fail "units wait for each other in a circle"
  ok "no units wait for each other in a circle"
}
mode() { stat --format '%a %U:%G' "$1"; }

all_policies=("${firefox}" "${chromium[@]}" "${flatpak_firefox}" "${firefox_based[@]}")
all_browsers_are_filtered() {
  jq --exit-status '.DnsOverHttpsMode == "off"' "${chromium[@]}" >/dev/null &&
    jq --exit-status '.policies.DNSOverHTTPS.Enabled == false' "${firefox}" "${flatpak_firefox}" "${firefox_based[@]}" >/dev/null
}
# Everything in /etc with its content, apart from a cache that every package manager writes.
etc_files() {
  find /etc -type f ! -name ld.so.cache -exec sha256sum {} + | sort
  find /etc ! -type f -printf '%y %p %l\n' | sort
}

none_exists() { for file; do [[ ! -e ${file} ]] || return 1; done; }
is_packaged() { cmp --silent "$1" /usr/share/vigil-daemon/firefox-policies.json && [[ $(mode "$1") == "644 root:root" ]]; }
all_filled() { for file; do [[ -s ${file} ]] || return 1; done; }

api() {
  curl -fsS --max-time 10 -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' \
    "${server}/api/v1/$1" "${@:2}"
}
# Invites a moderator as the operator, creates the account, and prints its ID.
accept_invitation() { # <email> <name> <file with the public key>
  local secret
  secret=$(curl -fsS "${server}/api/v1/operator/invitations" -H "Authorization: Bearer ${operator}" \
    -H 'Content-Type: application/json' -d '{}' | jq -r .secret)
  jq -n --arg email "$1" --arg name "$2" --arg pk "$(cat "$3")" --arg pw "${password}" --arg secret "${secret}" \
    '{secret: $secret, email: $email, display_name: $name, password: $pw, signing_pk_b64: $pk}' |
    curl -fsS "${server}/api/v1/invitations/accept" -H 'Content-Type: application/json' -d @- | jq -r .moderator_id
}
devices() { api mod/devices | jq -r "$1"; }
heartbeat_after() { api mod/devices | jq -e --argjson after "$1" 'any(.[]; .last_heartbeat_seq > $after)'; }
events() { api mod/events | jq -r --arg kind "$1" '[.[] | select(.kind == $kind)] | length'; }
event() { api mod/events | jq -e --arg kind "$1" 'any(.[]; .kind == $kind)' >/dev/null; }
same_device() {
  [[ $(devices length) == 1 && $(devices '.[0].id') == "${device}" ]] || fail "it enrolled as another device"
  ok "it is still the same device"
}

# The daemon stops before it, so a restart of the system does not take the server away first.
start_server() {
  systemd-run --quiet --unit vigil-test-server --working-directory /test --property Before="${unit}" \
    /test/vigil-server --db vigil.db --bootstrap-token-file bootstrap --fetch-lists false
  wait_for "the server is healthy" 30 curl -fsS "${server}/api/v1/health"
}

# Asks the daemon for the address of a name, and prints the code of its answer.
lookup() {
  perl -MIO::Socket::INET -e '
    my $daemon = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => 53, Proto => "udp") or die "$!\n";
    my $name = join "", map { pack "C/a*", $_ } split /[.]/, $ARGV[0];
    $daemon->send(pack("n6", 7, 0x100, 1, 0, 0, 0) . $name . pack("C n2", 0, 1, 1));
    alarm 5;
    defined $daemon->recv(my $answer, 512) or die "$!\n";
    print unpack("x2 n", $answer) & 15;' "$1"
}
# 3 says that there is no such name. Nothing here reaches the resolver that the daemon asks, so for a name that is not
# blocked there is no such answer.
blocks_listed_site() { [[ $(lookup denied.test) == 3 && $(lookup ordinary.test) != 3 ]]; }

# Sends an account's order to the helper that ends programs, and prints the answer.
ask() {
  runuser -u "$1" -- perl -MIO::Socket::UNIX -e '
    my $helper = IO::Socket::UNIX->new(Peer => $ARGV[0]) or die "$!\n";
    print $helper "$ARGV[1]\n";
    print <$helper>;' "${closer}" "$2"
}
self_test='{"version":1,"request":"self_test"}'
helper_works() { [[ $(ask _vigil "${self_test}") == '"self_test_passed"' ]]; }
# Prints what the helper that checks administrator rights tells an account. Nothing is sent to it.
rights() {
  runuser -u "$1" -- perl -MIO::Socket::UNIX -e '
    my $helper = IO::Socket::UNIX->new(Peer => $ARGV[0]) or die "$!\n";
    print <$helper>;' "${rights_check}"
}
rights_known() { [[ $(rights _vigil) =~ ^(yes|no|unknown)$ ]]; }
sockets_are_gone() {
  none_exists "${closer}" "${rights_check}" && ! systemctl --quiet is-active vigil-closer.socket &&
    ! systemctl --quiet is-active vigil-rights-check.socket
}

# Prints the order to end a process.
order_for() {
  local fields
  fields=$(<"/proc/$1/stat")
  read -ra fields <<<"${fields##*) }"
  jq --null-input --compact-output --argjson pid "$1" --argjson start "${fields[19]}" \
    --argjson uid "$(stat --format %u "/proc/$1")" --arg comm "$(tr -d '\n' <"/proc/$1/comm" | base64)" \
    '{version: 1, request: {close: {pid: $pid, start_time: $start, uid: $uid, comm_b64: $comm}}}'
}

# Upgrades and removes the package around the end of a person who left alone while the server was gone for good. The state
# directories come from the daemon's own code, but its unit test wrote them: no program can finish an exit yet.
left_alone() {
  local before_vigil before kept
  before_vigil=$(etc_files)
  use_state() {
    systemctl stop "${unit}"
    find /var/lib/vigil -mindepth 1 -delete
    cp -r "/test/exit/$1/." /var/lib/vigil/
    chown -R _vigil:_vigil /var/lib/vigil
  }
  is_protected() { rules && running && enabled && all_browsers_are_filtered && grep -q 127.0.0.1 /etc/resolv.conf; }
  # As it was before Vigil, for whoever uses the computer.
  is_restored() {
    ! rules && none_exists "${all_policies[@]}" && [[ $(cat /etc/resolv.conf) == "nameserver 192.0.2.1" ]]
  }
  # What the daemon says of the end: none, or that it is still to be reported. The command ends with 3 unless all is well.
  release_is() { (vigil-daemon status --json || [[ $? == 3 ]]) | jq -e --arg release "$1" '.release == $release'; }
  report_waits() { release_is reporting; }
  last_record() { tail -n 1 "${releases}" | jq --exit-status ".exit_id != null and $1" >/dev/null; }
  # What the server still has to get.
  report() { jq --sort-keys '[.device_id, .released, .solo_exits]' "${state}" && sha256sum "${exit_proof}"; }

  step "Upgrade while a person waits to leave alone"
  packages install /test/first.deb
  install -m 0600 /test/exit/daemon.env "${settings}"
  mv /etc/resolv.conf /etc/vigil/resolv.conf.before
  printf 'nameserver 127.0.0.1\noptions edns0\n' >/etc/resolv.conf
  use_state waiting
  systemctl enable --now "${unit}"
  wait_for "the device is protected without its server" 30 is_protected
  packages install /test/next.deb
  wait_for "the upgraded daemon runs" 10 runs_packaged_binary
  wait_for "the device is still protected" 30 is_protected
  [[ $(jq .released "${state}") == false && ! -e ${exit_proof} ]] && release_is none >/dev/null || fail "the upgrade ended something"
  jq --exit-status --slurpfile state "${state}" '.device_id == $state[0].device_id' /etc/vigil/enrolled-device.json >/dev/null ||
    fail "root did not note which device this is"
  ok "nothing ended before the person confirmed"

  step "Restore the system after an exit that no server took"
  use_state left
  systemctl start "${unit}"
  wait_for "the daemon keeps the report" 30 report_waits
  systemctl restart "${unit}"
  is_restored || fail "the system was not restored"
  last_record '.report_is_pending == true and all(.steps[]; .outcome != "not_restored")' || fail "the record says: $(tail -n 1 "${releases}")"
  ok "root restored the system and recorded that"

  step "Upgrade before the server has the report"
  kept=$(report)
  packages install /test/next2.deb
  wait_for "the upgraded daemon goes on with the report" 30 report_waits
  is_restored || fail "the upgrade changed the system again"
  [[ $(report) == "${kept}" ]] && enabled && running || fail "the report would not be sent"
  ok "the system stays restored, and the report is kept"
  systemctl stop "${unit}"
  packages install --reinstall /test/next2.deb
  is_restored || fail "an upgrade while the daemon was stopped changed the system again"
  [[ $(report) == "${kept}" ]] && running || fail "the report would not be sent"
  ok "also if the daemon was stopped"

  step "Remove the package before the server has the report, and install it again"
  packages remove vigil-daemon
  said "the server was not told yet"
  is_restored && [[ $(report) == "${kept}" && -s ${settings} ]] || fail "removing changed the system or the report"
  if [[ -n ${can_purge} ]]; then
    packages purge vigil-daemon
    said "the server was not told yet"
    is_restored && [[ $(report) == "${kept}" && -s ${settings} ]] || fail "purging changed the system or the report"
  fi
  ok "the system stays restored, and the report is kept"
  packages install /test/next2.deb
  is_restored || fail "installing again changed the system"
  wait_for "the daemon goes on with the report" 30 report_waits
  [[ $(report) == "${kept}" ]] && enabled || fail "the report would not be sent"
  ok "installing again changes only that the report is sent"

  step "Give up on the server, upgrade, and purge"
  # As the guide says.
  systemctl stop "${unit}"
  rm "${state}"
  vigil-daemon restore-system
  ! enabled || fail "the unit is still enabled"
  last_record '.report_is_pending == null' || fail "the record says: $(tail -n 1 "${releases}")"
  before=$(sha256sum "${exit_proof}" "${releases}")
  packages install /test/next3.deb
  said "not enrolled"
  sleep 3
  is_restored && ! enabled || fail "the upgrade changed the system again"
  [[ $(property ActiveState) == inactive && $(property NRestarts) == 0 ]] || fail "the upgrade started the daemon"
  [[ $(sha256sum "${exit_proof}" "${releases}") == "${before}" ]] || fail "the proof or the record changed"
  ok "an upgrade leaves the computer alone"
  packages remove vigil-daemon
  is_restored || fail "removing changed the system"
  [[ -z ${can_purge} ]] || packages purge vigil-daemon
  is_restored && none_exists /var/lib/vigil /var/lib/flatpak || fail "files were left"
  diff <(echo "${before_vigil}") <(etc_files) || fail "/etc is not as it was before"
  sockets_are_gone && ! pidof vigil-daemon || fail "something still runs"
  last_record true || fail "the record is gone"
  ok "nothing but the account and the record is left"
}

finish() {
  local status=$?
  if ((status != 0)); then
    [[ ! -e /test/window ]] || cat /test/window
    journalctl --no-pager --lines 60 --unit "${unit}" --unit vigil-test-server
  fi
}

# Ends with a device that is enrolled. What comes later needs `device`, `token` and `second_token`.
inside() {
  local pid seq before changed linked below other password operator user second restarts
  trap finish EXIT

  step "Install on a system that already has a Firefox policy"
  local policy
  for policy in "${firefox}" "${flatpak_firefox}"; do
    mkdir -p "${policy%/*}"
    echo '{"policies": {"DisablePocket": true}}' >"${policy}"
  done
  packages install /test/first.deb
  said "run: vigil-daemon set-up setup.vigil"
  said "systemctl enable --now ${unit}"
  for policy in "${firefox}" "${flatpak_firefox}"; do
    said "${policy} differs"
    grep -q DisablePocket "${policy}" || fail "the existing ${policy} was replaced"
  done
  ok "the existing Firefox policy stays"
  [[ $(getent passwd _vigil) == _vigil:*:/usr/sbin/nologin ]] || fail "there is no _vigil account without a login"
  [[ $(mode /var/lib/vigil) == "700 _vigil:_vigil" ]] || fail "the state directory is $(mode /var/lib/vigil)"
  [[ $(mode "${settings}") == "600 root:root" ]] || fail "the settings are $(mode "${settings}")"
  ok "the account, the state directory and the settings are private"
  ! enabled || fail "the unit is enabled before the device is configured"
  [[ $(property ActiveState) == inactive && $(property NRestarts) == 0 ]] || fail "the daemon was started"
  ok "the daemon is neither enabled nor started"
  systemd-analyze verify "${unit}" "${rules_unit}" vigil-{closer,rights-check}.socket /usr/lib/systemd/system/vigil-{closer,rights-check}@.service
  sockets_are_gone || fail "the socket of a helper is there without the daemon"
  verify_files
  ok "systemd accepts the unit, and the files are as packaged"
  local gnome=/usr/share/gnome-shell/extensions/vigil-foreground@exokomodo.com
  all_filled "${gnome}"/{metadata.json,extension.js,front.js,icon.js,picture.js,switch.js,prefs.js,unknown.svg,unknown-light.svg} ||
    fail "the GNOME extension is incomplete"
  ok "the GNOME extension is there, with the icon of the screen time"
  local plasma=/usr/share/plasma/plasmoids/com.exokomodo.vigil.screentime
  all_filled "${plasma}"/{metadata.json,contents/ui/{main.qml,watch.mjs,picture.mjs,unknown.svg,unknown-light.svg}} ||
    fail "the Plasma widget is incomplete"
  [[ -z $(find "${plasma}" -type l) ]] || fail "the Plasma widget has links in it"
  ok "the Plasma widget is there"
  local cinnamon=/usr/share/cinnamon/applets/vigil-screen-time@exokomodo.com
  all_filled "${cinnamon}"/{metadata.json,applet.js,watch.mjs,picture.mjs,unknown.svg,unknown-light.svg} ||
    fail "the Cinnamon applet is incomplete"
  [[ -z $(find "${cinnamon}" -type l) ]] || fail "the Cinnamon applet has links in it"
  ok "the Cinnamon applet is there"
  local xfce=/usr/share/vigil-daemon/xfce
  [[ -x ${xfce}/screen-time.sh && -f ${xfce}/unknown.svg && ! -L ${xfce}/unknown.svg && -f ${xfce}/unknown-light.svg && ! -L ${xfce}/unknown-light.svg ]] || fail "the command for the Xfce panel is incomplete"
  # Nobody may read the numbers here, so it has to say that they are unknown.
  [[ $(XDG_RUNTIME_DIR='' "${xfce}/screen-time.sh" 2>/dev/null) == "<img>${xfce}/unknown.svg</img>"*"Screen time today: unknown"*"</tool>" ]] ||
    fail "the command for the Xfce panel printed no question mark"
  ok "the command for the Xfce panel is there"
  grep -q 'disclaims copyright' "${licences}/THIRD-PARTY-LICENSES.txt" ||
    fail "the licence texts of the dependencies are missing, or SQLite's is"
  ok "the licence texts of the dependencies are there"

  step "Purge before anything was enrolled"
  packages purge vigil-daemon
  [[ ! -e /var/lib/vigil && ! -e /etc/vigil ]] && none_exists "${chromium[@]}" "${firefox_based[@]}" || fail "files were left"
  [[ ! -e ${gnome} ]] || fail "the GNOME extension was left"
  [[ ! -e ${plasma} ]] || fail "the Plasma widget was left"
  [[ ! -e ${cinnamon} ]] || fail "the Cinnamon applet was left"
  [[ ! -e ${xfce} ]] || fail "the command for the Xfce panel was left"
  grep -q DisablePocket "${firefox}" && grep -q DisablePocket "${flatpak_firefox}" || fail "a Firefox policy that is not Vigil's was deleted"
  getent passwd _vigil >/dev/null || fail "the account was deleted"
  ok "only the account and the other Firefox policy remain"

  step "Install without a Firefox policy"
  rm "${firefox}" "${flatpak_firefox}"
  packages install /test/first.deb
  for policy in "${firefox}" "${flatpak_firefox}" "${firefox_based[@]}"; do
    is_packaged "${policy}" || fail "${policy} is not the packaged policy"
  done
  jq --exit-status '.DnsOverHttpsMode == "off"' "${chromium[@]}" >/dev/null || fail "a Chromium policy is missing"
  jq --exit-status .TorDisabled /etc/brave/policies/managed/vigil.json >/dev/null || fail "Brave got another browser's policy"
  ok "the policies for all browsers are in place"

  step "Install over the Firefox policies of earlier versions"
  local earlier
  for earlier in /test/earlier/firefox-policies-*.json; do
    cp "${earlier}" "${firefox}"
    packages install --reinstall /test/first.deb
    is_packaged "${firefox}" || fail "${earlier} was not replaced"
  done
  ok "each of them is replaced"

  step "Enroll with a real server"
  cd /test
  vigilctl keygen --out moderator.key --pub-out moderator.pub >/dev/null
  (umask 077 && head -c 32 /dev/urandom | sha256sum | cut -d ' ' -f 1 >bootstrap)
  password=$(head -c 16 /dev/urandom | sha256sum | cut -d ' ' -f 1)
  start_server
  jq -n --arg pw "${password}" '{name: "robin", password: $pw}' >operator.json
  curl -fsS "${server}/api/v1/operator/register" -H 'Content-Type: application/json' \
    -H "X-Bootstrap-Token: $(cat bootstrap)" -d @operator.json >/dev/null
  operator=$(curl -fsS "${server}/api/v1/operator/login" -H 'Content-Type: application/json' -d @operator.json | jq -r .token)
  accept_invitation mod@example.test Moderator moderator.pub >/dev/null
  token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg pw "${password}" '{email: "mod@example.test", password: $pw}')" | jq -r .token)
  user=$(api mod/users -d '{"display_name": "Sam"}' | jq -r .id)
  vigilctl keygen --out second.key --pub-out second.pub >/dev/null
  second=$(accept_invitation second@example.test Second second.pub)
  jq -n --arg m "${second}" --arg u "${user}" '{moderator_id: $m, user_id: $u, role: "quorum_cosigner"}' |
    api mod/assignments -d @- >/dev/null
  second_token=$(curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg pw "${password}" '{email: "second@example.test", password: $pw}')" | jq -r .token)
  vigilctl init-policy --profile standard --user-id "${user}" --out policy.toml >/dev/null
  sed -i 's/^heartbeat_interval_sec = .*/heartbeat_interval_sec = 2/' policy.toml
  grep -q '^heartbeat_interval_sec = 2$' policy.toml || fail "the policy template changed, so this script has to"
  sed -i '/^\[domains\]/,/^\[/ s/^deny = \[\]/deny = ["denied.test"]/' policy.toml
  grep -q 'denied.test' policy.toml || fail "the policy template changed, so this script has to"
  printf '\n[[apps.limits]]\nid = "games"\napps = ["quiet-game"]\nmax_opens_per_day = 1\nmode = "strict"\n' >>policy.toml
  vigilctl sign-policy --policy policy.toml --key moderator.key --out policy.json >/dev/null
  api mod/policies -d @policy.json >/dev/null

  rm -f /etc/resolv.conf
  echo 'nameserver 192.0.2.1' >/etc/resolv.conf
  # Nothing here reaches the resolver that the daemon asks. This one answers in its place that no name exists.
  ip address add 9.9.9.9/32 dev lo
  systemd-run --quiet --unit vigil-test-resolver perl -MIO::Socket::INET -e '
    my $socket = IO::Socket::INET->new(LocalAddr => "9.9.9.9", LocalPort => 53, Proto => "udp") or die "$!\n";
    while (defined $socket->recv(my $query, 512)) {
      substr($query, 2, 2) = pack("n", 0x8183);
      $socket->send($query);
    }'
  # As the console writes it.
  (umask 077 && cat >setup.vigil) <<EOF
VIGIL_SERVER_URL=${server}
VIGIL_MODERATOR_PK=$(cat moderator.pub)
VIGIL_RELEASE_HOLDERS=$(cat second.pub)
VIGIL_DEVICE_NAME="Sam's computer 1"
VIGIL_ENROLLMENT_TOKEN=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
EOF
  before=$(sha256sum "${settings}" setup.vigil)
  ! vigil-daemon set-up setup.vigil <<<no || fail "it joined without a yes"
  ! vigil-daemon set-up setup.vigil </dev/null || fail "it joined without an answer"
  [[ $(sha256sum "${settings}" setup.vigil) == "${before}" ]] && ! enabled || fail "something changed without a yes"
  ok "nothing changes until somebody says that the keys are right"
  # Opens the file as a desktop does, with this in place of the terminal. No desktop is asked here.
  mkdir -p /usr/local/bin
  printf '%s\n' '#!/bin/sh' "printf 'no\\n\\n' | \"\$@\" >/test/window 2>&1" 'echo "ended with $?" >>/test/window' \
    >/usr/local/bin/xdg-terminal-exec
  chmod 755 /usr/local/bin/xdg-terminal-exec
  for name in setup.vigil 'setup (1).vigil'; do
    rm -f /test/window
    [[ -e ${name} ]] || cp setup.vigil "${name}"
    gio open "${name}"
    wait_for "opening ${name} starts the command" 30 grep -q 'ended with 1$' /test/window
    grep -qF -- "$(in_groups moderator.pub)" /test/window && grep -qF 'nothing was changed' /test/window ||
      fail "the window did not ask about the keys"
  done
  rm 'setup (1).vigil' /usr/local/bin/xdg-terminal-exec
  [[ $(sha256sum "${settings}" setup.vigil) == "${before}" ]] && ! enabled || fail "opening the file changed something"
  ok "opening the file asks about the keys, and changes nothing by itself"
  # As a software centre and the list of apps start it.
  /usr/libexec/vigil-set-up-window </dev/null >/test/window || true
  [[ $(head -n 1 /test/window) == 'This window is text only. Follow the steps.' ]] ||
    fail "the window does not say first what it is"
  grep -qF 'Open the file with a double click' /test/window || fail "the window without a file does not say what is next"
  ! enabled || fail "the window without a file changed something"
  ok "without a file, the window says what to do next"
  vigil-daemon set-up setup.vigil <<<yes | tee /test/output
  said "$(in_groups moderator.pub)"
  said "$(in_groups second.pub)"
  ! grep -q enr_ /test/output || fail "it printed the token"
  [[ $(journalctl --no-pager --unit "${unit}") != *enr_* ]] || fail "the token is in the log"
  [[ ! -s setup.vigil ]] && ! grep -q '^VIGIL_ENROLLMENT_TOKEN=' "${settings}" || fail "the token was left"
  [[ $(mode "${settings}") == "600 root:root" ]] || fail "the settings are $(mode "${settings}")"
  enabled || fail "the daemon does not start with the computer"
  [[ $(cat /etc/resolv.conf) == $'nameserver 127.0.0.1\noptions edns0' && $(mode /etc/resolv.conf) == "644 root:root" ]] ||
    fail "the lookups do not go to the daemon"
  ! grep -qF 'could not be locked' /test/output || printf '   NOT COVERED: a resolver file with chattr +i\n'
  ok "one command joined, and sent the lookups to the daemon"
  systemctl stop vigil-test-resolver
  ip address delete 9.9.9.9/32 dev lo
  wait_for "the server accepts its heartbeats" 30 heartbeat_after 1
  device=$(devices '.[0].id')
  [[ $(devices '.[0].name') == "Sam's computer 1" ]] || fail "the device does not have the name from the settings"
  wait_for "the firewall rules are in place" 10 rules
  [[ ! -e /run/vigil/browser.sock ]] || fail "the socket for browsers is open without being asked for"
  [[ ! -e /run/vigil/foreground.sock ]] || fail "the socket for Wayland sessions is open without being asked for"
  [[ ! -e /run/vigil/notices.sock ]] || fail "the socket for notices is open without being asked for"
  before=$(sha256sum "${settings}")
  /usr/libexec/vigil-set-up-window </dev/null >/test/window || true
  grep -qF 'Vigil is running on this computer' /test/window || fail "the window does not say that Vigil runs"
  ! vigil-daemon set-up setup.vigil <<<yes || fail "a device was set up again"
  [[ $(sha256sum "${settings}") == "${before}" ]] || fail "the settings of a device were changed"
  ! vigil-daemon restore-system || fail "the settings were restored without a release"
  grep -q 127.0.0.1 /etc/resolv.conf || fail "the resolver was changed without a release"
  ok "root cannot set up or restore an enrolled device by accident"

  step "Connect the browser extension"
  sed -i 's/^#VIGIL_BROWSER_SOCKET=/VIGIL_BROWSER_SOCKET=/' "${settings}"
  systemctl restart "${unit}"
  # The helper stays until its standard input ends, as with a browser.
  signed_time() { sleep 1 | runuser -u nobody -- /usr/libexec/vigil-browser-helper | grep -qa '"server_unix_ts":[0-9]'; }
  wait_for "an ordinary user gets the signed time through the helper" 30 signed_time
  vigil-daemon print-extension-setup --browser firefox --file settings |
    jq --exit-status --arg d "${device}" --arg k "$(cat moderator.pub)" \
      '.data.device_id == $d and .data.ally_public_key == $k' >/dev/null || fail "the settings are for something else"
  ok "the settings of the extension have the device and the key of the moderator"

  step "End programs with the helper"
  # This script gives the orders here, and the daemon in the next step. Every program that ends is the script's own.
  local person name refused stubborn becomes_root service
  # Only the daemon has asked so far. Its policy has a strict limit.
  tested() { journalctl --no-pager --unit 'vigil-closer@*' | grep "self-test: $1"; }
  wait_for "the daemon asked the helper whether it works, and it does" 30 tested SelfTestPassed
  [[ $(events APP_LIMIT_NOT_ENFORCED) == 0 ]] || fail "the daemon reported a problem with the helper"
  [[ $(mode "${closer}") == "600 _vigil:_vigil" ]] || fail "the socket is $(mode "${closer}")"
  helper_works || fail "the self-test says $(ask _vigil "${self_test}")"
  ok "the packaged unit lets it end programs of other accounts"
  refused=$(ask nobody "${self_test}" 2>&1) && fail "an ordinary user could reach it"
  [[ ${refused} == "Permission denied" ]] || fail "an ordinary user got: ${refused}"
  chmod 666 "${closer}"
  [[ $(ask nobody "${self_test}") == '{"refused":"caller"}' ]] || fail "it took an order from another account"
  chmod 600 "${closer}"
  ok "it takes orders from the daemon only"

  useradd --create-home sam
  person=$(id -u sam)
  name=quiet-game
  # Copies of bash that wait. A copy of `sleep` ends at once where one program is all the coreutils, as in Ubuntu.
  mkfifo --mode 666 /test/never
  echo 'read -r _ <>/test/never' >/test/wait.bash
  cp /bin/bash "/test/${name}"
  install -m 4755 /bin/bash /test/with-root
  run_as_sam() { systemd-run --quiet --uid sam --unit "$1" --slice "$2" --property KillMode=process "${@:3}"; }
  pid_of() { systemctl show --property MainPID --value "$1"; }
  # `systemd-run` returns before the program has its name.
  runs() { [[ $(cat "/proc/$(pid_of "$1")/comm") == "$2" ]]; }
  # Waits until a unit runs the program. If it does not, the log says why.
  starts() {
    local what=$1 unit=$2 deadline=$((SECONDS + 5))
    until runs "${unit}" "$3" 2>/dev/null; do
      if ((SECONDS >= deadline)); then
        systemctl status --no-pager --lines 20 "${unit}" || true
        journalctl --no-pager --lines 20 --unit "${unit}"
        fail "${what} (waited 5 s)"
      fi
      sleep 0.1
    done
    ok "${what}"
  }
  run_as_sam game "user-${person}.slice" --property Type=exec "/test/${name}" /test/wait.bash
  starts "a program of a person runs" game "${name}"
  pid=$(pid_of game)
  [[ $(ask _vigil "$(order_for "${pid}")") == '"closed"' && ! -e /proc/${pid} ]] || fail "it was not ended"
  ok "a program of a person ends"

  # As a service, with the account of the person.
  run_as_sam background system.slice --property Type=exec "/test/${name}" /test/wait.bash
  starts "a service of a person runs" background "${name}"
  service=$(pid_of background)
  [[ $(ask _vigil "$(order_for "${service}")") == '{"refused":"outside_session"}' ]] || fail "a service was not refused"
  [[ $(ask _vigil "$(order_for "$(property MainPID)")") == '{"refused":"system_account"}' ]] || fail "the daemon was not refused"
  [[ $(ask _vigil "$(order_for "$(pid_of dbus.service)")") == '{"refused":"system_account"}' ]] || fail "D-Bus was not refused"
  run_as_sam stubborn "user-${person}.slice" bash -c 'trap "" TERM; exec sleep 600'
  run_as_sam becomes-root "user-${person}.slice" bash -c 'trap "exec /test/with-root -p /test/wait.bash" TERM; while :; do sleep 0.2; done'
  starts "a program that ignores the request runs" stubborn sleep
  starts "a program that starts another one runs" becomes-root bash
  stubborn=$(pid_of stubborn)
  becomes_root=$(pid_of becomes-root)
  sleep 1
  ask _vigil "$(order_for "${stubborn}")" >/test/answer.stubborn &
  ask _vigil "$(order_for "${becomes_root}")" >/test/answer.becomes-root &
  wait
  [[ $(cat /test/answer.stubborn) == '"closed"' && ! -e /proc/${stubborn} ]] || fail "it was not ended by force"
  ok "a program that ignores the request is ended by force"
  [[ $(cat /test/answer.becomes-root) == '{"refused":"other_account"}' && $(stat --format %u "/proc/${becomes_root}") == 0 ]] ||
    fail "a program that got the rights of root meanwhile: $(cat /test/answer.becomes-root)"
  ok "a program that got the rights of root meanwhile is left alone"
  [[ $(pid_of background) == "${service}" ]] || fail "the service was ended"
  ok "a service, the daemon and system services are refused"
  journalctl --no-pager --unit 'vigil-closer@*' >/test/helper.log
  grep -q "process ${pid}: Closed" /test/helper.log || fail "the log does not have the answer"
  ! grep -q "${name}" /test/helper.log || fail "the log names a program"
  ok "the log has the answers and no names"
  systemctl stop background becomes-root

  step "Check who has administrator rights"
  # Rules of its own, so that it does not matter what the system came with. sam is the only person here.
  local file rules_file=/etc/sudoers.d/90-test
  rule_file() { cat >"$1" && chmod 0440 "$1"; }
  says() { [[ $(rights _vigil) == "$1" ]] || fail "$2: it says $(rights _vigil)"; }
  [[ $(mode "${rights_check}") == "600 _vigil:_vigil" ]] || fail "the socket is $(mode "${rights_check}")"
  mkdir /test/sudo
  for file in sudoers sudoers.d sudoers-rs doas.conf sudo.conf; do
    [[ ! -e /etc/${file} ]] || mv "/etc/${file}" /test/sudo/
  done
  says yes "without sudo"
  rule_file /etc/sudoers <<'END'
Defaults env_reset
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
END
  install -d -m 0750 /etc/sudoers.d
  ! runuser -u _vigil -- cat /etc/sudoers >/dev/null 2>&1 || fail "the daemon can read the rules here without the helper"
  says yes "with sudo and no administrator among the people"
  reports() { [[ $(devices '.[0].protection_tier') == "$1" ]]; }
  wait_for "the daemon asks, and reports the higher tier" 30 reports TIER_2_HARDENED
  rule_file "${rules_file}" <<<'sam ALL=(ALL) ALL'
  says no "with a rule for a person"
  wait_for "the daemon reports the standard tier because of that rule" 30 reports TIER_1_STANDARD
  ok "it reads the rules that the daemon may not read, and finds the one for a person"
  rule_file "${rules_file}" <<<'User_Alias SOMEBODY = sam'
  says unknown "with a rule that it does not understand"
  rm "${rules_file}"
  for file in sudoers sudoers.d; do
    # Not even the group may read it now.
    chmod g-rwx "/etc/${file}"
    says unknown "with ${file} unreadable"
    chmod g+r "/etc/${file}"
    [[ ! -d /etc/${file} ]] || chmod g+x "/etc/${file}"
  done
  for file in doas.conf sudoers-rs; do
    touch "/etc/${file}"
    says unknown "with ${file}"
    rm "/etc/${file}"
  done
  echo 'Plugin sudoers_policy sudoers.so sudoers_file=/etc/other' >/etc/sudo.conf
  says unknown "with settings that name another file"
  rm /etc/sudo.conf
  says yes "with the rules from before"
  usermod --append --groups adm sam
  says no "with a person in a group that leads to root"
  gpasswd --delete sam adm >/dev/null
  ok "what it cannot read or understand is unknown"
  rule_file "${rules_file}" <<<'sam ALL=(ALL) ALL'
  refused=$(rights nobody 2>&1) && fail "an ordinary user could reach it"
  [[ ${refused} == "Permission denied" ]] || fail "an ordinary user got: ${refused}"
  chmod 666 "${rights_check}"
  [[ $(rights nobody) == unknown ]] || fail "it told another account something"
  chmod 600 "${rights_check}"
  ok "it tells the daemon only"
  journalctl --no-pager --output cat --unit 'vigil-rights-check@*' >/test/rights.log
  grep -q "a question from another account: refused" /test/rights.log || fail "the log does not have the refusal"
  ! grep -qE 'sam|sudoers|ALL|SOMEBODY' /test/rights.log || fail "the log names an account or a rule"
  ok "the log has no account and no rule"
  rm -rf /etc/sudoers /etc/sudoers.d
  find /test/sudo -mindepth 1 -maxdepth 1 -exec mv {} /etc/ \;

  step "Close an app that is opened too often"
  # There is no screen here. So loginctl gets other answers, and a program says what is in front.
  cat >/usr/local/bin/loginctl <<END
#!/bin/sh
case \$1 in
show-seat) echo 1 ;;
show-session) printf 'Type=wayland\nClass=user\nUser=${person}\nActive=yes\nIdleHint=no\nLockedHint=no\n' ;;
esac
END
  chmod 755 /usr/local/bin/loginctl
  echo 'VIGIL_FOREGROUND_SOCKET=/run/vigil/foreground.sock' >>"${settings}"
  # It is about noon for the daemon. It counts opened apps anew at midnight, which must not come in the middle of this.
  echo "TZ=UTC$(($(date -u +%-H) - 12))" >>"${settings}"
  systemctl restart "${unit}"
  in_front() { echo "{\"session\":\"1\",\"front\":$1}" >/test/front; }
  in_front '"nothing"'
  run_as_sam reporter "user-${person}.slice" perl -MIO::Socket::UNIX -e '
    for (;; sleep 1) {
      my $daemon = IO::Socket::UNIX->new(Peer => "/run/vigil/foreground.sock") or next;
      open my $front, "<", "/test/front" or next;
      print {$daemon} <$front>;
    }'
  starts "a program says what is in front" reporter perl
  run_as_sam game-1 "user-${person}.slice" --property Type=exec "/test/${name}" /test/wait.bash
  starts "an app runs" game-1 "${name}"
  in_front "{\"window\":{\"pid\":$(pid_of game-1),\"class\":null}}"
  enforced() { api mod/dashboard | jq -e '.limit_enforcement[0].report == {policy_version: 1}'; }
  wait_for "the device says that it enforces the limit" 180 enforced
  systemctl stop game-1
  in_front '"nothing"'
  sleep 25 # longer than between two looks, also on a slow machine
  run_as_sam game-2 "user-${person}.slice" --property Type=exec "/test/${name}" /test/wait.bash
  starts "the app is opened again" game-2 "${name}"
  pid=$(pid_of game-2)
  in_front "{\"window\":{\"pid\":${pid},\"class\":null}}"
  has_ended() { [[ ! -e /proc/${pid} ]]; }
  wait_for "it closes" 90 has_ended
  closed_by_helper() { journalctl --no-pager --unit 'vigil-closer@*' | grep "process ${pid}: Closed"; }
  wait_for "the helper did that for the daemon" 5 closed_by_helper
  enforced >/dev/null || fail "the device no longer says that it enforces the limit"
  journalctl --no-pager --unit "${unit}" >/test/daemon.log
  ! grep -q "${name}" /test/daemon.log || fail "the log of the daemon names a program"
  ok "the log of the daemon names no program"
  systemctl stop reporter
  rm /usr/local/bin/loginctl
  sed -i -E '/^(VIGIL_FOREGROUND_SOCKET|TZ)=/d' "${settings}"
  systemctl restart "${unit}"

  # Four at a time, as fast as they are answered, and then more at once than it takes.
  local answers
  answers=$(for _ in 1 2 3 4; do
    runuser -u _vigil -- perl -MIO::Socket::UNIX -e '
      for (1 .. 100) {
        my $helper = IO::Socket::UNIX->new(Peer => $ARGV[0]) or next;
        print $helper "$ARGV[1]\n";
        print <$helper>;
      }' "${closer}" "${self_test}" &
  done | grep -c '^"self_test_passed"$')
  [[ ${answers} == 400 ]] || fail "it answered ${answers} of 400 orders"
  ok "it answers four hundred orders in a row"
  runuser -u _vigil -- perl -MIO::Socket::UNIX -e '
    my @open = map { IO::Socket::UNIX->new(Peer => $ARGV[0]) } 1 .. 40; sleep 1;' "${closer}"
  wait_for "it answers after forty connections at once that said nothing" 10 helper_works
  systemctl restart "${unit}"
  helper_works || fail "it does not answer after a restart of the daemon"
  rights_known || fail "the check of rights does not answer after a restart of the daemon"
  [[ -z $(systemctl --plain --no-legend --failed list-units 'vigil-closer*' 'vigil-rights-check*') ]] || fail "failed helpers were left"
  ok "it answers after a restart of the daemon"
  wait_for "the daemon reports again" 30 heartbeat_after "$(devices '.[0].last_heartbeat_seq')"

  step "Try to switch it off as an ordinary user"
  local verb refusal
  pid=$(property MainPID)
  for verb in stop restart kill disable mask; do
    refusal=$(runuser -u nobody -- systemctl --no-ask-password "${verb}" "${unit}" 2>&1) && fail "an ordinary user could ${verb} it"
    # Without the rule, Polkit would offer to authenticate instead.
    [[ ${refusal} == *"Access denied"* ]] || fail "the Polkit rule is not in force for ${verb}: ${refusal}"
  done
  local helper
  for helper in vigil-closer.socket vigil-rights-check.socket "${rules_unit}"; do
    for verb in stop disable mask; do
      refusal=$(runuser -u nobody -- systemctl --no-ask-password "${verb}" "${helper}" 2>&1) && fail "an ordinary user could ${verb} ${helper}"
      [[ ${refusal} == *"Access denied"* ]] || fail "the Polkit rule does not cover ${helper} for ${verb}: ${refusal}"
    done
  done
  ! runuser -u nobody -- kill -KILL "${pid}" 2>/dev/null || fail "an ordinary user killed the process"
  running && enabled && [[ $(property MainPID) == "${pid}" ]] || fail "it does not run as before"
  ok "the packaged Polkit rule refuses to stop, restart, kill, disable and mask it"

  # Kills or stops the process and waits for systemd to replace it.
  recovers() {
    local signal=$1 seconds=$2 restarts
    pid=$(property MainPID)
    restarts=$(property NRestarts)
    seq=$(devices '.[0].last_heartbeat_seq')
    kill "-${signal}" "${pid}"
    replaced() { [[ $(property NRestarts) -gt ${restarts} && $(property MainPID) != "${pid}" ]] && running; }
    wait_for "systemd started another daemon" "${seconds}" replaced
    wait_for "it reports again" 30 heartbeat_after "${seq}"
    rules || fail "the firewall rules are gone"
    ok "the firewall rules are in place"
    helper_works || fail "the helper that ends programs does not answer"
    ok "the helper that ends programs answers"
    same_device
  }

  step "Recover from a crash"
  recovers KILL 15
  wait_for "the crash was reported" 15 event DAEMON_KILLED_RESTARTED

  step "Recover from a hang"
  # The process exists but does nothing, so only the watchdog of 30 seconds can notice.
  recovers STOP 60
  # Not a pipe: grep -q stops at the first match, and journalctl then fails while it still writes.
  grep -qi "watchdog timeout" <(journalctl --no-pager --unit "${unit}") || fail "something else ended it"
  ok "the watchdog ended it"

  step "Load the saved rules without holding anything up"
  no_ordering_cycle
  [[ " $(systemctl show --property After --value network-pre.target) " == *" ${rules_unit} "* ]] || fail "the network does not wait for the rules"
  [[ " $(systemctl show --property After --value "${rules_unit}") " == *" nftables.service "* ]] || fail "nftables.service could remove the rules"
  ok "the network waits for the rules, and they wait for nftables.service"
  # In place of the command, one that never ends.
  mkdir -p "/run/systemd/system/${rules_unit}.d"
  printf '[Service]\nExecStart=\nExecStart=/bin/sleep infinity\n' >"/run/systemd/system/${rules_unit}.d/test.conf"
  systemctl daemon-reload
  before=${SECONDS}
  ! systemctl restart "${rules_unit}" || fail "a command that never ends was a success"
  ((SECONDS - before <= 16)) || fail "systemd waited $((SECONDS - before)) s for a command that is stuck"
  ok "systemd gave up on a command that is stuck after $((SECONDS - before)) s"
  running && rules || fail "the daemon or its rules are gone"
  rm -r "/run/systemd/system/${rules_unit}.d"
  systemctl daemon-reload
  systemctl stop "${unit}"
  nft delete table inet vigil
  systemctl restart "${rules_unit}"
  rules || fail "the command did not load the rules"
  ok "the command loads the rules without the daemon"
  systemctl start "${unit}"
  running && rules || fail "the daemon or its rules are gone"

  step "Upgrade from a version without the helpers"
  # Before its file is gone, because systemd then forgets that the sockets have to be deleted.
  systemctl stop vigil-closer.socket vigil-rights-check.socket "${rules_unit}"
  packages install --allow-downgrades /test/before.deb
  wait_for "the earlier version runs" 30 running
  none_exists /usr/libexec/vigil-{closer,rights-check} && sockets_are_gone || fail "the earlier version has a helper"
  none_exists "/usr/lib/systemd/system/${rules_unit}" || fail "the earlier version has the unit that loads the rules"
  # The files of the first version again, which are those of this one.
  packages install /test/first.deb
  wait_for "the helper is there without being enabled" 10 helper_works
  wait_for "the check of rights is too" 10 rights_known
  wait_for "the unit that loads the saved rules is in effect" 10 rules_unit_ran
  no_ordering_cycle

  step "Upgrade"
  echo '# a line of the administrator' >>"${settings}"
  before=$(sha256sum "${settings}")
  restarts=$(events DAEMON_KILLED_RESTARTED)
  pid=$(property MainPID)
  seq=$(devices '.[0].last_heartbeat_seq')
  # In this order: untouched, changed, a link, below a link, and of another program.
  read -r changed linked below other <<<"${firefox_based[*]}"
  cp "${earlier}" "${firefox}"
  cp "${earlier}" "${flatpak_firefox}"
  jq '.policies.DisablePocket = true' "${earlier}" >"${changed}"
  cp "${earlier}" /test/linked.json
  ln -sf /test/linked.json "${linked}"
  mv "${below%/*}" /test/below
  cp "${earlier}" "/test/below/${below##*/}"
  ln -s /test/below "${below%/*}"
  echo '{"policies": {"DisablePocket": true}}' >"${other}"
  sha256sum "${firefox_based[@]}" >/test/kept
  packages install /test/next.deb
  for policy in "${firefox}" "${flatpak_firefox}"; do
    is_packaged "${policy}" || fail "the untouched ${policy} was not replaced"
    said "${policy} was from an earlier version"
    none_exists "${policy%/*}"/*.vigil-new || fail "a temporary file was left"
  done
  ok "the untouched policy of the earlier version is replaced"
  sha256sum --check --status /test/kept || fail "a policy that is not only Vigil's was replaced"
  [[ -L ${linked} && -L ${below%/*} ]] || fail "a link was replaced"
  for policy in "${firefox_based[@]}"; do
    said "${policy} differs"
  done
  ok "a changed one, a link, one below a link and one of another program stay, and the package says so"
  unlink "${linked}"
  unlink "${below%/*}"
  mkdir "${below%/*}"
  cp /usr/share/vigil-daemon/firefox-policies.json "${linked}"
  [[ $(installed_version) == *+next ]] || fail "it was not upgraded"
  running || fail "the daemon does not run after the upgrade"
  [[ $(property MainPID) != "${pid}" ]] || fail "the old daemon still runs"
  # systemd calls a simple service started before the new process has loaded the binary.
  wait_for "the new daemon replaced the old one" 10 runs_packaged_binary
  helper_works || fail "the helper that ends programs does not answer after the upgrade"
  rights_known || fail "the check of rights does not answer after the upgrade"
  [[ $(sha256sum "${settings}") == "${before}" && $(mode "${settings}") == "600 root:root" ]] || fail "the settings changed"
  ok "the settings are unchanged"
  wait_for "it reports again" 30 heartbeat_after "${seq}"
  restart_reported() { [[ $(events DAEMON_KILLED_RESTARTED) -gt ${restarts} ]]; }
  wait_for "the restart was reported" 15 restart_reported
  same_device

  step "Upgrade again"
  # Two files are missing now, and one is still changed.
  rm "${other}" "${flatpak_firefox}"
  none_exists "${below}" "${other}" "${flatpak_firefox}" || fail "the test did not remove the files"
  before=$(stat --format '%i %Y' "${firefox}" "${linked}")
  seq=$(devices '.[0].last_heartbeat_seq')
  packages install /test/next2.deb
  is_packaged "${below}" && is_packaged "${other}" && is_packaged "${flatpak_firefox}" || fail "a missing Firefox policy was not installed"
  ok "missing policies are installed"
  [[ $(stat --format '%i %Y' "${firefox}" "${linked}") == "${before}" ]] || fail "a current policy was written again"
  ! grep -qF -e "${firefox}" -e "${linked}" /test/output || fail "the package mentioned a current policy"
  ok "current policies are not touched"
  grep "${changed}\$" /test/kept | sha256sum --check --status || fail "the changed policy was replaced"
  said "${changed} differs"
  ok "the changed one still stays"
  wait_for "it reports again" 30 heartbeat_after "${seq}"
  same_device
  cp /usr/share/vigil-daemon/firefox-policies.json "${changed}"

  step "Upgrade a device that has the end of another one beside its state"
  # The proof is good, but not for this device.
  install -m 0600 -o _vigil -g _vigil /test/exit/left/solo-exit.json "${exit_proof}"
  before=$(sha256sum "${exit_proof}")
  seq=$(devices '.[0].last_heartbeat_seq')
  packages install --reinstall /test/next2.deb
  wait_for "it reports again" 30 heartbeat_after "${seq}"
  systemctl restart "${unit}"
  wait_for "the firewall rules are in place" 10 rules
  enabled && all_browsers_are_filtered && grep -q 127.0.0.1 /etc/resolv.conf && [[ ! -e ${releases} ]] ||
    fail "the proof of another device ended something"
  ! vigil-daemon restore-system || fail "the settings were restored with the proof of another device"
  same_device
  # It stays there while the package is removed and installed again.
  [[ $(sha256sum "${exit_proof}") == "${before}" ]] || fail "the proof is gone, so the next steps would not cover it"

  step "Remove the package without a release"
  packages remove vigil-daemon
  said "removing the package does not release it"
  [[ ! -e /usr/bin/vigil-daemon && -z $(pidof vigil-daemon) ]] || fail "the daemon is still there"
  sockets_are_gone || fail "the socket of a helper is still there"
  ! rules_unit_ran || fail "the unit that loads the saved rules is still there"
  [[ -s ${state} && -s ${settings} && -s ${firefox} ]] && all_filled "${chromium[@]}" "${flatpak_firefox}" "${firefox_based[@]}" || fail "files were deleted"
  ok "the device, the settings and the browser policies stay"
  [[ -L ${enabled_link} ]] || fail "the service was disabled without a release"
  rules || fail "the firewall rules were removed"
  grep -q 127.0.0.1 /etc/resolv.conf && [[ ! -e ${releases} ]] || fail "the resolver was restored without a release"
  ok "the firewall rules and the resolver stay"
  ! event CLEAN_UNENROLL || fail "the server took the removal for a release"
  ok "the server did not record a release"

  if [[ -n ${can_purge} ]]; then
    step "Purge without a release"
    before=$(sha256sum "${state}" "${settings}")
    packages purge vigil-daemon
    said "never released"
    [[ $(sha256sum "${state}" "${settings}") == "${before}" && -s ${firefox} ]] && all_filled "${flatpak_firefox}" "${firefox_based[@]}" || fail "purging deleted the device"
    rules || fail "the firewall rules were removed"
    ok "the device, the settings and the firewall rules stay"
  fi

  step "Install again"
  seq=$(devices '.[0].last_heartbeat_seq')
  packages install /test/next2.deb
  wait_for "it reports again without being told to start" 30 heartbeat_after "${seq}"
  rules && enabled && all_browsers_are_filtered && grep -q 127.0.0.1 /etc/resolv.conf || fail "it is not protected as before"
  ok "it is protected as before"
  same_device
  rm "${exit_proof}"
}

release_and_purge() {
  local before request

  step "Release the device, then purge"
  vigilctl sign-release --device-id "${device}" --holders-version 1 --reason "package test" \
    --key moderator.key --out release.json >/dev/null
  request=$(jq '{envelope: .}' release.json | api "mod/devices/${device}/unenroll-quorum" -d @- | jq -r .quorum.id)
  vigilctl cosign --envelope release.json --key second.key --out release.both.json >/dev/null
  jq '{envelope: .}' release.both.json | token=${second_token} api "mod/quorum/${request}/approve" -d @- >/dev/null
  wait_for "the server recorded the release" 30 event CLEAN_UNENROLL
  released() { [[ $(property ActiveState) == inactive && ! -e ${state} ]]; }
  wait_for "the daemon ended and deleted its state" 30 released
  ! rules || fail "the firewall rules are still there"
  wait_for "the sockets of the helpers are gone" 10 sockets_are_gone
  [[ $(cat /etc/resolv.conf) == "nameserver 192.0.2.1" ]] || fail "the resolver was not restored"
  none_exists "${firefox}" "${chromium[@]}" "${flatpak_firefox}" "${firefox_based[@]}" || fail "browser policies were left"
  jq --exit-status --arg d "${device}" '.device_id == $d and all(.steps[]; .outcome != "not_restored")' "${releases}" \
    >/dev/null || fail "the record says: $(cat "${releases}")"
  [[ $(mode "${releases}") == "600 root:root" ]] || fail "the record is $(mode "${releases}")"
  ok "the unit restored the resolver and the browsers, and recorded that"
  ! enabled || fail "the unit is still enabled"
  # What starts at the next boot.
  systemctl daemon-reload
  systemctl start multi-user.target
  sleep 3
  [[ $(property ActiveState) == inactive && $(property NRestarts) == 0 ]] || fail "it would start at the next boot"
  # It ran when the computer started, before the release.
  systemctl restart "${rules_unit}"
  ! rules && ! rules_unit_ran || fail "rules were loaded after a release"
  ok "nothing starts at the next boot, and no rules are loaded"
  ln -s /dev/null "/etc/systemd/system/${unit}"
  packages install --reinstall /test/next2.deb
  said "not enrolled"
  said "/etc/systemd/system/${unit} overrides"
  none_exists "${firefox}" "${chromium[@]}" "${flatpak_firefox}" "${firefox_based[@]}" || fail "installing over a released device brought policies back"
  unlink "/etc/systemd/system/${unit}"
  systemctl daemon-reload
  sleep 3
  [[ $(property ActiveState) == inactive && $(property NRestarts) == 0 ]] || fail "it was started without a device"
  ok "installing over a released device does not start it"
  before=$(sha256sum "${release_proof}" "${releases}" /etc/resolv.conf)
  packages install /test/next3.deb
  [[ $(installed_version) == *+next3 ]] || fail "it was not upgraded"
  said "not enrolled"
  sleep 3
  [[ $(sha256sum "${release_proof}" "${releases}" /etc/resolv.conf) == "${before}" ]] || fail "the release, its record or the resolver changed"
  none_exists "${state}" "${all_policies[@]}" && ! enabled && ! rules && sockets_are_gone || fail "the upgrade brought something back"
  [[ $(property ActiveState) == inactive && $(property NRestarts) == 0 ]] || fail "the upgrade started the daemon"
  ok "an upgrade leaves a released device alone too"
  packages purge vigil-daemon
  [[ ! -e /var/lib/vigil && ! -e /etc/vigil && ! -e ${firefox} && ! -e /var/lib/flatpak ]] && none_exists "${chromium[@]}" /etc/{librewolf,zen,waterfox,floorp} || fail "files were left"
  ! enabled || fail "the unit is still enabled"
  sockets_are_gone && none_exists /usr/libexec/vigil-{closer,rights-check} /usr/lib/systemd/system/vigil-* || fail "a helper was left"
  [[ $(wc -l <"${releases}") == 1 ]] || fail "the record of the release is gone, or was written twice"
  ok "nothing but the account and the record of the release is left"

  left_alone

  printf '\nAll package checks passed.\n'
}

# --- Restarts of the whole system. The containers of podman leave them out ---

# Restarts the system once this script has ended, as `systemctl reboot` does, and goes on with a function after that.
restart_system() { # <function>
  local next=$1 boot_id policy seq limit
  boot_id=$(cat /proc/sys/kernel/random/boot_id)
  policy=$(jq --sort-keys .policy "${state}" | sha256sum)
  seq=$(jq .last_seq "${state}")
  limit=$(property TimeoutStopUSec)
  [[ ${limit} =~ ^[0-9]+s$ ]] || fail "systemd would wait ${limit} for a daemon that is stuck"
  limit=${limit%s}
  declare -p next boot_id policy seq limit device token second_token >/test/after-restart

  # Notes when systemd begins to stop the daemon, and how that ended.
  cat >/test/note-stop <<END
#!/bin/sh
read -r now _ </proc/uptime
case \$1 in
began) echo "\${now}" >/test/stop-began ;;
ended) echo "\${SERVICE_RESULT} \${EXIT_CODE} \${EXIT_STATUS} \$(jq .stopped_cleanly ${state}) \${now}" >/test/stop-ended ;;
esac
END
  chmod 755 /test/note-stop
  rm -f /test/stop-began /test/stop-ended
  # The restart deletes these settings too.
  mkdir -p "/run/systemd/system/${unit}.d" /run/systemd/system/vigil-deb-test.service.d
  printf '[Service]\nExecStop=+/test/note-stop began\nExecStopPost=+/test/note-stop ended\n' \
    >"/run/systemd/system/${unit}.d/test.conf"
  printf '[Unit]\nSuccessAction=reboot\n' >/run/systemd/system/vigil-deb-test.service.d/test.conf
  systemctl daemon-reload
  running || fail "the daemon does not run before the restart"
  # Something that sets up a network, but without what waits until there is one, and something that removes all rules.
  systemctl add-wants multi-user.target systemd-networkd.service
  systemctl enable nftables.service
  # Notes which rules there are just before the network.
  cat >/etc/systemd/system/vigil-test-rules.service <<'END'
[Unit]
DefaultDependencies=no
After=network-pre.target
Before=systemd-networkd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'nft list table inet vigil >/test/rules-before-network'
END
  rm -f /test/rules-before-network
  systemctl daemon-reload
  systemctl add-wants multi-user.target vigil-test-rules.service
}

# When a unit reached a state in this start of the system, in microseconds. 0 means never.
moment() { systemctl show --property "$2TimestampMonotonic" --value "$1"; }

rules_came_before_the_network() {
  local loaded reached network flushed
  [[ $(systemctl show --property Result --value "${rules_unit}") == success ]] && rules_unit_ran || fail "the saved rules were not loaded"
  loaded=$(moment "${rules_unit}" ActiveEnter)
  reached=$(moment network-pre.target ActiveEnter)
  network=$(moment systemd-networkd.service InactiveExit)
  flushed=$(moment nftables.service ActiveEnter)
  ((loaded > 0 && reached > 0 && network > 0 && flushed > 0)) || fail "a unit did not start: ${loaded} ${reached} ${network} ${flushed}"
  ((flushed <= loaded)) || fail "nftables.service removed the rules again"
  grep -q vigil-block-direct-dns /test/rules-before-network || fail "the rules were not there when the network began"
  ((loaded <= reached && reached <= network)) || fail "the rules were loaded at ${loaded}, and the network began at ${network}"
  ok "the saved rules were in force $(((network - loaded) / 1000)) ms before anything set up a network"
  no_ordering_cycle
}

# Checks the restart, and that protection goes on. Nothing has touched the daemon since, and there is no server yet.
is_protected_after_restart() {
  local result code status saved began ended millis
  [[ $(cat /proc/sys/kernel/random/boot_id) != "${boot_id}" ]] || fail "the system did not restart"
  [[ -s /test/stop-began && -s /test/stop-ended ]] || fail "nobody noted how the daemon was stopped"
  read -r began </test/stop-began
  read -r result code status saved ended </test/stop-ended
  [[ "${result} ${code} ${status}" == "success exited 143" ]] || fail "the daemon did not end by itself: ${result} ${code} ${status}"
  [[ ${saved} == true ]] || fail "the daemon did not save its state at the end"
  # Both have two decimals.
  millis=$(((${ended/./} - ${began/./}) * 10))
  ((millis * 3 < limit * 1000)) || fail "it took ${millis} ms to stop, and systemd waits ${limit} s"
  ok "the daemon saved its state and ended by itself after ${millis} ms, and systemd would have waited ${limit} s"

  wait_for "the daemon runs without being told to" 30 running
  rules_came_before_the_network
  wait_for "the firewall rules are in place" 30 rules
  wait_for "a listed site is blocked, and only that" 30 blocks_listed_site
  enabled && all_browsers_are_filtered && grep -q 127.0.0.1 /etc/resolv.conf || fail "it is not protected as before"
  [[ $(jq -r .device_id "${state}") == "${device}" ]] || fail "it is another device"
  [[ $(jq --sort-keys .policy "${state}" | sha256sum) == "${policy}" ]] || fail "it has other rules"
  wait_for "the helper that ends programs answers" 10 helper_works
  wait_for "the check of rights does too" 10 rights_known
  ok "the same device is protected by the same rules"
}

after_first_restart() {
  is_protected_after_restart

  step "Restart the whole system while the server does not answer"
  # It takes the connection and says nothing, so the daemon is in the middle of a report when it has to stop.
  systemd-run --quiet --unit vigil-test-silence --property Before="${unit}" perl -MIO::Socket::INET -e '
    my $socket = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8080, Listen => 9, ReuseAddr => 1)
      or die "$!\n";
    my @open;
    while (my $daemon = $socket->accept) {
      push @open, $daemon;
      open my $asked, ">", "/test/asked";
    }'
  wait_for "the daemon waits for an answer" 60 test -e /test/asked
  restart_system after_second_restart
}

after_second_restart() {
  is_protected_after_restart
  start_server
  wait_for "it reports again" 60 heartbeat_after "${seq}"
  same_device
  release_and_purge
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
  return # to test-deb-podman.bash
elif [[ ${1:-} == --inside && ! -e /test/after-restart ]]; then
  inside
  step "Restart the whole system"
  restart_system after_first_restart
elif [[ ${1:-} == --inside ]]; then
  trap finish EXIT
  cd /test
  # shellcheck source=/dev/null
  . /test/after-restart
  "${next}"
elif [[ $# -eq 3 && -f $1 && -x $2/vigil-server && -f $3/left/solo-exit.json ]]; then
  outside "$@"
else
  echo "usage: $0 <package> <directory with vigil-server> <directory from make build/exit-states>" >&2
  exit 2
fi
