#!/usr/bin/env bash
# Installs, upgrades, removes and purges the .deb on a small system of its own, with systemd, Polkit, nftables
# and a real server.
#
#   scripts/test-deb.bash <package> <directory with vigil-server>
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
    --include=systemd,systemd-sysv,dbus,libpam-systemd,polkitd,nftables,e2fsprogs,curl,jq "${suite}" "${root}" \
    >"${work}/debootstrap.log" 2>&1 || {
    tail -n 25 "${work}/debootstrap.log" >&2
    fail "debootstrap could not build ${suite}"
  }
  ok "${suite} is ready"

  mkdir "${root}/test"
  cp "$1" "${root}/test/first.deb"
  cp "$2/vigil-server" "${root}/test/"
  cp "${BASH_SOURCE[0]}" "${root}/test/test-deb.bash"
  cp -r "$(dirname "${BASH_SOURCE[0]}")/../crates/vigil-daemon/templates/earlier" "${root}/test/"

  # The same files under higher versions stand in for the next two releases.
  next="${work}/next"
  dpkg-deb --raw-extract "$1" "${next}"
  version=$(dpkg-deb --field "$1" Version)
  for later in next next2; do
    sed -i "s/^Version: .*/Version: ${version}+${later}/" "${next}/DEBIAN/control"
    dpkg-deb --root-owner-group -Znone --build "${next}" "${root}/test/${later}.deb" >/dev/null
  done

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

  # Without systemd on this machine there is nobody to register the container with.
  [[ -d /run/systemd/system ]] || options=(--register=no --keep-unit)
  timeout --kill-after=10 600 systemd-nspawn --quiet --boot --private-network --machine="vigil-deb-$$" \
    --directory="${root}" "${options[@]}" </dev/null >"${work}/console.log" 2>&1 || status=$?
  if [[ ! -e ${root}/test/log ]]; then
    tail -n 25 "${work}/console.log" >&2
    fail "the system did not start the test (status ${status})"
  fi
  cat "${root}/test/log"
  ((status == 0)) || fail "the test ended with status ${status}"
  grep -qx 'All package checks passed.' "${root}/test/log" || fail "the test did not finish"
}

# --- In the container ---

unit=vigil-daemon.service
state=/var/lib/vigil/state.json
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
said() { grep -qF -- "$1" /test/output || fail "the package did not say: $1"; }

property() { systemctl show --property "$1" --value "${unit}"; }
running() { systemctl --quiet is-active "${unit}"; }
enabled() { systemctl --quiet is-enabled "${unit}" 2>/dev/null; }
runs_packaged_binary() { [[ $(readlink "/proc/$(property MainPID)/exe") == /usr/bin/vigil-daemon ]]; }
rules() { nft list table inet vigil >/dev/null 2>&1; }
mode() { stat --format '%a %U:%G' "$1"; }

none_exists() { for file; do [[ ! -e ${file} ]] || return 1; done; }
is_packaged() { cmp --silent "$1" /usr/share/vigil-daemon/firefox-policies.json && [[ $(mode "$1") == "644 root:root" ]]; }
all_filled() { for file; do [[ -s ${file} ]] || return 1; done; }

api() {
  curl -fsS --max-time 10 -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' \
    "${server}/api/v1/$1" "${@:2}"
}
devices() { api mod/devices | jq -r "$1"; }
heartbeat_after() { api mod/devices | jq -e --argjson after "$1" 'any(.[]; .last_heartbeat_seq > $after)'; }
events() { api mod/events | jq -r --arg kind "$1" '[.[] | select(.kind == $kind)] | length'; }
event() { api mod/events | jq -e --arg kind "$1" 'any(.[]; .kind == $kind)' >/dev/null; }
same_device() {
  [[ $(devices length) == 1 && $(devices '.[0].id') == "${device}" ]] || fail "it enrolled as another device"
  ok "it is still the same device"
}

inside() {
  local pid seq before changed linked below other password user device second second_token request restarts
  finish() {
    local status=$?
    if ((status != 0)); then
      journalctl --no-pager --lines 60 --unit "${unit}" --unit vigil-test-server
    fi
  }
  trap finish EXIT

  step "Install on a system that already has a Firefox policy"
  local policy
  for policy in "${firefox}" "${flatpak_firefox}"; do
    mkdir -p "${policy%/*}"
    echo '{"policies": {"DisablePocket": true}}' >"${policy}"
  done
  packages install /test/first.deb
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
  systemd-analyze verify "${unit}"
  dpkg --verify vigil-daemon
  ok "systemd accepts the unit, and the files are as packaged"
  local gnome=/usr/share/gnome-shell/extensions/vigil-foreground@exokomodo.com
  all_filled "${gnome}"/{metadata.json,extension.js,front.js,icon.js,picture.js,switch.js,prefs.js,unknown.svg} ||
    fail "the GNOME extension is incomplete"
  ok "the GNOME extension is there, with the icon of the screen time"
  local plasma=/usr/share/plasma/plasmoids/com.exokomodo.vigil.screentime
  all_filled "${plasma}"/{metadata.json,contents/ui/{main.qml,watch.mjs,picture.mjs,unknown.svg}} ||
    fail "the Plasma widget is incomplete"
  [[ -z $(find "${plasma}" -type l) ]] || fail "the Plasma widget has links in it"
  ok "the Plasma widget is there"
  local cinnamon=/usr/share/cinnamon/applets/vigil-screen-time@exokomodo.com
  all_filled "${cinnamon}"/{metadata.json,applet.js,watch.mjs,picture.mjs,unknown.svg} ||
    fail "the Cinnamon applet is incomplete"
  [[ -z $(find "${cinnamon}" -type l) ]] || fail "the Cinnamon applet has links in it"
  ok "the Cinnamon applet is there"
  local xfce=/usr/share/vigil-daemon/xfce
  [[ -x ${xfce}/screen-time.sh && -f ${xfce}/unknown.svg && ! -L ${xfce}/unknown.svg ]] || fail "the command for the Xfce panel is incomplete"
  # Nobody may read the numbers here, so it has to say that they are unknown.
  [[ $(XDG_RUNTIME_DIR='' "${xfce}/screen-time.sh" 2>/dev/null) == "<img>${xfce}/unknown.svg</img>"*"Screen time today: unknown"*"</tool>" ]] ||
    fail "the command for the Xfce panel printed no question mark"
  ok "the command for the Xfce panel is there"
  grep -q 'disclaims copyright' /usr/share/doc/vigil-daemon/THIRD-PARTY-LICENSES.txt ||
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
  systemd-run --quiet --unit vigil-test-server --working-directory /test \
    /test/vigil-server --db vigil.db --bootstrap-token-file bootstrap
  wait_for "the server is healthy" 30 curl -fsS "${server}/api/v1/health"
  curl -fsS "${server}/api/v1/mod/register" -H 'Content-Type: application/json' \
    -H "X-Bootstrap-Token: $(cat bootstrap)" -d "$(jq -n --arg pk "$(cat moderator.pub)" --arg pw "${password}" \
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
  sed -i 's/^heartbeat_interval_sec = .*/heartbeat_interval_sec = 2/' policy.toml
  grep -q '^heartbeat_interval_sec = 2$' policy.toml || fail "the policy template changed, so this script has to"
  vigilctl sign-policy --policy policy.toml --key moderator.key --out policy.json >/dev/null
  api mod/policies -d @policy.json >/dev/null

  sed -i -e "s#^VIGIL_SERVER_URL=.*#VIGIL_SERVER_URL=${server}#" \
    -e "s#^VIGIL_MODERATOR_PK=.*#VIGIL_MODERATOR_PK=$(cat moderator.pub)#" \
    -e "s#^VIGIL_RELEASE_HOLDERS=.*#VIGIL_RELEASE_HOLDERS=$(cat second.pub)#" \
    -e "s#^VIGIL_DEVICE_NAME=.*#VIGIL_DEVICE_NAME=\"Sam's computer 1\"#" \
    -e "s#^VIGIL_ENROLLMENT_TOKEN=.*#VIGIL_ENROLLMENT_TOKEN=$(api mod/enrollment-tokens \
      -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)#" "${settings}"
  systemctl enable --now "${unit}"
  wait_for "the server accepts its heartbeats" 30 heartbeat_after 1
  device=$(devices '.[0].id')
  [[ $(devices '.[0].name') == "Sam's computer 1" ]] || fail "the device does not have the name from the settings"
  wait_for "the firewall rules are in place" 10 rules
  sed -i '/^VIGIL_ENROLLMENT_TOKEN=/d' "${settings}"
  [[ ! -e /run/vigil/browser.sock ]] || fail "the socket for browsers is open without being asked for"
  [[ ! -e /run/vigil/foreground.sock ]] || fail "the socket for Wayland sessions is open without being asked for"

  step "Point the system at the daemon, as the guide says"
  rm -f /etc/resolv.conf
  echo 'nameserver 192.0.2.1' >/etc/resolv.conf
  mv --no-clobber /etc/resolv.conf /etc/vigil/resolv.conf.before
  printf 'nameserver 127.0.0.1\noptions edns0\n' >/etc/resolv.conf
  chattr +i /etc/resolv.conf
  ! vigil-daemon restore-system || fail "the settings were restored without a release"
  grep -q 127.0.0.1 /etc/resolv.conf || fail "the resolver was changed without a release"
  ok "root cannot restore the settings of an enrolled device by accident"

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

  step "Try to switch it off as an ordinary user"
  local verb refusal
  pid=$(property MainPID)
  for verb in stop restart kill disable mask; do
    refusal=$(runuser -u nobody -- systemctl --no-ask-password "${verb}" "${unit}" 2>&1) && fail "an ordinary user could ${verb} it"
    # Without the rule, Polkit would offer to authenticate instead.
    [[ ${refusal} == *"Access denied"* ]] || fail "the Polkit rule is not in force for ${verb}: ${refusal}"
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
    same_device
  }

  step "Recover from a crash"
  recovers KILL 15
  wait_for "the crash was reported" 15 event DAEMON_KILLED_RESTARTED

  step "Recover from a hang"
  # The process exists but does nothing, so only the watchdog of 30 seconds can notice.
  recovers STOP 60
  journalctl --no-pager --unit "${unit}" | grep -qi "watchdog timeout" || fail "something else ended it"
  ok "the watchdog ended it"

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
  [[ $(dpkg-query --show --showformat '${Version}' vigil-daemon) == *+next ]] || fail "it was not upgraded"
  running || fail "the daemon does not run after the upgrade"
  [[ $(property MainPID) != "${pid}" ]] || fail "the old daemon still runs"
  # systemd calls a simple service started before the new process has loaded the binary.
  wait_for "the new daemon replaced the old one" 10 runs_packaged_binary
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

  step "Remove the package without a release"
  packages remove vigil-daemon
  said "removing the package does not release it"
  [[ ! -e /usr/bin/vigil-daemon && -z $(pidof vigil-daemon) ]] || fail "the daemon is still there"
  [[ -s ${state} && -s ${settings} && -s ${firefox} ]] && all_filled "${chromium[@]}" "${flatpak_firefox}" "${firefox_based[@]}" || fail "files were deleted"
  ok "the device, the settings and the browser policies stay"
  rules || fail "the firewall rules were removed"
  grep -q 127.0.0.1 /etc/resolv.conf && [[ ! -e ${releases} ]] || fail "the resolver was restored without a release"
  ok "the firewall rules and the resolver stay"
  ! event CLEAN_UNENROLL || fail "the server took the removal for a release"
  ok "the server did not record a release"

  step "Purge without a release"
  before=$(sha256sum "${state}" "${settings}")
  packages purge vigil-daemon
  said "never released"
  [[ $(sha256sum "${state}" "${settings}") == "${before}" && -s ${firefox} ]] && all_filled "${flatpak_firefox}" "${firefox_based[@]}" || fail "purging deleted the device"
  rules || fail "the firewall rules were removed"
  ok "the device, the settings and the firewall rules stay"

  step "Install again"
  seq=$(devices '.[0].last_heartbeat_seq')
  packages install /test/next2.deb
  wait_for "it reports again without being told to start" 30 heartbeat_after "${seq}"
  same_device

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
  [[ $(cat /etc/resolv.conf) == "nameserver 192.0.2.1" ]] || fail "the resolver was not restored"
  none_exists "${firefox}" "${chromium[@]}" "${flatpak_firefox}" "${firefox_based[@]}" || fail "browser policies were left"
  jq --exit-status --arg d "${device}" '.device_id == $d and all(.steps[]; .outcome != "not_restored")' "${releases}" \
    >/dev/null || fail "the record says: $(cat "${releases}")"
  [[ $(mode "${releases}") == "600 root:root" ]] || fail "the record is $(mode "${releases}")"
  ok "the unit restored the resolver and the browsers, and recorded that"
  ln -s /dev/null "/etc/systemd/system/${unit}"
  packages install --reinstall /test/next2.deb
  said "not enrolled"
  said "/etc/systemd/system/${unit} overrides"
  none_exists "${firefox}" "${flatpak_firefox}" "${firefox_based[@]}" || fail "installing over a released device brought policies back"
  unlink "/etc/systemd/system/${unit}"
  systemctl daemon-reload
  sleep 3
  [[ $(property ActiveState) == inactive && $(property NRestarts) == 0 ]] || fail "it was started without a device"
  ok "installing over a released device does not start it"
  packages purge vigil-daemon
  [[ ! -e /var/lib/vigil && ! -e /etc/vigil && ! -e ${firefox} && ! -e /var/lib/flatpak ]] && none_exists "${chromium[@]}" /etc/{librewolf,zen,waterfox,floorp} || fail "files were left"
  ! enabled || fail "the unit is still enabled"
  [[ $(wc -l <"${releases}") == 1 ]] || fail "the record of the release is gone, or was written twice"
  ok "nothing but the account and the record of the release is left"

  printf '\nAll package checks passed.\n'
}

if [[ ${1:-} == --inside ]]; then
  inside
elif [[ $# -eq 2 && -f $1 && -x $2/vigil-server ]]; then
  outside "$@"
else
  echo "usage: $0 <package> <directory with vigil-server>" >&2
  exit 2
fi
