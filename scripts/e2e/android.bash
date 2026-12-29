#!/usr/bin/env bash
# Runs the Vigil app in an Android emulator, as Device Owner, against vigil-server and vigilctl.
#
#   scripts/e2e/android.bash <directory with vigil-server and vigilctl> <Vigil APK> <APK of the test>
#
# The phone, its disk, the server and all keys are new for each run and are deleted at the end. Set VIGIL_E2E_LOGS to a
# directory to keep the logs of a run that failed.
#
# The locks of the app switch `adb` off, as they should. From then on the server and the reports of a test app in the
# phone say what happens there.
set -euo pipefail

[[ $# -eq 3 && -x $1/vigil-server && -f $2 && -f $3 ]] || {
  echo "usage: $0 <directory with vigil-server and vigilctl> <Vigil APK> <APK of the test>" >&2
  exit 2
}
binaries=$(realpath "$1") app=$(realpath "$2") probe=$(realpath "$3")
scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
sdk=${ANDROID_HOME:?Set ANDROID_HOME to an Android SDK}
image=system-images/android-34/aosp_atd/x86_64
for tool in curl jq node openssl; do
  command -v "${tool}" >/dev/null || {
    echo "This test needs ${tool}." >&2
    exit 1
  }
done
[[ -x ${sdk}/emulator/emulator && -x ${sdk}/platform-tools/adb && -d ${sdk}/${image} ]] || {
  echo "Install the emulator with sdkmanager: emulator platform-tools '${image//\//;}'" >&2
  exit 1
}
[[ -r /dev/kvm && -w /dev/kvm ]] || {
  echo "This test needs /dev/kvm. Without it the emulator is far too slow." >&2
  exit 1
}

# --- Helpers ---

work=$(mktemp -d "${TMPDIR:-/var/tmp}/vigil-e2e-android.XXXXXX")
# An adb server of its own, so that this neither finds nor stops anything else on this computer.
export ANDROID_ADB_SERVER_PORT=15037 ANDROID_AVD_HOME="${work}/avd"
serial="emulator-5582"
adb() { timeout 60 "${sdk}/platform-tools/adb" -s "${serial}" "$@"; }

finish() {
  local status=$? name
  trap - EXIT
  # The emulator first, so that its log is whole.
  [[ -z ${emulator:-} ]] || { kill "${emulator}" && wait "${emulator}"; } 2>/dev/null || true
  "${sdk}/platform-tools/adb" kill-server >/dev/null 2>&1 || true
  if ((status != 0)); then
    [[ -z ${token:-} ]] || api mod/events 2>/dev/null | jq . >"${work}/events.log" || true
    for name in server front reports greetings screen events emulator; do
      echo "--- The end of ${name}:" >&2
      tail -n 30 "${work}/${name}".{log,jsonl,txt} 2>/dev/null | cut -c1-400 >&2 || true
    done
    echo "--- What the app and the test app wrote:" >&2
    grep -aE 'Vigil|AndroidRuntime' "${work}/phone.log" 2>/dev/null | tail -n 80 | cut -c1-400 >&2 || true
    if [[ -n ${VIGIL_E2E_LOGS:-} ]]; then
      mkdir -p "${VIGIL_E2E_LOGS}"
      cp "${work}"/*.{log,jsonl,txt} "${VIGIL_E2E_LOGS}/" 2>/dev/null || true
    fi
  fi
  # shellcheck disable=SC2046
  kill $(jobs -p) 2>/dev/null || true
  rm -rf "${work}"
  exit "${status}"
}
trap finish EXIT
trap 'exit 130' INT TERM

step() { printf '\n== %s\n' "$1"; }
ok() { printf '   ok: %s (%s s)\n' "$1" "${SECONDS}"; }
fail() {
  printf '   NOT OK: %s\n' "$1" >&2
  exit 1
}

# Try a command every second until it succeeds.
wait_for() {
  local what=$1 seconds=$2 deadline
  shift 2
  deadline=$((SECONDS + seconds))
  until "$@" >/dev/null 2>&1; do
    ((SECONDS < deadline)) || fail "${what} (waited ${seconds} s)"
    kill -0 "${emulator:-$$}" 2>/dev/null || fail "the emulator ended"
    sleep 1
  done
  ok "${what}"
}

# --- Server, moderator, user, policy ---

step "Start the server and publish a signed policy"
cd "${work}"
PATH="${binaries}:${PATH}"
umask 077
port=$(node -e 'const s = require("net").createServer().listen(0, "127.0.0.1", () => { console.log(s.address().port); s.close(); })')
echo "${port}" >server.port
server="http://127.0.0.1:${port}"
api() { curl -fsS --max-time 10 -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' "${server}/api/v1/$1" "${@:2}"; }
openssl rand -hex 32 >bootstrap
vigil-server --listen "127.0.0.1:${port}" --db vigil.db --bootstrap-token-file bootstrap --fetch-lists false >server.log 2>&1 &
wait_for "the server is healthy" 30 curl -fsS "${server}/api/v1/health"

vigilctl keygen --out moderator.key --pub-out moderator.pub >/dev/null
password=$(openssl rand -hex 16)
operator=$(jq -n --arg pw "$(openssl rand -hex 16)" '{name: "robin", password: $pw}')
curl -fsS "${server}/api/v1/operator/register" -H 'Content-Type: application/json' \
  -H "X-Bootstrap-Token: $(cat bootstrap)" -d @- <<<"${operator}" >/dev/null
operator_token=$(curl -fsS "${server}/api/v1/operator/login" -H 'Content-Type: application/json' -d @- <<<"${operator}" | jq -r .token)
invitation=$(curl -fsS "${server}/api/v1/operator/invitations" -H "Authorization: Bearer ${operator_token}" \
  -H 'Content-Type: application/json' -d '{}' | jq -r .secret)
jq -n --arg pk "$(cat moderator.pub)" --arg pw "${password}" --arg secret "${invitation}" \
  '{secret: $secret, email: "mod@example.test", display_name: "Moderator", password: $pw, signing_pk_b64: $pk}' |
  curl -fsS "${server}/api/v1/invitations/accept" -H 'Content-Type: application/json' -d @- >/dev/null
token=$(jq -n --arg pw "${password}" '{email: "mod@example.test", password: $pw}' |
  curl -fsS "${server}/api/v1/mod/login" -H 'Content-Type: application/json' -d @- | jq -r .token)
user=$(api mod/users -d '{"display_name": "Sam"}' | jq -r .id)

# Two real names that IANA keeps for examples. Both resolve everywhere, so only a rule can make the difference.
allowed=example.com
denied=example.net
publish() {
  vigilctl sign-policy --policy policy.toml --key moderator.key --out policy.json >/dev/null 2>&1
  [[ $(api mod/policies -d @policy.json | jq .policy.version) == "$1" ]] || fail "policy $1 was not stored"
  ok "the server stored policy version $1"
}
vigilctl init-policy --profile standard --user-id "${user}" --out policy.toml >/dev/null
# The shortest time that the app waits between two heartbeats. It asks for a new policy with each.
sed -i 's/^heartbeat_interval_sec = .*/heartbeat_interval_sec = 60/' policy.toml
grep -q '^heartbeat_interval_sec = 60$' policy.toml || fail "the policy template changed, so this script has to"
publish 1

# --- What the phone talks to ---

# A certificate authority for this run only, which the phone is told to trust.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Vigil test" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=10.0.2.2" -keyout tls.key -out tls.csr 2>/dev/null
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -out tls.crt \
  -extfile <(echo "subjectAltName=IP:10.0.2.2") 2>/dev/null
node "${scripts}/android.mjs" "${work}" >front.log 2>&1 &
wait_for "the phone's side of this computer is ready" 10 test -s ports.json
port_of() { jq -r ".$1" ports.json; }

# Make $1.apk, the app org.example.$1. It has no code of its own: its one screen is an empty one of Android's, which opens
# from its icon and for the action $2 too, if there is one.
make_app() {
  local tools platform also=""
  tools=$(printf '%s\n' "${sdk}"/build-tools/* | sort -V | tail -n 1)
  platform=$(printf '%s\n' "${sdk}"/platforms/android-*/android.jar | sort -V | tail -n 1)
  if [[ -n ${2:-} ]]; then
    also="<intent-filter>
                <action android:name=\"$2\" />
                <category android:name=\"android.intent.category.DEFAULT\" />
            </intent-filter>"
  fi
  cat >"$1.xml" <<MANIFEST
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.$1">
    <application android:hasCode="false" android:label="$1">
        <activity android:name="android.app.Activity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
            ${also}
        </activity>
    </application>
</manifest>
MANIFEST
  "${tools}/aapt2" link -I "${platform}" --manifest "$1.xml" --min-sdk-version 33 --target-sdk-version 34 -o "$1.unaligned"
  "${tools}/zipalign" 4 "$1.unaligned" "$1.apk"
  "${tools}/apksigner" sign --key app.pk8 --cert app.crt "$1.apk"
}
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Test apps" -keyout app.pem -out app.crt 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -outform DER -in app.pem -out app.pk8
# The app that Vigil is to block for a while.
make_app game
# Every real phone has an app for its settings, and this image has none. Vigil suspends no app as long as Android does not say
# which one that is, because it could be the one to suspend.
make_app settings android.settings.SETTINGS

# --- Phone ---

step "Start a new phone"
mkdir -p avd/phone.avd
printf 'path=%s\ntarget=android-34\n' "${work}/avd/phone.avd" >avd/phone.ini
cat >avd/phone.avd/config.ini <<CONFIG
abi.type = x86_64
hw.cpu.arch = x86_64
hw.lcd.width = 480
hw.lcd.height = 800
hw.lcd.density = 240
disk.dataPartition.size = 2147483648
image.sysdir.1 = ${image}/
tag.id = aosp_atd
CONFIG
"${sdk}/platform-tools/adb" start-server >adb.log 2>&1
# The log comes over a line of its own, so it goes on when `adb` is off.
"${sdk}/emulator/emulator" -avd phone -ports 5582,5583 -cores 2 -memory 2048 -no-window -no-audio -no-boot-anim \
  -no-snapshot -no-metrics -gpu swiftshader_indirect -logcat '*:I' -logcat-output "${work}/phone.log" >emulator.log 2>&1 &
emulator=$!
booted() { [[ $(adb shell getprop sys.boot_completed) == 1 ]]; }
wait_for "Android has started" 300 booted
# Just after its start, the phone can refuse a connection, so this asks until it is done.
is_root() { [[ $(adb shell id -u) == 0 ]] || { adb root >/dev/null; return 1; }; }
wait_for "the test is root on it" 60 is_root

# Far from the time zone of this computer and with odd minutes, so that hours in any other one would be noticed.
zone=Asia/Kathmandu
adb shell settings put global auto_time_zone 0
adb shell cmd alarm set-timezone "${zone}" >/dev/null
has_zone() { [[ $(adb shell date +%z) == +0545 ]]; }
wait_for "its time zone is ${zone}" 10 has_zone

# Trust the certificate authority. The apps get what the process that starts them sees. Its number is from init, because
# an app that has just started has the same name for a moment.
adb push ca.crt "/data/local/tmp/$(openssl x509 -in ca.crt -noout -subject_hash_old).0" >/dev/null
# shellcheck disable=SC2016 # The phone expands it.
adb shell '
  set -e
  store=/apex/com.android.conscrypt/cacerts
  mkdir /data/local/tmp/cacerts
  cp $store/* /data/local/tmp/*.0 /data/local/tmp/cacerts/
  chmod 755 /data/local/tmp/cacerts
  chmod 644 /data/local/tmp/cacerts/*
  chcon -R u:object_r:system_security_cacerts_file:s0 /data/local/tmp/cacerts
  nsenter --mount=/proc/$(getprop init.svc_debug_pid.zygote)/ns/mnt -- mount --bind /data/local/tmp/cacerts $store'

# The newest report, if it is from after round $1.
report_after() { jq -ec --argjson after "$1" 'select(.round > $after)' reports.jsonl | tail -n 1; }
newest_round() { jq -s 'map(.round) | max // 0' reports.jsonl; }
# Whether the newest report after round $1 is what the jq filter $2 describes.
reported() {
  local report
  report=$(report_after "$1")
  [[ -n ${report} ]] && jq -e "$2" <<<"${report}"
}

# The test app is behind Vigil's pages for a long time, and Android would stop such an app until somebody opens it again.
adb shell settings put global cached_apps_freezer disabled
adb install "${app}" >/dev/null
adb install "${probe}" >/dev/null
adb install game.apk >/dev/null
adb install settings.apk >/dev/null
ok "the app and the test app are installed"
adb shell am start -W -n com.exokomodo.vigil.test/com.exokomodo.vigil.e2e.ProbeActivity --es host 10.0.2.2 \
  --es allowed "${allowed}" --es denied "${denied}" --ei reports "$(port_of reports)" \
  --ei greetings "$(port_of greetings)" --ei echo "$(port_of echo)" >/dev/null
opens_settings() {
  adb shell cmd package resolve-activity --brief -a android.settings.SETTINGS -c android.intent.category.DEFAULT |
    grep -q "^org\.example\.settings/"
}
wait_for "the phone says which app is for its settings" 10 opens_settings
# Without this, a network that does not work would look like a block.
wait_for "before Vigil is set up, both names resolve and nothing goes through a VPN" 90 \
  reported 0 '.vpn == false and .allowed == "resolved" and .denied == "resolved" and .udp and .game == "open"'

step "Set up Vigil"
# As the user would in the settings, which this phone does not have.
adb shell appops set com.exokomodo.vigil android:get_usage_stats allow
adb shell dpm set-device-owner com.exokomodo.vigil/.VigilDeviceAdminReceiver >/dev/null
# `dpm` does not wait for the app to hear of it, and `am instrument` below stops the app first. If it is stopped too early,
# its report is lost.
app_stored_a_report() { adb shell run-as com.exokomodo.vigil grep -rqF "'no moderator key is pinned'" .; }
wait_for "the app reports that it has no key yet, so it sets no locks" 60 app_stored_a_report
enrollment=$(api mod/enrollment-tokens -d "$(jq -n --arg u "${user}" '{user_id: $u}')" | jq -r .enrollment_token)
# The settings are those of a real QR code. Nothing is downloaded from its address.
vigilctl android-qr --apk-url https://example.com/vigil.apk --apk-checksum "$(openssl rand 32 | basenc --base64url | tr -d =)" \
  --server-url "https://10.0.2.2:$(port_of front)" --enrollment-token "${enrollment}" \
  --moderator-pk "$(cat moderator.pub)" --out qr.json >/dev/null
mapfile -t settings < <(jq -r '.["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"] | to_entries[]
  | select(.value != "") | "-e", .key, (.value | tostring | @sh)' qr.json)
[[ ${#settings[@]} -ge 9 ]] || fail "the QR code has no settings for the app"
before=$(newest_round)
adb_is_off() { ! "${sdk}/platform-tools/adb" devices | grep -q "^${serial}[[:space:]]*device$"; }
! adb_is_off || fail "adb was off before the locks"
adb shell am instrument "${settings[@]}" -e host 10.0.2.2 -e reports "$(port_of reports)" com.exokomodo.vigil.test/com.exokomodo.vigil.e2e.HandOver >/dev/null

device() { api mod/devices | jq -e ".[0] | $1"; }
wait_for "the server accepted a heartbeat with policy version 1" 180 \
  device '.last_heartbeat_seq > 0 and .active_policy_version == 1'
wait_for "it reports that Android keeps the VPN on and blocks traffic outside of it" 90 \
  device '.protection_tier == "TIER_2_HARDENED"'
wait_for "its locks switched adb off" 60 adb_is_off
says() { [[ -f screen.txt ]] && grep -qF "$1" screen.txt; }
# By the same measurements as the heartbeat, and each lock is asked about on its own. The page stays open until "looked".
wait_for "the start screen says that the filter and all locks are in place" 120 says "Protected. The filter and all"
! says "Missing:" || fail "the start screen names a missing part all the same"
echo yes >looked
wait_for "with policy 1 both names resolve through the VPN, and UDP gets an answer" 120 \
  reported "${before}" '.vpn and .allowed == "resolved" and .denied == "resolved" and .udp'
# From a round that was reported from inside the VPN, so the relay carried them.
round=$(report_after "${before}" | jq .round)
arrived() { grep -qxF "r$1.$2" greetings.txt; }
arrived "${round}" "${allowed}" || fail "the relay did not carry a connection to an allowed site"
arrived "${round}" "${denied}" || fail "the relay did not carry a connection to a site that no rule blocks yet"
ok "the relay carries TLS connections to both sites"
# What the ally sees: the newest report of the phone about the denied categories.
categories() { api mod/dashboard | jq -e ".category_coverage[0].report | $1"; }
wait_for "the phone says that these rules name no list, so nothing blocks the denied categories" 90 categories \
  '.policy_version == 1 and .list == "not_named" and (.not_blocked | index("adult") != null)'

step "Block one of the names"
seq=$(device .last_heartbeat_seq)
sed -i -e 's/^policy_version = 1$/policy_version = 2/' -e 's/^policy_id = .*/policy_id = "pol_with_a_block"/' \
  -e "/^\[domains\]/,/^\[/ s/^deny = \[\]/deny = [\"${denied}\", \"*.${denied}\"]/" policy.toml
# With a list that has sites for one of the denied categories only.
echo "listed.example.org" >adult.txt
vigilctl compile-lists --input adult=adult.txt --out lists.blk >/dev/null
digest=$(curl -fsS "${server}/api/v1/mod/users/${user}/category-lists" -H "Authorization: Bearer ${token}" \
  -H 'Content-Type: application/octet-stream' --data-binary @lists.blk | jq -r .payload_sha256)
sed -i "s/^\[categories\]$/&\nlist_bundle_sha256 = \"${digest}\"/" policy.toml
grep -q "${denied}" policy.toml && grep -qE '^list_bundle_sha256 = "[0-9a-f]{64}"$' policy.toml ||
  fail "the policy template changed, so this script has to"
publish 2
wait_for "the phone fetched it and reports it as active" 240 \
  device ".last_heartbeat_seq > ${seq} and .active_policy_version == 2"
# A round that begins after that.
before=$(($(newest_round) + 1))
wait_for "the blocked name does not resolve any more, and the other one does" 60 \
  reported "${before}" '.vpn and .allowed == "resolved" and .denied == "refused" and .udp'
round=$(report_after "${before}" | jq .round)
wait_for "the phone goes on" 60 reported "$((round + 4))" .vpn
# Each round from then on, and not only the newest one.
jq -se --argjson from "${round}" 'map(select(.round >= $from)) | length >= 4 and all(.vpn and .denied == "refused")' \
  reports.jsonl >/dev/null || fail "the blocked name was answered again"
ok "it stays that way for each round"
arrived "${round}" "${allowed}" || fail "the relay did not carry a connection to an allowed site"
for ((later = round; later <= $(newest_round); later++)); do
  ! arrived "${later}" "${denied}" || fail "the relay carried a connection to a blocked site"
done
ok "the relay carries TLS connections to the allowed site only"
wait_for "the phone says that its list has sites for one denied category, and none for another" 90 categories \
  '.policy_version == 2 and .list == "in_use" and (.not_blocked | index("adult") == null and index("proxy-bypass") != null)'

step "Block an app for two minutes"
# A full minute, late enough for the phone to have the rules by then: it asks for them once a minute.
begin=$((($(date +%s) + 100 + 59) / 60 * 60))
end=$((begin + 120))
sed -i -e 's/^policy_version = 2$/policy_version = 3/' -e 's/^policy_id = .*/policy_id = "pol_with_hours"/' policy.toml
cp policy.toml without-limit.toml
cat >>policy.toml <<LIMIT

[[apps.limits]]
id = "two-minutes"
apps = ["org.example.game"]
mode = "strict"

[[apps.limits.blocked_schedules]]
days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
block_start_local = "$(TZ=${zone} date -d "@${begin}" +%H:%M)"
block_end_local = "$(TZ=${zone} date -d "@${end}" +%H:%M)"
LIMIT
publish 3
wait_for "the phone has the rules before the hours begin" "$((begin - $(date +%s) - 5))" device ".active_policy_version == 3"
api_says_blocked() { api mod/dashboard | jq -e '.app_blocks[0].report | .policy_version == 5 and .blocked == ["named"]'; }
app_blocks() { api mod/dashboard | jq -e ".app_blocks[0].report | .policy_version == 3 and .not_blocked == [] and $1"; }
before=$(newest_round)
wait_for "the app is still open" "$((begin - $(date +%s)))" reported "${before}" '.game == "open"'
wait_for "the app is suspended when the hours begin" "$((begin - $(date +%s) + 90))" reported "${before}" '.game == "suspended"'
(($(date +%s) >= begin)) || fail "the app was suspended too early"
wait_for "the ally sees that it is blocked" "$((end - $(date +%s)))" app_blocks '.blocked == ["named"]'
wait_for "the app is open again when the hours end" "$((end - $(date +%s) + 90))" reported "$(newest_round)" '.game == "open"'
(($(date +%s) >= end)) || fail "the app was opened too early"
wait_for "the ally sees that too" 90 app_blocks '.blocked == []'

step "Close an app when it may not be opened again today"
# Nothing can open the game. The pages of Vigil were opened, and the limit lets only one of its apps be opened, once.
sed -e 's/^policy_version = 3$/policy_version = 4/' -e 's/^policy_id = .*/policy_id = "pol_with_opens"/' \
  without-limit.toml >policy.toml
cat >>policy.toml <<LIMIT

[[apps.limits]]
id = "one-open"
apps = ["org.example.game", "category:system"]
max_opens_per_day = 1
mode = "strict"
LIMIT
publish 4
wait_for "the app is suspended because the one open is used" 240 reported "$(newest_round)" '.game == "suspended"'

step "Close an app when its daily time is used up"
# Nothing can open the game, so the pages of Vigil, which are in front all the time, use up the minute with it.
sed -e 's/^policy_version = 3$/policy_version = 5/' -e 's/^policy_id = .*/policy_id = "pol_with_a_budget"/' \
  without-limit.toml >policy.toml
cat >>policy.toml <<LIMIT

[[apps.limits]]
id = "one-minute"
apps = ["org.example.game", "category:system"]
daily_budget_minutes = 1
mode = "strict"
LIMIT
publish 5
wait_for "the app is suspended once the minute is used up" 240 reported "$(newest_round)" '.game == "suspended"'
wait_for "the ally sees that it is blocked" 90 api_says_blocked
limits() { api mod/dashboard | jq -e ".limit_enforcement[0].report | .policy_version == 5 and $1"; }
wait_for "and that the phone does not enforce the limit for the other apps of it" 90 \
  limits '.limit_id == "one-minute" and .problem == "still_running"'

step "Ask the ally for the blocked name"
# As a person would paste it. The page must not go out with it.
echo "https://${denied}/some/page" >ask.new
seq=$(device .last_heartbeat_seq)
mv ask.new ask
asked() { api mod/requests | jq -e --arg scope "domain:${denied}" 'length == 1 and .[0].requested_scope == $scope'; }
wait_for "the request that was typed on the phone reached the ally, with the name of the site only" 60 asked
# The usual wait is 15 minutes. An answer to a request must not take that long.
wait_for "a heartbeat follows the request" 30 device ".last_heartbeat_seq > ${seq}"
wait_for "the phone says that it waits for an answer" 60 says "Waiting for your ally"
before=$(($(newest_round) + 1))
wait_for "asking opened nothing" 30 reported "${before}" '.denied == "refused"'
request=$(api mod/requests | jq -r '.[0].id')
vigilctl sign-grant --device-id "$(device .id | jq -r .)" --scope "domain:${denied}" --ttl-secs 60 --reason "test" \
  --key moderator.key --out grant.json >/dev/null 2>&1
jq '{approve: true, grant_envelope: .}' grant.json | api "mod/requests/${request}/resolve" -d @- >/dev/null
wait_for "once the ally signed, the name resolves" 50 reported "${before}" '.vpn and .denied == "resolved"'
says "Approved until" || wait_for "the phone says until when" 5 says "Approved until"
wait_for "after the end of the approval the name is blocked again" 90 reported "$(newest_round)" '.denied == "refused"'
wait_for "the phone says that the time is over" 10 says "The time is over"
! says "Notification: Your ally" || fail "a notification told of an answer that the open page shows"

step "Open the filter with a code"
type_code() {
  echo "$1" >code.new
  mv code.new code
}
type_code "open the page"
wait_for "the phone shows what to read out to the ally" 30 grep -qxE '([0-9A-Z]{4}-){4}[0-9A-Z]{4}' screen.txt
second_request() { api mod/requests | jq -er 'map(select(.status == "pending")) | .[0].id'; }
wait_for "the phone sent a second request before that" 30 second_request
jq -n '{approve: false}' | api "mod/requests/$(second_request)/resolve" -d @- >/dev/null
challenge=$(grep -xE '([0-9A-Z]{4}-){4}[0-9A-Z]{4}' screen.txt)
type_code "1-0000-0000"
wait_for "a wrong code is refused" 30 says "This is not the code"
before=$(($(newest_round) + 1))
wait_for "and it opened nothing" 30 reported "${before}" '.denied == "refused"'
jq -n --arg challenge "${challenge}" '{challenge: $challenge, action: "captive_15m"}' >code-request.json
type_code "$(api "mod/devices/$(device .id | jq -r .)/offline-code" -d @code-request.json | jq -r .response_code)"
wait_for "with the code of the ally the name resolves" 30 reported "${before}" '.vpn and .denied == "resolved"'
arrived "$(newest_round)" "${denied}" || fail "the relay did not carry a connection to the site that the code opened"
wait_for "and the app whose time is used up is open too" 30 reported "${before}" '.game == "open"'
says "It closes again in" || wait_for "the phone says for how long" 10 says "It closes again in"

# The page for requests is not in front, so only a heartbeat can find the answer. The server asks for one a minute.
wait_for "a notification says that the ally said no" 100 says "Notification: Your ally said no"

step "Look at what the phone reported"
# The heartbeats after the enrollment follow each other for 15 seconds at most. Only an alarm brings one after that.
wait_for "an alarm brought another heartbeat" 240 device ".last_heartbeat_at > $(($(date +%s) + 30))"
api mod/events >events.log
has_event() { jq -e "any(.[]; $1)" events.log >/dev/null; }
# From the moment between Device Owner and the settings. It shows that reports about the locks do arrive.
has_event '.metadata_json | contains("no moderator key is pinned")' || fail "the reports about locks do not arrive"
! has_event '.metadata_json | contains("locks are not in place") or contains("no longer in place")' ||
  fail "a lock could not be set or was removed"
! has_event '.kind == "VPN_LOCKDOWN_REVOKED" or .kind == "CLOCK_TAMPER" or .kind == "POLICY_ROLLBACK_ATTEMPT"' ||
  fail "the phone reported a lost protection"
ok "no lock is missing and no protection was lost"
has_event '.kind == "OFFLINE_UNLOCK_USED" and (.metadata_json | contains("captive_15m"))' ||
  fail "the ally was not told that a code was used"
ok "the ally sees that a code was used"

printf '\nAll checks passed in %s s.\n' "${SECONDS}"
