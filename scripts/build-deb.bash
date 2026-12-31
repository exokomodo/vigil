#!/usr/bin/env bash
# Packages vigil-daemon, its helpers and vigilctl as a .deb, for the architecture and C library they were built for. It runs
# the daemon to print the browser policies, so it needs a machine of that architecture. It also needs Node.js, for the
# licence texts of the dependencies.
#
#   scripts/build-deb.bash [--files] <directory with the binaries> <output directory>
#
# With --files it packages nothing. It writes what every package installs to files/ in the output directory, and what
# a package has to know about them to values, for build-arch.bash and build-rpm.bash.
set -euo pipefail
umask 022

files_only=
[[ ${1:-} != --files ]] || { files_only=yes && shift; }
[[ $# -eq 2 && -x $1/vigil-daemon && -x $1/vigilctl && -x $1/vigil-browser-helper && -x $1/vigil-closer && -x $1/vigil-rights-check ]] || {
  echo "usage: $0 [--files] <directory with vigil-daemon, vigilctl, vigil-browser-helper, vigil-closer and vigil-rights-check> <output directory>" >&2
  exit 2
}
bin=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
cd "$(dirname "${BASH_SOURCE[0]}")/.."
package=crates/vigil-daemon/deb
templates=crates/vigil-daemon/templates

fail() {
  echo "Error: $1" >&2
  exit 1
}

binaries=("${bin}/vigil-daemon" "${bin}/vigilctl" "${bin}/vigil-browser-helper" "${bin}/vigil-closer" "${bin}/vigil-rights-check")
export LC_ALL=C

version='' machine='' arch='' glibc=''
. scripts/deb-common.bash

root=$(mktemp -d)
trap 'rm -rf "${root}"' EXIT
chmod 755 "${root}"
share="${root}/usr/share/vigil-daemon"

install -D -m 0755 -t "${root}/usr/bin" "${binaries[@]:0:2}"
# Browsers and systemd start these, not people.
install -D -m 0755 -t "${root}/usr/libexec" "${binaries[@]:2}"
# Release builds have none. Debug builds would make the package ten times as large.
if grep -q '\.debug_info' <<<"$(readelf --sections --wide "${binaries[@]}")"; then
  strip --strip-debug "${root}/usr/bin/"* "${root}/usr/libexec/"*
fi
install -D -m 0644 -t "${root}/usr/lib/systemd/system" "${templates}/vigil-daemon.service"
unit="${root}/usr/lib/systemd/system/vigil-daemon.service"
# Packages may not install to /usr/local, where the unit expects a daemon that was installed by hand.
sed -i -E 's#^(ExecStart=|ExecStopPost=\+)/usr/local/bin/vigil-daemon #\1/usr/bin/vigil-daemon #' "${unit}"
grep -q '^ExecStart=/usr/bin/vigil-daemon ' "${unit}" || fail "the ExecStart line of the unit changed."
grep -q '^ExecStopPost=+/usr/bin/vigil-daemon ' "${unit}" || fail "the ExecStopPost line of the unit changed."
unit="${root}/usr/lib/systemd/system/vigil-rules.service"
install -D -m 0644 -t "${unit%/*}" "${templates}/vigil-rules.service"
sed -i 's#^ExecStart=/usr/local/bin/vigil-daemon #ExecStart=/usr/bin/vigil-daemon #' "${unit}"
grep -q '^ExecStart=/usr/bin/vigil-daemon ' "${unit}" || fail "the ExecStart line of vigil-rules.service changed."
for helper in vigil-closer vigil-rights-check; do
  install -D -m 0644 -t "${root}/usr/lib/systemd/system" "${templates}/${helper}.socket" "${templates}/${helper}@.service"
  unit="${root}/usr/lib/systemd/system/${helper}@.service"
  sed -i "s#^ExecStart=/usr/local/libexec/${helper}\$#ExecStart=/usr/libexec/${helper}#" "${unit}"
  grep -qx "ExecStart=/usr/libexec/${helper}" "${unit}" || fail "the ExecStart line of ${helper}@.service changed."
done
install -D -m 0644 -t "${root}/usr/share/polkit-1/rules.d" "${templates}/50-vigil-lockdown.rules"
# One policy for each browser that the daemon knows. They are conffiles, so dpkg keeps an administrator's changes.
conffiles=()
while read -r kind path; do
  conffiles+=("${path}")
  install -d -m 0755 "${root}${path%/*}"
  "${binaries[0]}" print-templates --kind "${kind}" >"${root}${path}"
done < <("${binaries[0]}" print-templates --kind all |
  sed -nE -e 's#^=== (/etc/(opt/)?([a-z]+)/policies/managed/vigil\.json) ===$#\3 \1#p' \
    -e 's#^=== (/var/lib/flatpak/extension/org\.chromium\.Chromium\.Policy\.vigil/.*/vigil\.json) ===$#chromium \1#p')
((${#conffiles[@]} > 0)) || fail "the daemon printed no browser policies."
# postinst installs the policy of Firefox, of its Flatpak package and of each browser built on it.
firefox_policies=$("${binaries[0]}" print-templates --kind all |
  sed -nE 's#^=== (/.*/policies/policies\.json) ===$#\1#p' | paste -sd ' ')
[[ -n ${firefox_policies} ]] || fail "the daemon printed no policies for Firefox."
install -D -m 0644 -t "${share}" "${templates}/firefox-policies.json" "${package}/daemon.env"
# The user names the script in the settings of the Xfce panel. It is no program for the path.
xfce=crates/vigil-daemon/desktop/xfce
install -D -m 0755 -t "${share}/xfce" "${xfce}/screen-time.sh"
install -m 0644 -t "${share}/xfce" "${xfce}/"unknown{,-light}.svg
# GNOME Shell finds it there. Each user turns it on.
gnome=crates/vigil-daemon/desktop/gnome
uuid=$(sed -n 's/^ *"uuid": "\(.*\)",$/\1/p' "${gnome}/metadata.json")
[[ -n ${uuid} ]] || fail "the GNOME extension has no ID."
install -D -m 0644 -t "${root}/usr/share/gnome-shell/extensions/${uuid}" \
  "${gnome}/metadata.json" "${gnome}/"unknown{,-light}.svg "${gnome}/"*.js
# Plasma finds it there. Each user adds it to a panel. Two of its files are links to those of the GNOME extension, and
# install copies what they lead to.
plasma=crates/vigil-daemon/desktop/plasma
widget=$(sed -n 's/^ *"Id": "\(.*\)",$/\1/p' "${plasma}/metadata.json")
[[ -n ${widget} ]] || fail "the Plasma widget has no ID."
install -D -m 0644 -t "${root}/usr/share/plasma/plasmoids/${widget}" "${plasma}/metadata.json"
install -D -m 0644 -t "${root}/usr/share/plasma/plasmoids/${widget}/contents/ui" "${plasma}/contents/ui/"*
# The same for Cinnamon.
cinnamon=crates/vigil-daemon/desktop/cinnamon
applet=$(sed -n 's/^ *"uuid": "\(.*\)",$/\1/p' "${cinnamon}/metadata.json")
[[ -n ${applet} ]] || fail "the Cinnamon applet has no ID."
install -D -m 0644 -t "${root}/usr/share/cinnamon/applets/${applet}" "${cinnamon}/"*
# What opening the file from the console starts. The desktops find it by the ending of the file.
window=crates/vigil-daemon/desktop/set-up
install -D -m 0755 -t "${root}/usr/libexec" "${window}/vigil-set-up-window"
install -D -m 0644 -t "${root}/usr/share/applications" "${window}/com.exokomodo.vigil.set-up.desktop"
install -D -m 0644 -t "${root}/usr/share/mime/packages" "${window}/com.exokomodo.vigil.set-up.xml"
install -D -m 0644 web/dist/favicon.svg "${root}/usr/share/icons/hicolor/scalable/apps/com.exokomodo.vigil.set-up.svg"
install -D -m 0644 LICENSE "${root}/usr/share/doc/vigil-daemon/copyright"
# A release builds the server in the same command.
node scripts/third-party-licenses.mjs --output "${root}/usr/share/doc/vigil-daemon/THIRD-PARTY-LICENSES.txt" \
  --package vigil-daemon --package vigil-cli --built-with vigil-server

size=$(du --summarize --block-size=1K "${root}" | cut -f 1)
firefox=$(sha256sum "${templates}/firefox-policies.json" | cut -d ' ' -f 1)
# postinst replaces these, which are the policy of Firefox in earlier versions.
earlier=$(sha256sum "${templates}"/earlier/firefox-policies-*.json | cut -d ' ' -f 1 | paste -sd ' ')
[[ " ${earlier} " != *" ${firefox} "* ]] || fail "the policy of Firefox is also among the earlier ones."
if [[ -n ${files_only} ]]; then
  cp -r --preserve=mode "${root}" "${out}/files"
  declare -p version machine glibc conffiles firefox_policies firefox earlier >"${out}/values"
  exit
fi
mkdir "${root}/DEBIAN"
(cd "${root}" && find etc usr -type f -print0 | sort -z | xargs -0 md5sum) >"${root}/DEBIAN/md5sums"
sed -e "s/@VERSION@/${version}/" -e "s/@ARCH@/${arch}/" -e "s/@GLIBC@/${glibc}/" -e "s/@INSTALLED_SIZE@/${size}/" \
  "${package}/control.in" >"${root}/DEBIAN/control"
printf '%s\n' "${conffiles[@]}" >"${root}/DEBIAN/conffiles"
install -m 0755 "${package}/prerm" "${root}/DEBIAN/"
for script in postinst postrm; do
  sed -e "s/@FIREFOX_SHA256@/${firefox}/" -e "s/@FIREFOX_EARLIER_SHA256@/${earlier}/" -e "s#@FIREFOX_POLICIES@#${firefox_policies}#" \
    "${package}/${script}" >"${root}/DEBIAN/${script}"
  chmod 755 "${root}/DEBIAN/${script}"
done
! grep -r '@[A-Z0-9_]*@' "${root}/DEBIAN" || fail "a placeholder was not filled in."

# Not zstd, Ubuntu's default, which older versions of Debian cannot unpack.
dpkg-deb --root-owner-group -Zxz --build "${root}" "${out}/vigil-daemon_${version}_${arch}.deb"
