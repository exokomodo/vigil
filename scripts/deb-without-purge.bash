# Turns the scripts of the Debian packages into those of a package manager that has no purge. build-arch.bash and
# build-rpm.bash read it, with the package in `name`, after build-deb.bash or build-server-deb.bash wrote to `work` with
# --files, and with a function `fail`. Sets the version, machine and glibc that these found out, and for the daemon also
# conffiles, firefox_policies, firefox and earlier.
# shellcheck shell=bash disable=SC2034,SC2154

version='' machine='' glibc='' conffiles=() firefox_policies='' firefox='' earlier=''
# shellcheck source=/dev/null
. "${work}/values"

# Where these systems have the licence texts.
licenses="${work}/files/usr/share/licenses"
mkdir -p "${licenses}"
mv "${work}/files/usr/share/doc/${name}" "${licenses}/"
mv "${licenses}/${name}/copyright" "${licenses}/${name}/LICENSE"
rmdir "${work}/files/usr/share/doc"

# Prints the functions of without-purge.in.
#
#   scripts_without_purge <command that removes the package> <ending of the changed files that the tool keeps>
scripts_without_purge() {
  local debian="crates/${name}/deb" script chromium_sha256='' settings_sha256=''
  # What the scripts tell people to run.
  for script in postinst prerm postrm; do
    sed -e "s/apt purge vigil-daemon/$1/" -e 's/purge the package first/remove the package first/' \
      -e 's/and then run: dpkg --configure -a/and then install this version again/' \
      "${debian}/${script}" >"${work}/${script}"
  done
  ! grep -nE '^[^#]*(\<(apt|apt-get|dpkg)\>|purge the package)' "${work}"/{postinst,prerm,postrm} >&2 ||
    fail "a script tells people to use a tool of Debian. Translate it in deb-without-purge.bash."

  # The package of the server has no such files.
  if [[ ${name} == vigil-daemon ]]; then
    chromium_sha256=$(cd "${work}/files" && sha256sum "${conffiles[@]#/}" | cut -d ' ' -f 1 | sort -u | paste -sd ' ')
    settings_sha256=$(sha256sum "${debian}/daemon.env" | cut -d ' ' -f 1)
  fi
  sed -e "/^@POSTINST@\$/{r ${work}/postinst" -e 'd}' -e "/^@PRERM@\$/{r ${work}/prerm" -e 'd}' \
    -e "/^@POSTRM@\$/{r ${work}/postrm" -e 'd}' "${debian}/without-purge.in" |
    sed -e "s/@FIREFOX_SHA256@/${firefox}/" -e "s/@FIREFOX_EARLIER_SHA256@/${earlier}/" \
      -e "s#@FIREFOX_POLICIES@#${firefox_policies}#" -e "s#@CHROMIUM_POLICIES@#${conffiles[*]}#" \
      -e "s/@CHROMIUM_SHA256@/${chromium_sha256}/" -e "s/@SETTINGS_SHA256@/${settings_sha256}/" \
      -e "s/@KEPT@/$2/" >"${work}/scripts"
  ! grep -n '@[A-Z0-9_]*@' "${work}/scripts" >&2 || fail "a placeholder was not filled in."
  bash -n "${work}/scripts" || fail "the scripts are no valid shell."
  cat "${work}/scripts"
}
