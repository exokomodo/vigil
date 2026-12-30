#!/usr/bin/env bash
# Checks that each extension of a built iPhone app has the class that iOS starts it with. The build does not notice when
# Info.plist names a class that is not there, and iOS would only fail to start the extension.
#
# Usage: check-ios-app.bash Vigil.app
set -euo pipefail

app=${1:?Usage: check-ios-app.bash Vigil.app}
expected=4
found=0
for extension in "${app}"/PlugIns/*.appex; do
  class=$(/usr/libexec/PlistBuddy -c "Print :NSExtension:NSExtensionPrincipalClass" "${extension}/Info.plist")
  program=$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "${extension}/Info.plist")
  module=${class%%.*}
  name=${class#*.}
  # How Swift writes module.name for the Objective-C runtime
  symbol="_TtC${#module}${module}${#name}${name}"
  grep -q "${symbol}" "${extension}/${program}" || {
    echo "Error: ${extension##*/} has no class ${class}." >&2
    exit 1
  }
  echo "${extension##*/} starts with ${class}."
  found=$((found + 1))
done
[[ ${found} -eq ${expected} ]] || {
  echo "Error: the app has ${found} extensions and not ${expected}." >&2
  exit 1
}
