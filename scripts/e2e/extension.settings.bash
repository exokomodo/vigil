# shellcheck shell=bash
# What extension.bash and browser-daemon.bash share. They source this file.

# Put ${work}/settings where the browser, chromium or firefox, reads the settings of this machine. That is only so in the
# mount namespace of the caller, so the settings of this machine are neither used nor changed.
use_own_settings() {
  local settings parent
  case $1 in
    chromium) settings=/etc/chromium ;;
    firefox) settings=/usr/lib/mozilla ;;
    *) return 2 ;;
  esac
  mkdir -p "${work}/settings" "${work}/empty" "${work}/added" "${work}/overlay"
  # A machine without the directory gets one that only this namespace has.
  if [[ ! -d ${settings} ]]; then
    parent=$(dirname "${settings}")
    mount -t overlay overlay -o "lowerdir=${parent},upperdir=${work}/added,workdir=${work}/overlay" "${parent}"
    mkdir "${settings}"
  fi
  mount --bind "${work}/settings" "${settings}"
  # Policies of this machine for Firefox are somewhere else.
  [[ $1 != firefox || ! -d /etc/firefox ]] || mount --bind "${work}/empty" /etc/firefox
}
