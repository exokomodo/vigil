#!/bin/sh
# Today's screen time for the panel of Xfce, whose plugin "Generic Monitor" runs a command and shows what it prints.
#
#   screen-time.sh        prints the ring, the numbers for the pointer, and what a click runs
#   screen-time.sh chart  opens the chart
#
# All of it comes from `vigil-daemon usage-today`, and the daemon decides which account gets numbers.

here=$(dirname "$(realpath "$0")")
kind=ring
[ "${1:-}" != chart ] || kind=chart
# Only the user can read this directory. Without it nothing is written, and the ring is unknown.
picture="${XDG_RUNTIME_DIR:-/nonexistent}/vigil-${kind}.svg"
answer="${picture}.$$"

# The plugin waits for the command and shows the old ring until it ends, so it must not hang.
timeout --kill-after=2 10 vigil-daemon usage-today --svg "${kind}" 2>/dev/null >"${answer}"
status=$?
# The numbers in words, if this is a whole picture. They are escaped, so no name of a limit can be taken for one of the
# tags below.
words=$(sed -n ':a;N;$!ba;s/^<svg .*<desc>\([^<]*[^<[:space:]][^<]*\)<\/desc>.*<\/svg>$/\1/p' "${answer}" 2>/dev/null)

# The plugin does not make a picture fit, and the ring is higher than an ordinary panel.
fit() { sed '1s/ width="32" height="32"/ width="20" height="20"/' "$1" >"${picture}"; }

if [ "${status}" -ne 0 ] || [ -z "${words}" ] || ! fit "${answer}"; then
  case ${status} in
    124 | 125 | 126 | 127 | 137) words='vigil-daemon did not answer' ;;
  esac
  words="Screen time today: unknown
${words:-vigil-daemon gave no numbers}"
  # Cut off at the edges it still says the same.
  fit "${here}/unknown.svg" 2>/dev/null || picture="${here}/unknown.svg"
fi
rm -f "${answer}"

if [ "${kind}" = chart ]; then
  exec xdg-open "${picture}"
fi
echo "<img>${picture}</img><click>'${here}/screen-time.sh' chart</click><tool>${words}</tool>"
