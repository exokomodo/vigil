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

# What Xfce says about its looks. If it does not answer, the picture is for a dark panel and text of the ordinary size.
setting() { timeout --kill-after=1 2 xfconf-query --channel "$1" --property "$2" 2>/dev/null; }
theme=$(setting xsettings /Net/ThemeName)
# A panel can be dark although the windows are light. The chart opens in a window.
[ "${kind}" = chart ] || [ "$(setting xfce4-panel /panels/dark-mode)" != true ] || theme=dark
unknown=${here}/unknown.svg
set --
case ${theme} in
  '' | *[Dd]ark* | *[Bb]lack*) ;;
  *)
    unknown=${here}/unknown-light.svg
    set -- --light
    ;;
esac
if [ "${kind}" = chart ]; then
  # Text is larger with more dots per inch than 96, or with a larger font than 10 points, as in "Sans 14".
  scale=$({ setting xsettings /Xft/DPI || echo; setting xsettings /Gtk/FontName; } | LC_ALL=C awk '
    NR == 1 && $1 + 0 > 0 { dpi = $1 }
    NR == 2 && $NF + 0 > 0 { size = $NF }
    END {
      scale = (dpi ? dpi : 96) / 96 * (size ? size : 10) / 10
      if (scale < 0.5) scale = 0.5
      if (scale > 4) scale = 4
      printf "%.2f", scale
    }')
  set -- "$@" --text-scale "${scale:-1}"
fi

# The plugin waits for the command and shows the old ring until it ends, so it must not hang.
timeout --kill-after=2 10 vigil-daemon usage-today --svg "${kind}" "$@" 2>/dev/null >"${answer}"
status=$?
# The numbers in words, if this is a whole picture. They are escaped, so no name of a limit can be taken for one of the
# tags below.
words=$(sed -n ':a;N;$!ba;s/^<svg .*<desc>\([^<]*[^<[:space:]][^<]*\)<\/desc>.*<\/svg>$/\1/p' "${answer}" 2>/dev/null)

# The plugin does not make a picture fit, and the ring is higher than an ordinary panel.
fit() { sed '1s/ width="32" height="32"/ width="20" height="20"/' "$1" >"${picture}"; }

if [ "${status}" -ne 0 ] || [ -z "${words}" ] || ! fit "${answer}"; then
  case ${status} in
    124 | 125 | 126 | 127 | 137) words='Vigil did not answer. If this stays, tell your ally.' ;;
  esac
  words="Screen time today: unknown
${words:-Vigil gave no numbers. If this stays, tell your ally.}"
  # Cut off at the edges it still says the same.
  fit "${unknown}" 2>/dev/null || picture="${unknown}"
fi
rm -f "${answer}"

if [ "${kind}" = chart ]; then
  exec xdg-open "${picture}"
fi
echo "<img>${picture}</img><click>'${here}/screen-time.sh' chart</click><tool>${words}</tool>"
