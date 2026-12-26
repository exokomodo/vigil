#!/usr/bin/env bash
# Every feature in the inventory has an ID of its own. Two branches can each take the next free one.
set -euo pipefail

readonly FEATURES="${1:-docs/architecture/features.md}"

ids="$(sed -nE 's/^\| (F-[0-9]+) \|.*/\1/p' "${FEATURES}")"
if [[ -z "${ids}" ]]; then
  echo "error: no feature IDs in ${FEATURES}" >&2
  exit 1
fi

duplicates="$(sort <<<"${ids}" | uniq -d)"
if [[ -n "${duplicates}" ]]; then
  echo "error: more than one feature in ${FEATURES} has the ID" ${duplicates} >&2
  echo "Give the one that is not on main yet the next free number in the file." >&2
  exit 1
fi
