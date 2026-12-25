#!/usr/bin/env bash
# Writes the upgrade fixtures of a release with that release's own code.
#
#   scripts/generate-upgrade-fixtures.bash v0.2.0
#
# Checks out the tag in a temporary worktree, runs scripts/upgrade-fixtures/<tag>.rs there as a
# test of vigil-daemon, and copies what it writes to crates/vigil-server/tests/fixtures/<tag>/.
# The worktree and its build directory are removed afterwards, whatever happens.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

usage() {
  echo "usage: $0 <release tag>, for example: $0 v0.2.0" >&2
  exit 2
}

[[ $# -eq 1 && $1 != -* ]] || usage
tag=$1
generator="scripts/upgrade-fixtures/${tag}.rs"
out="crates/vigil-server/tests/fixtures/${tag}"

if [[ ! -f ${generator} ]]; then
  echo "${generator} does not exist. Write one that drives ${tag} the way an install would; see docs/upgrades.md." >&2
  exit 1
fi
if ! git rev-parse --verify --quiet "refs/tags/${tag}" >/dev/null; then
  echo "There is no tag ${tag}. Run \`git fetch --tags\` first." >&2
  exit 1
fi

work=$(mktemp -d)
cleanup() {
  git worktree remove --force "${work}/checkout" 2>/dev/null || true
  git worktree prune
  rm -rf "${work}"
}
trap cleanup EXIT

git worktree add --detach --quiet "${work}/checkout" "${tag}"
cp "${generator}" "${work}/checkout/crates/vigil-daemon/tests/write_upgrade_fixtures.rs"
mkdir -p "${work}/out"
(
  cd "${work}/checkout"
  CARGO_TARGET_DIR="${work}/target" VIGIL_FIXTURE_OUT="${work}/out" \
    cargo test --locked -p vigil-daemon --test write_upgrade_fixtures -- --nocapture
)

if [[ -e "${work}/out/vigil.db-wal" ]]; then
  echo "The generator left a write-ahead log, so vigil.db is incomplete. Close every connection before it returns." >&2
  exit 1
fi

rm -rf "${out}"
mkdir -p "${out}"
cp "${work}/out/"* "${out}/"
echo "Wrote ${out}:"
ls -l "${out}"
