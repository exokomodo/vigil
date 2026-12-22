#!/usr/bin/env bash
set -euo pipefail

patterns=(
  "Co-authored-by trailer crediting Claude" '^[^:]+: [[:space:]]*co-authored-by:.*(claude|anthropic\.com)'
  "Generated-with footer" '^[^:]+: .*generated (with|by) \[?claude'
  "Claude Code session link" 'claude\.ai/code'
  "Commit authored by an Anthropic address" '^commit [0-9a-f]+ (author|committer): .*anthropic\.com'
)

scan() {
  local lines matched="" i hits
  lines="$(tr -d '\r')"
  for ((i = 0; i < ${#patterns[@]}; i += 2)); do
    if hits="$(grep -iE -- "${patterns[i + 1]}" <<<"${lines}")"; then
      matched+="  ${patterns[i]}:"$'\n'"$(sed 's/^/    /' <<<"${hits}")"$'\n'
    fi
  done
  if [[ -n "${matched}" ]]; then
    printf 'Claude attribution found:\n\n%s\n' "${matched}"
    echo "Edit the pull request title or description, or amend the commit and push."
    return 1
  fi
}

if [[ "${1:-}" == "--stdin" ]]; then
  scan
  exit
fi

pr="${1:-}"
if [[ ! "${pr}" =~ ^[0-9]+$ ]]; then
  echo "Usage: $0 <pull request number> | --stdin" >&2
  exit 2
fi

text="$(gh api "repos/{owner}/{repo}/pulls/${pr}" --jq \
  '"title: " + .title, ((.body // "") | split("\n")[] | "description: " + .)')"
commits="$(gh api --paginate "repos/{owner}/{repo}/pulls/${pr}/commits?per_page=100" --jq \
  '.[] | "commit \(.sha[0:8])" as $c
    | "\($c) author: \(.commit.author.name) <\(.commit.author.email)>",
      "\($c) committer: \(.commit.committer.name) <\(.commit.committer.email)>",
      (.commit.message | split("\n")[] | "\($c): " + .)')"

printf '%s\n%s\n' "${text}" "${commits}" | scan
echo "Pull request #${pr} carries no Claude attribution."
