#!/usr/bin/env bash
# Only publish updates produced from the current main snapshot.
set -euo pipefail

remote_head() {
  local line
  line=$(git ls-remote --exit-code origin refs/heads/main) || return 1
  printf '%s\n' "${line%%$'\t'*}"
}

base=$(git rev-parse HEAD)
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
if [ "${JP_OUTCOME:-}" = success ]; then
  git add -- japan.yaml history.json pool.json
fi
if [ "${KR_OUTCOME:-}" = success ]; then
  git add -- korea.yaml history-kr.json pool-kr.json
fi
if git diff --cached --quiet; then
  echo "No changes"
  exit 0
fi

current=$(remote_head)
if [ "$current" != "$base" ]; then
  echo "::notice::Main advanced during update; stale results discarded. Next run will use current main."
  exit 0
fi

git commit -m "Update successful VPN Gate country subscriptions"
published=$(git rev-parse HEAD)
# Ordinary fast-forward push is the final race guard. Never force or rebase stale snapshots.
if git push origin HEAD:refs/heads/main; then
  echo "Published $published"
else
  current=$(remote_head)
  if [ "$current" = "$published" ]; then
    echo "Published $published (verified remote after push response)"
  elif [ "$current" != "$base" ]; then
    echo "::notice::Main advanced during push; stale results discarded. Next run will use current main."
  else
    echo "::error::Subscription push failed without a concurrent main update."
    exit 1
  fi
fi
