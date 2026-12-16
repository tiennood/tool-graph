#!/usr/bin/env bash
# Git pre-receive hook: block pushes containing toolgraph-sec 'block' verdicts
set -euo pipefail
TMPDIR_HOOK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_HOOK"' EXIT

while read -r oldrev newrev refname; do
  [ "$newrev" = "0000000000000000000000000000000000000000" ] && continue
  git archive "$newrev" | tar -x -C "$TMPDIR_HOOK"
  for f in $(git diff-tree --no-commit-id --name-only -r "$newrev"); do
    [ -f "$TMPDIR_HOOK/$f" ] || continue
    verdict=$(tool-graph auto-deep "$TMPDIR_HOOK/$f" --json | python3 -c "import sys,json; print(json.load(sys.stdin)['verdict']['decision'])")
    if [ "$verdict" = "block" ]; then
      echo "REJECTED by toolgraph-sec ($refname): $f" >&2
      exit 1
    fi
  done
done
