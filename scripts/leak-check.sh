#!/usr/bin/env bash
# Fails if the tree contains things that must never be published: private network addresses,
# personal paths, key material, or patterns the maintainers keep private.
# Extra patterns (one regex per line) can be given in $LEAK_PATTERNS, e.g. from a CI secret,
# so private hostnames never have to be written in this public file.
set -euo pipefail
cd "$(dirname "$0")/.."
patterns=(
  '\b(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}\b'   # private IPv4
  '/(Users|home)/[A-Za-z0-9._-]+/'                                                      # personal paths
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  '\b(ghp|gho|github_pat|glpat|xox[bpa])_[A-Za-z0-9_]{10,}'                             # tokens
)
if [[ -n "${LEAK_PATTERNS:-}" ]]; then
  while IFS= read -r p; do [[ -n "$p" ]] && patterns+=("$p"); done <<< "$LEAK_PATTERNS"
fi
status=0
for p in "${patterns[@]}"; do
  if git ls-files -z 2>/dev/null | xargs -0 grep -nIE -- "$p" 2>/dev/null; then status=1; fi
done
exit $status
