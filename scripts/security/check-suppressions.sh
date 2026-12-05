#!/usr/bin/env bash
# Checks the scanner ignore files used by .github/workflows/security-scan.yml:
#   - every entry has an id, a reason and a review date that has not passed
#   - Grype entries are limited to findings without a fix (fix-state)
#   - every ignored id appears in a table row of the "Known vulnerabilities"
#     section of SECURITY.md
#
# Usage: check-suppressions.sh [repo-root]
# Exit codes: 0 ok, 1 policy violation, 2 missing or unparsable input.
# Requires mikefarah yq (preinstalled on GitHub-hosted runners) and jq.
set -euo pipefail

root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
grype_file="$root/.grype.yaml"
trivy_file="$root/.trivyignore.yaml"
policy_file="$root/SECURITY.md"

for f in "$grype_file" "$trivy_file" "$policy_file"; do
  if [ ! -r "$f" ]; then
    echo "ERROR: missing $f" >&2
    exit 2
  fi
done

# Normalise both files to one {file, id, reason, review_by, fix_ok} per entry.
if ! grype_entries="$(yq -o=json '.' "$grype_file" | jq -c '
      (.ignore // [])[]
      | {file: ".grype.yaml", id: (.vulnerability // ""), reason: (.reason // ""),
         review_by: (.review_by // ""),
         fix_ok: ((.["fix-state"] // "") | IN("not-fixed", "wont-fix", "unknown"))}')"; then
  echo "ERROR: could not parse $grype_file" >&2
  exit 2
fi
if ! trivy_entries="$(yq -o=json '.' "$trivy_file" | jq -c '
      [.vulnerabilities, .misconfigurations, .secrets, .licenses]
      | map(. // []) | add | .[]
      | {file: ".trivyignore.yaml", id: (.id // ""), reason: (.statement // ""),
         review_by: (.expired_at // ""), fix_ok: true}')"; then
  echo "ERROR: could not parse $trivy_file" >&2
  exit 2
fi

# Table rows of the "Known vulnerabilities" section only.
rows="$(awk '/^## /{on = ($0 == "## Known vulnerabilities")} on && /^\|/' "$policy_file")"

today="$(date -u +%F)"
failed=0
count=0

fail() {
  echo "ERROR: $1" >&2
  failed=1
}

while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  count=$((count + 1))
  file="$(jq -r '.file' <<<"$entry")"
  id="$(jq -r '.id' <<<"$entry")"
  reason="$(jq -r '.reason' <<<"$entry")"
  review_by="$(jq -r '.review_by' <<<"$entry")"

  if [ -z "$id" ]; then
    fail "$file: entry without a vulnerability id: $entry"
    continue
  fi
  [ -n "$reason" ] || fail "$file: $id has no reason"
  if ! [[ "$review_by" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2} ]]; then
    fail "$file: $id has no review date (YYYY-MM-DD)"
  elif [[ "${review_by:0:10}" < "$today" ]]; then
    fail "$file: $id review date $review_by has passed"
  fi
  [ "$(jq -r '.fix_ok' <<<"$entry")" = "true" ] ||
    fail "$file: $id needs fix-state: not-fixed, wont-fix or unknown"
  # Match the whole id, so CVE-2026-1234 is not satisfied by CVE-2026-12345.
  grep -qE "(^|[^A-Za-z0-9-])${id//./\\.}([^A-Za-z0-9-]|$)" <<<"$rows" ||
    fail "$file: $id is not listed in SECURITY.md \"Known vulnerabilities\""
done <<<"$grype_entries
$trivy_entries"

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "suppressions: $count entries, all documented and in date"
