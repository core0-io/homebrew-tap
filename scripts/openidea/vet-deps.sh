#!/usr/bin/env bash
# Checks the dependencies of everything we build against OSV (osv.dev): RustSec, GitHub
# advisories, and OpenSSF's malicious-packages feed.
#
#   scripts/openidea/vet-deps.sh <osv-scanner> <upstream-checkout> <out-dir>
#
# Writes <out>/deps.json and <out>/deps.md. Exit 0: nothing holds the release. Exit 10: an
# unaccepted advisory scored 7.0+ (needs approval). Exit 20: a known-malicious package (MAL-),
# which blocks the release outright. Lockfiles of tests and fixtures are not scanned: we don't
# build them. An npm package that only devDependencies bring in (test, lint and build tools,
# pnpm_dev_only.py) is listed as dev-only and doesn't hold: the front end is bundled from what
# `dependencies` reach. A malicious one still blocks: dev tools run during the build.
set -euo pipefail

osv="${1:?osv-scanner binary}"
up="$(cd "${2:?upstream checkout}" && pwd)"
out="${3:?output dir}"
here="$(cd "$(dirname "$0")" && pwd)"
accepted="$here/vet/accepted-advisories.txt"
mkdir -p "$out"

# ALL_LOCKFILES=1 (a plugin repository): every Cargo.lock and pnpm-lock.yaml outside tests and
# examples, and none at all means no dependencies (a theme) rather than an error.
args=()
if [ "${ALL_LOCKFILES:-}" = 1 ]; then
  while read -r f; do args+=(-L "$up/$f"); done < <(git -C "$up" ls-files '*Cargo.lock' '*pnpm-lock.yaml' 'Cargo.lock' 'pnpm-lock.yaml' |
    grep -Ev '(^|/)(tests?|fixtures|examples|e2e|benches|docs?)/' | sort -u)
  if [ "${#args[@]}" = 0 ]; then
    echo '[]' > "$out/deps.json"
    printf '## Dependencies (OSV)\n\nNo lockfiles: no dependencies to check.\n' > "$out/deps.md"
    cat "$out/deps.md"
    exit 0
  fi
else
  while read -r f; do args+=(-L "$up/$f"); done < <(git -C "$up" ls-files Cargo.lock pnpm-lock.yaml \
    'plugins/official/*/Cargo.lock' 'plugins/official/*/web-src/pnpm-lock.yaml' 'sdk/**/Cargo.lock' | sort -u)
fi
[ "${#args[@]}" -gt 0 ] || { echo "no lockfiles found" >&2; exit 1; }
# osv-scanner exits 1 when it finds anything; only >1 is an error.
"$osv" scan source --format json "${args[@]}" > "$out/osv.json" 2> "$out/osv.log" || [ $? -eq 1 ]

grep -v '^#' "$accepted" | awk 'NF {print $1}' > "$out/accepted.txt"
# {lockfile: [name@version only devDependencies reach]} for the pnpm lockfiles scanned.
pnpm_locks=()
for ((i = 1; i < ${#args[@]}; i += 2)); do
  case "${args[$i]}" in *pnpm-lock.yaml) pnpm_locks+=("${args[$i]#"$up/"}") ;; esac
done
if [ "${#pnpm_locks[@]}" -gt 0 ]; then
  (cd "$up" && python3 -I "$here/pnpm_dev_only.py" "${pnpm_locks[@]}") > "$out/dev-only.json"
else
  echo '{}' > "$out/dev-only.json"
fi
jq --arg up "$up/" --rawfile acc "$out/accepted.txt" --slurpfile dev "$out/dev-only.json" '
  ($acc | split("\n") | map(select(length > 0))) as $accepted
  | [.results[]? | (.source.path | ltrimstr($up)) as $file | .packages[]? | .package as $p | (.vulnerabilities // []) as $vulns
     | .groups[]? | .ids as $ids
     | {ids, score: ((.max_severity // "") | tonumber? // null), package: "\($p.name)@\($p.version)", ecosystem: $p.ecosystem, file: $file,
        fixed: ([$vulns[] | select(.id as $i | $ids | index($i)) | .affected[]? | select(.package.name == $p.name)
                 | .ranges[]?.events[]? | .fixed // empty] | unique | join(", ") | select(. != "") // null)}]
  | group_by(.ids[0] + .package) | map(.[0] + {files: map(.file)} | del(.file))
  | map(. + {malicious: any(.ids[]; startswith("MAL-")), accepted: any(.ids[]; IN($accepted[]))})
  | map(. as $a | . + {dev_only: ($a.ecosystem == "npm" and all($a.files[]; ($dev[0][.] // []) | index($a.package) != null))})
  | map(. + {holds: (.malicious or ((.score // 0) >= 7 and (.accepted | not) and (.dev_only | not)))})
  | sort_by(-(.score // 0))' "$out/osv.json" > "$out/deps.json"

{
  echo "## Dependencies (OSV)"
  echo
  echo "$(jq length "$out/deps.json") advisories in $(( ${#args[@]} / 2 )) lockfiles;" \
    "$(jq '[.[]|select(.malicious)]|length' "$out/deps.json") malicious," \
    "$(jq '[.[]|select(.holds and (.malicious|not))]|length' "$out/deps.json") need approval."
  echo
  if [ "$(jq length "$out/deps.json")" -gt 0 ]; then
    echo "| | Score | Advisory | Package | Lockfiles |"
    echo "|---|---|---|---|---|"
    jq -r '.[] | "| \(if .malicious then "🛑 malicious" elif .holds then "⚠️ needs approval" elif .accepted then "accepted" elif .dev_only then "dev-only" else "" end) | \(.score // "–") | \(.ids|join(", ")) | `\(.package)` | \(.files|length) |"' "$out/deps.json"
  fi
} > "$out/deps.md"

if jq -e 'any(.[]; .malicious)' "$out/deps.json" >/dev/null; then exit 20; fi
if jq -e 'any(.[]; .holds)' "$out/deps.json" >/dev/null; then exit 10; fi
