#!/usr/bin/env bash
# The vet's dependency fixes: lockfile-only updates for advisories with a fix (lock-updates.sh),
# checked like any upgrade (vet_supply.py, then OSV again). A package whose update is flagged is
# left at upstream's version and the rest are checked again; what passes is kept.
#
#   vet-fixes.sh <upstream-checkout at $SHA> <osv-scanner> <vet-dir>
#   (env SHA; ALL_LOCKFILES=1 checks every lockfile, as for plugins; writes <vet-dir>/lock-updates.patch and lock-updates.md, <vet-dir>/fixes/)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
up="${1:?upstream checkout}" osv="${2:?osv-scanner}" vet="${3:?vet dir}"
: "${SHA:?}"
exclude="" notes=""

for attempt in 1 2 3; do
  git -C "$up" -c advice.detachedHead=false checkout -q -f "$SHA"
  git -C "$up" clean -qfd
  EXCLUDE="$exclude" "$here/lock-updates.sh" "$up" "$vet/deps.json" "$vet" > /dev/null
  [ -s "$vet/lock-updates.patch" ] || break
  git -C "$up" -c user.name=vet -c user.email=vet@localhost -c commit.gpgsign=false commit -qam "dependency fixes"
  rm -rf "$vet/fixes"
  python3 -I "$here/vet_supply.py" --repo "$up" --base "$SHA" --head "$(git -C "$up" rev-parse HEAD)" \
    --config "$here/vet" --out "$vet/fixes" ${ALL_LOCKFILES:+--all-lockfiles} > /dev/null
  code=0
  "$here/vet-deps.sh" "$osv" "$up" "$vet/fixes" > /dev/null || code=$?
  # Packages to leave out: those a supply-chain finding names, and any with a held advisory.
  flagged="$( {
    jq -r '.findings[] | .detail | split(" ")[0]' "$vet/fixes/supply.json"
    [ "$code" -lt 10 ] || jq -r '.[] | select(.holds) | .package | sub("@[^@]*$"; "")' "$vet/fixes/deps.json"
  } | sort -u | while read -r p; do
    # A package already left at upstream's version keeps its advisory there: not a new flag.
    case " $exclude " in *" $p "*) ;; *) echo "$p" ;; esac
  done | tr '\n' ' ')"
  [ -n "${flagged// /}" ] || break
  notes+="- left at upstream's version, flagged by the checks: ${flagged% }"$'\n'
  exclude+=" $flagged"
  if [ "$attempt" -eq 3 ]; then
    : > "$vet/lock-updates.patch"
    printf '## Dependency fixes beyond upstream\n\nNone applied: the fixes were still flagged after three rounds.\n' > "$vet/lock-updates.md"
  fi
done
git -C "$up" -c advice.detachedHead=false checkout -q -f "$SHA"

{
  if [ -n "$notes" ]; then echo; echo "$notes"; fi
  if [ -s "$vet/lock-updates.patch" ] && [ -f "$vet/fixes/supply.md" ]; then
    echo "<details><summary>Checks on the kept fixes</summary>"; echo
    sed 's/^## /### /' "$vet/fixes/supply.md"; echo
    echo "Advisories left after the fixes:"; echo; sed '1d' "$vet/fixes/deps.md"; echo
    echo "</details>"
  fi
} >> "$vet/lock-updates.md"
cat "$vet/lock-updates.md"
