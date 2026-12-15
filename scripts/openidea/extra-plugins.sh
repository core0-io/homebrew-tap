#!/usr/bin/env bash
# Plugins we build alongside the official ones, from repositories listed in extra-plugins.txt:
#   <owner/repo> <branch or tag> <publisher id> <publisher name>
# Each is vetted like upstream (pattern scan, OSV, supply chain) from the commit last approved
# (versions.json .openidea.extra_plugins["<owner/repo>"].vetted, from $VERSIONS when set) to the one
# resolved for this run,
# built against the SDK of the vetted upstream commit, and signed with our key as its publisher.
#
#   extra-plugins.sh resolve                    JSON list: repo, ref, commit, vetted, publisher, name, dir
#   extra-plugins.sh vet <extras-json> <osv-scanner> <out>
#       writes <out>/extra/<dir>/… and <out>/extra.md; prints "<holding> <deps-code>"
#   extra-plugins.sh fetch <extras-json> <upstream-dir>
#       puts each at plugins/extra/<dir>, building against the upstream checkout's SDK
#   extra-plugins.sh publishers                 --publisher arguments for sign_plugins.py
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
list="$here/extra-plugins.txt"
versions="${VERSIONS:-$here/../../versions.json}"
UPSTREAM_GIT="https://github.com/${UPSTREAM:-l0ng-ai/openidea}"

entries() { grep -v '^\s*#' "$list" | awk 'NF >= 4'; }
# An empty repository for <commit>'s object format (SHA-1, or SHA-256 for 64-digit ids).
init_for() { git init -q --object-format="$([ "${#2}" = 64 ] && echo sha256 || echo sha1)" "$1"; }

case "${1:?resolve|vet|fetch|publishers}" in
resolve)
  entries | while read -r repo ref publisher name; do
    commit="$(git ls-remote "https://github.com/$repo.git" "refs/heads/$ref" "refs/tags/$ref^{}" "refs/tags/$ref" | head -1 | cut -f1)"
    [ -n "$commit" ] || { echo "$repo: no $ref" >&2; exit 1; }
    vetted="$(jq -r --arg r "$repo" '.openidea.extra_plugins[$r].vetted // ""' "$versions")"
    jq -cn --arg repo "$repo" --arg ref "$ref" --arg commit "$commit" --arg vetted "$vetted" --arg publisher "$publisher" \
      --arg name "$name" '{repo: $repo, ref: $ref, commit: $commit, vetted: $vetted, publisher: $publisher, name: $name,
        dir: ($repo | split("/")[1])}'
  done | jq -sc .
  ;;

vet)
  extras="${2:?extras json}" osv="${3:?osv-scanner}" out="${4:?out dir}"
  holding=0 deps=0
  echo "## Extra plugins" > "$out/extra.md"
  while read -r e; do
    repo="$(jq -r .repo <<< "$e")" commit="$(jq -r .commit <<< "$e")" dir="$(jq -r .dir <<< "$e")"
    base="$(jq -r .vetted <<< "$e")"
    src="$(mktemp -d)" o="$out/extra/$dir"
    mkdir -p "$o"
    init_for "$src" "$commit"
    git -C "$src" fetch -q --depth 1 "https://github.com/$repo.git" "$commit" ${base:+"$base"}
    git -C "$src" -c advice.detachedHead=false checkout -q "$commit"
    python3 -I "$here/vet.py" --repo "$src" --head "$commit" ${base:+--base "$base"} --config "$here/vet" --out "$o" >/dev/null
    python3 -I "$here/vet_supply.py" --repo "$src" --head "$commit" ${base:+--base "$base"} --config "$here/vet" --out "$o" \
      --sdk-git "$UPSTREAM_GIT" >/dev/null
    code=0
    "$here/vet-deps.sh" "$osv" "$src" "$o" >/dev/null || code=$?
    case "$code" in 0 | 10 | 20) ;; *) exit "$code" ;; esac
    [ "$code" -le "$deps" ] || deps="$code"
    n="$(jq .holding "$o/findings.json")" s="$(jq '.findings | length' "$o/supply.json")"
    holding=$((holding + n + s))
    # A plugin's first vet covers all of it: a person approves it as the baseline.
    [ -n "$base" ] || holding=$((holding + 1))
    {
      echo
      echo "### [\`$repo\`](https://github.com/$repo) @ \`${commit:0:12}\` ($([ -n "$base" ] && echo "changes since \`${base:0:12}\`" || echo "first vet: the whole plugin"))"
      echo
      echo "$n scanner findings hold the build, $s supply-chain findings, advisories: $(case "$code" in 0) echo passed;; 10) echo "need approval";; 20) echo "**malicious package**";; esac)."
      echo
      sed -E 's/^(##+) /\1## /' "$o/destinations.md" "$o/supply-overview.md" "$o/supply.md" "$o/deps.md" "$o/report.md"
    } >> "$out/extra.md"
    rm -rf "$src"
  done < <(jq -c '.[]' "$extras")
  echo "$holding $deps"
  ;;

fetch)
  extras="${2:?extras json}" up="$(cd "${3:?upstream dir}" && pwd)"
  while read -r e; do
    repo="$(jq -r .repo <<< "$e")" commit="$(jq -r .commit <<< "$e")" dir="$(jq -r .dir <<< "$e")"
    dest="$up/plugins/extra/$dir"
    rm -rf "$dest" && mkdir -p "$dest"
    init_for "$dest" "$commit"
    git -C "$dest" fetch -q --depth 1 "https://github.com/$repo.git" "$commit"
    git -C "$dest" -c advice.detachedHead=false checkout -q "$commit"
    [ "$(git -C "$dest" rev-parse HEAD)" = "$commit" ]
    rm -rf "$dest/.git" "$dest/dist" "$dest/target"
    # Build against the SDK of the vetted upstream commit, whatever the plugin pins.
    sed -E -i.bak 's|^openidea-plugin[[:space:]]*=[[:space:]]*\{[^}]*\}|openidea-plugin = { path = "../../../sdk/rust/openidea-plugin" }|' "$dest/Cargo.toml"
    rm -f "$dest/Cargo.toml.bak"
    grep -qx 'openidea-plugin = { path = "../../../sdk/rust/openidea-plugin" }' "$dest/Cargo.toml" ||
      { echo "$repo: no openidea-plugin dependency line to point at the SDK" >&2; exit 1; }
    echo "$repo @ $commit -> plugins/extra/$dir"
  done < <(jq -c '.[]' "$extras")
  ;;

publishers)
  printf -- '--publisher\nopenidea=OpenIDEA\n'
  entries | while read -r _ _ publisher name; do printf -- '--publisher\n%s=%s\n' "$publisher" "$name"; done
  ;;
*) echo "usage: $0 resolve|vet|fetch|publishers" >&2; exit 1 ;;
esac
