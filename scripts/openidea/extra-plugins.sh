#!/usr/bin/env bash
# Plugins we build besides upstream's own, from two lists:
#   extra-plugins.txt          <owner/repo> <branch or tag> <publisher id> <publisher name>
#                              (repositories we follow directly, e.g. a colleague's plugin)
#   marketplace-plugins.txt    plugin ids from upstream's community registry, resolved by
#                              marketplace.py to the release tag of their newest version
# Each is vetted like upstream (pattern scan, OSV, supply chain) from the commit last approved
# (versions.json .openidea.extra_plugins[<key>].vetted, from $VERSIONS when set; the key is the
# repository for extra-plugins.txt and the plugin id for the registry) to the one resolved for this
# run, built against the SDK of the vetted upstream commit, and signed with our key as its
# publisher. A plugin that can't be built safely (no lockfile, an SDK dependency we can't point at
# the vetted SDK) is left out with a warning rather than failing the release.
#
#   extra-plugins.sh resolve                    JSON list: key, id, repo, ref, commit, vetted,
#                                               publisher, name, dir, subdir
#   extra-plugins.sh vet <extras-json> <osv-scanner> <out>
#       writes <out>/extra/<dir>/… and <out>/extra.md; prints "<holding> <deps-code>"
#   extra-plugins.sh fetch <extras-json> <upstream-dir>
#       puts each at plugins/extra/<dir>, building against the upstream checkout's SDK
#   extra-plugins.sh publishers [<extras-json>] --publisher arguments for sign_plugins.py
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
list="$here/extra-plugins.txt"
versions="${VERSIONS:-$here/../../versions.json}"
UPSTREAM_GIT="https://github.com/${UPSTREAM:-l0ng-ai/openidea}"
SDK_DEP='openidea-plugin = { path = "../../../sdk/rust/openidea-plugin" }'

entries() { grep -v '^\s*#' "$list" | awk 'NF >= 4'; }
# An empty repository for <commit>'s object format (SHA-1, or SHA-256 for 64-digit ids).
init_for() { git init -q --object-format="$([ "${#2}" = 64 ] && echo sha256 || echo sha1)" "$1"; }

case "${1:?resolve|vet|fetch|publishers}" in
resolve)
  {
    entries | while read -r repo ref publisher name; do
      commit="$(git ls-remote "https://github.com/$repo.git" "refs/heads/$ref" "refs/tags/$ref^{}" "refs/tags/$ref" | head -1 | cut -f1)"
      [ -n "$commit" ] || { echo "$repo: no $ref" >&2; exit 1; }
      vetted="$(jq -r --arg r "$repo" '.openidea.extra_plugins[$r].vetted // ""' "$versions")"
      jq -cn --arg repo "$repo" --arg ref "$ref" --arg commit "$commit" --arg vetted "$vetted" --arg publisher "$publisher" \
        --arg name "$name" '{key: $repo, id: "", repo: $repo, ref: $ref, commit: $commit, vetted: $vetted, publisher: $publisher,
          name: $name, dir: ($repo | split("/")[1]), subdir: ""}'
    done
    if [ -s "$here/marketplace-plugins.txt" ]; then
      python3 -I "$here/marketplace.py" --list "$here/marketplace-plugins.txt" --versions "$versions" | jq -c '.[]'
    fi
  } | jq -sc .
  ;;

vet)
  extras="${2:?extras json}" osv="${3:?osv-scanner}" out="${4:?out dir}"
  holding=0 deps=0
  declare -A seen=()
  echo "## Extra plugins" > "$out/extra.md"
  while read -r e; do
    repo="$(jq -r .repo <<< "$e")" commit="$(jq -r .commit <<< "$e")" dir="$(jq -r .dir <<< "$e")"
    base="$(jq -r .vetted <<< "$e")" label="$(jq -r 'if .id != "" then "\(.id) \(.version // "")" else .repo end' <<< "$e")"
    # Several registry plugins can share one repository and commit: vet it once.
    if [ -n "${seen["$repo $commit $base"]:-}" ]; then
      printf '\n### %s: same repository and commit as %s, vetted above\n' "$label" "${seen["$repo $commit $base"]}" >> "$out/extra.md"
      continue
    fi
    seen["$repo $commit $base"]="$label"
    src="$(mktemp -d)" o="$out/extra/$dir"
    mkdir -p "$o"
    init_for "$src" "$commit"
    git -C "$src" fetch -q --depth 1 "https://github.com/$repo.git" "$commit" ${base:+"$base"}
    git -C "$src" -c advice.detachedHead=false checkout -q "$commit"
    python3 -I "$here/vet.py" --repo "$src" --head "$commit" ${base:+--base "$base"} --config "$here/vet" --out "$o" >/dev/null
    python3 -I "$here/vet_supply.py" --repo "$src" --head "$commit" ${base:+--base "$base"} --config "$here/vet" --out "$o" \
      --sdk-git "$UPSTREAM_GIT" --all-lockfiles >/dev/null
    code=0
    ALL_LOCKFILES=1 "$here/vet-deps.sh" "$osv" "$src" "$o" >/dev/null || code=$?
    case "$code" in 0 | 10 | 20) ;; *) exit "$code" ;; esac
    [ "$code" -le "$deps" ] || deps="$code"
    n="$(jq .holding "$o/findings.json")" s="$(jq '.findings | length' "$o/supply.json")"
    holding=$((holding + n + s))
    # A plugin's first vet covers all of it: a person approves it as the baseline.
    [ -n "$base" ] || holding=$((holding + 1))
    {
      echo
      echo "### $label: [\`$repo\`](https://github.com/$repo/tree/$commit) @ \`${commit:0:12}\` ($([ -n "$base" ] && echo "changes since \`${base:0:12}\`" || echo "first vet: the whole repository"))"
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
    repo="$(jq -r .repo <<< "$e")" commit="$(jq -r .commit <<< "$e")" dir="$(jq -r .dir <<< "$e")" sub="$(jq -r .subdir <<< "$e")"
    dest="$up/plugins/extra/$dir" src="$(mktemp -d)"
    leave_out() { echo "::warning::$dir ($repo @ ${commit:0:12}): $1; it is left out of this release"; rm -rf "$dest" "$src"; }
    init_for "$src" "$commit"
    git -C "$src" fetch -q --depth 1 "https://github.com/$repo.git" "$commit"
    git -C "$src" -c advice.detachedHead=false checkout -q "$commit"
    [ "$(git -C "$src" rev-parse HEAD)" = "$commit" ]
    rm -rf "$dest" && mkdir -p "$(dirname "$dest")"
    if [ ! -f "$src/${sub:+$sub/}plugin.toml" ]; then leave_out "no plugin.toml in ${sub:-the repository root}"; continue; fi
    cp -R "$src/${sub:+$sub/}." "$dest"
    rm -rf "$src" "$dest/.git" "$dest/dist" "$dest/target" "$dest/node_modules"
    # A web page built from web-src/ is rebuilt here; a committed web/ without one is the source
    # itself (vetted like the rest of the repository) and stays.
    [ ! -f "$dest/web-src/package.json" ] || rm -rf "$dest/web"
    if [ -f "$dest/Cargo.toml" ]; then
      # Only the dependency versions the vet saw: a component needs its own lockfile.
      [ -f "$dest/Cargo.lock" ] || { leave_out "no Cargo.lock next to its Cargo.toml (a workspace member?)"; continue; }
      # Build against the SDK of the vetted upstream commit, whatever the plugin pins.
      sed -E -i.bak "s|^openidea-plugin[[:space:]]*=[[:space:]]*\\{[^}]*\\}|$SDK_DEP|" "$dest/Cargo.toml"
      rm -f "$dest/Cargo.toml.bak"
      grep -qxF "$SDK_DEP" "$dest/Cargo.toml" || { leave_out "no openidea-plugin dependency line to point at the vetted SDK"; continue; }
    fi
    if [ -f "$dest/web-src/package.json" ] && [ ! -f "$dest/web-src/pnpm-lock.yaml" ]; then
      leave_out "its web page has no pnpm-lock.yaml"; continue
    fi
    echo "$repo @ ${commit:0:12}${sub:+ ($sub)} -> plugins/extra/$dir"
  done < <(jq -c '.[]' "$extras")
  ;;

publishers)
  printf -- '--publisher\nopenidea=OpenIDEA\n'
  if [ -n "${2:-}" ]; then
    jq -r '[.[] | {publisher, name}] | unique_by(.publisher)[] | "--publisher\n\(.publisher)=\(.name)"' "$2"
  else
    entries | while read -r _ _ publisher name; do printf -- '--publisher\n%s=%s\n' "$publisher" "$name"; done
  fi
  ;;
*) echo "usage: $0 resolve|vet|fetch|publishers" >&2; exit 1 ;;
esac
