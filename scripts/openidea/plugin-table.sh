#!/usr/bin/env bash
# The release notes' plugin table: each plugin we follow, its source commit, and whether a package
# for it is in <dist>, the plugin store's new contents (a plugin that didn't build is left out).
#
#   plugin-table.sh <extras-json> <dist-dir>
set -euo pipefail

extras="${1:?extras json}" dist="${2:?dist dir}"
echo "  | Plugin | Source | In the store |"
echo "  |---|---|---|"
jq -r '.[] | [(if .id != "" then .id else .repo end), .repo, .commit, (.ref // ""), .publisher, .id] | @tsv' "$extras" |
  while IFS=$'\t' read -r label repo commit ref publisher id; do
    pattern="$dist/$publisher.*.oiplugin"
    [ -z "$id" ] || pattern="$dist/$id-*.oiplugin"
    state="yes"
    compgen -G "$pattern" > /dev/null || state="**no** (didn't build; see the build run)"
    echo "  | \`$label\` | [\`$repo\`](https://github.com/$repo/tree/$commit) ${ref:+$ref }\`${commit:0:12}\` | $state |"
  done
