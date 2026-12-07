#!/usr/bin/env bash
# Prints rust=, node= and pnpm= from upstream's mise.toml (GITHUB_OUTPUT format), so we build
# with the versions upstream tests with. Fails if any is missing.
#
#   toolchain.sh <upstream-dir>
set -euo pipefail
mise="${1:?upstream checkout}/mise.toml"

rust="$(sed -nE 's/^rust = \{ version = "([^"]+)".*/\1/p' "$mise")"
node="$(sed -nE 's/^node = "([^"]+)"/\1/p' "$mise")"
pnpm="$(sed -nE 's/^"npm:pnpm" = "([^"]+)"/\1/p' "$mise")"
for v in rust node pnpm; do
  [ -n "${!v}" ] || { echo "toolchain.sh: no $v version in $mise" >&2; exit 1; }
done
printf 'rust=%s\nnode=%s\npnpm=%s\n' "$rust" "$node" "$pnpm"
