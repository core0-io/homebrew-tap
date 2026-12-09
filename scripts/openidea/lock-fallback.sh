#!/usr/bin/env bash
# Runs a build (the script on stdin) with the vet's dependency fixes applied to upstream's
# lockfiles; if that build fails, reverts them and runs it again with upstream's own lockfiles.
# Nothing else is changed either way.
#
#   lock-fallback.sh <upstream-dir> <lock-updates.patch> <<'EOF'
#   ...build commands...
#   EOF
#
# Sets the step output `locks` to updated, upstream (no fixes to apply) or upstream-fallback.
set -euo pipefail

up="${1:?upstream checkout}"
patch="$(cd "$(dirname "${2:?patch file}")" && pwd)/$(basename "$2")"
script="$(cat)"
out="${GITHUB_OUTPUT:-/dev/null}"

used=upstream
if [ -s "$patch" ]; then
  if git -C "$up" apply --check "$patch" 2>/dev/null; then
    git -C "$up" apply "$patch"
    used=updated
    echo "building with the dependency fixes: $(git -C "$up" diff --name-only -- '*Cargo.lock' '*pnpm-lock.yaml' | wc -l | tr -d ' ') lockfiles updated"
  else
    echo "::warning::the dependency fixes don't apply to this checkout; building with upstream's lockfiles"
  fi
fi
if bash -euo pipefail -c "$script"; then
  echo "locks=$used" >> "$out"
  exit 0
fi
[ "$used" = updated ] || exit 1
echo "::warning::the build failed with the dependency fixes; building again with upstream's lockfiles"
git -C "$up" apply -R "$patch"
bash -euo pipefail -c "$script"
echo "locks=upstream-fallback" >> "$out"
