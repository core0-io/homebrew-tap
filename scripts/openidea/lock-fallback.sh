#!/usr/bin/env bash
# Runs a build (the script on stdin) with the vet's dependency fixes applied to upstream's
# lockfiles. If that build fails, it tries again with fewer fixes rather than none: the Rust fixes
# only (Cargo.lock), then the npm fixes only (pnpm-lock.yaml), and last upstream's own lockfiles.
# One fix that breaks the build (say an npm package whose new types upstream's code doesn't
# type-check against) then costs only the fixes of its own kind. Nothing else is changed.
#
#   lock-fallback.sh <upstream-dir> <lock-updates.patch> <<'EOF'
#   ...build commands...
#   EOF
#
# Sets the step output `locks` to updated, rust-only, npm-only, upstream (no fixes to apply) or
# upstream-fallback.
set -euo pipefail

up="${1:?upstream checkout}"
patch="$(cd "$(dirname "${2:?patch file}")" && pwd)/$(basename "$2")"
script="$(cat)"
out="${GITHUB_OUTPUT:-/dev/null}"

build() { bash -euo pipefail -c "$script"; }
done_with() { echo "locks=$1" >> "$out"; exit 0; }
count() { grep -cE "^\+\+\+ b/(.*/)?$1\$" "$patch" || true; }

if [ ! -s "$patch" ]; then
  build
  done_with upstream
fi
if ! git -C "$up" apply --check "$patch" 2> /dev/null; then
  echo "::warning::the dependency fixes don't apply to this checkout; building with upstream's lockfiles"
  build
  done_with upstream
fi

rust="$(count 'Cargo\.lock')" npm="$(count 'pnpm-lock\.yaml')"
cargo_only=(--include='*Cargo.lock')
npm_only=(--include='*pnpm-lock.yaml')

git -C "$up" apply "$patch"
echo "building with the dependency fixes: $rust Cargo.lock and $npm pnpm-lock.yaml files updated"
build && done_with updated
git -C "$up" apply -R "$patch"

# Fewer fixes: one kind at a time (when both kinds are in the patch; with one kind, the full
# patch was already that kind).
if [ "$rust" -gt 0 ] && [ "$npm" -gt 0 ]; then
  echo "::warning::the build failed with all the dependency fixes; building again with the Rust fixes only"
  git -C "$up" apply "${cargo_only[@]}" "$patch"
  build && done_with rust-only
  git -C "$up" apply -R "${cargo_only[@]}" "$patch"

  echo "::warning::the build failed with the Rust fixes; building again with the npm fixes only"
  git -C "$up" apply "${npm_only[@]}" "$patch"
  build && done_with npm-only
  git -C "$up" apply -R "${npm_only[@]}" "$patch"
fi

echo "::warning::the build failed with the dependency fixes; building again with upstream's lockfiles"
build
done_with upstream-fallback
