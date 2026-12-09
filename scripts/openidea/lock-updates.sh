#!/usr/bin/env bash
# Moves dependencies with a fixed OSV advisory to their newest compatible version, by changing
# upstream's lockfiles only (cargo update -p / pnpm update --lockfile-only). No manifest changes,
# no code changes: a dependency whose fix is outside the version range upstream asks for stays.
#
#   lock-updates.sh <upstream-checkout> <deps.json> <out>
#   (deps.json from vet-deps.sh; needs cargo, and pnpm for npm lockfiles; EXCLUDE: space-separated
#   package names to leave at upstream's version)
#
# Runs no dependency or upstream code: cargo and pnpm only resolve versions (pnpm with scripts
# and the pnpmfile disabled). Writes <out>/lock-updates.patch (lockfiles only, possibly empty) and
# <out>/lock-updates.md. The vet then checks the patch like any upgrade; the builds apply it and,
# if a build fails with it, build again with upstream's lockfiles.
set -euo pipefail

up="$(cd "${1:?upstream checkout}" && pwd)"
deps="${2:?deps.json}"
out="$(mkdir -p "${3:?out dir}" && cd "$3" && pwd)"
log="$out/lock-updates.log"
: > "$log"

# The packages to move, per lockfile: those with an advisory that has a fixed version.
fixable="$(jq -r '.[] | select(.fixed) | .package as $p | .files[] | "\(.)\t\($p)"' "$deps" | sort -u)"

export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"  # resolving needs no particular toolchain
while IFS=$'\t' read -r lock pkg; do
  [ -n "$lock" ] || continue
  dir="$(dirname "$up/$lock")"
  name="${pkg%@*}" version="${pkg##*@}"
  case " ${EXCLUDE:-} " in *" $name "*) echo "skipping $name (excluded)" >> "$log"; continue ;; esac
  case "$lock" in
  *Cargo.lock)
    echo "cargo update -p $name@$version ($lock)" >> "$log"
    cargo update -q --manifest-path "$dir/Cargo.toml" -p "$name@$version" >> "$log" 2>&1 ||
      echo "  could not update: kept $version" >> "$log"
    ;;
  *pnpm-lock.yaml)
    echo "pnpm update $name ($lock)" >> "$log"
    ws=()
    [ "$dir" = "$up" ] || ws=(--ignore-workspace)
    # Indirect dependencies too (--depth Infinity); package.json ranges kept (--no-save); nothing
    # runs: no scripts, no pnpmfile.
    (cd "$dir" && pnpm update "$name" --no-save --lockfile-only --ignore-scripts --ignore-pnpmfile --depth Infinity \
      "${ws[@]}" --reporter=append-only) >> "$log" 2>&1 ||
      echo "  could not update: kept $version" >> "$log"
    ;;
  esac
done <<< "$fixable"

# Only lockfiles may change: if anything else did, no fixes at all (the build uses upstream's).
dropped=""
others="$(git -C "$up" status --porcelain --untracked-files=all | awk '{print $2}' | grep -vE '(^|/)(Cargo\.lock|pnpm-lock\.yaml)$' || true)"
if [ -n "$others" ]; then
  dropped="the updates also changed $(tr '\n' ' ' <<< "$others")"
  echo "::warning::dependency fixes dropped: $dropped"
  git -C "$up" checkout -q -- .
  git -C "$up" clean -qfd
fi
git -C "$up" diff --no-ext-diff --no-textconv --binary > "$out/lock-updates.patch"

# What moved: old -> new versions per lockfile.
{
  echo "## Dependency fixes beyond upstream"
  echo
  if [ -n "$dropped" ]; then
    echo "**Dropped:** $dropped; the build uses upstream's lockfiles."
  elif [ ! -s "$out/lock-updates.patch" ]; then
    echo "No lockfile changes: no advisory has a fix within the versions upstream allows."
  else
    echo "Lockfile-only updates to dependencies with a fixed advisory (the builds use them, and fall back to upstream's lockfiles if a build fails):"
    echo
    echo "| Lockfile | Package | From | To |"
    echo "|---|---|---|---|"
    python3 -I - "$up" <<'EOF'
import subprocess, sys, re, tomllib
up = sys.argv[1]
files = subprocess.run(["git", "-C", up, "diff", "--name-only"], capture_output=True, text=True, check=True).stdout.split()
key = re.compile(r"^  '?((?:@[^/@'\s]+/)?[^@'\s]+)@([^'(\s]+)[^']*'?:\s*$")
def versions(text, path):
    if path.endswith("Cargo.lock"):
        return {(p["name"], p["version"]) for p in tomllib.loads(text).get("package", [])}
    out, section = set(), None
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.rstrip(":")
        elif section == "packages" and (m := key.match(line)):
            out.add((m.group(1), m.group(2)))
    return out
for f in files:
    old = versions(subprocess.run(["git", "-C", up, "show", f"HEAD:{f}"], capture_output=True, text=True, check=True).stdout, f)
    new = versions(open(f"{up}/{f}").read(), f)
    gone, came = old - new, new - old
    for name in sorted({n for n, _ in gone | came}):
        a = ", ".join(sorted(v for n, v in gone if n == name)) or "-"
        b = ", ".join(sorted(v for n, v in came if n == name)) or "-"
        print(f"| `{f}` | {name} | {a} | {b} |")
EOF
  fi
} > "$out/lock-updates.md"
cat "$out/lock-updates.md"
