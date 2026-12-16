#!/usr/bin/env bash
# Rebuilds the patched Lombok agent upstream embeds (java/lombok/lombok-<v>-openidea.N.jar)
# from source, following its README:
#   projectlombok/lombok v<v> (the version in the jar's name; its commit pinned below)
#   + PR #4059 (chagong/lombok 2d53548, without its changelog line; 3098f4d only removes that line)
#   + PR #4089 (Rawi01/lombok 7832faa, 3f3a80b)
#   + every java/lombok/patches/*.patch, in the order the README's `git apply` lines give
#   then `ant dist` with Lombok's own unmodified build scripts.
# What upstream changes between distributions is detected, not hard-coded: the jar's name (the one
# lombok-*-openidea.*.jar it ships), the patches (the README's, which must be exactly the patches/
# folder) and the JDK (the README's build environment). The Lombok commits stay pinned by hash, the
# README must still name them, and the Java sources changed must be exactly what they and the
# patches touch. Ant timestamps make the jar differ from upstream's in bytes, so the report
# compares the class files instead.
#
#   build-lombok.sh <upstream-dir> <out-dir>
#   (needs LOMBOK_JAVA_HOME or JAVA_HOME = the JDK the README names, ant, git, python3)
#   build-lombok.sh --jar <upstream-dir>    prints the jar's name
set -euo pipefail

# The one patched Lombok jar upstream ships.
lombok_jar() {
  local jars=("$1"/java/lombok/lombok-*-openidea.*.jar)
  [ "${#jars[@]}" = 1 ] && [ -f "${jars[0]}" ] || { echo "expected one java/lombok/lombok-*-openidea.*.jar, found: ${jars[*]}" >&2; return 1; }
  basename "${jars[0]}"
}
if [ "${1:-}" = --jar ]; then lombok_jar "$(cd "${2:?upstream checkout}" && pwd)"; exit; fi

src="$(cd "${1:?upstream checkout}" && pwd)"
out="$(mkdir -p "${2:?out dir}" && cd "$2" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
readme="$src/java/lombok/README.md"

JAR="$(lombok_jar "$src")"
VERSION="$(sed -E 's/^lombok-(.*)-openidea\.[0-9]+\.jar$/\1/' <<< "$JAR")"
# Lombok release tags we know the commit of; a new base version is a new recipe to review.
case "$VERSION" in
  1.18.48) BASE=b48657c83ce44d027984f539bd36048293ce5e8e ;;
  *) echo "$JAR is based on Lombok $VERSION, whose commit build-lombok.sh doesn't pin yet: review the README and add it" >&2; exit 1 ;;
esac
BASE_TAG="v$VERSION"
PR4059=2d535482a913de46c27d06c5b0b294918ede3f9c
PR4089=(7832faa49b35c839088866daf865384c82cd555f 3f3a80b857a969839ab1baba12767aec4965ac32)

grep -qF "$JAR" "$readme" || { echo "java/lombok/README.md doesn't describe $JAR" >&2; exit 1; }
# The recipe this script follows must still be the one upstream documents.
for c in "$BASE" "$PR4059" "${PR4089[@]}"; do
  grep -q "$c" "$readme" || { echo "java/lombok/README.md no longer names $c: update build-lombok.sh" >&2; exit 1; }
done
# The patches, in the README's order; they must be exactly the patches/ folder.
mapfile -t PATCHES < <(grep -oE 'git apply [^ ]*/java/lombok/patches/[^ ]+\.patch' "$readme" | sed 's|.*/||')
in_folder="$(find "$src/java/lombok/patches" -maxdepth 1 -type f -name '*.patch' -exec basename {} \; 2>/dev/null | LC_ALL=C sort | tr '\n' ' ' || true)"
documented="$(printf '%s\n' "${PATCHES[@]}" | grep . | LC_ALL=C sort | tr '\n' ' ' || true)"
[ "$in_folder" = "$documented" ] || { echo "the README applies [$documented] but patches/ holds [$in_folder]" >&2; exit 1; }
echo "$JAR: Lombok $BASE_TAG + #4059 + #4089 + ${#PATCHES[@]} patches: ${PATCHES[*]}"

export JAVA_HOME="${LOMBOK_JAVA_HOME:-$JAVA_HOME}"
export PATH="$JAVA_HOME/bin:$PATH"
# The class comparison is only exact on the JDK upstream built with (module-info.class records it).
want="$(sed -nE 's/^- Build environment:.*(Temurin|OpenJDK|JDK) ([0-9]+).*/\2/p' "$readme" | head -1)"
have="$(java -version 2>&1 | sed -nE '1s/.*version "([0-9]+).*/\1/p')"
if [ -n "$want" ] && [ "$want" != "$have" ]; then
  echo "::warning::upstream built $JAR with JDK $want; this build uses JDK $have, so module-info.class will differ"
fi

git config --global advice.detachedHead false
lombok="$work/lombok"
git clone -q https://github.com/projectlombok/lombok.git "$lombok"
cd "$lombok"
git config user.name build && git config user.email build@localhost
git checkout -q "$BASE_TAG"
[ "$(git rev-parse HEAD)" = "$BASE" ] || { echo "$BASE_TAG is not $BASE" >&2; exit 1; }
git fetch -q https://github.com/chagong/lombok.git fix-equinox-bundle-wiring
git fetch -q https://github.com/Rawi01/lombok.git eclipse-constructor-call-statement

# PR #4059 without its changelog line (the PR's second commit removes that line again).
git cherry-pick -n "$PR4059" || true
if grep -qv '^doc/changelog' <<< "$(git diff --name-only --diff-filter=U)"; then echo "unexpected conflict in #4059" >&2; exit 1; fi
git checkout "$BASE" -- doc/changelog.markdown
git commit -q -m "PR #4059 (source changes of $PR4059)"
git cherry-pick "${PR4089[@]}"

# Exactly the Java sources the pinned commits and the patches touch, nothing else.
expected="$( {
  git diff --name-only "$BASE" -- '*.java'
  for p in "${PATCHES[@]}"; do sed -nE 's|^\+\+\+ b/(.*\.java)$|\1|p' "$src/java/lombok/patches/$p"; done
} | LC_ALL=C sort -u)"
for p in "${PATCHES[@]}"; do git apply "$src/java/lombok/patches/$p"; done
changed="$(git diff --name-only "$BASE" -- '*.java' | LC_ALL=C sort -u)"
[ "$changed" = "$expected" ] || { printf 'changed sources differ from the recipe:\n%s\nexpected:\n%s\n' "$changed" "$expected" >&2; exit 1; }
git diff --stat "$BASE"

ant -noinput dist
[ -f dist/lombok.jar ] || { echo "ant dist wrote no dist/lombok.jar" >&2; exit 1; }
mkdir -p "$out/java/lombok"
cp dist/lombok.jar "$out/java/lombok/$JAR"

# Compare class files (contents, not timestamps) with upstream's jar.
python3 -I - "$out/java/lombok/$JAR" "$src/java/lombok/$JAR" > "$work/compare" <<'EOF'
import hashlib, sys, zipfile
def classes(path):
    with zipfile.ZipFile(path) as z:
        return {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if n.endswith(('.class', '.SCL.lombok'))}
ours, theirs = classes(sys.argv[1]), classes(sys.argv[2])
differ = sorted(n for n in ours.keys() | theirs.keys() if ours.get(n) != theirs.get(n))
print(f"{len(ours)} classes; {'all identical' if not differ else f'{len(differ)} differ, e.g. ' + ', '.join(differ[:3])}")
EOF
ours="$(shasum -a 256 "$out/java/lombok/$JAR" | cut -d' ' -f1)"
echo "| \`java/lombok/$JAR\` | \`${ours:0:16}…\` | classes: $(cat "$work/compare") |" > "$out/report-lombok.md"
cat "$out/report-lombok.md"
