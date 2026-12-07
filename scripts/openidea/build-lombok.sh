#!/usr/bin/env bash
# Rebuilds the patched Lombok agent upstream embeds (java/lombok/lombok-<v>-openidea.N.jar)
# from source, following its README:
#   projectlombok/lombok v1.18.48
#   + PR #4059 (chagong/lombok 2d53548, without its changelog line; 3098f4d only removes that line)
#   + PR #4089 (Rawi01/lombok 7832faa, 3f3a80b)
#   + java/lombok/patches/builder-compact-constructor.patch
#   then `ant dist` with Lombok's own unmodified build scripts.
# Every commit is pinned by hash, and the changed Java sources must be exactly the ones the README
# lists. Ant timestamps make the jar differ from upstream's in bytes, so the report compares the
# class files instead.
#
#   build-lombok.sh <upstream-dir> <out-dir>    (needs JAVA_HOME = a JDK 25, ant, git, python3)
set -euo pipefail

src="$(cd "${1:?upstream checkout}" && pwd)"
out="$(mkdir -p "${2:?out dir}" && cd "$2" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

JAR=lombok-1.18.48-openidea.3.jar
BASE_TAG=v1.18.48
BASE=b48657c83ce44d027984f539bd36048293ce5e8e
PR4059=2d535482a913de46c27d06c5b0b294918ede3f9c
PR4089=(7832faa49b35c839088866daf865384c82cd555f 3f3a80b857a969839ab1baba12767aec4965ac32)

[ -f "$src/java/lombok/$JAR" ] || { echo "upstream no longer ships $JAR: update build-lombok.sh" >&2; exit 1; }
# The recipe this script follows must still be the one upstream documents.
for c in "$BASE" "$PR4059" "${PR4089[@]}"; do
  grep -q "$c" "$src/java/lombok/README.md" || { echo "java/lombok/README.md no longer names $c: update build-lombok.sh" >&2; exit 1; }
done

export PATH="$JAVA_HOME/bin:$PATH"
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
git diff --name-only --diff-filter=U | grep -qv '^doc/changelog' && { echo "unexpected conflict in #4059" >&2; exit 1; }
git checkout "$BASE" -- doc/changelog.markdown
git commit -q -m "PR #4059 (source changes of $PR4059)"
git cherry-pick "${PR4089[@]}"
git apply "$src/java/lombok/patches/builder-compact-constructor.patch"

# Exactly the Java sources the README lists, nothing else.
changed="$(git diff --name-only "$BASE" -- '*.java' | sed "s|.*/||" | LC_ALL=C sort | tr '\n' ' ')"
expected="EclipseHandlerUtil.java HandleBuilder.java HandleConstructor.java HandleFieldNameConstants.java HandleNonNull.java HandleSneakyThrows.java HandleStandardException.java HandleSuperBuilder.java HandleUtilityClass.java PatchFixesHider.java PatchFixesHiderTest.java TestEclipse.java "
[ "$changed" = "$expected" ] || { echo "changed sources differ from the README: $changed" >&2; exit 1; }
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
