#!/usr/bin/env bash
# Rebuilds, from source, the six helper jars upstream commits pre-built under java/ and embeds in
# the app (include_bytes!). Each is built with upstream's own java/<name>/build.py against
# dependencies fetched from their official hosts and checked against upstream's pinned
# checksums (build-dependencies.sha256) and the hosts' published ones.
#
# Every build is meant to be reproducible, so each result is compared byte for byte with the jar
# upstream committed, and the result goes in the report. Either way, ours is the one used.
#
#   build-java-helpers.sh <upstream-dir> <out-dir> [<name>...]
#   (needs JAVA_HOME = a JDK 25, python3, curl; writes <out-dir>/java/<name>/<jar> and adds a row
#   per jar to <out-dir>/report.md. Builds the named jars, or all six.)
set -euo pipefail

src="$(cd "${1:?upstream checkout}" && pwd)"
out="$(mkdir -p "${2:?out dir}" && cd "$2" && pwd)"
shift 2
only=" $* "
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

JDTLS_VERSION=1.63.0
MAVEN_VERSION=3.9.11
MAVEN_CENTRAL=https://repo1.maven.org/maven2

fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

# JDT LS: the Eclipse milestone named by latest.txt, checked against Eclipse's .sha256.
jdtls_tgz="$(curl -fsSL "https://download.eclipse.org/jdtls/milestones/$JDTLS_VERSION/latest.txt")"
fetch "https://download.eclipse.org/jdtls/milestones/$JDTLS_VERSION/$jdtls_tgz" "$work/jdtls.tgz"
echo "$(curl -fsSL "https://download.eclipse.org/jdtls/milestones/$JDTLS_VERSION/$jdtls_tgz.sha256")  $work/jdtls.tgz" | shasum -a 256 -c -
mkdir "$work/jdtls" && tar -xzf "$work/jdtls.tgz" -C "$work/jdtls"

# Maven: from Apache's archive, checked against Apache's .sha512.
maven_tgz="apache-maven-$MAVEN_VERSION-bin.tar.gz"
fetch "https://archive.apache.org/dist/maven/maven-3/$MAVEN_VERSION/binaries/$maven_tgz" "$work/maven.tgz"
echo "$(curl -fsSL "https://archive.apache.org/dist/maven/maven-3/$MAVEN_VERSION/binaries/$maven_tgz.sha512" | cut -d' ' -f1)  $work/maven.tgz" | shasum -a 512 -c -
tar -xzf "$work/maven.tgz" -C "$work"
maven="$work/apache-maven-$MAVEN_VERSION"

# JUnit jars for junit-runner: from Maven Central into a private repository (build.py checks the pins).
export MAVEN_REPO="$work/m2"
while read -r _ path; do
  mkdir -p "$MAVEN_REPO/$(dirname "$path")"
  fetch "$MAVEN_CENTRAL/$path" "$MAVEN_REPO/$path"
done < "$src/java/junit-runner/build-dependencies.sha256"

# java-usages and jvm-inspect compile against JDT LS but their build.py doesn't check it: check
# the plugins against their pins here. (java-build and kotlin-bridge check their own.)
for name in java-usages jvm-inspect; do
  (cd "$work/jdtls" && shasum -a 256 -c --quiet "$src/java/$name/build-dependencies.sha256") ||
    { echo "JDT LS $jdtls_tgz differs from java/$name/build-dependencies.sha256" >&2; exit 1; }
done

export PATH="$JAVA_HOME/bin:$PATH"
java -version 2>&1 | head -1

[ -s "$out/report.md" ] || {
  echo "| Helper jar | Rebuilt from source | Same bytes as upstream's committed jar |"
  echo "|---|---|---|"
} > "$out/report.md"

build() {
  local name="$1" jar="$2"; shift 2
  [ "$only" = "  " ] || [[ "$only" == *" $name "* ]] || return 0
  local dir="$src/java/$name"
  cp "$dir/$jar" "$work/upstream-$jar"
  rm "$dir/$jar"
  (cd "$dir" && python3 -I build.py "$@")
  [ -f "$dir/$jar" ] || { echo "java/$name/build.py did not write $jar" >&2; exit 1; }
  mkdir -p "$out/java/$name"
  cp "$dir/$jar" "$out/java/$name/$jar"
  local ours theirs same
  ours="$(shasum -a 256 "$dir/$jar" | cut -d' ' -f1)"
  theirs="$(shasum -a 256 "$work/upstream-$jar" | cut -d' ' -f1)"
  same=$([ "$ours" = "$theirs" ] && echo "yes" || echo "**no** (ours \`${ours:0:16}…\`, upstream \`${theirs:0:16}…\`)")
  echo "| \`java/$name/$jar\` | \`${ours:0:16}…\` | $same |" >> "$out/report.md"
  echo "$name: $jar rebuilt; identical to upstream: ${same%% *}"
}

build java-build    openidea-java-build.jar    "$maven"
build java-usages   openidea-java-usages.jar   "$work/jdtls"
build jdbc-bridge   openidea-jdbc-bridge.jar
build junit-runner  openidea-junit-runner.jar
build jvm-inspect   openidea-jvm-inspect.jar   "$work/jdtls"
build kotlin-bridge openidea-kotlin-bridge.jar "$work/jdtls" "$maven"

for name in $only; do
  [ -f "$out/java/$name/openidea-$name.jar" ] || { echo "unknown helper jar: $name" >&2; exit 1; }
done
cat "$out/report.md"
