#!/usr/bin/env bash
# Reuses helper jars from our previous release when nothing that went into them has changed, so
# only the ones whose source or recipe changed are rebuilt.
#
# A jar's key is the hash of: the git tree of upstream's java/<name> (each build reads only its
# own folder), our build script for it, and the JDK (and, for Lombok, Ant) version. Our release
# publishes each jar with java-helpers.json, which records those keys. A jar is reused only when:
#   - its key matches;
#   - java-helpers.json and the jar have build provenance from this repository's openidea.yml on
#     main, on GitHub-hosted runners (gh attestation verify);
#   - the jar's hash is the one java-helpers.json records.
# Anything else is rebuilt. Only releases are read, and only this workflow writes them, after a
# person or a clean vet approved the source.
#
#   reuse-java-helpers.sh keys <upstream-dir>                prints "<name> <key>" for each jar
#   reuse-java-helpers.sh fetch <upstream-dir> <out-dir> <release>
#       puts reused jars in <out>/java/<name>/, starts <out>/report.md and <out>/report-lombok.md
#       with their rows, and lists the jars still to build in <out>/build.txt
#   reuse-java-helpers.sh manifest <upstream-dir> <out-dir> <release-being-built>
#       writes <out>/java-helpers.json for the release
#   (needs gh with GH_TOKEN, jq, java; ant for Lombok's key; GITHUB_REPOSITORY)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="${GITHUB_REPOSITORY:?}"
cmd="${1:?keys|fetch|manifest}"
src="$(cd "${2:?upstream checkout}" && pwd)"

# name, recipe script, jar file (Lombok's is named by its version).
helpers() {
  local n
  for n in java-build java-usages jdbc-bridge junit-runner jvm-inspect kotlin-bridge; do
    echo "$n build-java-helpers.sh openidea-$n.jar"
  done
  echo "lombok build-lombok.sh $("$here/build-lombok.sh" --jar "$src")"
}

key() {
  local name="$1" recipe="$2"
  {
    echo "tree $(git -C "$src" rev-parse "HEAD:java/$name")"
    echo "recipe $(shasum -a 256 "$here/$recipe" | cut -d' ' -f1)"
    # Lombok builds on its own JDK (build-lombok.sh); the others on the default one.
    local jdk="java"
    [ "$name" != lombok ] || jdk="${LOMBOK_JAVA_HOME:-${JAVA_HOME:-}}/bin/java"
    [ -x "$jdk" ] || jdk=java
    echo "java $("$jdk" -version 2>&1 | head -2 | tr '\n' ' ')"
    [ "$name" != lombok ] || echo "ant $(ant -version 2>&1 | head -1)"
  } | shasum -a 256 | cut -d' ' -f1
}

verify() {
  gh attestation verify "$1" --repo "$repo" --signer-workflow "$repo/.github/workflows/openidea.yml" \
    --source-ref refs/heads/main --deny-self-hosted-runners >/dev/null
}

case "$cmd" in
keys)
  helpers | while read -r name recipe _; do echo "$name $(key "$name" "$recipe")"; done
  ;;

fetch)
  out="$(mkdir -p "${3:?out dir}" && cd "$3" && pwd)"
  release="${4:?previous release}"
  prev="$(mktemp -d)"
  trap 'rm -rf "$prev"' EXIT
  echo "| Helper jar | Rebuilt from source | Same bytes as upstream's committed jar |" > "$out/report.md"
  echo "|---|---|---|" >> "$out/report.md"
  : > "$out/report-lombok.md"
  : > "$out/build.txt"
  manifest=""
  if gh release download "$release" -R "$repo" -p java-helpers.json -D "$prev" 2>/dev/null; then
    if verify "$prev/java-helpers.json"; then
      manifest="$prev/java-helpers.json"
    else
      echo "::warning::$release java-helpers.json has no valid provenance; rebuilding every jar"
    fi
  else
    echo "$release has no java-helpers.json; building every jar"
  fi
  helpers | while read -r name recipe jar; do
    k="$(key "$name" "$recipe")"
    entry="$([ -n "$manifest" ] && jq -c --arg n "$name" '.[$n] // empty' "$manifest" || true)"
    if [ -z "$entry" ] || [ "$(jq -r .key <<< "$entry")" != "$k" ] || [ "$(jq -r .jar <<< "$entry")" != "$jar" ]; then
      echo "$name: changed, rebuilding"
      echo "$name" >> "$out/build.txt"
      continue
    fi
    if ! gh release download "$release" -R "$repo" -p "$jar" -D "$prev" ||
      ! verify "$prev/$jar" ||
      [ "$(shasum -a 256 "$prev/$jar" | cut -d' ' -f1)" != "$(jq -r .sha256 <<< "$entry")" ]; then
      echo "::warning::$name: $release's $jar didn't verify; rebuilding"
      echo "$name" >> "$out/build.txt"
      continue
    fi
    mkdir -p "$out/java/$name"
    cp "$prev/$jar" "$out/java/$name/$jar"
    report="$([ "$name" = lombok ] && echo report-lombok.md || echo report.md)"
    echo "$(jq -r .row <<< "$entry"); reused from the build for $(jq -r .built_for <<< "$entry") |" >> "$out/$report"
    jq -c --arg n "$name" '{($n): .}' <<< "$entry" > "$out/java/$name/reused.json"
    echo "$name: unchanged since $(jq -r .built_for <<< "$entry"), reused"
  done
  ;;

manifest)
  out="$(cd "${3:?out dir}" && pwd)"
  release="${4:?release being built}"
  helpers | while read -r name recipe jar; do
    f="$out/java/$name/$jar"
    [ -f "$f" ] || { echo "no $f" >&2; exit 1; }
    if [ -f "$out/java/$name/reused.json" ]; then
      cat "$out/java/$name/reused.json"
    else
      # The jar's row in the build report, without the closing pipe, so a reuse can extend it.
      row="$(grep -h -F "\`java/$name/$jar\`" "$out/report.md" "$out/report-lombok.md" | head -1 | sed 's/ |$//')"
      [ -n "$row" ] || { echo "no report row for $name" >&2; exit 1; }
      jq -cn --arg n "$name" --arg jar "$jar" --arg key "$(key "$name" "$recipe")" --arg row "$row" --arg rel "$release" \
        --arg sha "$(shasum -a 256 "$f" | cut -d' ' -f1)" '{($n): {jar: $jar, key: $key, sha256: $sha, row: $row, built_for: $rel}}'
    fi
  done | jq -s add > "$out/java-helpers.json"
  # Reuse records are only for writing the manifest; nothing else should ship them.
  rm -f "$out"/java/*/reused.json
  jq . "$out/java-helpers.json"
  ;;
*) echo "usage: $0 keys|fetch|manifest ..." >&2; exit 1 ;;
esac
