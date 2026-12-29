#!/usr/bin/env bash
# Puts our rebuilt helper jars in place of the pre-built ones upstream commits under java/,
# before anything embeds them. Fails if upstream commits a jar we didn't rebuild.
#
#   use-java-helpers.sh <upstream-dir> <helpers-dir>   (helpers-dir from build-java-helpers.sh
#                                                       and build-lombok.sh: java/<name>/<jar>)
set -euo pipefail

src="$(cd "${1:?upstream checkout}" && pwd)"
helpers="$(cd "${2:?helpers dir}" && pwd)"

n=0
while read -r jar; do
  # patch.sh deletes the jars of features it turns off (Android Preview): nothing embeds them.
  [ -e "$src/$jar" ] || { echo "skipped $jar (removed by patch.sh)"; continue; }
  [ -f "$helpers/$jar" ] || { echo "upstream commits $jar, which we don't rebuild: update the java-helpers job" >&2; exit 1; }
  cp "$helpers/$jar" "$src/$jar"
  echo "replaced $jar ($(shasum -a 256 "$src/$jar" | cut -c1-16)…)"
  n=$((n + 1))
done < <(git -C "$src" ls-files 'java/*.jar' 'java/**/*.jar')
[ "$n" -gt 0 ] || { echo "no committed jars under java/: upstream changed, check use-java-helpers.sh" >&2; exit 1; }
echo "$n helper jars replaced with our builds"
