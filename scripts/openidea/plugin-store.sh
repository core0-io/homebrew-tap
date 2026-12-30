#!/usr/bin/env bash
# The plugin store: the release openidea-plugins of this repository, with the newest signed package
# of each plugin, the index the app reads and the store's manifest (plugin_store.py explains the
# reuse). Only this workflow writes it, from main, after the source was vetted; a manifest or
# package is only used when its build provenance says so (gh attestation verify).
#
#   plugin-store.sh manifest <dir>
#       puts the store's plugins.json in <dir> and prints its path, or prints nothing (no store yet,
#       or a manifest without valid provenance: then every plugin is rebuilt)
#   plugin-store.sh packages <plan> <dir>
#       puts the store's plugins.json and the packages the plan reuses in <dir>, provenance checked
#   plugin-store.sh prepare <dist> <plan>
#       writes <dist>/SHA256SUMS, and lists the files to upload in <dist>.uploads (with their
#       checksums, for the attestation, in <dist>.uploads.sha256); fails if publishing would undo
#       another run's update
#   plugin-store.sh publish <dist>
#       uploads them, deletes packages the new manifest no longer has, and rewrites the notes
#   (needs gh with GH_TOKEN, jq, python3; GITHUB_REPOSITORY)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="${GITHUB_REPOSITORY:?}"
STORE=openidea-plugins

verify() {
  gh attestation verify "$1" --repo "$repo" --signer-workflow "$repo/.github/workflows/openidea.yml" \
    --source-ref refs/heads/main --deny-self-hosted-runners >/dev/null
}

# The store's verified manifest in $1, or nothing.
manifest() {
  local dir="$1"
  mkdir -p "$dir"
  gh release view "$STORE" -R "$repo" >/dev/null 2>&1 || { echo "no plugin store yet" >&2; return 0; }
  if ! gh release download "$STORE" -R "$repo" -p plugins.json -D "$dir" --clobber 2>/dev/null; then
    echo "::warning::the plugin store has no plugins.json; every plugin is rebuilt" >&2
    return 0
  fi
  if ! verify "$dir/plugins.json"; then
    echo "::warning::the plugin store's plugins.json has no valid provenance; every plugin is rebuilt" >&2
    rm -f "$dir/plugins.json"
    return 0
  fi
  echo "$dir/plugins.json"
}

case "${1:?manifest|packages|prepare|publish}" in
manifest)
  manifest "${2:?dir}"
  ;;

packages)
  plan="${2:?plan}" dir="$(mkdir -p "${3:?dir}" && cd "$3" && pwd)"
  mapfile -t reused < <(jq -r '.plugins | to_entries[] | select(.value.reuse) | .key' "$plan")
  [ "${#reused[@]}" -gt 0 ] || { echo "nothing reused"; exit 0; }
  m="$(manifest "$dir")"
  [ -n "$m" ] || { echo "::error::the plan reuses plugins but the store's manifest can't be read or verified"; exit 1; }
  [ "$(sha256sum "$m" | cut -d' ' -f1)" = "$(jq -r .store_sha256 "$plan")" ] ||
    { echo "::error::the store's manifest changed since the plan; rerun"; exit 1; }
  for key in "${reused[@]}"; do
    file="$(jq -r --arg k "$key" '.plugins[$k].file' "$m")"
    gh release download "$STORE" -R "$repo" -p "$file" -D "$dir" --clobber
    verify "$dir/$file" || { echo "::error::$file in the plugin store has no valid provenance"; exit 1; }
  done
  echo "${#reused[@]} reused packages fetched"
  ;;

prepare)
  dist="$(cd "${2:?dist}" && pwd)" plan="${3:?plan}"
  cur="$(mktemp -d)"
  m="$(manifest "$cur")"
  (cd "$dist" && rm -f SHA256SUMS && sha256sum ./*.oiplugin plugins-index.json plugins.json | sed 's| \./| |' > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS)
  python3 -I "$here/plugin_store.py" uploads --dist "$dist" --store "$m" --plan "$plan" > "$dist.uploads"
  (cd "$dist" && xargs sha256sum < "$dist.uploads") > "$dist.uploads.sha256"
  echo "to upload:"; cat "$dist.uploads"
  ;;

publish)
  dist="$(cd "${2:?dist}" && pwd)"
  if ! gh release view "$STORE" -R "$repo" >/dev/null 2>&1; then
    gh release create "$STORE" -R "$repo" --title "OpenIDEA plugins" --notes "Plugin store (being filled)." --latest=false
  fi
  mapfile -t files < <(sed "s|^|$dist/|" "$dist.uploads")
  # Packages first, the index and manifest last: an app never reads an index whose packages aren't there yet.
  mapfile -t packages < <(printf '%s\n' "${files[@]}" | grep '\.oiplugin$' || true)
  [ "${#packages[@]}" = 0 ] || gh release upload "$STORE" -R "$repo" "${packages[@]}" --clobber
  gh release upload "$STORE" -R "$repo" "$dist/plugins-index.json" "$dist/plugins.json" "$dist/SHA256SUMS" --clobber
  gh release view "$STORE" -R "$repo" --json assets -q '.assets[].name' > "$dist.assets"
  python3 -I "$here/plugin_store.py" stale --dist "$dist" --assets "$dist.assets" | while read -r a; do
    echo "removing $a"
    gh release delete-asset "$STORE" "$a" -R "$repo" --yes
  done
  python3 -I "$here/plugin_store.py" notes --dist "$dist" > "$dist.notes"
  gh release edit "$STORE" -R "$repo" --notes-file "$dist.notes"
  ;;
*) echo "usage: $0 manifest|packages|prepare|publish ..." >&2; exit 1 ;;
esac
