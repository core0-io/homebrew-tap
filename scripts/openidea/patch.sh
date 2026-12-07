#!/usr/bin/env bash
# Applies our changes to an upstream l0ng-ai/openidea checkout before building.
# Every patch is checked afterwards: if upstream moves the code we patch, the build fails
# instead of quietly shipping an unpatched app.
#
#   patch.sh <upstream-dir> <our-repo> <version> <server-pubkey>
#
# After this, the app downloads nothing from l0ng-ai or cnb.cool by itself:
#   updates          -> none (Homebrew updates it)
#   plugin index     -> our release of this version (official plugins we build and sign)
#   openidea-server  -> our release of this version (servers we build and sign)
set -euo pipefail

src="${1:?upstream checkout}"
repo="${2:?our repo, owner/name}"
version="${3:?version}"
server_pubkey="${4:?server public key}"

releases="https://github.com/${repo}/releases/download"
index_url="${releases}/openidea-v${version}/plugins-index.json"

conf="$src/src-tauri/tauri.conf.json"
market="$src/crates/ide-host/src/plugins/market.rs"
server="$src/crates/ide-tools/src/server.rs"

fail() { echo "patch.sh: $*: upstream changed, update patch.sh" >&2; exit 1; }
# Replaces exactly one occurrence of a fixed string in a file, or fails.
replace() {
  local file="$1" old="$2" new="$3"
  [ "$(grep -cF -- "$old" "$file")" = 1 ] || fail "expected one '$old' in $file"
  OLD="$old" NEW="$new" perl -0pi -e 's/\Q$ENV{OLD}\E/$ENV{NEW}/' "$file"
  grep -qF -- "$new" "$file" || fail "replacement did not apply in $file"
}

# 1. No in-app updates. Empty `plugins.updater.endpoints` is upstream's "build without updates":
#    Check for Updates is hidden and neither GitHub nor cnb.cool is contacted. The updater
#    pubkey becomes ours: the app checks remote-server archives against it (server.rs).
tmp="$(mktemp)"
jq --arg k "$server_pubkey" \
  '.plugins.updater.endpoints = [] | .plugins.updater.pubkey = $k | .bundle.createUpdaterArtifacts = false' \
  "$conf" > "$tmp"
mv "$tmp" "$conf"
[ "$(jq '.plugins.updater.endpoints | length' "$conf")" = 0 ] || fail "updater endpoints still set"

# 2. Plugin marketplace: this version's index on our release, listing only the official plugins
#    we built from this commit and signed.
replace "$market" \
  'pub const OFFICIAL_INDEX: &str = "https://github.com/l0ng-ai/openidea/releases/latest/download/plugins-index.json";' \
  "pub const OFFICIAL_INDEX: &str = \"${index_url}\";"

# 3. Remote development server: both sources (GitHub and the cnb.cool mirror) become our
#    release, and releases are tagged openidea-v<version> here.
replace "$server" \
  'const RELEASES: &str = "https://github.com/l0ng-ai/openidea/releases/download";' \
  "const RELEASES: &str = \"${releases}\";"
replace "$server" \
  'const CNB_RELEASES: &str = "https://cnb.cool/l0ng-ai/openidea/-/releases/download";' \
  "const CNB_RELEASES: &str = \"${releases}\";"
replace "$server" \
  'let url = format!("{base}/v{version}/{name}");' \
  'let url = format!("{base}/openidea-v{version}/{name}");'
# The fallback for releases without signatures (.sha256 only). Ours are always signed, but it
# must not lead back to upstream either.
replace "$server" \
  'let url = format!("{RELEASES}/v{version}/{name}");' \
  'let url = format!("{RELEASES}/openidea-v{version}/{name}");'
# No other download path in server.rs may still name a v<version> tag.
! grep -nF '/v{version}/' "$server" || fail "server.rs has another /v{version}/ URL"

echo "patched: updater off; plugins and remote servers from ${releases}/openidea-v${version}"
