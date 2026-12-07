#!/usr/bin/env bash
# One-time: creates the two signing keys, stores the private halves as repository secrets
# (never on disk past this script), and writes the public halves into versions.json.
#
#   OPENIDEA_PLUGIN_SIGNING_KEY  ed25519 seed (openidea-plugin keygen format); signs the official plugins
#   OPENIDEA_SERVER_SIGNING_KEY  minisign secret key; signs the openidea-server archives
#
# The public keys are built into the app: it accepts openidea.* plugins and remote servers only
# when signed by these. Rotating either means rebuilding, and plugins installed under the old
# key need reinstalling.
#
#   scripts/openidea/setup-keys.sh            (needs gh, openssl, minisign)
set -euo pipefail

repo="${REPO:-core0-io/homebrew-tap}"
versions="$(cd "$(dirname "$0")/../.." && pwd)/versions.json"

for v in plugin_key server_pubkey; do
  if [ -n "$(jq -r ".openidea.$v // \"\"" "$versions")" ]; then
    echo "versions.json already has .openidea.$v; delete it there first to rotate" >&2
    exit 1
  fi
done

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
chmod 700 "$dir"

# Plugin key: a 32-byte ed25519 seed, base64.
openssl genpkey -algorithm ed25519 -outform DER -out "$dir/plugin.der"
tail -c 32 "$dir/plugin.der" | base64 | tr -d '\n' > "$dir/plugin.seed"
plugin_pub="$(openssl pkey -inform DER -in "$dir/plugin.der" -pubout -outform DER | tail -c 32 | base64)"

# Server key: minisign, unencrypted so CI can sign without a prompt.
minisign -G -W -p "$dir/server.pub" -s "$dir/server.key" >/dev/null
echo check > "$dir/t"
minisign -S -s "$dir/server.key" -m "$dir/t" >/dev/null
minisign -V -p "$dir/server.pub" -m "$dir/t" -q
# The app reads the key as Tauri does: base64 of minisign's public key file.
server_pub="$(base64 < "$dir/server.pub" | tr -d '\n')"

gh secret set OPENIDEA_PLUGIN_SIGNING_KEY -R "$repo" < "$dir/plugin.seed"
gh secret set OPENIDEA_SERVER_SIGNING_KEY -R "$repo" < "$dir/server.key"

jq --arg p "$plugin_pub" --arg s "$server_pub" \
  '.openidea.plugin_key = $p | .openidea.server_pubkey = $s' "$versions" > "$versions.tmp"
mv "$versions.tmp" "$versions"

echo "secrets set on $repo; public keys written to versions.json:"
echo "  plugin: $plugin_pub"
echo "  server: $(sed -n 2p "$dir/server.pub")"
