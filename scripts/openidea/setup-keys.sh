#!/usr/bin/env bash
# Creates the signing keys, stores the private halves as repository secrets (never on disk past
# this script), and writes the public halves into versions.json.
#
#   OPENIDEA_PLUGIN_SIGNING_KEY  ed25519 seed (openidea-plugin keygen format); signs the official plugins
#   OPENIDEA_SERVER_SIGNING_KEY  classic minisign Ed25519 secret key; signs the openidea-server archives
#
# The public keys are built into the app: it accepts openidea.* plugins and remote servers only
# when signed by these. Rotating a key means rebuilding, and plugins installed under an old
# plugin key need reinstalling.
#
#   scripts/openidea/setup-keys.sh           both keys (first time)
#   scripts/openidea/setup-keys.sh server    (re)create only the server key
#   scripts/openidea/setup-keys.sh plugin    (re)create only the plugin key
#                                            (needs gh, openssl, minisign)
set -euo pipefail

repo="${REPO:-core0-io/homebrew-tap}"
versions="$(cd "$(dirname "$0")/../.." && pwd)/versions.json"
which="${1:-all}"
case "$which" in all | server | plugin) ;; *) echo "usage: $0 [all|server|plugin]" >&2; exit 1 ;; esac

if [ "$which" = all ]; then
  for v in plugin_key server_pubkey; do
    if [ -n "$(jq -r ".openidea.$v // \"\"" "$versions")" ]; then
      echo "versions.json already has .openidea.$v; run '$0 server' or '$0 plugin' to replace one key" >&2
      exit 1
    fi
  done
fi

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
chmod 700 "$dir"

if [ "$which" != server ]; then
  # Plugin key: a 32-byte ed25519 seed, base64.
  openssl genpkey -algorithm ed25519 -outform DER -out "$dir/plugin.der"
  tail -c 32 "$dir/plugin.der" | base64 | tr -d '\n' > "$dir/plugin.seed"
  plugin_pub="$(openssl pkey -inform DER -in "$dir/plugin.der" -pubout -outform DER | tail -c 32 | base64)"
  gh secret set OPENIDEA_PLUGIN_SIGNING_KEY -R "$repo" < "$dir/plugin.seed"
  jq --arg p "$plugin_pub" '.openidea.plugin_key = $p' "$versions" > "$versions.tmp" && mv "$versions.tmp" "$versions"
  echo "plugin key: $plugin_pub"
fi

if [ "$which" != plugin ]; then
  # Server key: classic minisign Ed25519 (-E), unencrypted so CI signs without a prompt. The app
  # verifies with the minisign-verify crate, which reads only Ed25519 keys and signatures, not
  # minisign 2's default SLH-DSA ("minisign2") format.
  minisign -G -E -W -p "$dir/server.pub" -s "$dir/server.key" >/dev/null 2>&1 ||
    minisign -G -W -p "$dir/server.pub" -s "$dir/server.key" >/dev/null # minisign < 2 has no -E: Ed25519 is its only kind
  alg="$(sed -n 2p "$dir/server.pub" | base64 -d | head -c 2)"
  [ "$alg" = Ed ] || { echo "server key is not Ed25519 (algorithm '$alg')" >&2; exit 1; }
  # Round trip in the classic signature format, as CI signs (-l).
  echo check > "$dir/t"
  minisign -S -l -s "$dir/server.key" -m "$dir/t" -x "$dir/t.minisig" >/dev/null
  minisign -V -p "$dir/server.pub" -m "$dir/t" -x "$dir/t.minisig" -q
  sig_alg="$(sed -n 2p "$dir/t.minisig" | base64 -d | head -c 2)"
  case "$sig_alg" in Ed | ED) ;; *) echo "signature is not classic Ed25519 ('$sig_alg')" >&2; exit 1 ;; esac
  # The app reads the key as Tauri does: base64 of minisign's public key file.
  server_pub="$(base64 < "$dir/server.pub" | tr -d '\n')"
  gh secret set OPENIDEA_SERVER_SIGNING_KEY -R "$repo" < "$dir/server.key"
  jq --arg s "$server_pub" '.openidea.server_pubkey = $s' "$versions" > "$versions.tmp" && mv "$versions.tmp" "$versions"
  echo "server key: $(sed -n 2p "$dir/server.pub")"
fi

echo "secrets set on $repo; commit versions.json"
