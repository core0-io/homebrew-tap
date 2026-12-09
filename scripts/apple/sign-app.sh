#!/usr/bin/env bash
# Re-signs a built app with our Developer ID and notarizes it, on a runner that never ran
# upstream code: the build job signs ad-hoc and holds no Apple secrets.
#
#   sign-app.sh <app.zip> <entitlements.plist>
#   (env: APPLE_CERTIFICATE (base64 .p12), APPLE_CERTIFICATE_PASSWORD, APPLE_SIGNING_IDENTITY,
#    APPLE_TEAM_ID, and either APPLE_API_ISSUER + APPLE_API_KEY + APPLE_API_KEY_P8 or
#    APPLE_ID + APPLE_PASSWORD; replaces <app.zip> with the signed, notarized and stapled app)
set -euo pipefail

zip="$(cd "$(dirname "${1:?app zip}")" && pwd)/$(basename "$1")"
entitlements="$(cd "$(dirname "${2:?entitlements}")" && pwd)/$(basename "$2")"
work="$(mktemp -d)"
keychain="$work/signing.keychain-db"
pw="$(openssl rand -hex 24)"
cleanup() {
  security delete-keychain "$keychain" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# A keychain of our own, holding only the Developer ID certificate, for codesign alone.
(umask 077 && printf '%s' "$APPLE_CERTIFICATE" | base64 -d > "$work/cert.p12")
security create-keychain -p "$pw" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$pw" "$keychain"
security import "$work/cert.p12" -k "$keychain" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign >/dev/null
rm -f "$work/cert.p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pw" "$keychain" >/dev/null
mapfile -t existing < <(security list-keychains -d user | tr -d ' "')
security list-keychains -d user -s "$keychain" "${existing[@]}"

ditto -x -k "$zip" "$work/x"
app="$(find "$work/x" -maxdepth 1 -name '*.app' -print -quit)"
[ -n "$app" ] || { echo "no .app in $zip" >&2; exit 1; }
main="$app/Contents/MacOS/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$app/Contents/Info.plist")"
sign() { codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$APPLE_SIGNING_IDENTITY" "$@"; }

# Inside out: nested Mach-O files, then nested bundles, then the app with its entitlements.
while IFS= read -r f; do
  if [ "$f" != "$main" ] && [[ "$(file -b "$f")" == Mach-O* ]]; then sign "$f"; fi
done < <(find "$app/Contents" -type f | awk -F/ '{print NF "\t" $0}' | sort -rn | cut -f2-)
while IFS= read -r b; do
  sign "$b"
done < <(find "$app/Contents" -mindepth 1 -type d \( -name '*.framework' -o -name '*.app' -o -name '*.xpc' \) |
  awk -F/ '{print NF "\t" $0}' | sort -rn | cut -f2-)
sign --entitlements "$entitlements" "$app"
codesign --verify --deep --strict --verbose=2 "$app"

# Notarize, then staple the ticket so Gatekeeper passes offline.
ditto -c -k --sequesterRsrc --keepParent "$app" "$work/notarize.zip"
if [ -n "${APPLE_API_KEY:-}" ]; then
  (umask 077 && printf '%s\n' "$APPLE_API_KEY_P8" > "$work/AuthKey.p8")
  auth=(--key "$work/AuthKey.p8" --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER")
else
  auth=(--apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID")
fi
result="$(xcrun notarytool submit "$work/notarize.zip" "${auth[@]}" --wait --timeout 1h --output-format json)"
echo "$result"
if [ "$(jq -r .status <<< "$result")" != Accepted ]; then
  xcrun notarytool log "$(jq -r .id <<< "$result")" "${auth[@]}" || true
  echo "notarization: $(jq -r .status <<< "$result")" >&2
  exit 1
fi
xcrun stapler staple "$app"
xcrun stapler validate "$app"
spctl -a -vv -t exec "$app"

rm -f "$zip"
ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
echo "signed and notarized: $(shasum -a 256 "$zip" | cut -d' ' -f1)"
