#!/usr/bin/env bash
# Sets up Developer ID signing and notarization for this repository's macOS builds (all projects).
# The private key is generated here and never goes to Apple; GitHub gets it inside the .p12.
#
# 1. scripts/apple/setup-signing.sh csr
#      Writes a private key and a certificate signing request to ~/.core0-apple-signing/.
#      Upload signing.csr at https://developer.apple.com/account/resources/certificates/add
#      → "Developer ID Application" (needs the Account Holder role) → download the .cer.
#
# 2. Create an App Store Connect API key for notarization:
#      https://appstoreconnect.apple.com/access/integrations/api → Team Keys → "+"
#      Access: Developer. Download AuthKey_<KEYID>.p8 (only downloadable once) and note the
#      Key ID and the Issuer ID shown above the list.
#
# 3. scripts/apple/setup-signing.sh install <developerID_application.cer> <AuthKey_XXXX.p8> <issuer-id>
#      Builds the .p12, sets the repository secrets, and tells you what to keep.
#
# Secrets set: APPLE_CERTIFICATE, APPLE_CERTIFICATE_PASSWORD, APPLE_SIGNING_IDENTITY,
#              APPLE_TEAM_ID, APPLE_API_ISSUER, APPLE_API_KEY, APPLE_API_KEY_P8
set -euo pipefail

repo="${REPO:-core0-io/homebrew-tap}"
dir="${SIGNING_DIR:-$HOME/.core0-apple-signing}"

case "${1:-}" in
csr)
  [ ! -e "$dir/signing.key" ] || { echo "$dir/signing.key exists; reuse it, or move it away to start over" >&2; exit 1; }
  mkdir -p "$dir" && chmod 700 "$dir"
  (umask 077 && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$dir/signing.key")
  openssl req -new -key "$dir/signing.key" -out "$dir/signing.csr" -subj "/CN=core0 Developer ID/O=core0"
  echo "wrote $dir/signing.csr"
  echo "upload it at https://developer.apple.com/account/resources/certificates/add (Developer ID Application),"
  echo "download the .cer, then run: $0 install <cer> <AuthKey_XXXX.p8> <issuer-id>"
  ;;

install)
  cer="${2:?developer ID .cer}"
  p8="${3:?AuthKey_<KEYID>.p8}"
  issuer="${4:?App Store Connect issuer ID}"
  [ -f "$dir/signing.key" ] || { echo "no $dir/signing.key: run '$0 csr' first" >&2; exit 1; }
  key_id="$(basename "$p8" .p8)"; key_id="${key_id#AuthKey_}"
  [[ "$key_id" =~ ^[A-Z0-9]{10}$ ]] || { echo "can't read the key ID from $(basename "$p8"); keep Apple's AuthKey_<KEYID>.p8 name" >&2; exit 1; }
  grep -q 'BEGIN PRIVATE KEY' "$p8" || { echo "$p8 is not an App Store Connect .p8 key" >&2; exit 1; }

  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  openssl x509 -inform DER -in "$cer" -out "$tmp/cert.pem" 2>/dev/null || cp "$cer" "$tmp/cert.pem"
  # The certificate must belong to our private key.
  [ "$(openssl x509 -in "$tmp/cert.pem" -noout -pubkey | openssl sha256)" = "$(openssl pkey -in "$dir/signing.key" -pubout | openssl sha256)" ] ||
    { echo "$cer was not issued for $dir/signing.key" >&2; exit 1; }
  subject="$(openssl x509 -in "$tmp/cert.pem" -noout -subject -nameopt multiline)"
  identity="$(sed -n 's/^ *commonName *= *//p' <<< "$subject")"
  team="$(sed -n 's/^ *organizationalUnitName *= *//p' <<< "$subject")"
  [[ "$identity" == "Developer ID Application:"* ]] || { echo "not a Developer ID Application certificate: $identity" >&2; exit 1; }
  echo "certificate: $identity (team $team), expires $(openssl x509 -in "$tmp/cert.pem" -noout -enddate | cut -d= -f2)"

  # Apple's intermediate, so codesign can build the chain on any runner.
  curl -fsSL -o "$tmp/g2.cer" https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer
  openssl x509 -inform DER -in "$tmp/g2.cer" -out "$tmp/g2.pem"
  password="$(openssl rand -base64 24)"
  # 3DES/SHA1 PKCS#12: what macOS's `security import` reads on every version.
  (umask 077 && openssl pkcs12 -export -inkey "$dir/signing.key" -in "$tmp/cert.pem" -certfile "$tmp/g2.pem" \
    -name "$identity" -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
    -passout "pass:$password" -out "$dir/developer-id.p12")

  base64 < "$dir/developer-id.p12" | tr -d '\n' | gh secret set APPLE_CERTIFICATE -R "$repo"
  printf '%s' "$password" | gh secret set APPLE_CERTIFICATE_PASSWORD -R "$repo"
  printf '%s' "$identity" | gh secret set APPLE_SIGNING_IDENTITY -R "$repo"
  printf '%s' "$team" | gh secret set APPLE_TEAM_ID -R "$repo"
  printf '%s' "$issuer" | gh secret set APPLE_API_ISSUER -R "$repo"
  printf '%s' "$key_id" | gh secret set APPLE_API_KEY -R "$repo"
  gh secret set APPLE_API_KEY_P8 -R "$repo" < "$p8"
  (umask 077 && printf '%s\n' "$password" > "$dir/developer-id.p12.password")

  echo
  echo "secrets set on $repo. Builds are now Developer ID signed and notarized."
  echo "Keep these in your password manager, then delete $dir:"
  echo "  $dir/developer-id.p12 (+ developer-id.p12.password)   the signing identity; GitHub can't give it back"
  echo "  $p8   the notarization key; Apple won't let you download it again"
  ;;

*)
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
  exit 1
  ;;
esac
