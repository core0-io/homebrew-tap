# core0 Homebrew tap

Open-source apps we build ourselves from upstream source, so what we install is what the
source says: every binary here is compiled by this repository's GitHub Actions from a pinned
upstream commit, carries [GitHub build provenance](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations),
and is checked against its sha256 by Homebrew.

```sh
brew tap core0-io/tap
```

## Projects

| Cask | Upstream | Platforms | Details |
|---|---|---|---|
| `openidea` | [l0ng-ai/openidea](https://github.com/l0ng-ai/openidea) | macOS (Apple Silicon) | [docs/openidea.md](docs/openidea.md) |

```sh
brew install --cask core0-io/tap/openidea
```

## How it's laid out

Each project keeps to its own names, so projects don't interfere:

| | |
|---|---|
| `Casks/<name>.rb` / `Formula/<name>.rb` | written by the project's workflow, not by hand |
| `.github/workflows/<name>.yml` | polls upstream, builds, attests, releases, updates the cask |
| `scripts/<name>/` | the project's patches and helpers |
| `versions.json` → `.<name>` | built tags → upstream commits, pinned public keys |
| releases tagged `<name>-v<version>` | the binaries and `SHA256SUMS` |
| docs/`<name>`.md | what we change from upstream and how to verify |

Secrets are prefixed with the project (`OPENIDEA_…`). The `APPLE_…` signing secrets are shared.

## Verifying anything here

```sh
gh release download <name>-v<version> -R core0-io/homebrew-tap
shasum -a 256 -c SHA256SUMS
gh attestation verify <file> --repo core0-io/homebrew-tap
```

The release notes name the upstream commit each build came from.

## Apple signing

Until the Apple secrets are set, macOS apps are ad-hoc signed, and their casks remove the
quarantine flag after checking the sha256. Once they're set, apps are Developer ID signed and
notarized automatically, and the casks drop that step.

[`scripts/apple/setup-signing.sh`](scripts/apple/setup-signing.sh) sets them up. The private key is
generated locally and never goes to Apple:

1. `scripts/apple/setup-signing.sh csr` writes a certificate signing request.
2. Upload it at [Certificates → +](https://developer.apple.com/account/resources/certificates/add) as a
   **Developer ID Application** certificate (needs the Account Holder role), and download the `.cer`.
3. Create an App Store Connect API key for notarization at
   [Integrations → Team Keys](https://appstoreconnect.apple.com/access/integrations/api) with **Developer**
   access. Download `AuthKey_<KEYID>.p8` (only possible once) and note the Issuer ID.
4. `scripts/apple/setup-signing.sh install <cer> <AuthKey_KEYID.p8> <issuer-id>` builds the `.p12` and sets:

| Secret | Value |
|---|---|
| `APPLE_CERTIFICATE` / `APPLE_CERTIFICATE_PASSWORD` | the Developer ID `.p12` (key, certificate, Apple's intermediate) and its random password |
| `APPLE_SIGNING_IDENTITY` / `APPLE_TEAM_ID` | read from the certificate |
| `APPLE_API_KEY` / `APPLE_API_ISSUER` / `APPLE_API_KEY_P8` | the notarization API key |

`APPLE_ID` + `APPLE_PASSWORD` (an app-specific password) also work for notarization, instead of the API key.
