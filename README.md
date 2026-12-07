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

Until these secrets are set, macOS apps are ad-hoc signed, and their casks remove the quarantine
flag after checking the sha256. Once they're set, apps are Developer ID signed and notarized
automatically, and the casks drop that step.

| Secret | Value |
|---|---|
| `APPLE_CERTIFICATE` | base64 of the Developer ID Application `.p12` |
| `APPLE_CERTIFICATE_PASSWORD` | the `.p12` password |
| `APPLE_SIGNING_IDENTITY` | e.g. `Developer ID Application: Name (TEAMID)` |
| `APPLE_ID` | Apple ID email used for notarization |
| `APPLE_PASSWORD` | app-specific password for that Apple ID |
| `APPLE_TEAM_ID` | 10-character team ID |
