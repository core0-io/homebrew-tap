# OpenIDEA

```sh
brew install --cask core0-io/tap/openidea
```

[OpenIDEA](https://github.com/l0ng-ai/openidea) built from upstream source for macOS on Apple Silicon.
It's not a fork: every build is an unmodified upstream release tag with the small, checked patches in
[`scripts/openidea/patch.sh`](../scripts/openidea/patch.sh) applied. Upstream's own binaries publish
no build provenance, so nothing ties them to the source. These do.

## What gets built

Daily, [`.github/workflows/openidea.yml`](../.github/workflows/openidea.yml) checks for a new stable
upstream tag and resolves it to a commit. If a tag we already built now points at a different commit,
the run fails. Then, from that exact commit, with upstream's toolchain versions (`mise.toml`) and lockfiles:

| Asset | What it is |
|---|---|
| `OpenIDEA_<v>_aarch64.app.zip` | the app, for the cask |
| `openidea.*.oiplugin` + `plugins-index.json` | the official plugins (upstream `plugins/official`), compiled from source and signed with our plugin key. Upstream commits pre-built `.wasm` files; we delete them and rebuild. |
| `openidea-server-<os>-<arch>.gz` + `.sig` | **opt-in** (`-f build_servers=true`, or repo variable `OPENIDEA_BUILD_SERVERS=true`): the server the app installs on remote hosts for remote development (SSH, dev containers), signed with our server key. Without it, remote development reports "no verified openidea-server"; the app never downloads upstream's. |
| *(embedded, not separate assets)* | the 7 Java helper jars upstream commits pre-built under `java/` and compiles into the app and server: 6 rebuilt with upstream's own `build.py` against JDT LS and Maven from Eclipse and Apache (checksums verified), plus the patched Lombok agent rebuilt from projectlombok/lombok v1.18.48 and pinned PR commits. Each release says whether our jars match upstream's byte for byte. |

Everything gets build provenance and goes into `SHA256SUMS`, as release `openidea-v<version>`.

## Changes from upstream

After the patch, the app downloads nothing from l0ng-ai or cnb.cool by itself:

| | Upstream | Ours |
|---|---|---|
| Updates | self-updates from GitHub or the cnb.cool mirror | disabled; `brew upgrade` |
| Plugin marketplace | upstream index: 18 official plus ~350 community plugins from ~130 publishers | this version's official plugins only, signed with our key, which is built into the app |
| Remote-dev server | upstream binary from GitHub or cnb.cool | our build when enabled, checked against our key, which is built into the app; otherwise none |
| Java language server | java-analyzer, downloaded from `l0ng-ai/java-analyzer` (no license), with Eclipse JDT LS as fallback | Eclipse JDT LS (open source, EPL-2.0, from download.eclipse.org); debugging via Microsoft java-debug (EPL) |

The public keys are in [`versions.json`](../versions.json) under `.openidea`. The private halves are
the repo secrets `OPENIDEA_PLUGIN_SIGNING_KEY` and `OPENIDEA_SERVER_SIGNING_KEY`, created once with
[`scripts/openidea/setup-keys.sh`](../scripts/openidea/setup-keys.sh).

## Not covered

- **Language servers and tools** that the IDE offers to install come from each project's own official
  releases (clangd, jdtls, clojure-lsp, …), as in any editor.
- **The source itself.** Building from source proves the binary matches the upstream commit. It doesn't
  vet what that commit does, or the npm and crates dependencies its lockfiles pin.

## Manual runs

```sh
gh workflow run openidea.yml -R core0-io/homebrew-tap                    # latest upstream release
gh workflow run openidea.yml -R core0-io/homebrew-tap -f tag=v0.1.57     # a specific tag
gh workflow run openidea.yml -R core0-io/homebrew-tap -f force=true      # rebuild the current one
gh workflow run openidea.yml -R core0-io/homebrew-tap -f build_servers=true   # include openidea-server
```

If upstream changes the code `patch.sh` edits, the run fails on purpose. Review the upstream change,
then update `patch.sh`.
