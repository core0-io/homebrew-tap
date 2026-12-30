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
| `openidea-server-<os>-<arch>.gz` + `.sig` | **opt-in** (`-f build_servers=true`, or repo variable `OPENIDEA_BUILD_SERVERS=true`): the server the app installs on remote hosts for remote development (SSH, dev containers), signed with our server key. Without it, remote development reports "no verified openidea-server"; the app never downloads upstream's. |
| *(embedded, not separate assets)* | the 7 Java helper jars upstream commits pre-built under `java/` and compiles into the app and server: 6 rebuilt with upstream's own `build.py` against JDT LS and Maven from Eclipse and Apache (checksums verified), plus the patched Lombok agent rebuilt from projectlombok/lombok v1.18.48 and pinned PR commits. Each release says whether our jars match upstream's byte for byte. |

Everything gets build provenance and goes into `SHA256SUMS`, as release `openidea-v<version>`.

Plugins go to the **plugin store** instead, the release
[`openidea-plugins`](../../../releases/tag/openidea-plugins), shared by every app version (see
[Plugins](#plugins)): the newest signed `<id>-<version>.oiplugin` of each plugin we follow, the
`plugins-index.json` the app reads, and `plugins.json`, the store's manifest. Each has build
provenance, and the store's `SHA256SUMS` lists them. Releases up to 0.1.63 carry their own copies,
which their apps read and which are no longer updated.

## Changes from upstream

After the patch, the app downloads nothing from l0ng-ai or cnb.cool by itself:

| | Upstream | Ours |
|---|---|---|
| Updates | self-updates from GitHub or the cnb.cool mirror | disabled; `brew upgrade` |
| Plugin marketplace | upstream index: ~350 community plugins from ~130 publishers | our plugin store: only the plugins we chose, built from source and signed with our key, which is built into the app |
| Remote-dev server | upstream binary from GitHub or cnb.cool | our build when enabled, checked against our key, which is built into the app; otherwise none |
| Java language server | java-analyzer, downloaded from `l0ng-ai/java-analyzer` (no license), with Eclipse JDT LS as fallback | Eclipse JDT LS (open source, EPL-2.0, from download.eclipse.org); debugging via Microsoft java-debug (EPL) |

The public keys are in [`versions.json`](../versions.json) under `.openidea`. The private halves are
the repo secrets `OPENIDEA_PLUGIN_SIGNING_KEY` and `OPENIDEA_SERVER_SIGNING_KEY`, created once with
[`scripts/openidea/setup-keys.sh`](../scripts/openidea/setup-keys.sh).

No job that runs upstream code holds a secret. Compiling runs upstream build scripts and package
installs, so signing happens afterwards on a fresh runner that runs nothing built from upstream:
- **Plugins:** the build job packs and indexes them with a throwaway key.
  [`sign_plugins.py`](../scripts/openidea/sign_plugins.py) recomputes each package's digest from its
  own files, so it only signs content we publish, then signs with our key and replaces the index's
  publisher.
- **Servers:** `sign-servers` signs them with minisign.
- **App:** the app is built with an ad-hoc signature.
  [`scripts/apple/sign-app.sh`](../scripts/apple/sign-app.sh) re-signs it with our Developer ID and
  notarizes it, once the Apple secrets exist.

## Dependency fixes

When OSV reports an advisory with a fixed version, the vet moves that dependency to its newest
version within the range upstream already allows, by changing the lockfiles only
([`lock-updates.sh`](../scripts/openidea/lock-updates.sh): `cargo update -p`, and `pnpm update
--lockfile-only` with scripts and the pnpmfile disabled). No manifest or code changes, so a fix
outside upstream's version range (e.g. `heapless` 0.8 → 0.9) stays open.

The fixes get the same checks as any upgrade (publishers, a diff of each package, OSV again). A
package whose fix is flagged stays at upstream's version and the rest are checked again
([`vet-fixes.sh`](../scripts/openidea/vet-fixes.sh)); nothing is held for approval. The builds apply them
([`lock-fallback.sh`](../scripts/openidea/lock-fallback.sh)); a build that fails with them is
redone with the Rust fixes only, then the npm fixes only, and last with upstream's lockfiles, so
one fix that breaks the build (an npm package whose new types upstream's code doesn't type-check
against, say) costs only the fixes of its own kind. A front-end failure shows up within minutes
(the front end builds first), so a retry costs little. The vet summary and the release notes
list what moved and which kind was kept.

An advisory the fixes take care of doesn't hold the vet: what counts is what is left after them.
If the app is then built without all of them, the release is held before publishing
(`approve-release`), since the advisory may be back.

## Plugins

Upstream removed its official plugins in 0.1.60 (they were examples, not maintained products);
plugins now live in their authors' repositories and are listed in the community registry
[l0ng-ai/openidea-plugins](https://github.com/l0ng-ai/openidea-plugins). We don't offer that
registry. Each release builds two lists instead:
- [`extra-plugins.txt`](../scripts/openidea/extra-plugins.txt): repositories we follow at a branch
  ([dekelpilli/open-elliptic](https://github.com/dekelpilli/open-elliptic), a Clojure plugin);
- [`marketplace-plugins.txt`](../scripts/openidea/marketplace-plugins.txt): registry plugins we
  chose (themes, icon themes, generic file formats, editing aids, and tools for Rust, Go and npm;
  nothing framework-specific, nothing aimed at services in mainland China). For each id,
  [`marketplace.py`](../scripts/openidea/marketplace.py) takes the newest version the registry
  lists, the release tag in the author's repository it was built from, and the folder holding it.

For every plugin:
- the check job resolves it to a commit, and the vet and the build both use that commit;
- the vet runs the same checks as upstream on what changed since the commit last approved
  (`versions.json` → `.openidea.extra_plugins`, by repository or plugin id): the pattern scan, OSV
  and the supply-chain check. Its first vet covers the whole repository and always needs approval;
  plugins sharing a repository and commit are vetted once;
- it's built against the SDK of the vetted upstream commit, from its own lockfile (one without a
  `Cargo.lock`, or whose web page has no `pnpm-lock.yaml`, is left out), with the same dependency
  fixes as upstream: dependencies with a fixed advisory move to their newest compatible version in
  its lockfiles only, checked like any upgrade, and if it doesn't build with them it's built again
  from its own lockfiles;
- it's signed with our key under its own publisher id (the prefix of its plugin id), in the
  same isolated signing job.

A plugin that can't be resolved or doesn't build against a new upstream SDK is left out of the
store with a warning, so the IDE update still ships; the release notes list what's in.

A plugin is only rebuilt when something that goes into its package changed
([`plugin_store.py`](../scripts/openidea/plugin_store.py)). Its build key hashes its source
(repository, commit, folder), its publisher, the vet's fixes to its lockfiles and our recipe
(`extra-plugins.sh`); for a plugin with code (Rust, or a web page) also upstream's plugin SDK and WIT,
`plugins/build.sh`, the plugin API version and the Rust, Node and pnpm versions. A plugin without
code (themes, icons) depends on none of upstream's code, so only the major API version counts. The
store's `plugins.json` records each package's key; the Plugins job compares before anything of
upstream runs and drops the plugins it can reuse, and the signing job fetches those from the store
and checks them again (provenance, SHA-256, digest, our signature) before they go into the new
index. `force` rebuilds them all. The store keeps only the newest package of each plugin: an app
too old for a package's plugin API isn't offered it (the index entry says which it needs).

A new plugin version doesn't wait for the next upstream release. When the daily check finds the
newest upstream release already built but a plugin at a commit we haven't released (or one added
to or taken off the lists), it starts a **plugins-only run**: the plugins are vetted (upstream's
side of the vet is empty), built (only the changed ones), signed, and go into the plugin store
with new provenance. The app reads its plugin index from the store, so the update shows up in the
IDE without an app build, a cask change or `brew upgrade`. Publishing refuses to undo a newer
run's update to the store: rerun instead. `versions.json` → `.openidea.extra_plugins[<key>]`
records `released` (the commit last put in the store, built or not) besides `vetted`.

## Vetting the source

Building from source proves the binary matches the upstream commit; the `vet` job checks what that
commit does before anything is built. It never runs upstream code.

| Check | What it looks at | Holds the build |
|---|---|---|
| Pattern scan ([`vet.py`](../scripts/openidea/vet.py)) | every line added since the last approved commit: hosts not in the [egress allowlist](../scripts/openidea/vet/egress-allowlist.txt), TLS/SSH checks turned off, reads of SSH keys, keychains or tokens, persistence, obfuscation, new process/socket/unsafe/FFI use, build scripts, executable binaries, and any change to a [critical path](../scripts/openidea/vet/critical-paths.txt) (signature checks, plugin sandbox, downloads, updaters, SSH, the app's permissions) | any finding except new process, native/`unsafe` and network use, which an IDE adds by the hundred each release: those are listed only, as are hosts and obfuscation in test-only files (`tests.rs`, test vectors) and anything in a front-end module imported only under `import.meta.env.DEV`. A hard-coded public IP address always holds, with who holds it and where (RDAP). The summary shows the diff of every changed critical path |
| Dependencies ([`vet-deps.sh`](../scripts/openidea/vet-deps.sh)) | the lockfiles of everything we build, against [OSV](https://osv.dev) (RustSec, GitHub advisories, OpenSSF malicious packages) | known-malicious package: **blocked**; advisory scored 7.0+ not in [accepted-advisories.txt](../scripts/openidea/vet/accepted-advisories.txt): approval |
| Supply chain ([`vet_supply.py`](../scripts/openidea/vet_supply.py)) | packages not from crates.io or the npm registry with an integrity hash; git dependencies, which must be forks listed in [git-deps.txt](../scripts/openidea/vet/git-deps.txt) and whose own commits on top of the project they fork are diffed and pattern-scanned; new packages; every added or upgraded crate, downloaded and checked against `Cargo.lock`, for build scripts, proc macros and prebuilt binaries; for every upgraded crate and npm package, who published the new version and what changed in it (both versions downloaded, checked against the lockfile hashes and diffed through the pattern scan) | a new package, a version published by an account or trusted publisher that published none of the package's previous 20 versions, or that lost the provenance its predecessor had (how stolen accounts and tokens show up), an upgrade whose changes add obfuscation, credential access, persistence, TLS changes, binaries or build-time files (hosts and process, network or native use in upgrades are listed only, except in build scripts, where every rule holds and the diff is shown), a new fork revision, a crate that gains a build script, becomes a proc macro or adds binaries, a new crate with any of those, or an unlisted source |
| Destinations and capabilities (`vet.py`, `vet_supply.py`) | the hosts and IP addresses upstream's change names in shipped code (comments, XML namespaces, schema text and translations aside), and those every new crate or npm package names anywhere in its code or an upgrade adds; new packages grouped by what they can do ([capabilities.txt](../scripts/openidea/vet/capabilities.txt): peer-to-peer and relays, router port mapping, raw networking, script engines, native loading, credentials, camera and screen, telemetry, …) | a hard-coded public IP address in a dependency; the rest is shown first in the summary, so a release that adds a relay or a new kind of behaviour says so at the top |

Upstream changes around 2,500 files a release, so most releases will be held. A held run waits in the
`openidea-vet` environment: read the run's summary (the full report is the `vet-report` artifact),
then approve or reject it. Approved commits become the new baseline (`versions.json` →
`.openidea.vetted`), so each review covers only what changed since.

The first run has no baseline, so it inventories the whole tree:

```sh
gh workflow run openidea.yml -R core0-io/homebrew-tap -f tag=v0.1.58 -f vet_only=true
```

Release builds use no caches (no `rust-cache`, no pnpm store): upstream build scripts could otherwise
leave compiled code behind for the next release's build. The one thing carried over is a helper jar
whose upstream folder, build recipe and JDK haven't changed: each release publishes its jars and
`java-helpers.json`, and the next build reuses a jar only after checking its key, its hash and its
build provenance (this workflow, on `main`, GitHub-hosted runners)
([`reuse-java-helpers.sh`](../scripts/openidea/reuse-java-helpers.sh)). `force` rebuilds them all.
Plugins are always compiled: they build against upstream's `sdk/`, which changes every release.

## Runtime egress

Before publishing, the `egress` job runs the app for two minutes on a macOS runner with an empty
profile ([`egress-check.sh`](../scripts/openidea/egress-check.sh)). It captures traffic with
`tcpdump` on `pktap`, which tags each packet with the process that sent it and the one a DNS
lookup was made for. Any connection or lookup by the app, its child processes or WebKit's
networking process to a host not in
[`runtime-egress-allowlist.txt`](../scripts/openidea/vet/runtime-egress-allowlist.txt) fails the
build, as does a connection to an address no DNS answer explains. A first launch of 0.1.58 reaches
only `github.com` and `release-assets.githubusercontent.com` (our plugin index). The
[`openidea-egress`](../.github/workflows/openidea-egress.yml) workflow re-checks a published release.

The check sees hosts, not what's sent (TLS isn't inspected), and only what a first launch does
in two minutes. Code paths behind user actions or timers can still reach other hosts.

## Hosts in the binary

The `binary-hosts` job reads the built app's executables as data
([`binary_hosts.py`](../scripts/openidea/binary_hosts.py)) and lists the hosts and IP addresses in
them that weren't in the previous release's (checked by its attestation) and that no allowlist
covers. This sees what dependencies compiled in, including destinations behind features a first
launch never opens (0.1.60's phone pairing brought iroh's relays and its DNS service). Any new one
holds the release in the `openidea-vet` environment (`approve-release`) until a person has read the
job's summary. The front end is stored compressed in the binary and isn't read here; its code and
packages are covered by the vet.

The compiler packs strings end to end, so a host read out of the binary can carry the start of the
string after it. The scan trims that back to the domain (`prettier.ionodeNode.js` is
`prettier.io`), and a host whose exact text was already in the previous release's executables isn't
new: it only reads as new because its neighbour changed (0.1.64's
`dns.iroh.link.staging-dns.iroh.link`).

## Not covered

- **Language servers and tools** that the IDE offers to install come from each project's own official
  releases (clangd, jdtls, clojure-lsp, …), as in any editor.
- **Proof of absence.** The vet finds what its patterns and OSV can see in a diff. A well-hidden
  backdoor in ordinary-looking code can pass all of it; the approval step is where a person decides
  how far to trust that. Dependencies are checked for known advisories, malicious packages, where
  they come from and what runs at build time, not reviewed line by line.

## Manual runs

```sh
gh workflow run openidea.yml -R core0-io/homebrew-tap                    # latest upstream release
gh workflow run openidea.yml -R core0-io/homebrew-tap -f tag=v0.1.57     # a specific tag
gh workflow run openidea.yml -R core0-io/homebrew-tap -f force=true      # rebuild the current one
gh workflow run openidea.yml -R core0-io/homebrew-tap -f build_servers=true   # include openidea-server
gh workflow run openidea.yml -R core0-io/homebrew-tap -f tag=v0.1.58 -f vet_only=true   # vet only; sets the baseline
```

If upstream changes the code `patch.sh` edits, the run fails on purpose. Review the upstream change,
then update `patch.sh`.
