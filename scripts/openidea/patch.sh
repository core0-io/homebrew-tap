#!/usr/bin/env bash
# Applies our changes to an upstream l0ng-ai/openidea checkout before building.
# Every patch is checked afterwards: if upstream moves the code we patch, the build fails
# instead of quietly shipping an unpatched app.
#
#   patch.sh <upstream-dir> <our-repo> <version> <server-pubkey>
#
# After this, the app downloads nothing from l0ng-ai or cnb.cool by itself:
#   updates          -> none (Homebrew updates it)
#   plugin index     -> our plugin store, the release openidea-plugins (plugins we build and sign)
#   openidea-server  -> our release of this version (servers we build and sign)
#   java-analyzer    -> removed; Java uses Eclipse JDT LS
#   iroh pairing/P2P -> off (no iroh endpoint, no relays; upstream adds its own relay on Tencent
#                       Cloud, 122.51.164.233, which is removed too)
#   Android Preview  -> off (no embedded helper jar, no layoutlib download from dl.google.com)
#   OpenIDEA account -> off (no service URL, whatever OPENIDEA_CLOUD_URL says)
#   Go Playground    -> off (no code upload to play.golang.org)
set -euo pipefail

src="${1:?upstream checkout}"
repo="${2:?our repo, owner/name}"
version="${3:?version}"
server_pubkey="${4:?server public key}"

releases="https://github.com/${repo}/releases/download"
index_url="${releases}/openidea-plugins/plugins-index.json"

conf="$src/src-tauri/tauri.conf.json"
market="$src/crates/ide-host/src/plugins/market.rs"
server="$src/crates/ide-tools/src/server.rs"

fail() { echo "patch.sh: $*: upstream changed, update patch.sh" >&2; exit 1; }
# Replaces exactly one occurrence of a fixed string in a file, or fails.
replace() {
  local file="$1" old="$2" new="$3"
  local count
  count="$(OLD="$old" perl -0ne 'print scalar(() = /\Q$ENV{OLD}\E/g)' "$file")"
  [ "$count" = 1 ] || fail "expected one '$old' in $file, found $count"
  OLD="$old" NEW="$new" perl -0pi -e 's/\Q$ENV{OLD}\E/$ENV{NEW}/' "$file"
  NEW="$new" perl -0ne 'exit(/\Q$ENV{NEW}\E/ ? 0 : 1)' "$file" || fail "replacement did not apply in $file"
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

# 2. Plugin marketplace: the index of our plugin store, listing only the plugins we built from
#    vetted source and signed (each package says which plugin API versions it loads in).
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

# 4. No java-analyzer (l0ng-ai/java-analyzer: a binary from upstream's org, no license). Java uses
#    Eclipse JDT LS (EPL-2.0, from download.eclipse.org) as its main server, and debugging falls
#    back to Microsoft java-debug (EPL), as upstream does whenever java-analyzer isn't installed.
java="$src/languages/java.toml"
tools="$src/crates/ide-tools/src/registry.rs"
# Its [[language-servers]] entry and that entry's initialization-options, up to jdtls's entry.
perl -0pi -e 's/# java-analyzer: a native Java server.*?\n(?=\[\[language-servers\]\]\nname = "jdtls")//s' "$java"
! grep -q 'java-analyzer' "$java" || fail "java-analyzer still in $java"
# Since 0.1.63 it's also the Spring Boot configuration server in yaml.toml: its entry, with
# the comment above it.
yaml="$src/languages/yaml.toml"
perl -0pi -e 's/\n*# java-analyzer, where it is .*?\ninstall-hint = "[^"\n]*java-analyzer[^"\n]*"\n?/\n/s' "$yaml"
! grep -rq 'java-analyzer' "$src/languages" || fail "java-analyzer still in $(grep -rl 'java-analyzer' "$src/languages" | tr '\n' ' ')"
# jdtls was its fallback; now it's the server.
replace "$java" $'name = "jdtls"\nfallback = true\n' $'name = "jdtls"\n'
# The tool registry's download entry, so the IDE never offers to install it.
perl -0pi -e 's/\n    ToolSpec \{\n        name: "java-analyzer",.*?\n    \},(?=\n)//s' "$tools"
! grep -q 'l0ng-ai/java-analyzer' "$tools" || fail "java-analyzer still in $tools"

# 5. No iroh pairing or P2P connections. A paired phone (or, since 0.1.61, a paired desktop) gets
#    the IDE's projects, terminals and agents over iroh, and the desktop can dial an iroh:// remote
#    host; both go through relays: n0's and upstream's own, a bare IP address on Tencent Cloud
#    (Beijing), which is also the default of the `mobile.relayUrls` setting. Neither the listening
#    endpoint (desktop, openidea-server) nor the outbound one (P2P remote development) is ever
#    bound, so nothing pairs or connects and no relay is contacted. The relay is taken out of the
#    code, the setting's defaults and its hint as well, in case anything else builds an endpoint.
pair="$src/crates/ide-pair/src/lib.rs"
off='    if true {
        return Err(PairError::Connect("iroh pairing and P2P connections are turned off in this build".into()));
    }'
replace "$pair" \
  'pub async fn bind_desktop(key_file: &Path, relays: &[RelayUrl]) -> Result<Endpoint, PairError> {' \
  "pub async fn bind_desktop(key_file: &Path, relays: &[RelayUrl]) -> Result<Endpoint, PairError> {
$off"
replace "$pair" \
  'pub async fn bind_client(key_file: &Path, relays: &[RelayUrl]) -> Result<Endpoint, PairError> {' \
  "pub async fn bind_client(key_file: &Path, relays: &[RelayUrl]) -> Result<Endpoint, PairError> {
$off"
replace "$pair" \
  '    if relays.is_empty() { vec![OPENIDEA_RELAY.parse().expect("OpenIDEA relay URL")] } else { relays }' \
  '    relays'
replace "$pair" '    let relays = parse_relays(value);
    relays' '    parse_relays(value)'
perl -0pi -e 's{\n(?:///[^\n]*\n)*pub const OPENIDEA_RELAY: &str = "[^"]*";\n}{\n}' "$pair"
perl -pi -e 's/\[`OPENIDEA_RELAY`\]/no relay/g' "$pair"
! grep -nE '122\.51\.164\.233|OPENIDEA_RELAY' "$pair" || fail "the OpenIDEA relay is still in $pair"
replace "$src/crates/ide-core/src/settings.rs" \
  'Self { relay_urls: "https://122.51.164.233".to_string() }' 'Self { relay_urls: String::new() }'
replace "$src/src/features/settings/model/schema.ts" \
  'mobile: { relayUrls: "https://122.51.164.233" },' 'mobile: { relayUrls: "" },'
# Every locale (the English text is each file's key, so they all need the English rewrite); other
# languages' translations, like Italian's from 0.1.64, just lose the address.
for f in "$src/src/features/settings/pages/tools.tsx" "$src"/src/platform/locales/text/*.json; do
  perl -pi -e 's/Defaults to the built-in relay \(https:\/\/122\.51\.164\.233\)/Pairing is turned off in this build/g; s/默认使用内置中继（https:\/\/122\.51\.164\.233）/此版本已关闭配对/g; s/\s*[(（]https:\/\/122\.51\.164\.233[)）]//g' "$f"
done
! grep -rnF '122.51.164.233' "$src/crates" "$src/src" "$src/src-tauri" || fail "the OpenIDEA relay is still named in the app"
# The updater's mirror on cnb.cool (unused: the updater is off), so the app doesn't name it at all.
replace "$src/src-tauri/src/commands/window.rs" \
  'const CNB_ENDPOINT: &str = "https://cnb.cool/l0ng-ai/openidea/-/releases/latest/download/latest.json";' \
  'const CNB_ENDPOINT: &str = "";'
# (The app binary's host scan, binary-hosts, shows anything else that still names it.)
# Code only: from 0.1.64 its tests and a doc comment name it, and neither is built into the app.
for f in "$src/src-tauri/src/commands/window.rs" "$server"; do
  ! sed -n '1,/#\[cfg(test)\]/p' "$f" | grep -vE '^\s*//' | grep -nF 'cnb.cool' || fail "cnb.cool still named in $f"
done

# 6. No Android Preview (0.1.62+). It embeds a helper jar upstream commits pre-built
#    (java/android-preview) and, when first used, downloads Google's layoutlib engine from
#    dl.google.com and runs it in a JVM. We don't use it, so the jar is deleted (nothing embeds
#    it: use-java-helpers.sh skips it) and the engine is never installed; the UI's preview then
#    reports that it is turned off.
# (0.1.61 and older have no Android Preview; plugins-only runs still patch them.)
if [ -d "$src/crates/ide-android-preview" ]; then
sdk_java="$src/crates/ide-sdk/src/java.rs"
replace "$sdk_java" \
  'pub fn android_preview_jar(data_dir: &Path) -> Option<PathBuf> {
    install_bundle(
        data_dir,
        "android-preview",
        "1.0.0",
        include_bytes!("../../../java/android-preview/openidea-android-preview.jar"),
    )
}' \
  'pub fn android_preview_jar(_data_dir: &Path) -> Option<PathBuf> {
    None
}'
# Its test compares the extracted jar with the embedded one.
perl -0pi -e 's/\n    #\[test\]\n    fn android_preview_jar_installs_and_matches_embedded_bytes\(\) \{.*?\n    \}\n/\n/s' "$sdk_java"
! grep -rn 'openidea-android-preview\.jar' "$src/crates" "$src/src-tauri" || fail "something still embeds the Android Preview jar"
rm -f "$src/java/android-preview/openidea-android-preview.jar"
replace "$src/crates/ide-android-preview/src/engine.rs" \
  '    emit: Emit,
) -> IdeResult<InstalledEngine> {' \
  '    emit: Emit,
) -> IdeResult<InstalledEngine> {
    if true {
        return Err(IdeError::unavailable("Android Preview is turned off in this build"));
    }'
fi

# 7. No OpenIDEA account (0.1.63+: sign-in, plugin reviews and news from upstream's service).
#    Upstream turns it on only in its own release builds (OPENIDEA_CLOUD_URL at compile time) and
#    in debug builds (its staging service); here it stays off whatever the build environment says.
#    binary-hosts holds the release if the app names openidea.sh anyway (vet/binary-deny.txt).
if [ -d "$src/crates/ide-account" ]; then
replace "$src/crates/ide-account/src/lib.rs" \
  '    option_env!("OPENIDEA_CLOUD_URL").map(str::trim).filter(|url| !url.is_empty()).or(DEVELOPMENT_SERVICE)' \
  '    None'
perl -0pi -e 's/\n#\[cfg\(debug_assertions\)\]\nconst DEVELOPMENT_SERVICE: Option<&str> = Some\("[^"]*"\);\n#\[cfg\(not\(debug_assertions\)\)\]\nconst DEVELOPMENT_SERVICE: Option<&str> = None;\n/\n/' "$src/crates/ide-account/src/lib.rs"
! grep -nE 'openidea\.sh|OPENIDEA_CLOUD_URL"|DEVELOPMENT_SERVICE' "$src/crates/ide-account/src/lib.rs" || fail "the account service is still configured in ide-account"
fi

# 8. No Go Playground sharing (0.1.63+). "Open In › Go Playground" uploads the selected code or
#    the whole file to play.golang.org, readable by anyone with the link: an easy way to publish
#    company code by mistake. The front end's feature isn't loaded (no action, no menu item) and
#    the backend command refuses, without the upload URL.
if [ -f "$src/crates/ide-host/src/ops/go_playground.rs" ]; then
  goplay="$src/crates/ide-host/src/ops/go_playground.rs"
  replace "$goplay" 'const SHARE_URL: &str = "https://play.golang.org/share";' 'const SHARE_URL: &str = "";'
  replace "$goplay" \
    'pub async fn go_playground_share(text: String) -> IdeResult<String> {' \
    'pub async fn go_playground_share(text: String) -> IdeResult<String> {
    if true {
        return Err(IdeError::unavailable("Go Playground sharing is turned off in this build"));
    }'
  # (Its tests, after #[cfg(test)], talk to a local server.)
  ! sed -n '1,/#\[cfg(test)\]/p' "$goplay" | grep -q 'play\.golang\.org' || fail "the Go Playground URL is still in $goplay"
  replace "$src/src/features/index.ts" \
    '  { name: "go-playground", load: () => import("./go-playground") },
' ''
fi

echo "patched: Go Playground sharing off; OpenIDEA account off; iroh pairing and P2P off (no relays); updater off; plugins from ${releases}/openidea-plugins; remote servers from ${releases}/openidea-v${version}; java-analyzer removed (JDT LS); Android Preview off"
