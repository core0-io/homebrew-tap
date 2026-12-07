#!/usr/bin/env bash
# Writes Casks/openidea.rb for one of our releases.
#
#   render-cask.sh <version> <sha256> <notarized:true|false> > Casks/openidea.rb
set -euo pipefail

version="${1:?version}"
sha="${2:?sha256}"
notarized="${3:?notarized}"
repo="${GITHUB_REPOSITORY:-core0-io/homebrew-tap}"

cat <<EOF
cask "openidea" do
  version "${version}"
  sha256 "${sha}"

  url "https://github.com/${repo}/releases/download/openidea-v#{version}/OpenIDEA_#{version}_aarch64.app.zip"
  name "OpenIDEA"
  desc "IntelliJ-style IDE rebuilt in Rust (built by core0 from upstream source)"
  homepage "https://github.com/l0ng-ai/openidea"

  livecheck do
    url "https://github.com/${repo}/releases?q=openidea-v"
    regex(/openidea-v(\d+(?:\.\d+)+)/i)
    strategy :page_match
  end

  depends_on arch: :arm64
  depends_on :macos

  app "OpenIDEA.app"
EOF

if [ "$notarized" != true ]; then
  cat <<'EOF'

  # Ad-hoc signed, not notarized: Gatekeeper would refuse it. The download is checked against
  # sha256 above, and its build provenance with `gh attestation verify` (see README).
  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/OpenIDEA.app"]
  end
EOF
fi

cat <<'EOF'

  zap trash: [
    "~/.openidea",
    "~/Library/Application Support/ai.l0ng.openidea",
    "~/Library/Caches/ai.l0ng.openidea",
    "~/Library/Logs/ai.l0ng.openidea",
    "~/Library/Preferences/ai.l0ng.openidea.plist",
    "~/Library/Saved Application State/ai.l0ng.openidea.savedState",
    "~/Library/WebKit/ai.l0ng.openidea",
  ]
end
EOF
