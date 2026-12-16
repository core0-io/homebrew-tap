cask "openidea" do
  version "0.1.60"
  sha256 "a16ff8fe90bb8b9fa394fb3b1cb98f51a0671e7ba8b28f974b44d4a85eebbdea"

  url "https://github.com/core0-io/homebrew-tap/releases/download/openidea-v#{version}/OpenIDEA_#{version}_aarch64.app.zip"
  name "OpenIDEA"
  desc "IntelliJ-style IDE rebuilt in Rust (built by core0 from upstream source)"
  homepage "https://github.com/l0ng-ai/openidea"

  livecheck do
    url "https://github.com/core0-io/homebrew-tap/releases?q=openidea-v"
    regex(/openidea-v(\d+(?:\.\d+)+)/i)
    strategy :page_match
  end

  depends_on arch: :arm64
  depends_on :macos

  app "OpenIDEA.app"

  # Ad-hoc signed, not notarized: Gatekeeper would refuse it. The download is checked against
  # sha256 above, and its build provenance with `gh attestation verify` (see README).
  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/OpenIDEA.app"]
  end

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
