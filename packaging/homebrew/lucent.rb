cask "lucent" do
  arch arm: "aarch64", intel: "x64"

  version "0.5.6"

  # Update both SHA256 values from SHA256SUMS.txt attached to each GitHub Release:
  #   https://github.com/Knight-XMUM/lucent/releases/tag/v#{version}
  sha256 arm:   "REPLACE_WITH_ARM64_DMG_SHA256",
         intel: "REPLACE_WITH_X64_DMG_SHA256"

  url "https://github.com/Knight-XMUM/lucent/releases/download/v#{version}/Lucent_#{version}_#{arch}.dmg",
      verified: "github.com/Knight-XMUM/lucent/"
  name "Lucent"
  desc "Local-first, real-time network, multi-hop and Docker pipeline monitor for AI apps"
  homepage "https://github.com/Knight-XMUM/lucent"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :catalina"

  app "Lucent.app"

  zap trash: [
    "~/.lucent",
    "~/Library/Application Support/dev.lucent.monitor",
    "~/Library/Caches/dev.lucent.monitor",
    "~/Library/Preferences/dev.lucent.monitor.plist",
    "~/Library/Saved Application State/dev.lucent.monitor.savedState",
  ]
end
