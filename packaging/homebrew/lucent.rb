cask "lucent" do
  arch arm: "aarch64", intel: "x64"

  version "0.6.2"

  # Update both SHA256 values from SHA256SUMS.txt attached to each GitHub Release:
  #   https://github.com/Knight-XMUM/lucent/releases/tag/v#{version}
  sha256 arm:   "3da88c6d7cf749b86d3abe93037f5c4e1cd0af0c6b3c1c91b625f2407923a4a5",
         intel: "0037a95ef3405d5d5408b3a33a04d1affee43b4d8b67e1831321df592f41d53c"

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
