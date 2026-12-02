# Homebrew Cask Maintenance Guide

This directory contains the reference Homebrew Cask formula for **Lucent** (`lucent.rb`).

## 1. Publishing to a Homebrew Tap

1. Create a GitHub repository named `homebrew-tap` under `Knight-XMUM` (i.e., `Knight-XMUM/homebrew-tap`).
2. Copy `packaging/homebrew/lucent.rb` into `Casks/lucent.rb` in that tap repository.
3. Users can then install Lucent with:

```bash
brew tap Knight-XMUM/tap
brew install --cask lucent
```

> **Unsigned / Ad-hoc Release Note**: If a release was built without Apple Developer ID signing & notarization secrets configured in GitHub Actions, macOS Gatekeeper may quarantine the app on first launch. Users can clear quarantine after installing:
>
> ```bash
> xattr -dr com.apple.quarantine /Applications/Lucent.app
> ```

## 2. Updating the Cask for a New Release (`vX.Y.Z`)

After the `Release macOS DMG` GitHub Actions workflow completes for tag `vX.Y.Z`:

1. Fetch the release checksums from `SHA256SUMS.txt`:

```bash
VERSION=0.5.6
curl -fsSL "https://github.com/Knight-XMUM/lucent/releases/download/v${VERSION}/SHA256SUMS.txt"
```

2. Update `packaging/homebrew/lucent.rb` (and `Casks/lucent.rb` in `homebrew-tap`):
   - Set `version "X.Y.Z"` to match `src-tauri/tauri.conf.json`.
   - Replace the `sha256 arm:` value with the hash for `Lucent_X.Y.Z_aarch64.dmg`.
   - Replace the `sha256 intel:` value with the hash for `Lucent_X.Y.Z_x64.dmg`.

3. Validate Ruby syntax and Cask lint rules before committing:

```bash
ruby -c packaging/homebrew/lucent.rb
brew audit --cask --online Casks/lucent.rb   # run inside homebrew-tap
```

4. Optional local smoke test:

```bash
brew install --cask ./packaging/homebrew/lucent.rb
brew uninstall --cask lucent
```
