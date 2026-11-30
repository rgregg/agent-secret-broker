# ASB Approver: automatic updates (short design)

**Why.** The approver app should stay current without downloading a zip from GitHub by hand.

**Decided with Ryan**

- Update only to tagged releases (`v*`). An untagged build never reaches an installed app.
- Use Sparkle 2. Updates are EdDSA signed with a key only CI holds (`SPARKLE_ED_PRIVATE_KEY`), and
  are Developer ID signed and notarized, like every release build.
- Install quietly in the background, plus a **Check for Updates…** item in the right-click menu and the
  version shown in the popover.

**Approaches considered**

- Sparkle (chosen): the standard Mac updater. It verifies, swaps the bundle and relaunches.
- A custom GitHub Releases checker: no dependency, but we would own download, verification, swap and
  relaunch. That is where updaters usually get security wrong.
- Homebrew cask: does not update on its own.

**Design**

- Feed: `https://github.com/rgregg/agent-secret-broker/releases/latest/download/appcast.xml`, the newest
  release's appcast. Set by the `ASB_UPDATE_FEED_URL` build setting.
- Public key: the `ASB_SPARKLE_PUBLIC_KEY` build setting, written into Info.plist as `SUPublicEDKey`.
  The app starts the updater only when the key is set and the version is not a `-dev` build, so local and
  untagged builds never check.
- Versions: `CFBundleShortVersionString` comes from the tag (`v0.6.0` gives `0.6.0`), and is `0.0.0-dev`
  otherwise. `CFBundleVersion` stays the workflow run number, which only goes up; Sparkle compares that.
- Install: checks daily (`SUScheduledCheckInterval` 86400), downloads automatically
  (`SUAutomaticallyUpdate`), then installs and relaunches at once (`willInstallUpdateOnQuit` runs the
  immediate-install block): a menu bar app is rarely quit, so "on quit" could mean never. Pending requests
  reload after relaunch, and the sign-in is kept in the Keychain.
- CI, on a `v*` tag (macos workflow, app job): sign every nested Sparkle component and then the app with
  Developer ID and notarize as today. Then run Sparkle's `sign_update` on the zip, and have
  `tools/make_appcast.py` write `appcast.xml` (one item: build number, version, download URL
  `releases/download/<tag>/ASBApprover-macos.zip`, length, signature, minimum macOS 14). A tag build fails
  without the signing, notary or Sparkle secrets. `app-release` uploads the zip, its .sha256 and
  `appcast.xml`.
- Docs: the app README covers updates and key setup. The security notes say the Sparkle private key is as
  sensitive as the Developer ID certificate.

**Not in scope:** a beta channel, delta updates, updating from untagged builds.

**Left to the builder:** where in the code the updater lives, and the appcast script's exact interface.
