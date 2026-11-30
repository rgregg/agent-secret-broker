import AppKit
import Sparkle

/// Automatic updates from tagged GitHub releases (Sparkle 2).
///
/// Sparkle installs an update only when its zip is signed with the EdDSA key matching `SUPublicEDKey`
/// and the new app has the same Developer ID as this one. The updater runs only in a release build:
/// one with a public key and a version that is not "-dev" (local and untagged builds never check).
/// Checks are daily and downloads automatic (Info.plist); a downloaded update is installed and the app
/// relaunched at once, because a menu bar app is rarely quit.
@MainActor
final class Updater: NSObject, SPUUpdaterDelegate {
    static let shared = Updater()

    private var controller: SPUStandardUpdaterController?

    /// "0.6.0 (42)": the version and build shown in the popover.
    let version: String

    /// Why updates are off, when they are (shown as a disabled menu item's tooltip).
    private(set) var disabledReason: String?

    var isEnabled: Bool { controller != nil }

    override init() {
        let info = Bundle.main.infoDictionary ?? [:]
        let short = info["CFBundleShortVersionString"] as? String ?? "?"
        let build = info["CFBundleVersion"] as? String ?? "?"
        version = "\(short) (\(build))"
        super.init()
    }

    func start() {
        guard controller == nil else { return }
        let info = Bundle.main.infoDictionary ?? [:]
        let key = (info["SUPublicEDKey"] as? String ?? "").trimmingCharacters(in: .whitespaces)
        let feed = (info["SUFeedURL"] as? String ?? "").trimmingCharacters(in: .whitespaces)
        let short = info["CFBundleShortVersionString"] as? String ?? ""
        if short.hasSuffix("-dev") {
            disabledReason = "A development build does not update itself."
            return
        }
        if key.isEmpty || feed.isEmpty {
            disabledReason = "This build has no update key."
            return
        }
        let c = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: self, userDriverDelegate: nil)
        do {
            try c.updater.start()
        } catch {
            disabledReason = "The updater did not start: \(error.localizedDescription)"
            return
        }
        controller = c
    }

    /// The menu's "Check for Updates…": Sparkle shows its own window, so bring the app forward first.
    func checkForUpdates() {
        guard let controller else { return }
        NSApplication.shared.activate()
        controller.checkForUpdates(nil)
    }

    // An automatically downloaded update would otherwise wait for the app to quit: install it now.
    nonisolated func updater(_ updater: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem,
                             immediateInstallationBlock immediateInstallHandler: @escaping () -> Void) -> Bool {
        immediateInstallHandler()
        return true
    }
}
