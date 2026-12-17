import AppKit
import Observation
import SwiftUI

@main
struct ASBApproverApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    // The UI is an AppKit status item with a popover (StatusBarController), not a MenuBarExtra:
    // SwiftUI has no public way to open a MenuBarExtra window from code, and a banner click must.
    // A scene is still required; an empty Settings scene shows nothing.
    var body: some Scene {
        Settings {
            EmptyView()
        }
    }
}

/// Sets the notification delegate before launch finishes (a banner action can launch the app),
/// then builds the status item and starts the model.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        AppModel.shared.notifications.configure()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        StatusBarController.shared.install(model: AppModel.shared)
        AppModel.shared.launch()
        Updater.shared.start()
    }
}

/// The menu bar icon (with the pending count) and the popover that holds MenuContent.
@MainActor
final class StatusBarController: NSObject, NSPopoverDelegate {
    static let shared = StatusBarController()

    private var statusItem: NSStatusItem?
    private let popover = NSPopover()
    private var model: AppModel?

    func install(model: AppModel) {
        guard statusItem == nil else { return }
        self.model = model
        model.closePopover = { [weak self] in self?.close() }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            let image = NSImage(named: "MenuBarIcon")
            image?.isTemplate = true
            button.image = image
            button.imagePosition = .imageLeading
            button.target = self
            button.action = #selector(clicked(_:))
            // Left click opens the popover; right click (or control-click) opens the menu.
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
        statusItem = item
        popover.behavior = .transient
        popover.animates = true
        popover.delegate = self
        observeCount()
    }

    /// Opens the popover (a banner was clicked). Does nothing if it is already open.
    func open() {
        guard let button = statusItem?.button, !popover.isShown, let model else { return }
        // A fresh hosting controller each time, so MenuContent's onAppear runs on every open.
        let host = NSHostingController(rootView: MenuContent(model: model))
        host.sizingOptions = [.preferredContentSize]
        popover.contentViewController = host
        NSApplication.shared.activate()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }

    func close() {
        popover.performClose(nil)
    }

    @objc private func clicked(_ sender: Any?) {
        let event = NSApplication.shared.currentEvent
        if event?.type == .rightMouseUp || event?.modifierFlags.contains(.control) == true {
            showMenu()
        } else if popover.isShown {
            close()
        } else {
            open()
        }
    }

    /// The right-click menu: Open broker, Start at login (checked when on), Check for Updates… and Quit.
    private func showMenu() {
        guard let button = statusItem?.button, let model else { return }
        close()
        model.loginItem.refresh()
        let menu = NSMenu()
        menu.autoenablesItems = false
        if let line = model.yoloLine {
            let info = NSMenuItem(title: line, action: nil, keyEquivalent: "")
            info.isEnabled = false
            menu.addItem(info)
            let off = NSMenuItem(title: "Turn YOLO mode off", action: #selector(turnYoloOff(_:)), keyEquivalent: "")
            off.target = self
            menu.addItem(off)
            menu.addItem(.separator())
        }
        // Whether or not anything is waiting; off, with the reason as its tooltip, when the address
        // isn't known.
        let broker = NSMenuItem(title: "Open broker", action: #selector(openBroker(_:)), keyEquivalent: "")
        broker.target = self
        broker.isEnabled = model.webURL != nil
        broker.toolTip = model.openBrokerHint
        menu.addItem(broker)
        menu.addItem(.separator())
        let login = NSMenuItem(title: "Start at login", action: #selector(toggleLoginItem(_:)), keyEquivalent: "")
        login.target = self
        login.state = model.loginItem.isEnabled ? .on : .off
        menu.addItem(login)
        if model.loginItem.needsApproval {
            let allow = NSMenuItem(title: "Allow in System Settings…", action: #selector(openLoginItemSettings(_:)),
                                   keyEquivalent: "")
            allow.target = self
            menu.addItem(allow)
        }
        menu.addItem(.separator())
        let updates = NSMenuItem(title: "Check for Updates…", action: #selector(checkForUpdates(_:)), keyEquivalent: "")
        updates.target = self
        updates.isEnabled = Updater.shared.isEnabled
        updates.toolTip = Updater.shared.disabledReason
        menu.addItem(updates)
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit ASB Approver", action: #selector(quit(_:)), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: button.bounds.height + 4), in: button)
    }

    @objc private func openBroker(_ sender: Any?) {
        model?.openBroker()
    }

    @objc private func turnYoloOff(_ sender: Any?) {
        model?.turnYoloOff()
    }

    @objc private func toggleLoginItem(_ sender: Any?) {
        guard let model else { return }
        model.loginItem.set(!model.loginItem.isEnabled)
    }

    @objc private func openLoginItemSettings(_ sender: Any?) {
        model?.loginItem.openSystemSettings()
    }

    @objc private func checkForUpdates(_ sender: Any?) {
        Updater.shared.checkForUpdates()
    }

    @objc private func quit(_ sender: Any?) {
        NSApplication.shared.terminate(nil)
    }

    nonisolated func popoverDidClose(_ notification: Notification) {
        Task { @MainActor in
            // Drop the content so its onDisappear runs and nothing keeps polling the view.
            self.popover.contentViewController = nil
        }
    }

    /// Keeps the pending count beside the icon, re-arming the observation after each change.
    private func observeCount() {
        guard let model else { return }
        let (count, yolo) = withObservationTracking {
            (model.requests.count, model.yoloUntil != nil)
        } onChange: {
            Task { @MainActor [weak self] in
                self?.observeCount()
            }
        }
        guard let button = statusItem?.button else { return }
        // YOLO mode: the menu bar says so, whatever is waiting.
        button.title = (yolo ? " YOLO" : "") + (count > 0 ? " \(count)" : "")
        button.setAccessibilityLabel((count > 0 ? "ASB Approver, \(count) pending" : "ASB Approver")
                                     + (yolo ? ", YOLO mode on" : ""))
    }
}
