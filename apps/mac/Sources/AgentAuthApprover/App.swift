import AppKit
import SwiftUI

/// A menu bar app with one window. There is deliberately no command line
/// that approves, no AppleScript dictionary and no URL scheme: the only way
/// to answer a request is a click in the window followed by Touch ID, so an
/// agent that can run programs on this Mac has nothing to call.
@main
enum Main {
    @MainActor
    static func main() {
        if CommandLine.arguments.contains("--self-test") {
            exit(SelfTest.run())
        }
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.mainMenu = MainMenu.make()
        app.run()
    }
}

/// A menu bar app shows no menu of its own, but without one ⌘V, ⌘C, ⌘A, ⌘W and
/// ⌘Q do nothing: macOS finds shortcuts by looking through the main menu.
/// Pasting the pairing link is the first thing anyone does here.
@MainActor
enum MainMenu {
    static func make() -> NSMenu {
        let main = NSMenu()
        func add(_ title: String, _ items: [(String, Selector, String)]) {
            let menu = NSMenu(title: title)
            for (name, action, key) in items { menu.addItem(withTitle: name, action: action, keyEquivalent: key) }
            let holder = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            holder.submenu = menu
            main.addItem(holder)
        }
        add("agent-auth approver", [("Quit agent-auth approver", #selector(NSApplication.terminate(_:)), "q")])
        add(
            "Edit",
            [
                ("Undo", Selector(("undo:")), "z"), ("Redo", Selector(("redo:")), "Z"),
                ("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"),
                ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a"),
            ])
        add(
            "Window",
            [
                ("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
                ("Close", #selector(NSWindow.performClose(_:)), "w"),
            ])
        return main
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let model = AppModel()
    lazy var control = ControlModel(app: model)
    var statusItem: NSStatusItem?
    var window: NSWindow?
    var watcher: Task<Void, Never>?
    private var shownWaiting = -1

    func applicationDidFinishLaunching(_ notification: Notification) {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.target = self
        item.button?.action = #selector(showWindow)
        statusItem = item
        updateIcon()

        model.onAuthenticationEnded = { [weak self] in
            // Only if the window was open: an approval from the menu bar should not pop it up.
            if self?.window?.isVisible == true { self?.showWindow() }
        }
        model.onNewRequest = { [weak self] in
            NSSound.beep()
            // On whatever tab the window was left, the request is what it opens on.
            self?.model.tab = 0
            // Not while a Touch ID or password prompt is up: that must keep the keyboard.
            self?.present(takingFocus: self?.model.prompting == 0)
        }
        model.onNotice = { text in
            NSAccessibility.post(
                element: NSApplication.shared, notification: .announcementRequested,
                userInfo: [.announcement: text, .priority: NSAccessibilityPriorityLevel.high.rawValue])
        }
        model.start()
        if model.phase != .ready || model.settings.pairings.isEmpty { showWindow() }

        // Keep the menu bar icon in step with what is waiting.
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                self?.updateIcon()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    func updateIcon() {
        let waiting = model.pending.count
        guard waiting != shownWaiting else { return }
        shownWaiting = waiting
        let name = waiting > 0 ? "lock.shield.fill" : "lock.shield"
        statusItem?.button?.image = NSImage(systemSymbolName: name, accessibilityDescription: waiting > 0 ? "agent-auth approver, \(waiting) waiting" : "agent-auth approver")
        statusItem?.button?.title = waiting > 0 ? " \(waiting)" : ""
    }

    @objc func showWindow() { present(takingFocus: true) }

    private func present(takingFocus: Bool) {
        if window == nil {
            let created = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 900, height: 680),
                styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
            created.title = "agent-auth approver"
            created.isReleasedWhenClosed = false
            created.contentView = NSHostingView(rootView: MainView().environmentObject(model).environmentObject(control))
            created.center()
            created.delegate = self
            window = created
        }
        guard takingFocus else {
            window?.orderFrontRegardless()
            return
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
