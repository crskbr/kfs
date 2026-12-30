// SPDX-License-Identifier: MPL-2.0
import FinderSync
import ServiceManagement
import SwiftUI
import UserNotifications

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                            willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .list]
    }

    func applicationDidFinishLaunching(_: Notification) {
        UNUserNotificationCenter.current().delegate = self
        Engine.shared.start()
        Updater.shared.start()
    }

    /// Links from the Finder extension.
    func application(_: NSApplication, open urls: [URL]) {
        urls.forEach(InfoWindow.show(link:))
    }

    /// Pools stay mounted while the window is closed.
    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_: NSApplication) -> NSApplication.TerminateReply {
        Engine.shared.stop {
            Updater.shared.finish()
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

@main
struct KFSApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @ObservedObject private var engine = Engine.shared
    @ObservedObject private var updater = Updater.shared

    var body: some Scene {
        Window("KFS", id: "main") {
            MainView().environmentObject(engine).environmentObject(updater)
        }
        .defaultSize(width: 520, height: 460)
        // Links only open file info. Without this, SwiftUI also opens this window for each one.
        .handlesExternalEvents(matching: [])
        .commands {
            CommandGroup(after: .appInfo) {
                if updater.supported { UpdateButton() }
            }
            // Always here, because the menu bar icon can be hidden. Also turns it off.
            CommandGroup(after: .appSettings) {
                Button("Finder Menu Settings…") { FIFinderSyncController.showExtensionManagementInterface() }
            }
        }
        MenuBarExtra {
            MenuContent().environmentObject(engine).environmentObject(updater)
        } label: {
            if !updater.available, let mascot = NSImage(named: "MenuBarTemplate") {
                Image(nsImage: mascot).accessibilityLabel("KFS")
            } else {
                Label("KFS", systemImage: updater.available ? "arrow.down.circle" : "externaldrive.connected.to.line.below")
            }
        }
    }
}

struct MenuContent: View {
    @EnvironmentObject private var engine: Engine
    @EnvironmentObject private var updater: Updater
    @Environment(\.openWindow) private var openWindow
    @ObservedObject private var alerts = PoolNotifications.shared
    @LocalState private var atLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        if let folder = engine.root?.folder {
            Button("Open KFS Volume") { NSWorkspace.shared.open(folder) }
            if !engine.pools.isEmpty { Divider() }
        }
        ForEach(engine.pools) { pool in
            if pool.unmounted {
                Button("Mount \(pool.name)") {
                    Task {
                        do { try await engine.mount(pool, enabled: true) } catch {
                            await Updater.alert("KFS could not mount \(pool.name)", error.localizedDescription)
                        }
                    }
                }
            } else {
                Button("Open \(pool.name)") {
                    if let folder = pool.folder { NSWorkspace.shared.open(folder) }
                }
                .disabled(pool.folder == nil)
            }
        }
        Divider()
        Button("Show KFS Window") {
            openWindow(id: "main")
            NSApp.activate()
        }
        if let root = engine.root {
            Toggle("Shared KFS Volume", isOn: Binding(get: { root.enabled }, set: { on in
                Task {
                    do { try await engine.setSharedRoot(on) } catch {
                        await Updater.alert("KFS could not update the shared volume", error.localizedDescription)
                    }
                }
            }))
        }
        Toggle("Pool Notifications", isOn: Binding(get: { alerts.enabled }, set: { _ in
            Task { await alerts.toggle() }
        }))
        Toggle("Open at Login", isOn: $atLogin)
            .onChange(of: atLogin) { _, on in
                do {
                    try on ? SMAppService.mainApp.register() : SMAppService.mainApp.unregister()
                } catch {
                    NSAlert(error: error).runModal()
                }
                let actual = SMAppService.mainApp.status == .enabled
                if actual != atLogin { atLogin = actual }
            }
        // macOS leaves a new Finder extension off until the user turns it on.
        if !FIFinderSyncController.isExtensionEnabled {
            Button("Turn On Finder Menu…") { FIFinderSyncController.showExtensionManagementInterface() }
        }
        if updater.supported {
            UpdateButton()
            Toggle("Check for Updates Automatically", isOn: $updater.automatic)
        }
        Button("Save Diagnostics…") {
            NSApp.activate()
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "KFS Diagnostics.txt"
            panel.message = "Save version information, pool roles, file counts and connection counts. Names, paths and logs are excluded."
            panel.begin { response in
                guard response == .OK, let url = panel.url else { return }
                do {
                    try diagnostics(engine.pools).write(to: url, atomically: true, encoding: .utf8)
                } catch {
                    NSAlert(error: error).runModal()
                }
            }
        }
        Button("Show Log") { NSWorkspace.shared.open(Engine.log) }
        Divider()
        Button("Quit KFS") { NSApp.terminate(nil) }
    }
}
