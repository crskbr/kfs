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
struct PuddleApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @ObservedObject private var engine = Engine.shared
    @ObservedObject private var updater = Updater.shared
    @StateObject private var actions = PoolActions.shared

    var body: some Scene {
        Window("Puddle", id: "main") {
            MainView().environmentObject(engine).environmentObject(updater).environmentObject(actions)
        }
        .defaultSize(width: 600, height: 520)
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
        Settings {
            AdvancedSettingsView().environmentObject(engine).environmentObject(updater)
        }
        MenuBarExtra {
            MenuContent().environmentObject(engine).environmentObject(updater).environmentObject(actions)
        } label: {
            if !updater.available, let mascot = NSImage(named: "MenuBarTemplate") {
                Image(nsImage: mascot).accessibilityLabel("Puddle")
            } else {
                Label("Puddle", systemImage: updater.available ? "arrow.down.circle" : "externaldrive.connected.to.line.below")
            }
        }
    }
}

struct MenuContent: View {
    @EnvironmentObject private var engine: Engine
    @EnvironmentObject private var updater: Updater
    @EnvironmentObject private var actions: PoolActions
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if let folder = engine.root?.folder {
            Button("Open Puddle in Finder") { NSWorkspace.shared.open(folder) }
        }
        ForEach(engine.pools.filter { !$0.unmounted }) { pool in
            Button("Open \(pool.name)") {
                if let folder = pool.folder { NSWorkspace.shared.open(folder) }
            }
            .disabled(pool.folder == nil)
        }
        if !engine.pools.isEmpty { Divider() }
        Button("Join Pool…") { send(.join) }
        Button("Create Pool…") { send(.create) }
        Divider()
        Button("Show Puddle") {
            openWindow(id: "main")
            NSApp.activate()
        }
        SettingsLink { Text("Advanced Settings…") }
        if updater.supported && updater.available { UpdateButton() }
        Divider()
        Button("Quit Puddle") { NSApp.terminate(nil) }
    }

    private func send(_ mode: AddMode) {
        actions.requestedMode = mode
        openWindow(id: "main")
        NSApp.activate()
    }
}

struct AdvancedSettingsView: View {
    @EnvironmentObject private var engine: Engine
    @EnvironmentObject private var updater: Updater
    @ObservedObject private var alerts = PoolNotifications.shared
    @LocalState private var atLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        Form {
            Section("Finder") {
                if let root = engine.root {
                    Toggle("Shared Puddle volume", isOn: Binding(get: { root.enabled }, set: { enabled in
                        Task {
                            do { try await engine.setSharedRoot(enabled) }
                            catch { await Updater.alert("Puddle could not update the shared volume", error.localizedDescription) }
                        }
                    }))
                    Text("Shows mounted pools and saved trusted domains together in Finder.")
                        .font(.callout).foregroundStyle(.secondary)
                    Button("Add Puddle to Finder Favorites") {
                        guard let folder = root.folder else { return }
                        Task {
                            if !(await engine.finderFavorite.add(folder, manually: true)) {
                                NSWorkspace.shared.open(folder)
                                await Updater.alert("Couldn’t add Puddle to Favorites",
                                    "Drag the folder icon from the Puddle window’s title bar to Favorites in Finder.")
                            }
                        }
                    }.disabled(root.folder == nil)
                    RootShortcutSettings(root: root)
                }
                Button("Finder Menu Settings…") { FIFinderSyncController.showExtensionManagementInterface() }
            }
            Section("App") {
                Toggle("Open Puddle at login", isOn: $atLogin)
                    .onChange(of: atLogin) { _, enabled in
                        do { try enabled ? SMAppService.mainApp.register() : SMAppService.mainApp.unregister() }
                        catch { NSAlert(error: error).runModal() }
                        let actual = SMAppService.mainApp.status == .enabled
                        if actual != atLogin { atLogin = actual }
                    }
                Toggle("Pool notifications", isOn: Binding(get: { alerts.enabled }, set: { _ in Task { await alerts.toggle() } }))
                if updater.supported {
                    Toggle("Check for updates automatically", isOn: $updater.automatic)
                    if updater.available { UpdateButton() }
                }
            }
            Section("Diagnostics") {
                Button("Save Diagnostics…") {
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = "Puddle Diagnostics.txt"
                    panel.message = "Saves version information, pool roles, file counts and connection counts. Names, paths and logs are excluded."
                    panel.begin { response in
                        guard response == .OK, let url = panel.url else { return }
                        do { try diagnostics(engine.pools).write(to: url, atomically: true, encoding: .utf8) }
                        catch { NSAlert(error: error).runModal() }
                    }
                }
                Button("Show Log") { NSWorkspace.shared.open(Engine.log) }
            }
        }
        .formStyle(.grouped)
        .padding(20)
        .frame(width: 520, height: 500)
    }
}
