import FinderSync
import ServiceManagement
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_: Notification) {
        Engine.shared.start()
    }

    /// Links from the Finder extension.
    func application(_: NSApplication, open urls: [URL]) {
        urls.forEach(InfoWindow.show(link:))
    }

    /// Pools stay mounted while the window is closed.
    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_: NSApplication) -> NSApplication.TerminateReply {
        Engine.shared.stop { NSApp.reply(toApplicationShouldTerminate: true) }
        return .terminateLater
    }
}

@main
struct KFSApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @ObservedObject private var engine = Engine.shared

    var body: some Scene {
        Window("KFS", id: "main") {
            MainView().environmentObject(engine)
        }
        .defaultSize(width: 520, height: 460)
        MenuBarExtra("KFS", systemImage: "externaldrive.connected.to.line.below") {
            MenuContent().environmentObject(engine)
        }
    }
}

struct MenuContent: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.openWindow) private var openWindow
    @LocalState private var atLogin = SMAppService.mainApp.status == .enabled

    var body: some View {
        ForEach(engine.pools) { pool in
            Button("Open \(pool.name)") {
                if let folder = pool.folder { NSWorkspace.shared.open(folder) }
            }
            .disabled(pool.folder == nil)
        }
        Divider()
        Button("Show KFS Window") {
            openWindow(id: "main")
            NSApp.activate()
        }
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
        Button("Show Log") { NSWorkspace.shared.open(Engine.log) }
        Divider()
        Button("Quit KFS") { NSApp.terminate(nil) }
    }
}
