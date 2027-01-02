// SPDX-License-Identifier: MPL-2.0
import FinderSync
import SwiftUI
import UniformTypeIdentifiers

/// SwiftUI's `@State` is a macro in current SDKs, and its plugin ships only with
/// full Xcode. The property wrapper behind it needs just the command line tools.
typealias LocalState = SwiftUI.State

enum AddMode: String, Identifiable {
    case create, join
    var id: String { rawValue }
}

struct MainView: View {
    @EnvironmentObject private var engine: Engine
    @EnvironmentObject private var updater: Updater
    @LocalState private var adding: AddMode?
    @LocalState private var leaving: Pool?
    @LocalState private var showingIdentity = false
    @LocalState private var recovering = false
    @LocalState private var created: NewPool?
    @LocalState private var shownCode: NewPool?
    @LocalState private var finderMenuOn = FIFinderSyncController.isExtensionEnabled
    @AppStorage("hideFinderMenuHint") private var hideFinderMenuHint = false

    var body: some View {
        VStack(spacing: 0) {
            if let problem = engine.problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12).background(.yellow.opacity(0.2))
            }
            if engine.needsFileSystemExtension {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Turn on the Puddle file system").font(.headline)
                        Text("In System Settings, under Login Items & Extensions, choose By Category, open File System Extensions and turn on Puddle. The switch under By App does not work.")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    Button("Open System Settings") {
                        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!)
                    }
                }
                .font(.callout).padding(12).background(.yellow.opacity(0.2))
            }
            if updater.available {
                HStack {
                    Label("A new version of Puddle is available.", systemImage: "arrow.down.circle.fill")
                    Spacer()
                    Button(updater.busy ? "Updating…" : "Update and Restart") { Task { await updater.install() } }
                        .disabled(updater.busy)
                }
                .font(.callout).padding(12).background(.teal.opacity(0.15))
            }
            if !finderMenuOn && !hideFinderMenuHint && !engine.pools.isEmpty {
                HStack {
                    Label("Turn on Finder Menu to see file history from Finder.", systemImage: "contextualmenu.and.cursorarrow")
                    Spacer()
                    Button("Not Now") { hideFinderMenuHint = true }
                    Button("Turn On…") { FIFinderSyncController.showExtensionManagementInterface() }
                }
                .font(.callout).padding(12).background(.teal.opacity(0.15))
            }
            if !engine.loaded {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    VStack(spacing: 0) {
                        if let link = engine.link, link.linked || !engine.pools.isEmpty {
                            ConsoleRow(link: link).padding(.vertical, 14)
                            Divider()
                        }
                        if let root = engine.root {
                            SharedRootRow(root: root).padding(.vertical, 14)
                            Divider()
                        }
                        if engine.pools.isEmpty {
                            welcome.padding(.vertical, 32)
                        } else {
                            ForEach(engine.pools) { pool in
                                PoolRow(pool: pool, onLeave: { leaving = $0 }).padding(.vertical, 12)
                                Divider()
                            }
                        }
                    }
                    .padding(.horizontal, 18)
                }
            }
        }
        .frame(minWidth: 500, minHeight: 420)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            finderMenuOn = FIFinderSyncController.isExtensionEnabled
        }
        .dropDestination(for: URL.self) { urls, _ in
            let files = urls.filter(\.isFileURL).prefix(10)
            files.forEach { InfoWindow.show(path: $0.path) }
            return !files.isEmpty
        }
        .toolbar {
            Menu {
                Button("Join Pool…") { adding = .join }
                Button("Create Pool…") { adding = .create }
            } label: {
                Label("Add Pool", systemImage: "plus")
            }
            .menuIndicator(.hidden)
            .help("Join or create a pool")
            Menu {
                Button("Personal Identity…") { showingIdentity = true }
                Button("Use Recovery Code…") { recovering = true }
                Divider()
                SettingsLink { Text("Advanced Settings…") }
            } label: {
                Label("Manage Puddle", systemImage: "ellipsis")
            }
            .menuIndicator(.hidden)
            .help("Identity, recovery and settings")
        }
        .sheet(isPresented: $showingIdentity) { IdentitySheet() }
        .sheet(item: $adding, onDismiss: { shownCode = created; created = nil }) { AddSheet(mode: $0) { created = $0 } }
        .sheet(item: $shownCode) { RecoveryCodeSheet(pool: $0) }
        .sheet(isPresented: $recovering) { RecoverSheet() }
        .sheet(item: $leaving) { LeaveSheet(pool: $0) }
    }

    private var welcome: some View {
        VStack(spacing: 12) {
            if let mascot = NSImage(named: "Mascot") {
                Image(nsImage: mascot).resizable().scaledToFit().frame(height: 112).accessibilityHidden(true)
            }
            Text("Your files, together in Finder").font(.title2.bold())
            if let link = engine.link, link.linked {
                Text("This Mac is signed in. Add it to a pool in the console, and the pool appears here by itself.")
                    .multilineTextAlignment(.center).foregroundStyle(.secondary).frame(maxWidth: 380)
                Button("Open Console") { NSWorkspace.shared.open(link.page) }
                    .buttonStyle(.borderedProminent).controlSize(.large).padding(.vertical, 6)
            } else {
                Text("Sign in to add this Mac to your pools. Puddle keeps encrypted copies on your devices and syncs directly between them.")
                    .multilineTextAlignment(.center).foregroundStyle(.secondary).frame(maxWidth: 380)
                SignInControls(prominent: true).padding(.vertical, 6)
                Text("The console sees this Mac's name, macOS version and free space, its pools' names and sizes, and when it is online. It never sees your files or their names.")
                    .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 380)
            }
            Menu("Without the Console") {
                Button("Join Pool…") { adding = .join }
                Button("Create Pool…") { adding = .create }
                Button("Set Up Personal Identity…") { showingIdentity = true }
                Button("Use a Recovery Code…") { recovering = true }
            }
            .menuStyle(.borderlessButton).fixedSize().padding(.top, 8)
        }
        .padding(20).frame(maxWidth: .infinity)
    }
}

/// The button that signs this Mac in, and what to do while the console waits for the user.
private struct SignInControls: View {
    @EnvironmentObject private var engine: Engine
    var prominent = false
    @LocalState private var error: String?

    var body: some View {
        VStack(spacing: 8) {
            if engine.signingIn {
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text(engine.approvalPage == nil ? "Contacting the console…" : "Approve this Mac in your browser")
                    if let page = engine.approvalPage {
                        Button("Open Again") { NSWorkspace.shared.open(page) }
                    }
                    Button("Cancel") { engine.cancelSignIn() }
                }
            } else if prominent {
                Button("Sign In…", action: signIn).buttonStyle(.borderedProminent).controlSize(.large)
            } else {
                Button("Sign In…", action: signIn)
            }
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func signIn() {
        error = nil
        Task {
            do { try await engine.signIn() } catch { self.error = error.localizedDescription }
        }
    }
}

private struct ConsoleRow: View {
    @EnvironmentObject private var engine: Engine
    let link: ConsoleLink
    @LocalState private var signingOut = false
    @LocalState private var error: String?

    private var summary: String {
        if link.linked { return "Signed in" }
        return link.ended == true ? "This Mac was removed from the console" : "Not signed in"
    }

    var body: some View {
        HStack {
            Image(systemName: "person.crop.circle").font(.title2).foregroundStyle(.teal)
            VStack(alignment: .leading, spacing: 2) {
                Text("Console").font(.headline)
                Text(error ?? summary).font(.callout).foregroundStyle(error == nil ? Color.secondary : Color.red)
            }
            Spacer()
            if link.linked {
                Button("Open Console") { NSWorkspace.shared.open(link.page) }
            } else {
                SignInControls()
            }
            // A removed Mac still remembers whose orders it accepts. Signing out forgets that.
            if link.linked || link.ended == true {
                Menu {
                    Button("Sign Out…") { signingOut = true }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .menuIndicator(.hidden).fixedSize().accessibilityLabel("More actions for the console")
            }
        }
        .alert("Sign out of the console?", isPresented: $signingOut) {
            Button("Sign Out", role: .destructive) {
                error = nil
                Task { do { try await engine.signOut() } catch { self.error = error.localizedDescription } }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Leave all console-managed pools before signing out. Other pools keep working. This Mac needs approval to sign in again.")
        }
    }
}

private struct SharedRootRow: View {
    let root: RootStatus
    private var summary: String {
        if let err = root.error, !root.waitsForExtension {
            return err
        }
        if root.mounted {
            let count = root.entries.count
            return count == 0
                ? "Mounted in Finder · no mounted pools yet"
                : "Mounted in Finder · \(count == 1 ? "1 pool" : "\(count) pools")"
        }
        if root.enabled {
            return root.waitsForExtension ? "Waiting for Puddle file system extension" : "Mounting in Finder…"
        }
        return "Shared Finder volume is off · change it in Advanced Settings"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: "externaldrive.connected.to.line.below").font(.title2).foregroundStyle(.teal)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Shared Puddle Volume").font(.headline)
                    Text(summary)
                        .font(.callout)
                        .foregroundStyle(root.error == nil || root.waitsForExtension ? Color.secondary : Color.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                if let folder = root.folder {
                    Button("Open in Finder") { NSWorkspace.shared.open(folder) }
                        .buttonStyle(.borderedProminent)
                }
            }
        }
    }
}

struct PoolRow: View {
    @EnvironmentObject private var engine: Engine
    let pool: Pool
    let onLeave: (Pool) -> Void
    @LocalState private var note: String?
    @LocalState private var showEnrollment = false
    @LocalState private var showDevices = false
    @LocalState private var showSettings = false
    @LocalState private var showInvite = false
    @LocalState private var showHistory = false
    /// Set while puddle is told to mount or unmount the pool.
    @LocalState private var switching = false

    private var role: String? { pool.status?.role }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button {
                    if let folder = pool.folder { NSWorkspace.shared.open(folder) }
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "folder.fill").font(.title).foregroundStyle(.teal)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(pool.name).font(.headline)
                            Text(summary).font(.callout).foregroundStyle(pool.error == nil || pool.waitsForExtension ? Color.secondary : Color.red)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(pool.folder == nil)
                .accessibilityHint(pool.folder == nil ? "Pool folder is not mounted" : "Opens this pool in Finder")
                Spacer()
                if pool.unmounted {
                    Button("Mount") { mount(true) }
                        .buttonStyle(.borderedProminent)
                        .disabled(switching)
                }
                Menu {
                    // Also while the extension is off, so that the pool can run without it.
                    if pool.status?.mountOn == true || pool.waitsForExtension {
                        Button("Unmount") { mount(false) }.disabled(switching)
                    }
                    Button("Devices…") { showDevices = true }.disabled(pool.status == nil)
                    if pool.status?.governed == true {
                        Button("Manage in Console…") { NSWorkspace.shared.open(engine.link?.page ?? ConsoleLink.console) }
                    } else {
                        if role == "admin" {
                            Button("Invite…") { showInvite = true }
                            Button("Device Enrollment…") { showEnrollment = true }
                        }
                        Button("Settings…") { showSettings = true }
                    }
                    if role != nil && role != "storage" {
                        Button("File Info…", action: chooseFile).disabled(pool.folder == nil)
                        Button("History…") { showHistory = true }
                    }
                    if role != nil && pool.status?.governed != true {
                        Button("Copy Address", action: copyAddress)
                    }
                    Divider()
                    Button("Leave Pool…", role: .destructive) { onLeave(pool) }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .menuIndicator(.hidden)
                .fixedSize()
                .accessibilityLabel("More actions for \(pool.name)")
            }
            if pool.unmounted {
                Label(pool.folder == nil ? "Not mounted, still syncing" : "Unmounts once no app has its files open",
                      systemImage: pool.folder == nil ? "eject" : "hourglass")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            if pool.lowDisk == true {
                Label("Disk almost full. Free up space on this Mac.", systemImage: "externaldrive.badge.exclamationmark")
                    .font(.callout).foregroundStyle(.orange)
            }
            if let n = pool.status?.conflicts, n > 0 {
                Label("Compare \(n == 1 ? "1 conflict copy" : "\(n) conflict copies") in Finder", systemImage: "doc.on.doc")
                    .font(.callout).foregroundStyle(.orange)
            }
            if let waiting = pool.status?.waiting {
                Label(waiting, systemImage: "hourglass")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            if let notice = pool.status?.notice {
                Label(notice, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.orange)
            }
            if let back = pool.status?.peers.filter({ $0.removalUndone != nil }), !back.isEmpty {
                Label("Removing \(back.map(\.name).formatted(.list(type: .and))) did not count. Remove \(back.count == 1 ? "it" : "them") again under Devices.",
                      systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.red)
            }
            if let files = pool.status?.deletesPaused {
                HStack {
                    Label("Deleting is paused after \(count(files, "file"))", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Bring Them Back") { answerDeletes(undo: true) }
                    Button("Allow Deleting") { answerDeletes(undo: false) }
                }
                .font(.callout)
                .controlSize(.small)
            }
            if let files = pool.status?.overwritesPaused {
                HStack {
                    Label("Changing files is paused after \(count(files, "file"))", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Put Them Back") { answerOverwrites(undo: true) }
                    Button("Allow Changes") { answerOverwrites(undo: false) }
                }
                .font(.callout)
                .controlSize(.small)
            }
            if let safety {
                Label(safety.text, systemImage: safety.symbol)
                    .font(.callout)
                    .foregroundStyle(safety.color)
            }
            if let status = pool.status, let used = status.usedBytes {
                let space = ByteCountFormatter.string(fromByteCount: Int64(clamping: used), countStyle: .file)
                let item = status.role == "storage" ? "blob" : "file"
                let text = status.inventory.map { "\(count($0.held, item)) · \(space) stored" } ?? "\(space) stored"
                Label(text, systemImage: "internaldrive")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            if let damaged = pool.status?.damaged, damaged > 0 {
                Label("\(damaged) damaged \(damaged == 1 ? "copy" : "copies") waiting for a good one from another device", systemImage: "exclamationmark.triangle")
                    .font(.callout)
                    .foregroundStyle(.orange)
            }
            if let transfer = engine.transfers[pool.name] {
                if let speed = transfer.bytesPerSecond {
                    Label("Receiving \(transferBytes(speed))/s", systemImage: "arrow.down.circle")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                ForEach(transfer.downloads) { download in
                    ProgressView(value: download.fraction) {
                        Text("Downloading \(transferBytes(Double(download.verified))) of \(transferBytes(Double(download.total)))")
                    } currentValueLabel: {
                        if let remaining = transfer.secondsRemaining[download.id],
                           let estimate = transferETA(remaining) {
                            Text("About \(estimate) left")
                        }
                    }
                    .font(.callout)
                }
            }
            if let unavailable {
                Label(unavailable, systemImage: "wifi.slash")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            if let note {
                Text(note).font(.callout).foregroundStyle(.secondary)
            }
        }
        .sheet(isPresented: $showSettings) { SettingsSheet(pool: pool) }
        .sheet(isPresented: $showInvite) { InviteSheet(pool: pool) }
        .sheet(isPresented: $showHistory) { HistorySheet(pool: pool, canRestore: role == "admin" || role == "editor") }
        .sheet(isPresented: $showEnrollment) { EnrollmentSheet(pool: pool) }
        .sheet(isPresented: $showDevices) { DevicesSheet(pool: pool) }
    }

    private func answerDeletes(undo: Bool) {
        Task {
            do { note = try await engine.answerDeletes(pool, undo: undo) } catch { note = error.localizedDescription }
        }
    }

    private func answerOverwrites(undo: Bool) {
        Task {
            do { note = try await engine.answerOverwrites(pool, undo: undo) } catch { note = error.localizedDescription }
        }
    }

    private var summary: String {
        if pool.waitsForExtension { return "Waiting for the file system extension" }
        if let error = pool.error { return error }
        guard let status = pool.status else { return "Starting…" }
        if status.role == nil { return "Joining" }
        let items = count(status.files, status.role == "storage" ? "blob" : "file")
        if status.peers.isEmpty { return items }
        let online = status.peers.filter(\.online).count
        return "\(items) · \(online) of \(count(status.peers.count, "other device")) online"
    }

    /// Nil when there is nothing to say, or when puddle is too old to report it.
    private var safety: (text: String, symbol: String, color: Color)? {
        guard let status = pool.status else { return nil }
        return Self.safety(status)
    }

    static func safety(_ status: PoolStatus) -> (text: String, symbol: String, color: Color)? {
        guard status.role != nil else { return nil }
        func count(_ n: Int, _ noun: String) -> String { "\(n) \(noun)\(n == 1 ? "" : "s")" }
        let unindexed = status.unindexed ?? 0
        if let copies = status.copies, status.mode != nil {
            let item = status.role == "storage" ? "blob" : "file"
            if copies.short && copies.shortItems == 0 {
                return ("Pool data awaiting replication", "exclamationmark.circle", .orange)
            }
            if copies.shortItems > 0 {
                return ("\(count(copies.shortItems, item)) awaiting \(copies.target == 1 ? "stable storage" : "replication")", "exclamationmark.circle", .orange)
            }
            if unindexed > 0 { return ("Still indexing \(count(unindexed, "file"))", "clock", .secondary) }
            guard status.files > 0 || status.role == "storage" else { return nil }
            return status.mode == "extend"
                ? ("Extend · Files stay where they are added", "externaldrive", .secondary)
                : ("\(copies.target > 2 ? "Custom" : "Replicate") (\(copies.target)) · Copy target met", "checkmark.circle", .secondary)
        }
        if status.mode != nil { return nil }
        let needsBackup = status.inventory?.needsBackup ?? status.onlyHere ?? 0
        if needsBackup > 0 {
            let item = status.role == "storage" ? "blob" : "file"
            let text = "\(count(needsBackup, item)) \(needsBackup == 1 ? "has" : "have") no backup online"
            return (unindexed > 0 ? text + " · still indexing \(count(unindexed, "file"))" : text,
                    "exclamationmark.circle", .orange)
        }
        if unindexed > 0 { return ("Still indexing \(count(unindexed, "file"))", "clock", .secondary) }
        guard status.files > 0, status.inventory != nil else { return nil }
        return ("Every \(status.role == "storage" ? "blob" : "file") has a backup online", "checkmark.circle", .secondary)
    }

    private func transferBytes(_ bytes: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(min(bytes, Double(Int64.max).nextDown)), countStyle: .file)
    }

    private func transferETA(_ seconds: Double) -> String? {
        guard seconds < 7 * 24 * 60 * 60 else { return nil }
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.day, .hour, .minute, .second]
        formatter.unitsStyle = .abbreviated
        formatter.maximumUnitCount = 1
        return formatter.string(from: seconds.rounded(.up))
    }

    private var unavailable: String? {
        guard let n = pool.status?.unavailable, n > 0 else { return nil }
        return "\(count(n, "file")) currently unavailable"
    }

    private func count(_ n: Int, _ noun: String) -> String { "\(n) \(noun)\(n == 1 ? "" : "s")" }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.directoryURL = pool.folder
        panel.canChooseDirectories = true
        panel.message = "Choose a file or folder to see where its copies are."
        panel.prompt = "Show Info"
        if panel.runModal() == .OK, let url = panel.url { InfoWindow.show(path: url.path) }
    }

    private func copyAddress() {
        Task {
            do {
                copyToClipboard(try await engine.address(pool))
                note = "Address copied. It lets nobody in by itself."
            } catch {
                note = error.localizedDescription
            }
        }
    }

    private func mount(_ enabled: Bool) {
        guard !switching else { return }
        switching = true
        Task {
            do {
                try await engine.mount(pool, enabled: enabled)
                note = nil
            } catch {
                note = error.localizedDescription
            }
            switching = false
        }
    }
}

struct DevicesSheet: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    let pool: Pool
    @LocalState private var note: String?
    /// The device waiting for confirmation of its removal.
    @LocalState private var removing: Peer?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Devices in \(pool.name)").font(.title3.bold())
            if let status = engine.pools.first(where: { $0.id == pool.id })?.status {
                // Scrolls only once the list is too long.
                ViewThatFits(in: .vertical) {
                    list(status)
                    ScrollView { list(status) }
                }
                .font(.callout)
                .frame(maxHeight: 360)
            } else {
                Text("The pool is not running.").foregroundStyle(.secondary)
            }
            if let note {
                Text(note).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
        .alert("Remove device?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { peer in
            Button("Remove", role: .destructive) { remove(peer) }
            Button("Cancel", role: .cancel) {}
        } message: { peer in
            Text("\(peer.name) gets no further changes and may keep the files it already has. Invites that have not been used stop working.")
        }
    }

    private func list(_ status: PoolStatus) -> some View {
        VStack(spacing: 0) {
            deviceLine(status.device, thisDevice: true, availability: status.availability, puddle: status.puddle, role: status.role, online: true, files: nil, remove: nil)
            ForEach(status.peers) { peer in
                Divider().padding(.leading, 26)
                deviceLine(peer.name, withheld: peer.withheld == true, undone: peer.removalUndone != nil, availability: peer.stable.map { $0 ? .stable : .unstable }, puddle: peer.puddle, role: peer.role, online: peer.online, connection: peer.connection, files: peer.files,
                           remove: peer.removable ? { removing = peer } : nil)
            }
        }
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    private func deviceLine(_ name: String, thisDevice: Bool = false, withheld: Bool = false, undone: Bool = false, availability: Availability?, puddle: PuddleStatus?, role: String?, online: Bool, connection: String? = nil, files: Int?, remove: (() -> Void)?) -> some View {
        // Devices are equals in a pool made in the console, apart from one without the key.
        var facts = [roleTitle(role)]
        if pool.status?.governed == true, role != nil { facts = role == DeviceRole.storage.rawValue ? ["Backup server"] : [] }
        if let availability, pool.status?.governed != true { facts.append(availability.rawValue.capitalized) }
        if role != nil { facts.append(online ? "Online" : "Offline") }
        switch connection {
        case "direct": facts.append("Direct")
        case "relay": facts.append("Via relay")
        case "mixed": facts.append("Direct and via relay")
        default: break
        }
        if let files { facts.append(count(files, "file")) }
        return HStack(spacing: 10) {
            // The dot sits beside the name. The words below say the same for VoiceOver.
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Circle().fill(online ? .green : .gray).frame(width: 8, height: 8).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(Text(name).fontWeight(.medium))\(Text(thisDevice ? " (this device)" : "").foregroundStyle(.secondary))")
                    Text(facts.joined(separator: " · ")).foregroundStyle(.secondary)
                    if undone {
                        Text("Was removed, but that did not count: remove it again").foregroundStyle(.red)
                    } else if withheld {
                        Text("No access: remove it and invite it again").foregroundStyle(.orange)
                    }
                    if let puddle {
                        Text(puddle.description).font(.caption).foregroundStyle(.secondary)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if let remove {
                Button("Remove…", role: .destructive, action: remove)
                    .controlSize(.small)
                    .accessibilityLabel("Remove \(name)…")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
    }

    private func count(_ n: Int, _ noun: String) -> String { "\(n) \(noun)\(n == 1 ? "" : "s")" }

    private func remove(_ peer: Peer) {
        Task {
            do {
                try await engine.remove(pool, peer)
                note = "Removed \(peer.name)."
            } catch {
                note = error.localizedDescription
            }
        }
    }
}

private struct StoragePicker: View {
    /// Zero is Extend.
    @Binding var copies: Int

    var body: some View {
        Picker("Copies", selection: Binding(
            get: { min(copies, 3) },
            set: { copies = $0 }
        )) {
            Text("Extend").tag(0)
            Text("Replicate (1)").tag(1)
            Text("Replicate (2)").tag(2)
            Text("Custom").tag(3)
        }
        if copies > 2 {
            Stepper("Stable copies per file: \(copies)", value: $copies, in: 3...16)
        }
        Text(copies == 0
             ? "Files stay on the device where they are added, and no copies are made. Losing a device permanently loses its files."
             : copies == 1
             ? "At least one stable device has each file. Losing it can permanently lose files."
             : "Each copy needs a different stable device. Only admins can change the pool’s storage policy.")
            .font(.callout).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

struct SettingsSheet: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    let pool: Pool
    private let original: PoolSettings
    @LocalState private var gb: Double
    @LocalState private var limitSpace: Bool
    @LocalState private var copies: Int
    @LocalState private var history: Int
    @LocalState private var availability: Availability
    @LocalState private var confirmReduction = false
    @LocalState private var error: String?
    @LocalState private var busy = false

    /// Day counts offered for old versions. Forever is 0, added last.
    private static let historyChoices = [7, 30, 90, 180, 365]

    init(pool: Pool) {
        let initial = PoolSettings(status: pool.status)
        self.pool = pool
        original = initial
        _gb = LocalState(initialValue: initial.gb)
        _limitSpace = LocalState(initialValue: initial.limitSpace)
        _copies = LocalState(initialValue: initial.copies)
        _history = LocalState(initialValue: initial.history)
        _availability = LocalState(initialValue: initial.availability)
    }

    private var isAdmin: Bool { pool.status?.role == "admin" }

    /// The choices, plus the current value if it is not one of them. Forever comes last.
    private var historyOptions: [Int] {
        var days = Self.historyChoices
        if original.history != 0 && !days.contains(original.history) {
            days.append(original.history)
            days.sort()
        }
        return days + [0]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Settings for \(pool.name)").font(.title3.bold())
            Form {
                Section("Pool storage") {
                    StoragePicker(copies: $copies)
                        .disabled(!isAdmin || pool.status?.mode == nil)
                    if let current = pool.status?.copies, current.target == copies {
                        let usable = ByteCountFormatter.string(fromByteCount: Int64(clamping: current.usableCapacity), countStyle: .file)
                        LabeledContent("Usable capacity online", value: usable)
                    }
                }
                Section("This Mac") {
                    Picker("Availability", selection: $availability) {
                        Text("Stable").tag(Availability.stable)
                        Text("Unstable").tag(Availability.unstable)
                    }
                    .disabled(pool.status?.governed == true || pool.status?.role == "storage" || pool.status?.availability == nil)
                    Text(availability == .stable
                         ? "The pool relies on this Mac to store files. Choose this for a device that stays online."
                         : "This Mac caches files without counting toward the pool’s copies. Edits stay here until stable devices have them. Files marked “Keep on this Mac” stay.")
                        .font(.callout).foregroundStyle(.secondary)
                    if availability == .unstable {
                        Toggle("Limit cache space", isOn: $limitSpace)
                    }
                    LabeledContent("Cache space") {
                        HStack {
                            TextField("GB", value: $gb, format: .number)
                                .labelsHidden()
                                .frame(width: 70)
                                .multilineTextAlignment(.trailing)
                                .accessibilityLabel("Cache space in GB")
                            Text("GB")
                        }
                    }
                    .disabled(availability == .unstable && !limitSpace)
                }
                Picker(selection: $history) {
                    ForEach(historyOptions, id: \.self) { days in
                        Text(days == 0 ? "Forever" : days == 1 ? "1 day" : "\(days) days").tag(days)
                    }
                } label: {
                    Text("Keep old versions for")
                    Text("Applies to every device in the pool. Older versions and deleted files are removed for good. The current version of a file is always kept.\(isAdmin ? "" : " Only admins can change this.")")
                }
                .disabled(!isAdmin)
            }
            .formStyle(.grouped)
            .disabled(pool.status == nil)
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") {
                    if copies < original.copies { confirmReduction = true } else { save() }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(pool.status == nil || busy)
            }
        }
        .padding(20)
        .frame(width: 450, height: 580)
        .alert("Reduce protection for the whole pool?", isPresented: $confirmReduction) {
            Button("Cancel", role: .cancel) {}
            Button("Reduce Protection", role: .destructive) { save() }
        } message: {
            Text(copies == 0
                 ? "With Extend no copies are made. If a device fails, the files added there can be lost permanently."
                 : copies == 1
                 ? "The pool keeps just one stable copy of each file. If a device fails, its files can be lost permanently."
                 : "The pool may remove extra copies. With \(copies) stable copies per file, fewer device failures can be tolerated.")
        }
    }

    private func save() {
        guard !busy else { return }
        let updated = PoolSettings(gb: gb, limitSpace: limitSpace, copies: copies, availability: availability, history: history)
        guard !updated.sendsCacheBytes(from: original) || (1...1_000_000).contains(gb) else {
            error = "Space must be between 1 and 1,000,000 GB."
            return
        }
        busy = true
        Task {
            do {
                try await engine.configure(pool, from: original, to: updated)
                dismiss()
            } catch {
                self.error = error.localizedDescription
                busy = false
            }
        }
    }
}

struct LeaveSheet: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    let pool: Pool
    @LocalState private var error: String?
    /// puddle's line saying where the files went. Set only on success.
    @LocalState private var result: String?
    @LocalState private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(result == nil ? "Leave \(pool.name)?" : "Left \(pool.name)").font(.title3.bold())
            if let result {
                Text(result).fixedSize(horizontal: false, vertical: true)
            } else {
                Text(pool.status?.role == "storage"
                    ? "This Mac only holds encrypted copies, which it cannot read, so nothing is saved. Other members keep their copies, and this Mac stops syncing \(pool.name)."
                    : "Files stored on this Mac are saved first to a folder called “\(pool.name) (left puddle)” in your home folder. Then this Mac stops syncing \(pool.name). Copies other members already have stay with them.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if result == nil && error != nil {
                    if unsaved {
                        Button("Leave Without Them", role: .destructive) { leave(force: true, loseUnsaved: true) }.disabled(busy)
                    } else {
                        Button("Leave Anyway", role: .destructive) { leave(force: true) }.disabled(busy)
                    }
                }
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                if result == nil {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Leave Pool") { leave(force: false) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(busy)
                } else {
                    Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(20)
        .frame(width: 380)
    }

    /// Whether puddle stopped because it could not save some files, which it lists.
    private var unsaved: Bool { error?.contains("--lose-unsaved") == true }

    private func leave(force: Bool, loseUnsaved: Bool = false) {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            do {
                result = try await engine.leave(pool, force: force, loseUnsaved: loseUnsaved)
            } catch {
                self.error = error.localizedDescription
            }
            busy = false
        }
    }
}

struct AddSheet: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    let mode: AddMode
    /// Receives the recovery code of a new pool. The sheet closes right after.
    let onCreated: (NewPool) -> Void
    @LocalState private var text = ""
    @LocalState private var error: String?
    @LocalState private var busy = false
    @LocalState private var scanning = false
    @LocalState private var addressInput: String?
    @LocalState private var showingIdentity = false
    @LocalState private var localName = ""

    @LocalState private var copies = 2
    @LocalState private var confirmExtend = false

    private var trimmed: String { text.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(mode == .create ? "New Pool" : "Join a Pool").font(.title3.bold())
            Text(mode == .create
                ? "Choose a name. The pool appears as a folder in Finder, and you can invite others to it."
                : "Paste or scan the invitation or admin address the pool admin shared with you.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextField(mode == .create ? "Family photos" : "Invitation or admin address", text: $text)
                .textFieldStyle(.roundedBorder)
                .onSubmit(submit)
            if mode == .create {
                StoragePicker(copies: $copies)
            }
            if mode == .join {
                HStack {
                    Button("Paste") { text = NSPasteboard.general.string(forType: .string) ?? text }
                    Button("Scan QR Code…") { scanning = true }
                }
                TextField("Local pool name (optional)", text: $localName)
            }
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(mode == .create ? "Create" : "Continue", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(trimmed.isEmpty || busy)
            }
        }
        .padding(20)
        .frame(width: 380)
        .disabled(busy)
        .interactiveDismissDisabled(busy)
        .alert(copies == 0 ? "Create a pool without copies?" : "Create a pool with one copy per file?", isPresented: $confirmExtend) {
            Button("Cancel", role: .cancel) {}
            Button("Create", role: .destructive) { performSubmit() }
        } message: {
            Text("If a device fails, the files it holds can be lost permanently.")
        }
        .sheet(isPresented: $scanning) { InviteScanner { text = $0 } }
        .sheet(isPresented: $showingIdentity) {
            IdentitySheet(initialAddress: addressInput ?? "",
                          initialLocalName: localName.trimmingCharacters(in: .whitespacesAndNewlines),
                          joined: { dismiss() })
        }
    }

    private func submit() {
        guard !trimmed.isEmpty, !busy else { return }
        if mode == .create && copies < 2 { confirmExtend = true } else { performSubmit() }
    }

    private func performSubmit() {
        guard !trimmed.isEmpty, !busy else { return }
        busy = true
        Task {
            do {
                if mode == .create {
                    onCreated(try await engine.create(trimmed, copies: copies))
                } else {
                    guard let ticket = InviteCode.address(from: trimmed) else {
                        throw CommandError(message: "Paste an invitation or an admin’s public address (starting with puddle2).")
                    }
                    let inspected = try await engine.inspectTicket(ticket)
                    if inspected.kind == "address" {
                        addressInput = ticket
                        busy = false
                        showingIdentity = true
                        return
                    }
                    guard inspected.kind == "invite" else {
                        throw CommandError(message: "Could not identify that address or invitation.")
                    }
                    try await engine.join(ticket, localName: localName.trimmingCharacters(in: .whitespacesAndNewlines))
                }
                dismiss()
            } catch {
                self.error = error.localizedDescription
                busy = false
            }
        }
    }
}

/// Shows a new pool's recovery code once, then asks for a part of it back, with the code out
/// of sight. Nothing keeps it after this sheet closes.
struct RecoveryCodeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let pool: NewPool
    @LocalState private var checking = false
    @LocalState private var answer = ""
    /// Which group to ask for: any of the 14 but the first.
    @LocalState private var asked = Int.random(in: 1..<14)
    @LocalState private var error: String?

    private var groups: [String] { pool.recovery.split(separator: "-").map(String.init) }

    private var matches: Bool {
        let typed = answer.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return groups.indices.contains(asked) && typed == groups[asked]
    }

    var body: some View {
        Group {
            if checking { check } else { code }
        }
        .padding(20)
        .frame(width: 440)
        .interactiveDismissDisabled()
    }

    private var check: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Check your copy").font(.title3.bold())
            Text("Look at the code you saved. Which four characters come after \(groups[asked - 1])?")
                .fixedSize(horizontal: false, vertical: true)
            TextField("Next four characters", text: $answer)
                .font(.system(.title3, design: .monospaced))
                .autocorrectionDisabled()
            if answer.trimmingCharacters(in: .whitespacesAndNewlines).count >= 4 && !matches {
                Text("That is not what the code says. Go back and compare it with your copy.")
                    .font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Show Code Again") {
                    answer = ""
                    checking = false
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction).disabled(!matches)
            }
        }
    }

    private var code: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Recovery code for \(pool.name)").font(.title3.bold())
            Text("Write this code down and keep it offline. It is the only way back into the pool if you lose every admin device. Anyone who has it controls the pool. It is shown only once.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(codeLines(pool.recovery))
                .font(.system(size: 22, weight: .medium, design: .monospaced))
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity)
                .padding(16)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Button("Copy") { copyToClipboard(pool.recovery) }
                Button("Save…", action: save)
            }
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("I Have Saved It…") { checking = true }.keyboardShortcut(.defaultAction)
            }
        }
    }

    private func save() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Puddle recovery code for \(pool.name).txt"
        panel.allowedContentTypes = [.plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let text = """
            Recovery code for \(pool.name)

            \(pool.recovery)

            Keep this offline. It is the only way back into the pool if you lose every admin device. Anyone who has it controls the pool.

            """
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            error = nil
        } catch {
            self.error = "Could not save the code: \(error.localizedDescription)"
        }
    }
}

/// Adds this Mac to a pool as an admin, with a recovery code.
struct RecoverSheet: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    @LocalState private var address = ""
    @LocalState private var code = ""
    @LocalState private var result: String?
    @LocalState private var error: String?
    @LocalState private var busy = false

    /// The address for which puddle said that the code may be entered on this Mac.
    @LocalState private var checked: String?

    private var from: String { address.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var asksForCode: Bool { checked != nil && checked == from }
    private var ready: Bool { asksForCode ? !code.isEmpty : !from.isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Use a Recovery Code").font(.title3.bold())
            Text("Use this only if you have lost every admin device. On a device that is still in the pool, choose Copy Address from the pool's menu, and keep that device online until this finishes.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let result {
                Text(result).fixedSize(horizontal: false, vertical: true)
            } else {
                TextField("Address", text: $address)
                    .textFieldStyle(.roundedBorder)
                    .disabled(busy)
                    .onSubmit(use)
                // Not before it is known that this Mac is meant to read the files.
                if asksForCode {
                    SecureField("Recovery code", text: $code)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(use)
                }
            }
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                if result == nil {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button(asksForCode ? "Use Code" : "Continue", action: use)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!ready || busy)
                } else {
                    Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(20)
        .frame(width: 420)
    }

    private func use() {
        guard ready, !busy else { return }
        busy = true
        error = nil
        let (from, secret, asked) = (from, code, asksForCode)
        Task {
            do {
                if asked {
                    result = try await engine.recover(from: from, code: secret)
                } else {
                    try await engine.checkRecovery(from: from)
                    checked = from
                }
            } catch {
                self.error = error.localizedDescription
            }
            code = ""
            busy = false
        }
    }
}

struct InviteSheet: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    @Environment(\.displayScale) private var displayScale
    let pool: Pool
    @LocalState private var role = DeviceRole.editor
    @LocalState private var devices = 1
    @LocalState private var days = 7
    @LocalState private var ticket: String?
    @LocalState private var error: String?
    @LocalState private var busy = false
    @LocalState private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Invite a Device to \(pool.name)").font(.title3.bold())
            if ticket == nil {
                Form {
                    Picker("Role", selection: $role) {
                        ForEach(DeviceRole.allCases) { Text($0.title).tag($0) }
                    }
                    Text(role.detail).font(.callout).foregroundStyle(.secondary)
                    Stepper("Devices that can join: \(devices)", value: $devices, in: 1...20)
                    Stepper("Invite expires in \(days) day\(days == 1 ? "" : "s")", value: $days, in: 1...365)
                }
                .formStyle(.grouped)
            }
            if let ticket {
                if let code = InviteCode.image(ticket, scale: displayScale) {
                    Image(nsImage: code)
                        .interpolation(.none)
                        .accessibilityLabel("Invite QR code")
                        .frame(maxWidth: .infinity)
                } else {
                    Text("This invite is too long to show as a QR code.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                ScrollView {
                    Text(ticket)
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
                }
                .frame(minHeight: 64, maxHeight: 120)
                HStack {
                    Spacer()
                    Button(copied ? "Copied" : "Copy Invite") {
                        copyToClipboard(ticket)
                        copied = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { copied = false }
                    }
                }
                Text("Send it privately. Anyone who has it or photographs the code can join as \(role.title) until it is used up or expires.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                if ticket != nil {
                    Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
                } else {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Create Invite", action: create).keyboardShortcut(.defaultAction).disabled(busy)
                }
            }
        }
        .padding(20)
        .frame(width: 420)
    }

    private func create() {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            do {
                ticket = try await engine.invite(pool, role: role, uses: devices, days: days)
            } catch {
                self.error = error.localizedDescription
            }
            busy = false
        }
    }
}

struct HistorySheet: View {
    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    let pool: Pool
    /// Restoring changes files, so only devices that can edit may do it.
    let canRestore: Bool
    @LocalState private var changes: [FileChange]?
    @LocalState private var error: String?
    @LocalState private var note: String?
    @LocalState private var busy = false

    /// "Old versions and deleted files are kept for 90 days." or "... kept forever."
    private var keptText: String {
        guard let days = pool.status?.historyDays else { return "Old versions and deleted files are kept forever." }
        return "Old versions and deleted files are kept for \(days == 1 ? "1 day" : "\(days) days")."
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Recently Changed or Deleted").font(.title3.bold())
            Text(keptText).foregroundStyle(.secondary)
            ScrollView {
                if let changes {
                    if changes.isEmpty {
                        Text("No old versions or deleted files.").foregroundStyle(.secondary)
                    }
                    ForEach(changes) { change in
                        row(change)
                        Divider()
                    }
                } else if error == nil {
                    ProgressView().frame(maxWidth: .infinity)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            if let note {
                Text(note).font(.callout).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 520, height: 420)
        .task { await load() }
    }

    private func row(_ change: FileChange) -> some View {
        let size = ByteCountFormatter.string(fromByteCount: Int64(change.size), countStyle: .file)
        return HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(change.path).lineLimit(1).truncationMode(.middle)
                Text("\(change.deleted ? "Deleted" : "Changed") \(timeAgo(change.replaced)) by \(change.replacedBy) · \(size)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if canRestore {
                Button("Restore") { restore(change) }.disabled(busy)
            }
        }
        .padding(.vertical, 6)
    }

    private func load() async {
        do {
            changes = try await engine.history(pool)
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func restore(_ change: FileChange) {
        busy = true
        error = nil
        Task {
            do {
                note = try await engine.restore(pool, change)
                changes = try await engine.history(pool)
            } catch {
                self.error = error.localizedDescription
            }
            busy = false
        }
    }
}

private struct IDLine: View {
    let title: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title).font(.caption2).foregroundStyle(.secondary)
            Text(value)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct PendingEnrollmentState: Equatable {
    let targetLabel: String?
    let device: String?
    let message: String
    let viaStorage: Bool
}

private struct PendingEnrollmentCard: View {
    let pending: PendingEnrollmentState
    let onRetry: () -> Void
    let onWithdraw: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(pending.targetLabel.map { "Pending approval for \($0)" } ?? "Pending approval", systemImage: "hourglass")
                .font(.headline)
            if pending.viaStorage {
                Label("Queued via storage device", systemImage: "externaldrive.connected.to.line.below")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Text(pending.message)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if let device = pending.device {
                IDLine(title: "Pending Device ID", value: device)
            }
            Text(pending.viaStorage
                 ? "Not joined yet. Confirm your full Personal ID and Pending Device ID with the admin, then check approval after they approve. Withdraw Request contacts the admin directly."
                 : "Not joined yet. Confirm your full Personal ID and Pending Device ID with the admin, then check approval after they approve.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                if let device = pending.device {
                    Button("Copy Device ID") { copyToClipboard(device) }
                }
                Button(pending.viaStorage ? "Check via Storage" : "Check Approval", action: onRetry)
                Spacer()
                Button("Withdraw Request", role: .destructive, action: onWithdraw)
            }
            .controlSize(.small)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct IdentitySheet: View {
    private struct AddressConfirmation: Identifiable {
        let id = UUID()
        let ticket: InspectedTicket
        let address: String
        let mode: EnrollMode
        let viaStorage: String?
        let identity: PersonalIdentity

        var title: String {
            switch mode {
            case .enroll: return "Enroll this Mac in \(ticket.name)?"
            case .request: return viaStorage == nil ? "Request approval for \(ticket.name)?" : "Request approval via storage for \(ticket.name)?"
            case .withdraw: return "Withdraw request for \(ticket.name)?"
            }
        }

        var confirmTitle: String {
            switch mode {
            case .enroll: return "Enroll This Mac"
            case .request: return viaStorage == nil ? "Request Approval" : "Request via Storage"
            case .withdraw: return "Withdraw Request"
            }
        }

        var message: String {
            let admin = ticket.admin ?? ""
            let detail: String
            switch mode {
            case .enroll:
                detail = "Compare both IDs with the admin before enrolling."
            case .request:
                detail = viaStorage == nil
                    ? "Compare both IDs with the admin before requesting one-device approval."
                    : "Compare both IDs with the admin and verify the storage address independently. Storage cannot approve or read files, but can delay or drop requests."
            case .withdraw:
                detail = "Withdraws the pending approval request from this admin and discards local pending keys."
            }
            return "Pool\n\(ticket.pool)\n\nAdmin device\n\(admin)\n\n\(detail)"
        }
    }

    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    @LocalState private var identity: PersonalIdentity?
    @LocalState private var loaded = false
    @LocalState private var busy = false
    @LocalState private var name = ""
    @LocalState private var address = ""
    @LocalState private var useStorage = false
    @LocalState private var storageAddress = ""
    @LocalState private var scanningAddress = false
    @LocalState private var note: String?
    @LocalState private var pending: PendingEnrollmentState?
    @LocalState private var pendingAddress: String?
    @LocalState private var pendingStorage: String?
    @LocalState private var pendingLocalName: String?
    @LocalState private var savedPending: [PendingEnrollment] = []
    @LocalState private var discardingPending: PendingEnrollment?
    @LocalState private var confirmingAction: AddressConfirmation?
    @LocalState private var forgetting = false
    @LocalState private var cloud = false
    @LocalState private var localName: String
    private let joined: () -> Void

    init(initialAddress: String = "",
         initialLocalName: String = "", joined: @escaping () -> Void = {}) {
        _address = LocalState(initialValue: initialAddress)
        _localName = LocalState(initialValue: initialLocalName)
        self.joined = joined
    }

    private var trimmedAddress: String { address.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedStorage: String { storageAddress.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Personal Identity", systemImage: "person.crop.circle").font(.title2.bold())
            if let identity {
                Text(identity.name).font(.headline)
                Text(identity.id).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button("Copy Public ID") { copyToClipboard(identity.id) }
                    Button("Save Backup…") { backup() }
                    Spacer()
                    Button("Forget…", role: .destructive) { forgetting = true }
                }
                Divider()
                Text("Join a pool").font(.headline)
                Text("Share your public ID with the admin and ask for the address from their admin device. Use Enroll if they already allowed you, or Request Approval to ask for one-device approval.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    TextField("Admin public address", text: $address)
                    Button("Paste") { address = NSPasteboard.general.string(forType: .string) ?? address }
                    Button("Scan…") { scanningAddress = true }
                }
                TextField("Local pool name (optional)", text: $localName)
                Toggle("Queue via storage device (admin offline)", isOn: $useStorage)
                if useStorage {
                    TextField("Trusted storage address", text: $storageAddress)
                    Text("Use the storage device’s public address from puddle address and verify it independently. Storage cannot approve or read files, but can delay or drop requests. Withdraw Request contacts the admin directly.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Button("Enroll This Mac") {
                        reviewDirect(mode: .enroll, value: trimmedAddress, viaStorage: nil, identity: identity)
                    }
                    .disabled(trimmedAddress.isEmpty || useStorage)
                    Button(useStorage ? "Request via Storage" : "Request Approval") {
                        reviewDirect(mode: .request, value: trimmedAddress, viaStorage: useStorage ? trimmedStorage : nil, identity: identity)
                    }
                    .disabled(trimmedAddress.isEmpty || (useStorage && trimmedStorage.isEmpty))
                    Button("Withdraw Request") {
                        reviewDirect(mode: .withdraw, value: trimmedAddress, viaStorage: nil, identity: identity)
                    }
                    .disabled(trimmedAddress.isEmpty)
                }
                if let pending, let pendingAddress {
                    PendingEnrollmentCard(
                        pending: pending,
                        onRetry: { enrollDirect(mode: .request, value: pendingAddress, viaStorage: pendingStorage, identity: identity, localName: pendingLocalName) },
                        onWithdraw: { enrollDirect(mode: .withdraw, value: pendingAddress, viaStorage: nil, identity: identity, localName: pendingLocalName) }
                    )
                }
                if !savedPending.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Pending on this Mac").font(.subheadline.weight(.semibold))
                        ForEach(savedPending) { item in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(item.pool).fontWeight(.medium).textSelection(.enabled)
                                    Spacer()
                                    Button("Copy Device ID") { copyToClipboard(item.device) }
                                    Button("Discard Keys…", role: .destructive) { discardingPending = item }
                                }
                                .controlSize(.small)
                                Text(item.device).font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary).textSelection(.enabled)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .padding(8)
                            .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
            } else if loaded {
                Text("Use one personal ID across pools. If you already have an identity, restore it before creating another.")
                TextField("Your name", text: $name)
                HStack {
                    Button("Create Identity") {
                        perform { identity = try await engine.createIdentity(name) }
                    }.disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button("Restore from Backup…") { restore() }
                }
            } else if !busy {
                Button("Try Again") { load() }
            }
            if loaded && !IdentityKeychain.sharedGroup.isEmpty {
                Button("iCloud Keychain…") { cloud = true }
                    .sheet(isPresented: $cloud) { CloudIdentitySheet(identity: $identity) }
            }
            Text("Puddle stores the local identity and its backup unencrypted. Keep the backup offline and outside shared folders. Anyone with it can enroll as you.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let note { Text(note).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .font(.callout).padding(22).frame(width: 480)
        .disabled(busy).interactiveDismissDisabled(busy)
        .onAppear { load() }
        .sheet(isPresented: $scanningAddress) { InviteScanner { address = $0 } }
        .alert(confirmingAction?.title ?? "",
               isPresented: Binding(get: { confirmingAction != nil }, set: { if !$0 { confirmingAction = nil } }),
               presenting: confirmingAction) { item in
            Button("Cancel", role: .cancel) {}
            Button(item.confirmTitle, role: item.mode == .withdraw ? .destructive : nil) {
                enrollDirect(mode: item.mode, value: item.address, viaStorage: item.viaStorage, identity: item.identity)
            }
        } message: { item in
            Text(item.message)
        }
        .alert("Forget this identity on this Mac?", isPresented: $forgetting) {
            Button("Cancel", role: .cancel) {}
            Button("Forget", role: .destructive) {
                guard let id = identity?.id else { return }
                perform {
                    try await engine.forgetIdentity(id)
                    identity = nil
                    address = ""
                    useStorage = false
                    storageAddress = ""
                    name = ""
                    pending = nil
                    pendingAddress = nil
                    pendingStorage = nil
                }
            }
        } message: {
            Text("Without a backup you may lose this identity permanently. Existing devices, permissions and other copies stay active.")
        }
        .alert("Discard local pending keys?",
               isPresented: Binding(get: { discardingPending != nil }, set: { if !$0 { discardingPending = nil } }),
               presenting: discardingPending) { item in
            Button("Cancel", role: .cancel) {}
            Button("Discard Local Keys", role: .destructive) {
                perform {
                    note = try await engine.cancelPendingEnrollment(device: item.device)
                    if pending?.device == item.device {
                        pending = nil
                        pendingAddress = nil
                        pendingStorage = nil
                    }
                    savedPending = (try? await engine.pendingEnrollments()) ?? []
                }
            }
        } message: { item in
            Text("Pool: \(item.pool)\nPending Device ID:\n\(item.device)\n\nThis only discards local keys on this Mac. It does not withdraw an approval request from the admin, revoke membership, or remove your personal identity.")
        }
    }

    private func reviewDirect(mode: EnrollMode, value: String, viaStorage: String?, identity: PersonalIdentity) {
        perform {
            let normalized = try EnrollMode.validatedAddress(value)
            let storage = try EnrollMode.validatedStorage(viaStorage)
            if let storage, storage == normalized {
                throw CommandError(message: "Use a separate storage device address, not the admin address.")
            }
            let inspected = try await engine.inspectTicket(normalized)
            guard inspected.kind == "address", inspected.admin != nil else {
                throw CommandError(message: "Use a public address from Copy Address or puddle address, not an invitation.")
            }
            confirmingAction = AddressConfirmation(ticket: inspected, address: normalized, mode: mode, viaStorage: storage, identity: identity)
        }
    }

    private func enrollDirect(mode: EnrollMode, value: String, viaStorage: String?, identity: PersonalIdentity, localName: String? = nil) {
        let chosenName = localName ?? self.localName.trimmingCharacters(in: .whitespacesAndNewlines)
        perform {
            let result = try await engine.enroll(address: value, identity: identity, mode: mode, viaStorage: viaStorage, localName: chosenName)
            if mode == .withdraw {
                if pendingAddress == value {
                    pending = nil
                    pendingAddress = nil
                    pendingStorage = nil
                }
                note = result.message.isEmpty ? "Request withdrawn." : result.message
                return
            }
            switch result {
            case let .pending(device, message):
                pendingAddress = value
                pendingStorage = viaStorage
                pendingLocalName = chosenName
                pending = PendingEnrollmentState(targetLabel: nil, device: device, message: message, viaStorage: viaStorage != nil)
                note = nil
            case let .enrolled(message):
                if pendingAddress == value {
                    pending = nil
                    pendingAddress = nil
                    pendingStorage = nil
                }
                if mode == .enroll {
                    dismiss()
                    joined()
                } else {
                    note = message
                }
            case let .other(message):
                if pendingAddress == value {
                    pending = nil
                    pendingAddress = nil
                    pendingStorage = nil
                }
                note = message
            }
            savedPending = (try? await engine.pendingEnrollments()) ?? []
        }
    }

    private func load() {
        perform {
            identity = try await engine.personalIdentity()
            savedPending = (try? await engine.pendingEnrollments()) ?? []
            loaded = true
        }
    }

    private func backup() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Puddle personal identity.puddlebackup"
        panel.message = "Choose a new file on private, offline storage. Existing files cannot be replaced."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        perform {
            try await engine.backupIdentity(to: url)
            note = "Backup saved. Keep it private."
        }
    }

    private func restore() {
        let panel = NSOpenPanel()
        panel.message = "Choose the personal identity backup from your other device."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        perform { identity = try await engine.recoverIdentity(from: url) }
    }

    private func perform(_ work: @escaping @MainActor () async throws -> Void) {
        guard !busy else { return }
        busy = true
        note = nil
        Task {
            defer { busy = false }
            do { try await work() } catch { note = error.localizedDescription }
        }
    }
}

private struct EnrollmentSheet: View {
    private enum Tab: String, CaseIterable, Identifiable {
        case permissions = "Permissions"
        case requests = "Requests"
        case users = "Users"
        case devices = "Enrolled Devices"
        var id: String { rawValue }
    }

    private struct NameTarget: Identifiable {
        let id: String
        let currentName: String?
    }

    @EnvironmentObject private var engine: Engine
    @Environment(\.dismiss) private var dismiss
    let pool: Pool
    @LocalState private var tab = Tab.permissions
    @LocalState private var rows: [EnrollmentPermission]?
    @LocalState private var requests: [EnrollmentRequest]?
    @LocalState private var requestsError: String?
    @LocalState private var requestsNote: String?
    @LocalState private var requestsBusy = false
    @LocalState private var requestRoles: [String: DeviceRole] = [:]
    @LocalState private var pendingApproval: EnrollmentRequest.ApprovalConfirmation?
    @LocalState private var users: [PoolUser]?
    @LocalState private var usersError: String?
    @LocalState private var usersNote: String?
    @LocalState private var usersBusy = false
    @LocalState private var userID = ""
    @LocalState private var userName = ""
    @LocalState private var naming: NameTarget?
    @LocalState private var pendingRole: PoolUser.RoleConfirmation?
    @LocalState private var roster: [EnrolledDevice]?
    @LocalState private var rosterError: String?
    @LocalState private var rosterNote: String?
    @LocalState private var rosterBusy = false
    @LocalState private var revoking: EnrolledDevice.Group?
    @LocalState private var entered = ""
    @LocalState private var role = DeviceRole.reader
    @LocalState private var busy = false
    @LocalState private var note: String?
    @LocalState private var showDevices = false
    @LocalState private var confirming = false

    private var id: String { entered.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var cleanUserID: String { userID.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var cleanUserName: String { userName.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var userNames: [String: String] { PoolUser.namesByID(users ?? []) }
    private var livePool: Pool { engine.pools.first(where: { $0.id == pool.id }) ?? pool }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Device Enrollment").font(.title2.bold())
            Picker("Enrollment section", selection: $tab) {
                ForEach(Tab.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            switch tab {
            case .permissions: permissionsView
            case .requests: requestsView
            case .users: usersView
            case .devices: rosterView
            }
            HStack {
                if tab == .permissions {
                    Button("Copy Address") { copyAddress() }
                    Button("Refresh") { refresh() }
                    if busy { ProgressView().controlSize(.small) }
                } else if tab == .requests {
                    Button("Copy Address") { copyAddress() }
                    Button("Refresh") { refreshRequests() }
                        .disabled(requestsBusy)
                    if requestsBusy { ProgressView().controlSize(.small) }
                } else if tab == .users {
                    Button("Copy Address") { copyAddress() }
                    Button("Refresh") { refreshUsers() }
                        .disabled(usersBusy)
                    if usersBusy { ProgressView().controlSize(.small) }
                } else {
                    Button("Devices…") { showDevices = true }
                        .disabled(livePool.status == nil)
                    Button("Refresh") { refreshRoster() }
                        .disabled(rosterBusy)
                    if rosterBusy { ProgressView().controlSize(.small) }
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .font(.callout).padding(22).frame(width: 560)
        .disabled(busy).interactiveDismissDisabled(busy || usersBusy || requestsBusy)
        .onAppear {
            refresh()
            refreshUsers(silent: true)
        }
        .onChange(of: tab) { _, selected in
            if selected == .requests {
                refreshRequests()
                if users == nil { refreshUsers(silent: true) }
            } else if selected == .users {
                refreshUsers()
            } else if selected == .devices {
                refreshRoster()
                if users == nil { refreshUsers(silent: true) }
            }
        }
        .sheet(isPresented: $showDevices, onDismiss: {
            refreshRoster()
            refreshUsers(silent: true)
        }) { DevicesSheet(pool: livePool) }
        .sheet(item: $naming) { target in
            NameUserSheet(id: target.id, currentName: target.currentName) { newName in
                try await applyUserName(id: target.id, name: newName)
            }
        }
        .alert("Allow unlimited \(role.title) devices?", isPresented: $confirming) {
            Button("Cancel", role: .cancel) {}
            Button("Allow", role: role == .admin ? .destructive : nil) { refresh(change: id, to: role) }
        } message: {
            let label = userNames[id].map { "\($0)\n" } ?? ""
            Text("Anyone holding this identity can enroll devices as \(role.title) until you disable or revoke enrollment.\n\n\(label)\(id)")
        }
    }

    private var permissionsView: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Allow a person to add devices to \(pool.name) while this Mac is online. Check their full personal ID with them first.")
                .fixedSize(horizontal: false, vertical: true)
            TextField("Personal ID", text: $entered)
                .font(.system(.callout, design: .monospaced))
            HStack {
                Picker("Role", selection: $role) {
                    ForEach(EnrollmentPermission.roles) { Text($0.title).tag($0) }
                }.fixedSize()
                Spacer()
                Button("Allow Enrollment…") { confirming = true }
                    .disabled(!PersonalIdentity.validID(id) || rows == nil || rows?.contains { $0.id == id } == true)
            }
            Text(role.detail).foregroundStyle(.secondary)
            Divider()
            Text("Allowed through this Mac").font(.headline)
            if let rows {
                if rows.isEmpty { Text("No active permissions").foregroundStyle(.secondary) }
                else {
                    ScrollView {
                        VStack(spacing: 10) {
                            ForEach(rows) { row in
                                HStack {
                                    VStack(alignment: .leading, spacing: 4) {
                                        if let label = userNames[row.id] {
                                            Text("\(Text(label).bold())\(Text(" · \(row.role.title)").foregroundStyle(.secondary))")
                                                .fixedSize(horizontal: false, vertical: true)
                                        } else {
                                            Text(row.role.title).bold()
                                        }
                                        Text(row.id).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    Spacer()
                                    Button("Disable") { refresh(change: row.id, to: nil) }
                                }
                            }
                        }
                    }.frame(height: 156)
                }
            }
            Text("Disabling stops new enrollments here. Remove existing devices separately in Devices. Enabled permissions renew automatically when the pool key changes.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let note { Text(note).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
        }
    }

    private var requestsView: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Pending device requests for \(pool.name) waiting on this Mac. Confirm both the full personal ID and full device ID independently with the requester before approving one device.")
                .fixedSize(horizontal: false, vertical: true)
            if let requests {
                let sorted = EnrollmentRequest.sorted(requests)
                if sorted.isEmpty {
                    Text("No pending enrollment requests.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 160, alignment: .topLeading)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(sorted) { item in
                                requestRow(item)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 280)
                }
            } else if let requestsError {
                Text(requestsError)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, minHeight: 160, alignment: .topLeading)
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, minHeight: 160)
            }
            Text("Approving adds only that one device. Declining removes the request from this Mac. Existing permissions and devices are unchanged.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if requests != nil, let requestsError {
                Text(requestsError)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let requestsNote {
                Text(requestsNote)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .alert(pendingApproval?.title ?? "",
               isPresented: Binding(get: { pendingApproval != nil }, set: { if !$0 { pendingApproval = nil } }),
               presenting: pendingApproval) { confirmation in
            Button("Cancel", role: .cancel) {}
            Button(confirmation.confirmTitle, role: confirmation.role == .admin ? .destructive : nil) {
                approveRequest(confirmation)
            }
        } message: { confirmation in
            Text(confirmation.message)
        }
    }

    private func requestRole(for device: String) -> Binding<DeviceRole> {
        Binding(
            get: { requestRoles[device] ?? .reader },
            set: { requestRoles[device] = $0 }
        )
    }

    private func requestRow(_ item: EnrollmentRequest) -> some View {
        let label = userNames[item.user]
        let chosen = requestRoles[item.device] ?? .reader
        let validIDs = PersonalIdentity.validID(item.user) && PersonalIdentity.validID(item.device)
        return VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(item.name).fontWeight(.semibold)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Text(label ?? "Unnamed personal ID")
                    .font(.caption)
                    .foregroundStyle(label == nil ? .secondary : .primary)
            }
            IDLine(title: "Personal ID", value: item.user)
            IDLine(title: "Device ID", value: item.device)
            HStack(spacing: 8) {
                Picker("Role", selection: requestRole(for: item.device)) {
                    ForEach(EnrollmentPermission.roles) { Text($0.title).tag($0) }
                }
                .fixedSize()
                Spacer()
                Button("Decline", role: .destructive) { declineRequest(item) }
                    .disabled(!PersonalIdentity.validID(item.device))
                Button("Approve…") {
                    pendingApproval = EnrollmentRequest.ApprovalConfirmation(request: item, role: chosen, userName: label)
                }
                .disabled(!validIDs)
            }
            .controlSize(.small)
            .disabled(busy || requestsBusy)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    private var usersView: some View {
        let nameValid = PoolUser.validName(cleanUserName)
        let canAddName = PersonalIdentity.validID(cleanUserID) && nameValid && !busy && !usersBusy
        let existingNamed = userNames[cleanUserID] != nil
        return VStack(alignment: .leading, spacing: 12) {
            Text("Name persistent users in \(pool.name) by full personal ID. Labels are stored encrypted in the signed pool log, readable by all pool key holders, and do not change access.")
                .fixedSize(horizontal: false, vertical: true)
            TextField("Personal ID", text: $userID)
                .font(.system(.callout, design: .monospaced))
            HStack {
                TextField("Label (1–64 UTF-8 bytes)", text: $userName)
                    .onSubmit {
                        if canAddName { saveUserName(id: cleanUserID, name: cleanUserName) }
                    }
                Button(existingNamed ? "Rename" : "Save Name") {
                    saveUserName(id: cleanUserID, name: cleanUserName)
                }
                .disabled(!canAddName)
            }
            if !cleanUserName.isEmpty && !nameValid {
                Text(userNameValidationMessage(cleanUserName))
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            Text("Users").font(.headline)
            if let users {
                let sorted = PoolUser.sorted(users)
                if sorted.isEmpty {
                    Text("No named users, active permissions, or enrolled devices yet.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 160, alignment: .topLeading)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(sorted) { user in
                                userRow(user)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 220)
                }
            } else if let usersError {
                Text(usersError)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, minHeight: 160, alignment: .topLeading)
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, minHeight: 160)
            }
            Text("Role changes and Disable affect future enrollments through this Mac. Existing devices keep their roles unless you reset them. Reset removes linked devices and expires all invites.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if users != nil, let usersError {
                Text(usersError)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let usersNote {
                Text(usersNote)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .alert(pendingRole?.title ?? "",
               isPresented: Binding(get: { pendingRole != nil }, set: { if !$0 { pendingRole = nil } }),
               presenting: pendingRole) { change in
            Button("Cancel", role: .cancel) {}
            Button(change.confirmTitle, role: .destructive) { applyUserRole(change) }
        } message: { change in
            Text(change.message)
        }
    }

    private func userRow(_ user: PoolUser) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if let label = user.displayName {
                    Text(label).fontWeight(.semibold)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("Unnamed user").foregroundStyle(.secondary)
                }
                Spacer()
                Text(user.role.map { "This Mac: \($0.title)" } ?? "This Mac: Off")
                    .font(.caption)
                    .foregroundStyle(user.role == nil ? .secondary : .primary)
            }
            Text(user.id)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Text(userSummary(user))
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button(user.displayName == nil ? "Name…" : "Rename…") {
                    naming = NameTarget(id: user.id, currentName: user.displayName)
                }
                if user.displayName != nil {
                    Button("Clear Name") { unnameUser(user) }
                }
                Spacer()
                Menu(user.role == nil ? "Allow Role…" : "Change Role…") {
                    ForEach(EnrollmentPermission.roles) { choice in
                        Button(choice == user.role ? "\(choice.title) (Current)" : "\(choice.title)…") {
                            pendingRole = PoolUser.RoleConfirmation(user: user, role: choice)
                        }
                        .disabled(choice == user.role)
                    }
                    if user.devices > 0 {
                        Divider()
                        Menu("Reset Devices and Re-enroll") {
                            ForEach(EnrollmentPermission.roles) { choice in
                                Button("\(choice.title)…", role: .destructive) {
                                    pendingRole = PoolUser.RoleConfirmation(user: user, role: choice, resetDevices: true)
                                }
                            }
                        }
                    }
                }
                .fixedSize()
                if user.role != nil {
                    Button("Disable") { disableUser(user) }
                }
            }
            .controlSize(.small)
            .disabled(busy || usersBusy)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    private func userSummary(_ user: PoolUser) -> String {
        let devices = user.devices == 1 ? "1 enrolled device" : "\(user.devices) enrolled devices"
        let permissions = user.issuers == 1 ? "1 signed permission" : "\(user.issuers) signed permissions"
        return "\(devices) · \(permissions)"
    }

    private func userNameValidationMessage(_ name: String) -> String {
        let bytes = max(name.utf8.count, name.precomposedStringWithCanonicalMapping.utf8.count)
        if bytes > PoolUser.maxNameBytes {
            return "Label is \(bytes) of \(PoolUser.maxNameBytes) UTF-8 bytes maximum."
        }
        return "Choose a label of 1–64 UTF-8 bytes without control characters."
    }

    private var rosterView: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Active devices in \(pool.name) enrolled with a personal identity, grouped by public personal ID. Includes devices from disabled permissions and other admins.")
                .fixedSize(horizontal: false, vertical: true)
            if let roster {
                let groups = EnrolledDevice.grouped(roster)
                if groups.isEmpty {
                    Text("No active personally enrolled devices.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 160, alignment: .topLeading)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            ForEach(groups) { group in
                                rosterGroup(group)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 280)
                }
            } else if let rosterError {
                Text(rosterError)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, minHeight: 160, alignment: .topLeading)
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, minHeight: 160)
            }
            Text("Older devices and devices added with an invite have no personal attribution and do not appear here. Remove individual, older, or invited devices in Devices.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if roster != nil, let rosterError {
                Text(rosterError)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let rosterNote {
                Text(rosterNote)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .alert("Revoke personally enrolled devices?",
               isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
               presenting: revoking) { group in
            Button("Cancel", role: .cancel) {}
            Button("Revoke", role: .destructive) { revoke(group) }
        } message: { group in
            let shown = group.devices.count == 1 ? "1 device shown" : "\(group.devices.count) devices shown"
            let label = userNames[group.user].map { "\($0)\n" } ?? ""
            Text("Removes all currently known personally enrolled devices for this personal ID in \(pool.name) (\(shown)). This rotates the pool key, ending all outstanding invites and this person’s permissions. Other people’s permissions renew automatically.\n\nIt does not cover older devices or devices added with an invite. Offline peers may still admit devices until they sync, so check this roster again after sync.\n\n\(label)\(group.user)")
        }
    }

    private func rosterGroup(_ group: EnrolledDevice.Group) -> some View {
        let label = userNames[group.user]
        return VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        if let label {
                            Text(label).fontWeight(.semibold)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        HStack(spacing: 4) {
                            Text("Personal ID")
                            Text("·")
                            Text(group.devices.count == 1 ? "1 device" : "\(group.devices.count) devices")
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(label == nil ? "Name…" : "Rename…") {
                        naming = NameTarget(id: group.user, currentName: label)
                    }
                    .controlSize(.small)
                    .disabled(busy || usersBusy || rosterBusy)
                    .accessibilityLabel(label.map { "Rename \($0)…" } ?? "Name user \(group.user)…")
                    Button("Revoke…", role: .destructive) { revoking = group }
                        .controlSize(.small)
                        .disabled(busy || rosterBusy)
                        .accessibilityLabel("Revoke enrolled devices for \(label ?? group.user)…")
                }
                Text(group.user)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(group.devices) { item in
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(item.name).fontWeight(.medium)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Text(roleTitle(item.role)).foregroundStyle(.secondary)
                    }
                    IDLine(title: "Device ID", value: item.device)
                    IDLine(title: "Issued by admin device", value: item.admin)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    private func copyAddress() {
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                copyToClipboard(try await engine.address(pool))
                let copied = "Address copied. Send it to the person you approved."
                if tab == .users { usersNote = copied }
                else if tab == .requests { requestsNote = copied }
                else { note = copied }
            } catch {
                if tab == .users { usersError = error.localizedDescription }
                else if tab == .requests { requestsError = error.localizedDescription }
                else { note = error.localizedDescription }
            }
        }
    }

    private func refreshRequests(silent: Bool = false) {
        guard !requestsBusy else { return }
        requestsBusy = true
        if !silent {
            requestsError = nil
            requestsNote = nil
        }
        Task {
            defer { requestsBusy = false }
            do {
                requests = try await engine.enrollmentRequests(pool)
                requestsError = nil
            } catch {
                if !silent {
                    requests = nil
                    requestsError = error.localizedDescription
                }
            }
        }
    }

    private func approveRequest(_ confirmation: EnrollmentRequest.ApprovalConfirmation) {
        updateRequest(device: confirmation.request.device, fallback: "Approved device.") {
            try await engine.approveEnrollmentRequest(pool, device: confirmation.request.device, user: confirmation.request.user, role: confirmation.role)
        }
    }

    private func declineRequest(_ request: EnrollmentRequest) {
        updateRequest(device: request.device, fallback: "Declined request.") {
            try await engine.declineEnrollmentRequest(pool, device: request.device)
        }
    }

    private func updateRequest(device: String, fallback: String, command: @escaping @MainActor () async throws -> String) {
        guard !busy, !requestsBusy else { return }
        busy = true
        requestsBusy = true
        requestsError = nil
        requestsNote = nil
        Task {
            defer {
                busy = false
                requestsBusy = false
            }
            do {
                let reply = try await command()
                requestsNote = reply.isEmpty ? fallback : reply
                requestRoles.removeValue(forKey: device)
                requests = try await engine.enrollmentRequests(pool)
                if let updated = try? await engine.users(pool) {
                    users = updated
                    usersError = nil
                }
                if roster != nil, let updatedRoster = try? await engine.enrolledDevices(pool) {
                    roster = updatedRoster
                    rosterError = nil
                }
            } catch {
                requestsError = error.localizedDescription
            }
        }
    }

    private func refresh(change: String? = nil, to newRole: DeviceRole? = nil) {
        guard !busy else { return }
        busy = true
        note = nil
        Task {
            defer { busy = false }
            do {
                if let change {
                    try await engine.setPermission(pool, id: change, role: newRole)
                    if newRole != nil { entered = "" }
                }
                rows = try await engine.permissions(pool)
                if change != nil {
                    if let updated = try? await engine.users(pool) {
                        users = updated
                        usersError = nil
                    }
                }
            } catch {
                rows = nil
                note = error.localizedDescription
            }
        }
    }

    private func refreshUsers(silent: Bool = false) {
        guard !usersBusy else { return }
        usersBusy = true
        if !silent {
            usersError = nil
            usersNote = nil
        }
        Task {
            defer { usersBusy = false }
            do {
                users = try await engine.users(pool)
                usersError = nil
            } catch {
                if !silent {
                    users = nil
                    usersError = error.localizedDescription
                }
            }
        }
    }

    private func saveUserName(id: String, name: String) {
        updateUser {
            let reply = try await engine.nameUser(pool, id: id, name: name)
            userID = ""
            userName = ""
            return reply
        }
    }

    private func applyUserName(id: String, name: String) async throws {
        let reply = try await engine.nameUser(pool, id: id, name: name)
        let message = reply.isEmpty ? "Saved label." : reply
        if tab == .devices {
            rosterNote = message
        } else {
            usersNote = message
        }
        do {
            users = try await engine.users(pool)
            usersError = nil
        } catch {
            if tab == .users {
                usersError = error.localizedDescription
            }
        }
    }

    private func unnameUser(_ user: PoolUser) {
        updateUser { try await engine.unnameUser(pool, id: user.id) }
    }

    private func applyUserRole(_ change: PoolUser.RoleConfirmation) {
        updateUser {
            try await engine.setUserRole(pool, id: change.user.id, role: change.role, resetDevices: change.resetDevices)
        }
    }

    private func disableUser(_ user: PoolUser) {
        updateUser { try await engine.disableUser(pool, id: user.id) }
    }

    private func updateUser(_ command: @escaping @MainActor () async throws -> String) {
        guard !busy, !usersBusy else { return }
        busy = true
        usersError = nil
        usersNote = nil
        Task {
            defer { busy = false }
            do {
                usersNote = try await command()
                users = try await engine.users(pool)
                rows = try await engine.permissions(pool)
            } catch {
                usersError = error.localizedDescription
            }
        }
    }

    private func refreshRoster() {
        guard !rosterBusy else { return }
        rosterBusy = true
        rosterError = nil
        rosterNote = nil
        Task {
            defer { rosterBusy = false }
            do {
                roster = try await engine.enrolledDevices(pool)
            } catch {
                roster = nil
                rosterError = error.localizedDescription
            }
        }
    }

    private func revoke(_ group: EnrolledDevice.Group) {
        guard !busy, !rosterBusy else { return }
        busy = true
        rosterBusy = true
        rosterError = nil
        rosterNote = nil
        note = nil
        Task {
            defer {
                busy = false
                rosterBusy = false
            }
            do {
                let reply = try await engine.revokeEnrollment(pool, user: group.user)
                rosterNote = reply.isEmpty ? "Revoked personally enrolled devices." : reply
            } catch {
                rosterError = error.localizedDescription
                return
            }
            do {
                rows = try await engine.permissions(pool)
            } catch {
                rows = nil
                note = error.localizedDescription
            }
            do {
                roster = try await engine.enrolledDevices(pool)
            } catch {
                roster = nil
                rosterError = error.localizedDescription
            }
            if let updated = try? await engine.users(pool) {
                users = updated
                usersError = nil
            }
            if rosterError == nil, let note {
                rosterError = note
            }
        }
    }
}

private struct NameUserSheet: View {
    @Environment(\.dismiss) private var dismiss
    let id: String
    let currentName: String?
    let onSave: (String) async throws -> Void
    @LocalState private var text: String
    @LocalState private var error: String?
    @LocalState private var busy = false

    init(id: String, currentName: String?, onSave: @escaping (String) async throws -> Void) {
        self.id = id
        self.currentName = currentName
        self.onSave = onSave
        _text = LocalState(initialValue: currentName ?? "")
    }

    private var trimmed: String { text.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var bytes: Int { max(trimmed.utf8.count, trimmed.precomposedStringWithCanonicalMapping.utf8.count) }
    private var valid: Bool { PoolUser.validName(trimmed) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(currentName == nil ? "Name User" : "Rename User").font(.title3.bold())
            Text("Labels are stored encrypted in the signed pool log and are readable by all pool key holders. Naming or renaming a user does not change access.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Personal ID").font(.caption).foregroundStyle(.secondary)
                Text(id)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            TextField("Label (1–64 UTF-8 bytes)", text: $text)
                .textFieldStyle(.roundedBorder)
                .onSubmit(save)
            Text("\(bytes) / \(PoolUser.maxNameBytes) UTF-8 bytes")
                .font(.caption)
                .foregroundStyle(bytes > PoolUser.maxNameBytes ? .red : .secondary)
            if !trimmed.isEmpty && !valid && bytes <= PoolUser.maxNameBytes {
                Text("Remove control characters from the label.")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let error {
                Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!valid || busy)
            }
        }
        .padding(20)
        .frame(width: 440)
        .disabled(busy)
        .interactiveDismissDisabled(busy)
    }

    private func save() {
        guard valid, !busy else { return }
        busy = true
        error = nil
        let label = trimmed
        Task {
            do {
                try await onSave(label)
                dismiss()
            } catch {
                self.error = error.localizedDescription
                busy = false
            }
        }
    }
}

private struct CloudIdentitySheet: View {
    @Environment(\.dismiss) private var dismiss
    @Binding var identity: PersonalIdentity?
    @LocalState private var ids: [String]?
    @LocalState private var removing: String?
    @LocalState private var busy = false
    @LocalState private var note: String?
    private let sync = IdentitySync.app

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("iCloud Keychain", systemImage: "icloud").font(.title2.bold())
            Text("Enable Passwords & Keychain in iCloud on both devices. Anyone with this identity can enroll where permitted. Pool and device keys stay on this device.")
            if let ids {
                if ids.isEmpty {
                    Text("No identity is visible yet. If you saved one elsewhere, allow time for sync and refresh.")
                    if let id = identity?.id {
                        Text(id).font(.body.monospaced()).textSelection(.enabled)
                        Button("Save This Identity to iCloud Keychain") {
                            perform { sync in try sync.publish(id: id); return nil }
                        }
                    }
                } else {
                    Text("Visible on this Mac. Check the full ID on the other device to confirm sync.")
                    ScrollView {
                        ForEach(ids, id: \.self) { id in
                            VStack(alignment: .leading) {
                                Text(id).font(.body.monospaced()).textSelection(.enabled)
                                HStack {
                                    if identity == nil {
                                        Button("Use on This Mac") {
                                            perform { sync in try sync.restore(id: id) }
                                        }
                                    } else {
                                        Text(identity?.id == id ? "Matches this Mac" : "Different from this Mac")
                                    }
                                    Spacer()
                                    Button("Remove…", role: .destructive) { removing = id }
                                }
                            }.padding(.bottom, 10)
                        }
                    }.frame(height: 150)
                }
            }
            if let note { Text(note) }
            HStack {
                Button("Refresh") { refresh() }
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .font(.callout).padding(22).frame(width: 460)
        .disabled(busy).interactiveDismissDisabled(busy)
        .onAppear { refresh() }
        .alert("Remove from iCloud Keychain on all synced devices?",
               isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
               presenting: removing) { id in
            Button("Cancel", role: .cancel) {}
            Button("Remove", role: .destructive) {
                perform { sync in try sync.store.delete(id: id); return nil }
            }
        } message: { id in
            Text("Keep a backup first. Local copies, devices and enrollment permissions remain active.\n\n\(id)")
        }
    }

    private func refresh() { perform { _ in nil } }

    private func perform(_ work: @escaping @Sendable (IdentitySync) throws -> PersonalIdentity?) {
        guard !busy else { return }
        busy = true
        note = nil
        ids = nil
        let client = sync
        Task {
            defer { busy = false }
            do {
                if let restored = try await Task.detached(operation: { try work(client) }).value {
                    identity = restored
                    dismiss()
                    return
                }
                ids = try await Task.detached { try client.store.accounts() }.value
            } catch { note = error.localizedDescription }
        }
    }
}
