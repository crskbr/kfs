// SPDX-License-Identifier: MPL-2.0
import FileProvider
import SwiftUI

private func memoryUsed() -> UInt64? {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout.size(ofValue: info) / MemoryLayout<integer_t>.stride)
    let capacity = Int(count)
    let result = withUnsafeMutablePointer(to: &info) { pointer in
        pointer.withMemoryRebound(to: integer_t.self, capacity: capacity) {
            task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
        }
    }
    return result == KERN_SUCCESS ? info.phys_footprint : nil
}

struct PoolDetails: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let row: Summary
    @State private var members: [Member] = []
    @State private var problem: String?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    PoolStateView(row: row)
                    if let status = row.status {
                        LabeledContent("Files", value: status.files.formatted())
                        if let held = status.heldFiles {
                            LabeledContent("Files stored here", value: held.formatted())
                        }
                        LabeledContent("Pool data stored", value: bytes(status.usedBytes))
                        LabeledContent("Last background sync", value: BackgroundSync.state)
                        if let memory = memoryUsed() { LabeledContent("App memory", value: bytes(memory)) }
                    }
                }
                if !row.waiting, let status = row.status {
                    if status.consoleMount != nil {
                        Section {
                            Link("Manage in Console", destination: ConsolePage.home)
                        } footer: {
                            Text("This device keeps files you open. Use a computer or server to keep a full copy.")
                        }
                    } else {
                        OffloadToggle(pool: row.id, on: status.offload)
                    }
                }
                if !row.waiting {
                    Section("Devices") {
                        if let problem { Text(problem) }
                        ForEach(members, id: \.id) { member in
                            VStack(alignment: .leading) {
                                Text(member.name)
                                Text("\(role(member.role)) · \(member.thisDevice ? "This device" : member.online ? "Online" : "Offline")")
                                    .font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                if let waiting = row.filesWaiting, waiting.changes > 0 { FilesWaitingView(pool: row.id, waiting: waiting) }
                if let on = row.inFiles, !row.waiting {
                    if let wanted = row.status?.consoleMount {
                        LabeledContent("Show in Files app", value: wanted == on ? (on ? "On" : "Off") : "Updating")
                    } else {
                        FilesToggle(pool: row.id, on: on)
                    }
                }
                LeaveButton(row: row)
            }
            .navigationTitle(row.id).navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
            .task(id: model.changes) {
                guard !row.waiting && model.ready else { return }
                do {
                    members = try await model.owner.withPool(row.id) { pool, _ in
                        var list: [Member] = []
                        while true {
                            let page = try pool.members(offset: UInt32(list.count), limit: 500)
                            list += page
                            if page.count < 500 { return list }
                        }
                    }
                    problem = nil
                } catch is CancellationError {
                } catch { problem = message(error) }
            }
        }
    }

    private func role(_ value: Role) -> String {
        switch value {
        case .admin: "Admin"
        case .editor: "Editor"
        case .reader: "Reader"
        case .storage: "Storage"
        }
    }
}

#if DEBUG && targetEnvironment(simulator)
/// What other apps do with files: through the file system, which iOS passes on to the extension.
/// Waits until Puddle is not in front, as it is then.
@MainActor private func editAsAnotherApp(_ name: String) async throws {
    while UIApplication.shared.applicationState != .background { try await Task.sleep(for: .milliseconds(100)) }
    try await Task.sleep(for: .seconds(1))
    let domains = try await NSFileProviderManager.domains()
    guard let domain = domains.first(where: { $0.displayName == name }), let manager = NSFileProviderManager(for: domain)
    else { throw CocoaError(.fileNoSuchFile) }
    let root = try await manager.getUserVisibleURL(for: .rootContainer)
    let files = FileManager.default
    _ = root.startAccessingSecurityScopedResource()
    defer { root.stopAccessingSecurityScopedResource() }
    let (folder, new, edited) = (root.appending(component: "Folder"), root.appending(components: "Folder", "new.txt"), root.appending(component: "Welcome.txt"))
    try files.createDirectory(at: folder, withIntermediateDirectories: false)
    try Data("first".utf8).write(to: new)
    try Data("unwanted".utf8).write(to: root.appending(component: "gone.txt"))
    var problem: NSError?
    var result = Result<Void, Error>.success(())
    NSFileCoordinator().coordinate(writingItemAt: edited, options: .forMerging, error: &problem) { url in
        result = Result { try Data("Edited in Files.".utf8).write(to: url) }
    }
    if let problem { throw problem }
    try result.get()
    try await manager.waitForChanges(below: .rootContainer)
    try Data("second".utf8).write(to: new)
    try files.moveItem(at: new, to: root.appending(component: "moved.txt"))
    try files.removeItem(at: root.appending(component: "gone.txt"))
    try files.moveItem(at: folder, to: root.appending(component: "Renamed"))
    try await manager.waitForChanges(below: .rootContainer)
}
#endif

struct FilesToggle: View {
    @Environment(Model.self) private var model
    let pool: String
    let on: Bool
    @State private var busy = false

    var body: some View {
        Section {
            Toggle("Show in Files app", isOn: Binding(get: { on }, set: { set($0) }))
                .disabled(busy || !model.ready)
            #if DEBUG && targetEnvironment(simulator)
            if filesTesting && on {
                Button("Edit as another app") {
                    Task {
                        let time = UIApplication.shared.beginBackgroundTask()
                        defer { UIApplication.shared.endBackgroundTask(time) }
                        do {
                            try await editAsAnotherApp(pool)
                            // As when iOS wakes the app. The simulator cannot do that.
                            model.notice = await model.sync(for: .seconds(8)).applied ? "Edited" : "Not synced"
                        } catch { model.notice = "\(error)" }
                    }
                }
            }
            #endif
        } footer: {
            Text("Use this pool’s files in the Files app and in other apps. Changes you make there reach your other devices when you open Puddle, or when iOS lets it sync in the background. iOS keeps readable copies of files you open there on this \(deviceKind), and removes them when it needs space. Turning this off removes them.")
        }
    }

    private func set(_ value: Bool) {
        busy = true
        Task {
            defer { busy = false }
            do { try await model.owner.setFiles(pool, value) } catch { model.report(error) }
            await model.refresh()
        }
    }
}

/// Changes from the Files app that are not in the pool yet. Mostly gone within seconds.
struct FilesWaitingView: View {
    @Environment(Model.self) private var model
    let pool: String
    let waiting: FilesWaiting
    @State private var confirm = false
    @State private var busy = false

    var body: some View {
        Section {
            LabeledContent("Changes waiting", value: waiting.changes.formatted())
            if let problem = waiting.problem {
                Text(message(problem)).foregroundStyle(.red)
                Button("Save copies of these files") {
                    act {
                        model.notice = message(try await model.owner.saveFilesWaiting(pool), on: deviceKind)
                    }
                }
                Button("Discard these changes", role: .destructive) { confirm = true }
            }
        } header: {
            Text("Changes from the Files app")
        } footer: {
            if waiting.problem == nil { Text("Being added to the pool. Keep Puddle open until they are.") }
        }
        .disabled(busy || !model.ready)
        .alert("Discard these changes?", isPresented: $confirm) {
            Button("Discard", role: .destructive) { act { try await model.owner.dropFilesWaiting(pool) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Files you added or edited in the Files app since then are lost, unless you saved copies.")
        }
    }

    private func act(_ work: @escaping () async throws -> Void) {
        busy = true
        Task {
            defer { busy = false }
            do { try await work() } catch { model.report(error) }
            await model.refresh()
        }
    }
}

struct OffloadToggle: View {
    @Environment(Model.self) private var model
    let pool: String
    let on: Bool
    @State private var busy = false

    var body: some View {
        Section {
            Toggle("Remove files once synced", isOn: Binding(get: { on }, set: { set($0) }))
                .disabled(busy || !model.ready)
        } footer: {
            Text("While Puddle is open, files leave this \(deviceKind) about a minute after another device has them. They download again when you open them, which needs that device online. Phones, and devices with this setting on, don’t count.")
        }
    }

    private func set(_ value: Bool) {
        busy = true
        Task {
            defer { busy = false }
            do {
                try await model.owner.withPool(pool) { handle, _ in try handle.setOffload(on: value) }
                await model.refresh()
            } catch { model.report(error) }
        }
    }
}

struct LeaveButton: View {
    @Environment(Model.self) private var model
    let row: Summary
    @State private var confirm = false
    @State private var risks: String?
    @State private var unsaved: String?
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        Button(row.leaving ? "Finish leaving" : "Leave pool", role: .destructive) {
            if row.leaving { leave(force: false) } else { confirm = true }
        }
        .disabled(busy || !model.ready || model.transfer != nil || !row.pending.isEmpty)
        .alert("Leave this pool?", isPresented: $confirm) {
            Button("Leave pool", role: .destructive) { leave(force: false) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This device will stop sharing and remove its pool data. Files saved when you leave will be readable in Files under On My \(deviceKind) → Puddle. You’ll need a new invite to return.")
        }
        .alert("Files are at risk", isPresented: Binding(
            get: { risks != nil }, set: { if !$0 { risks = nil } }
        )) {
            Button("Leave anyway", role: .destructive) { leave(force: true) }
            Button("Cancel", role: .cancel) {}
        } message: { Text(risks ?? "") }
        .alert("Some files can’t be saved", isPresented: Binding(
            get: { unsaved != nil }, set: { if !$0 { unsaved = nil } }
        )) {
            Button("Leave without them", role: .destructive) { leave(force: true, loseUnsaved: true) }
            Button("Cancel", role: .cancel) {}
        } message: { Text(unsaved ?? "") }
        if busy { ProgressView("Leaving…") }
        if !row.pending.isEmpty { Text(message(StorageError.pending)) }
        if let problem { Text(problem).foregroundStyle(.red) }
    }

    private func leave(force: Bool, loseUnsaved: Bool = false) {
        busy = true
        Task {
            defer { busy = false }
            do {
                let saved = try await model.owner.leave(row.id, force: force, loseUnsaved: loseUnsaved)
                await model.refresh()
                await model.matchFiles()
                if saved { model.notice = "Find your saved files in Files under On My \(deviceKind) → Puddle." }
            } catch let error as EngineError {
                if case .UnsafeLeave = error { risks = message(error) }
                else if case .Unsaved = error { unsaved = message(error); model.invalidate() }
                else { problem = message(error); model.invalidate() }
            } catch { problem = message(error); model.invalidate() }
        }
    }
}

struct ForgetButton: View {
    @Environment(Model.self) private var model
    let pool: String
    let pending: [Pending]
    @State private var confirm = false
    @State private var unsure = false

    var body: some View {
        Text("This can happen after restoring this \(deviceKind) from a backup. The pool can’t be opened here any more. Remove it, then join again with a new invite.")
            .foregroundStyle(.secondary)
        Button("Remove this pool", role: .destructive) { confirm = true }
            .disabled(!model.ready)
            .alert("Remove this pool from this \(deviceKind)?", isPresented: $confirm) {
                Button(pending.isEmpty ? "Remove" : "Save files and remove", role: .destructive) { remove() }
                Button("Cancel", role: .cancel) {}
            } message: {
                let lost = "Files other devices have stay in the pool. Any that were only on this \(deviceKind) can’t be recovered."
                Text(pending.isEmpty ? lost : lost + " Files that were waiting to be added are saved first, in Files under On My \(deviceKind) → Puddle.")
            }
            .alert("iOS may still have changes", isPresented: $unsure) {
                Button("Remove anyway", role: .destructive) { remove(dropEdits: true) }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Puddle couldn’t check whether iOS still has changes from the Files app. If you remove the pool now, those are lost. You can also cancel and try again in a moment.")
            }
    }

    private func remove(dropEdits: Bool = false) {
        Task {
            do {
                let result = try await model.owner.forget(pool, pending: pending, dropEdits: dropEdits)
                await model.refresh()
                await model.matchFiles()
                if let text = message(result, on: deviceKind) { model.notice = text }
            } catch StorageError.handOver {
                unsure = true
            } catch EngineError.NotRunning {
                model.notice = "The keys are available again, so the pool wasn’t removed."
                model.invalidate()
            } catch { model.report(error) }
        }
    }
}

struct DeletionReview: View {
    @Environment(Model.self) private var model
    let pool: String
    let count: UInt64
    @State private var confirm = false

    var body: some View {
        Text("Deletions paused").font(.headline)
        Text("Recent deletions: \(fileCount(count)). You can bring them back or allow more deletions.")
        Button("Undo recent deletions") {
            Task {
                do {
                    let result = try await model.owner.withPool(pool) { handle, _ in try handle.undo() }
                    model.notice = "Restored \(fileCount(result.restored)). Skipped \(fileCount(result.skipped))."
                    model.invalidate()
                } catch { model.report(error) }
            }
        }
        Button("Allow more deletions", role: .destructive) { confirm = true }
            .alert("Allow more deletions?", isPresented: $confirm) {
                Button("Allow", role: .destructive) {
                    Task {
                        do {
                            try await model.owner.withPool(pool) { handle, _ in try handle.allow() }
                            model.invalidate()
                        } catch { model.report(error) }
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
    }
}
