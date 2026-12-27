// SPDX-License-Identifier: MPL-2.0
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
                        LabeledContent("Storage used", value: bytes(status.cached))
                        if let memory = memoryUsed() { LabeledContent("App memory", value: bytes(memory)) }
                    }
                }
                if !row.waiting, let status = row.status {
                    OffloadToggle(pool: row.id, on: status.offload)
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
                if let on = row.inFiles, !row.waiting { FilesToggle(pool: row.id, on: on) }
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

struct FilesToggle: View {
    @Environment(Model.self) private var model
    let pool: String
    let on: Bool
    @State private var busy = false

    var body: some View {
        Section {
            Toggle("Show in Files app", isOn: Binding(get: { on }, set: { set($0) }))
                .disabled(busy || !model.ready)
        } footer: {
            Text("Open this pool’s files from the Files app and from other apps, for reading. iOS keeps readable copies of files you open there on this \(deviceKind), and removes them when it needs space. Turning this off removes them.")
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
            Text("While KFS is open, files leave this \(deviceKind) about a minute after another device has them. They download again when you open them, which needs that device online. Phones, and devices with this setting on, don’t count.")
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
            Text("This device will stop sharing and remove its pool data. Files saved when you leave will be readable in Files under On My \(deviceKind) → KFS. You’ll need a new invite to return.")
        }
        .alert("Files are at risk", isPresented: Binding(
            get: { risks != nil }, set: { if !$0 { risks = nil } }
        )) {
            Button("Leave anyway", role: .destructive) { leave(force: true) }
            Button("Cancel", role: .cancel) {}
        } message: { Text(risks ?? "") }
        if busy { ProgressView("Leaving…") }
        if !row.pending.isEmpty { Text(message(StorageError.pending)) }
        if let problem { Text(problem).foregroundStyle(.red) }
    }

    private func leave(force: Bool) {
        busy = true
        Task {
            defer { busy = false }
            do {
                let saved = try await model.owner.leave(row.id, force: force)
                await model.refresh()
                await model.matchFiles()
                if saved { model.notice = "Find your saved files in Files under On My \(deviceKind) → KFS." }
            } catch let error as EngineError {
                if case .UnsafeLeave = error { risks = message(error) }
                else { problem = message(error); model.invalidate() }
            } catch { problem = message(error); model.invalidate() }
        }
    }
}

struct ForgetButton: View {
    @Environment(Model.self) private var model
    let pool: String
    @State private var confirm = false

    var body: some View {
        Text("This can happen after restoring this \(deviceKind) from a backup. The pool can’t be opened here any more. Remove it, then join again with a new invite.")
            .foregroundStyle(.secondary)
        Button("Remove this pool", role: .destructive) { confirm = true }
            .disabled(!model.ready)
            .alert("Remove this pool from this \(deviceKind)?", isPresented: $confirm) {
                Button("Remove", role: .destructive) {
                    Task {
                        do {
                            let saved = try await model.owner.forget(pool)
                            await model.refresh()
                            await model.matchFiles()
                            if saved { model.notice = "Find your saved files in Files under On My \(deviceKind) → KFS." }
                        } catch EngineError.NotRunning {
                            model.notice = "The keys are available again, so the pool wasn’t removed."
                            model.invalidate()
                        } catch { model.report(error) }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Files other devices have stay in the pool. Any that were only on this \(deviceKind) can’t be recovered.")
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
