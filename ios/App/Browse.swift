// SPDX-License-Identifier: MPL-2.0
import SwiftUI

struct Location: Hashable {
    let pool: String
    let folder: String
}

extension Entry {
    var name: String { String(path.split(separator: "/").last ?? "") }
}

func bytes(_ size: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(clamping: size), countStyle: .file)
}

struct Browser: View {
    @Environment(Model.self) private var model
    let row: Summary
    let folder: String
    @State private var entries: [Entry] = []
    @State private var lastName: String?
    @State private var hasMore = false
    @State private var loading = true
    @State private var problem: String?
    @State private var delete: Entry?
    @State private var discard: Pending?
    @State private var info = false
    @State private var generation = 0
    @State private var uploads: Set<Data> = []

    var body: some View {
        List {
            if folder.isEmpty {
                Section {
                    PoolStateView(row: row)
                    if row.missingKeys {
                        ForgetButton(pool: row.id, pending: row.pending)
                    }
                    if row.leaving { LeaveButton(row: row) }
                    if let paused = row.status?.deletesPaused, row.canEdit {
                        DeletionReview(pool: row.id, count: paused)
                    }
                }
                if !row.pending.isEmpty && model.transfer == nil {
                    Section("Waiting to add") {
                        if row.pending.count > 1 && !row.missingKeys {
                            Button("Try all again", systemImage: "arrow.clockwise") {
                                Task { await model.retry(row.pending, pool: row.id) }
                            }.disabled(!model.ready)
                        }
                        ForEach(row.pending) { pending in
                            Button {
                                Task { await model.retry([pending], pool: row.id) }
                            } label: {
                                VStack(alignment: .leading) {
                                    if row.missingKeys { Label(pending.name, systemImage: "doc") }
                                    else { Label("Try again · \(pending.name)", systemImage: "arrow.clockwise") }
                                    if let reason = pending.problem { Text(reason).font(.caption).foregroundStyle(.secondary) }
                                }
                            }
                            .disabled(model.transfer != nil || !model.ready || row.missingKeys)
                            .swipeActions(allowsFullSwipe: false) {
                                Button("Don’t add", systemImage: "xmark", role: .destructive) { discard = pending }
                            }
                        }
                    }
                }
            }
            if !row.waiting && !row.leaving {
                Section {
                    ForEach(entries, id: \.path) { item in
                        if item.folder {
                            NavigationLink(value: Location(pool: row.id, folder: item.path)) {
                                Label(item.name, systemImage: "folder.fill")
                            }
                        } else {
                            Button {
                                Task { await model.open(item, pool: row.id) }
                            } label: {
                                FileLabel(item: item, pool: row.id, uploaded: item.version.map(uploads.contains) == true)
                            }
                            .disabled(model.transfer != nil || !model.ready)
                            .swipeActions(allowsFullSwipe: false) {
                                if row.canEdit {
                                    Button("Delete", systemImage: "trash", role: .destructive) { delete = item }
                                }
                            }
                        }
                    }
                    if let problem {
                        Text(problem)
                        Button("Try again") { Task { await load() } }
                    } else if loading {
                        ProgressView("Loading files…")
                    } else if entries.isEmpty {
                        ContentUnavailableView("No files yet", systemImage: "folder",
                            description: row.canEdit ? Text("Use Add to choose files or photos.") : nil)
                    } else if hasMore {
                        Button("Load more") { Task { await load(more: true) } }
                    }
                }
            }
        }
        .navigationTitle(folder.isEmpty ? row.id : (folder as NSString).lastPathComponent)
        .toolbar {
            if folder.isEmpty && row.status != nil {
                Button("Pool details", systemImage: "info.circle") { info = true }
            }
            if row.canEdit {
                AddMenu(row: row, folder: folder).disabled(model.transfer != nil || !model.ready)
            }
        }
        .sheet(isPresented: $info) { PoolDetails(row: row) }
        .refreshable { await model.refresh() }
        .task(id: model.changes) { await load() }
        .alert("Delete this file from the pool?", isPresented: Binding(
            get: { delete != nil }, set: { if !$0 { delete = nil } }
        ), presenting: delete) { item in
            Button("Delete", role: .destructive) {
                Task {
                    do {
                        guard let version = item.version else { throw EngineError.NotFound }
                        try await model.owner.withPool(row.id) { pool, _ in
                            try pool.delete(path: item.path, base: version)
                        }
                        model.invalidate()
                    } catch { model.report(error) }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { item in Text(item.name) }
        .alert("Don’t add this file?", isPresented: Binding(
            get: { discard != nil }, set: { if !$0 { discard = nil } }
        ), presenting: discard) { item in
            Button("Don’t add", role: .destructive) { Task { await model.discard(item) } }
            Button("Cancel", role: .cancel) {}
        } message: { item in
            Text("Puddle will delete its copy of \(item.name). It isn’t in the pool yet, so check that you still have the original.")
        }
    }

    private func load(more: Bool = false) async {
        guard !row.waiting, model.ready else { return }
        generation += 1
        let current = generation
        loading = true
        problem = nil
        defer { if generation == current { loading = false } }
        let target = more ? entries.count + 100 : max(entries.count, 100)
        // The engine cursor is alphabetical, even though we display folders first.
        var next = more ? entries : []
        var cursor = more ? lastName : nil
        do {
            repeat {
                let after = cursor
                let page = try await model.owner.withPool(row.id) { pool, _ in
                    try pool.list(folder: folder, after: after, limit: 100)
                }
                if generation != current || Task.isCancelled { return }
                next.append(contentsOf: page)
                cursor = page.last?.name
                hasMore = page.count == 100
            } while hasMore && next.count < target
            let added = try await model.owner.withPool(row.id) { pool, storage in
                try Uploads(storage, device: pool.status().importID).versions
            }
            if generation != current || Task.isCancelled { return }
            uploads = added
            lastName = cursor
            entries = next.filter(\.folder) + next.filter { !$0.folder }
        } catch is CancellationError {
        } catch EngineError.NotRunning {
        } catch { if generation == current { problem = message(error) } }
    }
}

private struct FileLabel: View {
    @Environment(Model.self) private var model
    let item: Entry
    let pool: String
    let uploaded: Bool
    @State private var backedUp = false

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 3) {
                Text(item.name).foregroundStyle(.primary)
                let modified = Date(timeIntervalSince1970: Double(item.modifiedMs) / 1000)
                Text("\(bytes(item.size)) · \(modified.formatted(date: .abbreviated, time: .shortened))")
                    .font(.caption).foregroundStyle(.secondary)
                if item.conflict { Text("Conflict copy").foregroundStyle(.orange) }
                if uploaded && !backedUp {
                    Text("No backup online").font(.subheadline).foregroundStyle(.secondary)
                }
            }
        } icon: { Image(systemName: "doc").foregroundStyle(.tint) }
        .tint(.primary)
        .task(id: model.changes) {
            guard uploaded else { return }
            let result = try? await model.owner.withPool(pool) { handle, _ in
                try handle.backup(path: item.path)
            }
            if !Task.isCancelled { backedUp = result?.backedUp == 1 && result?.files == 1 }
        }
    }
}
