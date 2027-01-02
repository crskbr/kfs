// SPDX-License-Identifier: MPL-2.0
import SwiftUI
import QuickLook
import PhotosUI
import UniformTypeIdentifiers

struct TransferBar: View {
    let control: TransferControl
    @State private var fraction: Double?
    @State private var completed = 0

    var body: some View {
        HStack {
            if let fraction {
                VStack(alignment: .leading) {
                    if control.total > 1 { Text("\(completed) of \(control.total) finished").font(.caption) }
                    ProgressView(value: fraction).accessibilityLabel("Transfer progress")
                }
            } else { ProgressView("Preparing…") }
            Spacer()
            Button("Cancel") { control.cancel(byUser: true) }
        }
        .padding().background(.regularMaterial)
        .task {
            while !Task.isCancelled {
                fraction = try? await control.fraction()
                completed = control.completed
                try? await Task.sleep(for: .milliseconds(200))
            }
        }
    }
}

struct PreviewPresenter: ViewModifier {
    @Environment(Model.self) private var model
    @State private var presented: URL?

    func body(content: Content) -> some View {
        content
            .onChange(of: model.preview) { _, value in
                if let value { presented = value }
            }
            .sheet(isPresented: Binding(get: { model.preview != nil }, set: { if !$0 { model.preview = nil } }),
                   onDismiss: {
                if let presented { model.removePreview(presented) }
                presented = nil
            }) {
                if let url = model.preview ?? presented {
                    NavigationStack {
                        QuickLook(file: url)
                            .ignoresSafeArea(edges: .bottom)
                            .navigationTitle(url.lastPathComponent).navigationBarTitleDisplayMode(.inline)
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button("Done") { model.preview = nil }
                                }
                                ToolbarItem { ShareLink(item: url) }
                            }
                    }
                }
            }
    }
}

private struct QuickLook: UIViewControllerRepresentable {
    let file: URL
    func makeCoordinator() -> Source { Source(file) }
    func makeUIViewController(context: Context) -> QLPreviewController {
        let controller = QLPreviewController()
        controller.dataSource = context.coordinator
        return controller
    }
    func updateUIViewController(_ controller: QLPreviewController, context: Context) {}

    final class Source: NSObject, QLPreviewControllerDataSource {
        let url: URL
        init(_ url: URL) { self.url = url }
        func numberOfPreviewItems(in controller: QLPreviewController) -> Int { 1 }
        func previewController(_ controller: QLPreviewController, previewItemAt index: Int) -> any QLPreviewItem {
            url as NSURL
        }
    }
}

extension Model {
    func removePreview(_ url: URL) {
        Task {
            do { try await EngineOwner.files.perform { try FileManager.default.removeItem(at: url.deletingLastPathComponent()) } }
            catch { report(error) }
        }
    }

    func open(_ item: Entry, pool: String) async {
        await transferring { control in
            let url = try await owner.transfer(pool) { handle, storage in
                let dir = storage.previews.appending(component: UUID().uuidString)
                let name = try childPath("", item.name)
                let url = dir.appending(component: name)
                do {
                    try Storage.prepare(dir, protection: .complete)
                    try handle.exportFile(path: item.path, destination: url.path, transfer: control.begin())
                    try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
                    return url
                } catch {
                    try? FileManager.default.removeItem(at: dir)
                    throw error
                }
            }
            if ready { preview = url } else { removePreview(url) }
        }
    }

    func retry(_ items: [Pending], pool: String) async {
        await submit(items.map { var item = $0; item.tries = nil; return item }, pool: pool, asked: true)
    }

    func submit(_ items: [Pending], pool: String, asked: Bool) async {
        await transferring(total: items.count, addingTo: pool, asked: asked) { control in
            let (handle, storage) = try await owner.withPool(pool) { ($0, $1) }
            let imports = owner.imports
            await withTaskGroup(of: Void.self) { group in
                for item in items {
                    // The queue bounds these, and records why any of them failed.
                    group.addTask { try? await imports.submit(item, pool: handle, storage: storage, control: control) }
                }
            }
        }
    }

    func discard(_ item: Pending) async {
        do { try await owner.discard(item) } catch { report(error) }
        invalidate()
    }

    func add(_ files: [Selection], pool: String, folder: String) async {
        await transferring(total: files.count, addingTo: pool) { control in
            let (handle, storage, device) = try await owner.withPool(pool) { ($0, $1, try $0.status().importID) }
            let imports = owner.imports
            // Keep at most eight requests in flight, including the provider
            // copy. Wait for a large file before asking for the next URL.
            var failures: [String] = []
            await withTaskGroup(of: Bool.self) { group in
                var active = 0
                for file in files {
                    if active == ImportQueue.limit {
                        _ = await group.next()
                        active -= 1
                        invalidate()
                    }
                    guard !control.cancelled else { break }
                    var name = "Photo or video"
                    do {
                        let url = try await file.resolve()
                        name = url.lastPathComponent
                        defer {
                            if file.isPhoto { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
                        }
                        let (pending, large) = try await EngineOwner.files.perform {
                            let item = try Pending.stage(url, device: device, pool: pool, folder: folder, storage: storage,
                                                         pickedPhoto: file.isPhoto)
                            return (item, item.isLarge(storage))
                        }
                        group.addTask {
                            // Each failed request keeps its own explanation and retry copy.
                            do { try await imports.submit(pending, pool: handle, storage: storage, control: control) }
                            catch { /* ImportQueue recorded the outcome. */ }
                            return large
                        }
                        active += 1
                        if large {
                            while let finishedLarge = await group.next() {
                                active -= 1
                                invalidate()
                                if finishedLarge { break }
                            }
                        }
                    } catch {
                        control.fail()
                        control.finish(UUID())
                        failures.append(name + " — " + message(error))
                    }
                }
                while await group.next() != nil { invalidate() }
            }
            if !failures.isEmpty { notice = failures.joined(separator: "\n") }
            else if control.cancelled && control.completed < files.count {
                notice = "Adding stopped. Choose the remaining files again."
            }
        }
    }
}

enum Selection: Sendable {
    case file(URL), photo(PhotosPickerItem)
    var isPhoto: Bool {
        if case .photo = self { return true }
        return false
    }

    func resolve() async throws -> URL {
        switch self {
        case .file(let url): return url
        case .photo(let item):
            guard let photo = try await item.loadTransferable(type: Original.self) else { throw EngineError.NotFound }
            return photo.url
        }
    }
}

/// The picker owns its URL only until this callback returns.
private struct Original: Transferable {
    let url: URL
    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .data) { received in
            try await EngineOwner.files.perform {
                let dir = Storage.picked.appending(component: UUID().uuidString)
                try Storage.prepare(dir, protection: Storage.waiting)
                let url = dir.appending(component: try childPath("", received.file.lastPathComponent))
                do {
                    try protectedCopy(received.file, to: url)
                    return Original(url: url)
                } catch {
                    try? FileManager.default.removeItem(at: dir)
                    throw error
                }
            }
        }
    }
}

struct AddMenu: View {
    @Environment(Model.self) private var model
    let row: Summary
    let folder: String
    @State private var files = false
    @State private var photos = false
    @State private var selection: [PhotosPickerItem] = []
    @State private var creating = false
    @State private var name = ""

    var body: some View {
        Menu("Add", systemImage: "plus") {
            Button("Photos and videos", systemImage: "photo") { photos = true }
            Button("Choose files", systemImage: "doc") { files = true }
            Button("New folder", systemImage: "folder.badge.plus") { name = ""; creating = true }
            #if DEBUG && targetEnvironment(simulator)
            if uiTesting {
                Button("Add sample file") {
                    Task {
                        let sample = URL.temporaryDirectory.appending(path: "Welcome.txt")
                        do {
                            try Data("Welcome to Puddle.".utf8).write(to: sample, options: .completeFileProtection)
                            defer { try? FileManager.default.removeItem(at: sample) }
                            await model.add([.file(sample)], pool: row.id, folder: folder)
                        } catch { model.report(error) }
                    }
                }
            }
            #endif
        }
        .photosPicker(isPresented: $photos, selection: $selection, matching: .any(of: [.images, .videos]),
                      preferredItemEncoding: .current)
        .onChange(of: selection) { _, items in
            guard !items.isEmpty else { return }
            selection = []
            Task { await model.add(items.map(Selection.photo), pool: row.id, folder: folder) }
        }
        .fileImporter(isPresented: $files, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            Task {
                do { await model.add(try result.get().map(Selection.file), pool: row.id, folder: folder) }
                catch { model.report(error) }
            }
        }
        .alert("New folder", isPresented: $creating) {
            TextField("Folder name", text: $name)
            Button("Create") {
                Task {
                    do {
                        let path = try childPath(folder, name)
                        try await model.owner.withPool(row.id) { pool, _ in try pool.makeDir(path: path) }
                        model.invalidate()
                    } catch { model.report(error) }
                }
            }.disabled(name.isEmpty)
            Button("Cancel", role: .cancel) {}
        }
    }
}
