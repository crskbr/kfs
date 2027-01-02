// SPDX-License-Identifier: MPL-2.0
import Foundation
import CryptoKit

extension PoolStatus {
    // The engine exposes a short device ID. Scope it to the local pool too,
    // so one pool can never pick up another pool’s unfinished imports.
    var importID: String {
        SHA256.hash(data: Data((id + "/" + name).utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

func childPath(_ folder: String, _ name: String) throws -> String {
    guard !name.isEmpty, name != ".", name != "..", !name.contains("/"),
          !name.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }),
          name.utf8.count <= 255 else { throw EngineError.BadName }
    let path = folder.isEmpty ? name : folder + "/" + name
    guard path.utf8.count <= 1024 else { throw EngineError.BadName }
    return path
}

func copyName(_ name: String, number: Int) throws -> String {
    if number == 1 { return name }
    let ext = (name as NSString).pathExtension
    let suffix = " (\(number))" + (ext.isEmpty ? "" : "." + ext)
    var stem = (name as NSString).deletingPathExtension
    while !stem.isEmpty && stem.utf8.count + suffix.utf8.count > 255 { stem.removeLast() }
    guard !stem.isEmpty else { throw EngineError.BadName }
    return stem + suffix
}

/// Write the chosen destination before handing the file to Rust. On an
/// ambiguous failure replay that exact path with nil base. The index merges
/// identical content and keeps both versions if another writer won the race.
struct Pending: Codable, Identifiable, Equatable, Sendable {
    let id: UUID
    let device: String
    let folder: String
    let name: String
    /// The name of the pool. Nil in requests of v0.4.1 and older, which ignore it.
    var pool: String?
    var destination: String?
    var problem: String?
    /// Adding stopped because the app had to, not because of the user or the file.
    var interrupted: Bool?
    /// How often adding has started since the user last asked for it.
    var tries: Int?
    var size: Int?

    /// Whether to go on without being asked. After a crash there is no problem either. A file that
    /// may be the cause of crashes is not tried for ever.
    func resumes(large: Bool) -> Bool {
        (problem == nil || interrupted == true) && (tries ?? 0) < 5 && (large || (size ?? .max) <= Self.large)
    }

    private static let large = 100_000_000

    func directory(_ storage: Storage) -> URL { storage.inbox.appending(component: id.uuidString) }

    func isLarge(_ storage: Storage) -> Bool {
        let source = directory(storage).appending(path: "source")
        let size = try? source.resourceValues(forKeys: [.fileSizeKey]).fileSize
        return (size ?? Int.max) > Self.large
    }

    func save(_ storage: Storage) throws {
        try JSONEncoder().encode(self).write(to: directory(storage).appending(path: "request"),
                                            options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    static func all(_ storage: Storage) throws -> [Pending] { try directories(storage).map(read) }

    /// Without those that are damaged.
    static func readable(_ storage: Storage) throws -> [Pending] { try directories(storage).compactMap { try? read($0) } }

    private static func directories(_ storage: Storage) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: storage.inbox, includingPropertiesForKeys: nil)
    }

    private static func read(_ dir: URL) throws -> Pending {
        let request = dir.appending(path: "request")
        let item = try JSONDecoder().decode(Self.self, from: Data(contentsOf: request))
        guard item.id.uuidString == dir.lastPathComponent else { throw StorageError.pending }
        return item
    }

    static func stage(_ url: URL, device: String, pool: String? = nil, folder: String, storage: Storage,
                      pickedPhoto: Bool = false) throws -> Self {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        let name = url.lastPathComponent.precomposedStringWithCanonicalMapping
        _ = try childPath(folder, name)
        var item = Self(id: UUID(), device: device, folder: folder, name: name, pool: pool)
        // Only expose complete requests to readers. A crash during a provider
        // copy leaves an incomplete file in staging, never in the retry list.
        let dir = storage.staging.appending(component: item.id.uuidString)
        do {
            try Storage.prepare(dir, protection: Storage.waiting)
            let source = dir.appending(path: "source")
            if pickedPhoto {
                // The picker already made a protected, private copy for us.
                try FileManager.default.moveItem(at: url, to: source)
            } else {
                var failure: Error?
                var coordinationError: NSError?
                NSFileCoordinator().coordinate(readingItemAt: url, error: &coordinationError) { local in
                    do { try protectedCopy(local, to: source) }
                    catch { failure = error }
                }
                if let error = coordinationError ?? failure { throw error }
            }
            item.size = try source.resourceValues(forKeys: [.fileSizeKey]).fileSize
            try JSONEncoder().encode(item).write(to: dir.appending(path: "request"),
                                                options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            try FileManager.default.moveItem(at: dir, to: item.directory(storage))
            return item
        } catch {
            try? FileManager.default.removeItem(at: dir)
            throw error
        }
    }

    mutating func submit(storage: Storage, reserve: NSLock = NSLock(), exists: (String) throws -> Bool,
                         send: (String, String, Data?) throws -> ImportResult) throws -> Data? {
        let source = directory(storage).appending(path: "source").path
        for i in 1...10000 {
            let path = try childPath(folder, copyName(name, number: i))
            if let destination {
                if path != destination { continue }
            } else {
                let claimed = try reserve.withLock {
                    if try exists(path) { return false }
                    destination = path
                    try save(storage)
                    return true
                }
                if !claimed { continue }
            }
            do {
                switch try send(source, path, nil) {
                case .accepted(let version), .published(let version): return version
                case .cancelled:
                    destination = nil
                    try save(storage)
                    return nil
                }
            } catch EngineError.Exists {
                destination = nil
            } catch EngineError.IsFolder {
                destination = nil
            }
        }
        throw EngineError.Exists
    }
}

func protectedCopy(_ source: URL, to url: URL) throws {
    let input = try FileHandle(forReadingFrom: source)
    defer { try? input.close() }
    var info = stat()
    guard fstat(input.fileDescriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
        throw EngineError.BadName
    }
    try Data().write(to: url, options: [.withoutOverwriting, .completeFileProtectionUntilFirstUserAuthentication])
    let output = try FileHandle(forWritingTo: url)
    defer { try? output.close() }
    while let data = try input.read(upToCount: 1024 * 1024), !data.isEmpty {
        try output.write(contentsOf: data)
    }
    try output.synchronize()
}

/// Only label contents this device actually added. A remote, offline file with
/// no known backup is not necessarily present on this device.
struct Uploads {
    let file: URL
    private(set) var versions: Set<Data>

    init(_ storage: Storage, device: String) throws {
        file = storage.uploads.appending(component: device)
        versions = FileManager.default.fileExists(atPath: file.path)
            ? try JSONDecoder().decode(Set<Data>.self, from: Data(contentsOf: file)) : []
    }

    mutating func record(_ version: Data) throws {
        if versions.insert(version).inserted {
            try JSONEncoder().encode(versions).write(to: file, options: .atomic)
        }
    }
}

/// One queue across the app. Workers may block in publication or on the
/// large-file permit, never on the engine owner or a cooperative executor.
final class ImportQueue: Sendable {
    static let limit = 8
    private let workers: OperationQueue = {
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = limit
        queue.qualityOfService = .userInitiated
        return queue
    }()
    private let large = DispatchSemaphore(value: 1)
    private let metadata = NSLock()

    func pending(_ storage: Storage) throws -> [Pending] {
        try metadata.withLock { try Pending.all(storage) }
    }

    func readable(_ storage: Storage) throws -> [Pending] {
        try metadata.withLock { try Pending.readable(storage) }
    }

    func discard(_ item: Pending, _ storage: Storage) throws {
        try metadata.withLock { try drop(item, storage) }
    }

    private func drop(_ item: Pending, _ storage: Storage) throws {
        // Rename first, so that a crash leaves nothing half there in the list.
        let gone = storage.staging.appending(component: item.id.uuidString)
        try FileManager.default.moveItem(at: item.directory(storage), to: gone)
        try FileManager.default.removeItem(at: gone)
    }

    /// Copy the files of requests to a new folder in `parent`, for the user. Returns the requests
    /// that were still there, or nil if there are none. They stay until they are discarded.
    func copy(_ items: [Pending], _ storage: Storage, to parent: URL, folder: String) throws -> (folder: URL, items: [Pending])? {
        let files = FileManager.default
        return try metadata.withLock {
            // Others were added or discarded since they were listed.
            let items = items.filter { files.fileExists(atPath: $0.directory(storage).path) }
            guard !items.isEmpty else { return nil }
            var (dir, n) = (parent.appending(component: folder), 1)
            while files.fileExists(atPath: dir.path) {
                n += 1
                dir = parent.appending(component: try copyName(folder, number: n))
            }
            try files.createDirectory(at: dir, withIntermediateDirectories: true)
            do {
                for item in items {
                    var (to, n) = (dir.appending(component: try childPath("", item.name)), 1)
                    while files.fileExists(atPath: to.path) {
                        n += 1
                        to = dir.appending(component: try copyName(item.name, number: n))
                    }
                    // It shares the space.
                    try files.copyItem(at: item.directory(storage).appending(path: "source"), to: to)
                }
            } catch {
                try? files.removeItem(at: dir)
                throw error
            }
            return (dir, items)
        }
    }

    func submit(_ item: Pending, pool: Pool, storage: Storage, control: TransferControl) async throws {
        try await withCheckedThrowingContinuation { continuation in
            workers.addOperation { [self] in
                continuation.resume(with: Result { try run(item, pool: pool, storage: storage, control: control) })
            }
        }
    }

    private func run(_ item: Pending, pool: Pool, storage: Storage, control: TransferControl) throws {
        var pending = item
        defer { control.finish(item.id) }
        let big = item.isLarge(storage)
        if big { large.wait() }
        defer { if big { large.signal() } }
        do {
            guard !control.cancelled else { throw CancellationError() }
            guard try pool.status().importID == item.device else { throw StorageError.pending }
            pending.tries = (pending.tries ?? 0) + 1
            // Otherwise this is saved with the destination.
            if pending.destination != nil { try metadata.withLock { try pending.save(storage) } }
            // Claims include in-flight requests that stat cannot see yet. Hold
            // the lock through the durable reservation, never through import.
            let version = try pending.submit(storage: storage, reserve: metadata) { path in
                if try Pending.all(storage).contains(where: {
                    $0.device == item.device && $0.id != item.id && $0.destination == path
                }) { return true }
                do { _ = try pool.stat(path: path); return true }
                catch EngineError.NotFound { return false }
            } send: { source, path, base in
                try pool.importFile(source: source, path: path, base: base, transfer: control.begin(item.id))
            }
            guard let version else { throw CancellationError() }
            try metadata.withLock {
                var added = try Uploads(storage, device: item.device)
                try added.record(version)
                let done = storage.staging.appending(component: item.id.uuidString)
                try FileManager.default.moveItem(at: item.directory(storage), to: done)
                try FileManager.default.removeItem(at: done)
            }
        } catch {
            control.fail()
            let paused = error is CancellationError || (error as? EngineError) == .NotRunning
            pending.problem = paused ? "Adding paused." : message(error)
            pending.interrupted = paused && !control.stoppedByUser
            try metadata.withLock {
                if FileManager.default.fileExists(atPath: pending.directory(storage).path) {
                    try pending.save(storage)
                }
            }
            throw error
        }
    }
}
