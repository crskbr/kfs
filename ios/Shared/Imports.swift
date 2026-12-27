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
    guard !name.isEmpty, !name.hasPrefix("."), !name.contains("/"),
          !name.utf8.contains(0), name.utf8.count <= 255 else { throw EngineError.BadName }
    return folder.isEmpty ? name : folder + "/" + name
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
struct Pending: Codable, Identifiable, Sendable {
    let id: UUID
    let device: String
    let folder: String
    let name: String
    var destination: String?
    var problem: String?

    func directory(_ storage: Storage) -> URL { storage.inbox.appending(component: id.uuidString) }

    func save(_ storage: Storage) throws {
        try JSONEncoder().encode(self).write(to: directory(storage).appending(path: "request"),
                                            options: [.atomic, .completeFileProtection])
    }

    static func all(_ storage: Storage) throws -> [Pending] {
        let dirs = try FileManager.default.contentsOfDirectory(at: storage.inbox, includingPropertiesForKeys: nil)
        return try dirs.compactMap { dir in
            let request = dir.appending(path: "request")
            guard FileManager.default.fileExists(atPath: request.path) else { return nil }
            let item = try JSONDecoder().decode(Self.self, from: Data(contentsOf: request))
            guard item.id.uuidString == dir.lastPathComponent else { throw StorageError.pending }
            return item
        }
    }

    static func stage(_ url: URL, device: String, folder: String, storage: Storage,
                      pickedPhoto: Bool = false) throws -> Self {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        let name = url.lastPathComponent.precomposedStringWithCanonicalMapping
        _ = try childPath(folder, name)
        let item = Self(id: UUID(), device: device, folder: folder, name: name)
        let dir = item.directory(storage)
        do {
            try Storage.prepare(dir, protection: .complete)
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
            try item.save(storage)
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
    try Data().write(to: url, options: [.withoutOverwriting, .completeFileProtection])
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
        let source = item.directory(storage).appending(path: "source")
        let big = (try source.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? Int.max) > 100_000_000
        if big { large.wait() }
        defer { if big { large.signal() } }
        do {
            guard !control.cancelled else { throw CancellationError() }
            guard try pool.status().importID == item.device else { throw StorageError.pending }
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
                try FileManager.default.removeItem(at: item.directory(storage))
            }
        } catch {
            pending.problem = error is CancellationError || (error as? EngineError) == .NotRunning
                ? "Adding paused." : message(error)
            try metadata.withLock { try pending.save(storage) }
            throw error
        }
    }
}
