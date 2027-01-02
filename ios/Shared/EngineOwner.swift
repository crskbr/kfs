// SPDX-License-Identifier: MPL-2.0
import Foundation
import Synchronization

struct Summary: Identifiable, Equatable, Sendable {
    let id: String
    var status: PoolStatus?
    var problem: String?
    var missingKeys = false
    /// Shown in the Files app. Nil where that is not possible.
    var inFiles: Bool?
    var filesWaiting: FilesWaiting?
    var leaving = false
    var pending: [Pending] = []

    var canEdit: Bool { status?.role == .editor || status?.role == .admin }
    var waiting: Bool { status?.role == nil || status?.waiting == true }
}

final class Observer: Changes, Sendable {
    let notify: @Sendable () -> Void
    init(_ notify: @escaping @Sendable () -> Void) { self.notify = notify }
    func changed() { notify() }
}

extension DispatchQueue {
    func perform<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { result in
            async { result.resume(with: Result { try work() }) }
        }
    }
}

/// Engine lifetime and pool handle changes are confined to queue. Transfers
/// and network enrollment run separately so stop can release open pools.
final class EngineOwner: @unchecked Sendable {
    let imports = ImportQueue()
    private let queue = DispatchQueue(label: "com.puddlefs.engine", qos: .userInitiated)
    private let consoleQueue = DispatchQueue(label: "com.puddlefs.console", qos: .utility)
    private let enrollment = DispatchQueue(label: "com.puddlefs.enrollment", qos: .userInitiated)
    private let enabled = Mutex(false)
    private let patient = Mutex(false)
    private var engine: Engine?
    private var storage: Storage?
    private var handles: [String: Pool] = [:]
    private var observer: Observer?
    private var shutdownFailed = false
    private let handOver: @Sendable (String, String) async -> Bool
    private let prepare: @Sendable () throws -> (Storage, any KeyStore, String)

    init(handOver: @escaping @Sendable (String, String) async -> Bool = { await FilesApp.shared.handOver($0, $1) },
         prepare: @escaping @Sendable () throws -> (Storage, any KeyStore, String)) {
        self.handOver = handOver
        self.prepare = prepare
    }

    /// Whether the pools may be open. In a background sync they are, but it does not interrupt
    /// the Files extension, which someone may be using.
    func allow(_ value: Bool, background: Bool = false) {
        enabled.withLock { $0 = value }
        patient.withLock { $0 = background }
    }

    private func check() throws {
        guard enabled.withLock({ $0 }) else { throw CancellationError() }
        guard !shutdownFailed else { throw EngineError.Failed }
    }

    func open(observer: Observer) async throws {
        try await queue.perform { [self] in
            try check()
            if engine == nil {
                let (storage, keys, relay) = try prepare()
                self.storage = storage
                engine = try Engine(base: storage.pools.path, keys: keys, relay: relay)
            }
            self.observer = observer
            storage?.migrate()
        }
    }

    func stop() async throws {
        try await queue.perform { [self] in
            guard let engine else { return }
            var failed = false
            for name in Array(handles.keys) {
                do {
                    try engine.stop(name: name, deadlineMs: 100)
                    handles[name] = nil
                } catch { failed = true }
            }
            observer = nil
            shutdownFailed = failed
            if let base = storage?.files { Task { await FilesApp.shared.released(base) } }
            if failed { throw EngineError.Failed }
        }
    }

    private func run<T: Sendable>(_ work: @escaping @Sendable (Engine, Storage) throws -> T) async throws -> T {
        try await queue.perform { [self] in
            try check()
            guard let engine, let storage else { throw CancellationError() }
            return try work(engine, storage)
        }
    }

    /// Network waits never hold up opening or closing pools.
    func console<T: Sendable>(_ work: @escaping @Sendable (Engine, Transfer) throws -> T) async throws -> T {
        let engine = try await run { engine, _ in engine }
        let transfer = Transfer()
        return try await withTaskCancellationHandler {
            try await consoleQueue.perform { try work(engine, transfer) }
        } onCancel: {
            transfer.cancel()
        }
    }

    func refresh() async throws -> [Summary] {
        try await run { [self] engine, storage in
            // A damaged request must not hide the pools. Leaving still refuses.
            let pending = (try? imports.readable(storage)) ?? []
            var rows = try engine.pools().map { info in
                try check()
                var row = Summary(id: info.name)
                if info.state == .leaving {
                    row.leaving = true
                    return row
                }
                do {
                    if info.state == .failed { throw EngineError.Failed }
                    if handles[info.name] == nil {
                        handles[info.name] = try start(info.name, engine)
                    }
                    let status = try handles[info.name]?.status()
                    if storage.files != nil {
                        row.inFiles = try? engine.filesEnabled(name: info.name)
                        row.filesWaiting = try? engine.filesWaiting(name: info.name)
                    }
                    row.status = status
                    row.pending = pending.filter { $0.device == status?.importID }
                } catch {
                    row.missingKeys = (error as? EngineError) == .KeysMissing
                    row.problem = message(error)
                }
                return row
            }
            // Without its keys a pool cannot say which device it is, but the request can say
            // which pool. Older ones do not, and are shown if no open pool has them.
            let open = Set(rows.compactMap { $0.status?.importID })
            for i in rows.indices where rows[i].missingKeys {
                rows[i].pending = pending.filter { !open.contains($0.device) && ($0.pool ?? rows[i].id) == rows[i].id }
            }
            return rows
        }
    }

    /// The Files extension may be fetching from the pool. It stops when asked.
    private func start(_ name: String, _ engine: Engine) throws -> Pool {
        for _ in 0..<(patient.withLock { $0 } ? 0 : 15) {
            do { return try engine.start(name: name, changes: observer) }
            catch EngineError.AlreadyRunning {
                Turn.files.ask()
                Thread.sleep(forTimeInterval: 0.2)
                try check()
            }
        }
        return try engine.start(name: name, changes: observer)
    }

    /// Nil in tests that use a folder of their own.
    func filesBase() async throws -> String? { try await run { _, storage in storage.files } }

    /// iOS drops what it has not handed over yet when a place is removed. `dropEdits` goes on all the
    /// same: it may never hand them over, as when this device may no longer edit.
    func setFiles(_ name: String, _ on: Bool, dropEdits: Bool = false) async throws {
        if !on, !dropEdits, let base = try await filesBase(), !(await handOver(base, name)) { throw StorageError.handOver }
        try await run { engine, _ in try engine.setFilesEnabled(name: name, on: on) }
        if let base = try await filesBase() { try await FilesApp.shared.match(base) }
    }

    /// Match the console's Files setting while preserving edits not yet handed over by iOS.
    func matchConsoleFiles(_ rows: [Summary]) async throws -> Bool {
        guard let base = try await filesBase() else { return false }
        var changed = false
        for row in rows {
            guard let wanted = row.status?.consoleMount, let shown = row.inFiles, wanted != shown else { continue }
            try Task.checkCancellation()
            if !wanted, !(await handOver(base, row.id)) { continue }
            let applied = try await run { [self] engine, _ in
                guard let pool = handles[row.id], try pool.status().consoleMount == wanted else { return false }
                guard try engine.filesEnabled(name: row.id) != wanted else { return false }
                do { try engine.setFilesEnabled(name: row.id, on: wanted) }
                catch EngineError.Waiting { return false }
                return true
            }
            changed = changed || applied
        }
        return changed
    }

    /// In a folder of their own, next to files saved from other pools.
    func saveFilesWaiting(_ name: String) async throws -> FilesSaved {
        try await run { engine, _ in
            let time = Date.now.formatted(.iso8601.year().month().day().time(includingFractionalSeconds: false).timeSeparator(.omitted))
            let folder = URL.documentsDirectory.appending(component: "\(name) from Files \(time)")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let result = try engine.saveFilesWaiting(name: name, destination: folder.path)
            if result.saved == 0 { try? FileManager.default.removeItem(at: folder) }
            return result
        }
    }

    func dropFilesWaiting(_ name: String) async throws {
        try await run { engine, _ in try engine.dropFilesWaiting(name: name) }
    }

    func create(_ name: String, device: String) async throws -> String {
        try await run { engine, _ in try engine.create(name: name, device: device) }
    }

    func join(_ invite: String, device: String) async throws {
        _ = try await run { engine, _ in try engine.join(invite: invite, device: device) }
    }

    func pendingDevices() async throws -> [String: String] {
        try await run { engine, _ in try engine.pendingDevices() }
    }

    func cancelEnrollment(name: String, device: String) async throws {
        try await run { engine, _ in try engine.cancelEnrollment(name: name, device: device) }
    }

    func performEnrollment<T: Sendable>(_ work: @escaping @Sendable (Engine) throws -> T) async throws -> T {
        let engine = try await run { engine, _ in engine }
        return try await enrollment.perform { [self] in
            guard enabled.withLock({ $0 }) else { throw CancellationError() }
            return try work(engine)
        }
    }

    private func personalEnrollment<T: Sendable>(user: String,
                                                 _ work: @escaping @Sendable (Engine, Data) throws -> T) async throws -> T {
        try await performEnrollment { [self] engine in
            let store = IdentityKeychain.personal(accessGroup: IdentityKeychain.sharedGroup, scope: .iCloud)
            guard var record = try store.load(id: user) else { throw EngineError.BadInvite }
            defer { record.resetBytes(in: 0..<record.count) }
            guard enabled.withLock({ $0 }) else { throw CancellationError() }
            return try work(engine, record)
        }
    }

    static func validatedAddress(_ raw: String) throws -> String {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !value.isEmpty, value.hasPrefix("puddle2"), value.utf8.count <= 16384,
              !value.contains(where: \.isWhitespace) else {
            throw EngineError.BadInvite
        }
        let body = value.dropFirst("puddle2".count)
        guard !body.isEmpty, body.allSatisfy({ ($0 >= "a" && $0 <= "z") || ($0 >= "2" && $0 <= "7") }) else {
            throw EngineError.BadInvite
        }
        return value
    }

    static func validatedStorage(_ raw: String?, withdraw: Bool = false) throws -> String? {
        guard let raw else { return nil }
        guard !withdraw else { throw EngineError.BadInvite }
        return try validatedAddress(raw)
    }

    func enroll(address: String, pool: String, admin: String, user: String, device: String) async throws -> String {
        let clean = try Self.validatedAddress(address)
        return try await personalEnrollment(user: user) { engine, record in
            try engine.enrollAddress(address: clean, pool: pool, admin: admin,
                                     device: device, user: user, record: record)
        }
    }

    func approval(address: String, pool: String, admin: String, user: String, device: String,
                  withdraw: Bool = false, viaStorage: String? = nil) async throws -> String? {
        let clean = try Self.validatedAddress(address)
        let storage = try Self.validatedStorage(viaStorage, withdraw: withdraw)
        if let storage, storage == clean { throw EngineError.BadInvite }
        return try await personalEnrollment(user: user) { engine, record in
            try engine.approvalAddress(address: clean, pool: pool, admin: admin,
                                       device: device, user: user, record: record,
                                       withdraw: withdraw, storage: storage)
        }
    }

    func leave(_ name: String, force: Bool, loseUnsaved: Bool = false, dropEdits: Bool = false) async throws -> Bool {
        if !dropEdits, let base = try await filesBase(), try readableFilesPools(base: base).contains(where: { $0.name == name }),
           !(await handOver(base, name)) { throw StorageError.handOver }
        return try await run { [self] engine, storage in
            var uploads: Uploads?
            if let pool = handles[name], let status = try? pool.status() {
                guard try !imports.pending(storage).contains(where: { $0.device == status.importID })
                else { throw StorageError.pending }
                uploads = try Uploads(storage, device: status.importID)
            }
            let saved = try engine.leave(name: name, destination: URL.documentsDirectory.path, force: force, loseUnsaved: loseUnsaved)
            handles[name] = nil
            if let uploads { try? FileManager.default.removeItem(at: uploads.file) }
            return saved != nil
        }
    }

    /// Only for a pool whose keys are gone. The engine refuses otherwise, and then nothing changes.
    /// `pending` are files that were still to be added. They are saved with what the engine saves.
    /// `dropEdits` goes on if iOS may still have edits from the Files app.
    func forget(_ name: String, pending: [Pending] = [], dropEdits: Bool = false) async throws -> Forgotten {
        try await run { engine, _ in try engine.checkForget(name: name) }
        // The Files app has keys of its own. Without them iOS cannot hand over anything.
        if let base = try await filesBase(), try await run({ engine, _ in try engine.filesTakeEdits(name: name) }),
           !(await handOver(base, name)), !dropEdits { throw StorageError.handOver }
        return try await run { [self] engine, storage in
            let copies = try imports.copy(pending, storage, to: URL.documentsDirectory, folder: "\(name) not added")
            var result: Forgotten
            do { result = try engine.forget(name: name, destination: URL.documentsDirectory.path) }
            catch {
                // The requests are still there.
                if let copies { try? FileManager.default.removeItem(at: copies.folder) }
                throw error
            }
            handles[name] = nil
            for item in copies?.items ?? [] { try? imports.discard(item, storage) }
            if result.folder == nil { result.folder = copies?.folder.path }
            return result
        }
    }

    /// Files whose adding was interrupted, as they are now. Large ones start again from the beginning,
    /// so they need more time than iOS gives a short sync.
    func interrupted(_ name: String, large: Bool) async throws -> [Pending] {
        try await withPool(name) { [self] pool, storage in
            let device = try pool.status().importID
            return try imports.readable(storage).filter { $0.device == device && $0.resumes(large: large) }
        }
    }

    /// Drop the private copy of a file that is not being added right now.
    func discard(_ item: Pending) async throws {
        try await run { [self] _, storage in try imports.discard(item, storage) }
    }

    func withPool<T: Sendable>(_ name: String,
                                _ work: @escaping @Sendable (Pool, Storage) throws -> T) async throws -> T {
        try await run { [self] _, storage in
            guard let pool = handles[name] else { throw CancellationError() }
            return try work(pool, storage)
        }
    }

    func transfer<T: Sendable>(_ name: String,
                               _ work: @escaping @Sendable (Pool, Storage) throws -> T) async throws -> T {
        let (pool, storage) = try await withPool(name) { ($0, $1) }
        return try await Self.files.perform { try work(pool, storage) }
    }

    static let files = DispatchQueue(label: "com.puddlefs.files", qos: .userInitiated)
}

final class TransferControl: Sendable {
    private struct State {
        var active: [UUID: Transfer] = [:]
        var completed = 0
        var cancelled = false
        var byUser = false
        var failed = false
    }
    private let state = Mutex(State())
    private let monitor = DispatchQueue(label: "com.puddlefs.progress")
    let total: Int
    /// Files are being added, which goes on for a while after the user leaves.
    let adding: Bool

    init(total: Int = 1, adding: Bool = false) { (self.total, self.adding) = (total, adding) }

    func begin(_ id: UUID = UUID()) throws -> Transfer {
        try state.withLock { value in
            if value.cancelled { throw CancellationError() }
            let transfer = Transfer()
            value.active[id] = transfer
            return transfer
        }
    }

    func finish(_ id: UUID) {
        state.withLock {
            $0.active[id] = nil
            $0.completed += 1
        }
    }

    var completed: Int { state.withLock { $0.completed } }
    var cancelled: Bool { state.withLock { $0.cancelled } }

    /// What the user did not stop goes on by itself later.
    var stoppedByUser: Bool { state.withLock { $0.byUser } }

    /// Something could not be added.
    var failed: Bool { state.withLock { $0.failed } }
    func fail() { state.withLock { $0.failed = true } }

    func cancel(byUser: Bool = false) {
        let transfers = state.withLock { $0.cancelled = true; $0.byUser = $0.byUser || byUser; return Array($0.active.values) }
        monitor.async { for transfer in transfers { transfer.cancel() } }
    }

    func fraction() async throws -> Double? {
        try await monitor.perform { [self] in
            let snapshot = state.withLock { ($0.completed, Array($0.active.values)) }
            var progress = Double(snapshot.0)
            for transfer in snapshot.1 {
                let p = transfer.progress()
                if p.total == 0 && total == 1 { return nil }
                if p.total > 0 { progress += min(1, Double(p.bytes) / Double(p.total)) }
            }
            return min(1, progress / Double(total))
        }
    }
}
