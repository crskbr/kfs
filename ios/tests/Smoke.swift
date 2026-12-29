// SPDX-License-Identifier: MPL-2.0
import Foundation

final class Memory: KeyStore, @unchecked Sendable {
    private enum Failure: Error { case privateDetail }
    private let lock = NSLock()
    private var entries: [String: Data] = [:]
    private var fail = false
    func failNextLoad() { lock.withLock { fail = true } }
    func load(id: String) throws -> Data? {
        try lock.withLock {
            if fail {
                fail = false
                throw Failure.privateDetail
            }
            return entries[id]
        }
    }
    func save(id: String, record: Data) throws { lock.withLock { entries[id] = record } }
    func delete(id: String) throws { lock.withLock { entries[id] = nil } }
}

@main
struct Smoke {
    static func main() async throws {
        let dir = URL(fileURLWithPath: CommandLine.arguments[1])
        let record = try newPersonalIdentity(name: "Chris")
        let id = try personalIdentityId(record: record)
        precondition(id.count == 64)
        do {
            _ = try personalIdentityId(record: Data(record.dropLast()))
            fatalError("accepted a truncated identity")
        } catch is EngineError {}
        let keys = Memory()
        let engine = try Engine(base: dir.path, keys: keys, relay: "none")
        _ = try engine.create(name: "test", device: "Swift")
        let pool = try engine.start(name: "test", changes: nil)
        let file = dir.appending(path: "source")
        let bytes = Data("swift".utf8)
        try bytes.write(to: file)
        let result = try await pool.importFile(source: file.path, path: "one", base: nil, transfer: Transfer())
        guard case .published = result else { fatalError("not published") }
        let first = try pool.read(path: "one", offset: 0, count: 5)
        precondition(first == bytes)
        try engine.stop(name: "test", deadlineMs: 1000)
        keys.failNextLoad()
        do {
            _ = try engine.start(name: "test", changes: nil)
            fatalError("unexpected success after a key store failure")
        } catch EngineError.Other(let message) {
            precondition(!message.contains("privateDetail"))
        }
        let next = try engine.start(name: "test", changes: nil)
        let second = try next.read(path: "one", offset: 0, count: 5)
        precondition(second == bytes)
        let transfer = Transfer()
        try Data(repeating: 1, count: 16 << 20).write(to: file)
        let task = Task {
            try await next.importFile(source: file.path, path: "two", base: nil, transfer: transfer)
        }
        let deadline = ContinuousClock.now + .seconds(10)
        while transfer.progress().total == 0 {
            precondition(ContinuousClock.now < deadline, "no import progress")
            try await Task.sleep(for: .milliseconds(1))
        }
        task.cancel()
        let cancelled = try await task.value
        guard case .cancelled = cancelled else { fatalError("expected cancellation before admission") }
        let items = try next.list(folder: "", after: nil, limit: 10)
        precondition(items.count == 1)
        try engine.stop(name: "test", deadlineMs: 1000)
        print("Swift 6: create, import, read, stop, start, read and cancel passed")
    }
}
