// SPDX-License-Identifier: MPL-2.0
#if targetEnvironment(simulator)
import XCTest
import Synchronization
@testable import KFS

private final class MemoryKeys: KeyStore, Sendable {
    let data = Mutex<[String: Data]>([:])
    func save(id: String, record: Data) { data.withLock { $0[id] = record } }
    func load(id: String) -> Data? { data.withLock { $0[id] } }
    func delete(id: String) { data.withLock { $0[id] = nil } }
}

@MainActor final class EngineTests: XCTestCase {
    func testBatchAndRestart() async throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let owner = EngineOwner {
            (try Storage(root: root, temporary: root), MemoryKeys(), "none")
        }
        let observer = Observer {}
        owner.setForeground(true)
        try await owner.open(observer: observer)
        _ = try await owner.create("test", device: "Simulator")
        let rows = try await owner.refresh()
        let device = try XCTUnwrap(rows.first?.status?.importID)
        let (handle, storage) = try await owner.withPool("test") { ($0, $1) }
        let imports = owner.imports
        func stage(_ range: Range<Int>) async throws -> [Pending] {
            try await EngineOwner.files.perform {
                try range.map { i in
                    let file = root.appending(component: "sample")
                    try Data(repeating: UInt8(i), count: 1024 * 1024).write(to: file)
                    return try Pending.stage(file, device: device, folder: "", storage: storage)
                }
            }
        }
        let first = try await stage(0..<8)
        let control = TransferControl(total: first.count)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for item in first {
                group.addTask { try await imports.submit(item, pool: handle, storage: storage, control: control) }
            }
            try await group.waitForAll()
        }
        let names = try await owner.withPool("test") { pool, _ in
            try pool.list(folder: "", after: nil, limit: 100).map(\.path)
        }
        XCTAssertEqual(Set(names), try Set((1...8).map { try copyName("sample", number: $0) }))
        let exported = try await owner.transfer("test") { pool, storage in
            let file = storage.previews.appending(component: "result")
            try pool.exportFile(path: "sample", destination: file.path, transfer: Transfer())
            let bytes = try Data(contentsOf: file)
            XCTAssertEqual(bytes, try pool.read(path: "sample", offset: 0, count: 1024 * 1024))
            return bytes
        }
        let more = try await stage(8..<24)
        let batch = TransferControl(total: more.count)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for item in more {
                group.addTask {
                    do { try await imports.submit(item, pool: handle, storage: storage, control: batch) }
                    catch is CancellationError {}
                    catch EngineError.NotRunning {}
                }
            }
            let deadline = ContinuousClock.now + .seconds(10)
            while ContinuousClock.now < deadline {
                if let fraction = try await batch.fraction(), fraction > 0 { break }
                try await Task.sleep(for: .milliseconds(2))
            }
            XCTAssertLessThan(batch.completed, more.count)
            owner.setForeground(false)
            try await owner.stop()
            try await group.waitForAll()
        }

        owner.setForeground(true)
        try await owner.open(observer: observer)
        let resumed = try await owner.refresh()
        let pending = try XCTUnwrap(resumed.first?.pending)
        XCTAssertFalse(pending.isEmpty)
        let read = try await owner.withPool("test") { pool, _ in
            try pool.read(path: "sample", offset: 0, count: 1024 * 1024)
        }
        XCTAssertEqual(read, exported)
        let contents = try await owner.withPool("test") { pool, storage in
            let files = try pool.list(folder: "", after: nil, limit: 100)
            var bytes = try files.map { try pool.read(path: $0.path, offset: 0, count: 1).first! }
            for item in pending {
                let url = item.directory(storage).appending(component: "source")
                bytes.append(try Data(contentsOf: url).first!)
            }
            return bytes
        }
        XCTAssertEqual(contents.sorted(), Array(UInt8(0)..<24))
        owner.setForeground(false)
        try await owner.stop()
    }

    func testDiscardForgetAndDamagedRequest() async throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = MemoryKeys()
        let owner = EngineOwner { (try Storage(root: root, temporary: root), keys, "none") }
        let observer = Observer {}
        owner.setForeground(true)
        try await owner.open(observer: observer)
        _ = try await owner.create("test", device: "Simulator")
        let first = try await owner.refresh()
        let device = try XCTUnwrap(first.first?.status?.importID)
        try await owner.withPool("test") { _, storage in
            let file = root.appending(component: "sample")
            try Data("one".utf8).write(to: file)
            _ = try Pending.stage(file, device: device, folder: "", storage: storage)
        }
        let waiting = try await owner.refresh()
        let item = try XCTUnwrap(waiting.first?.pending.first)
        try await owner.discard(item)
        let discarded = try await owner.refresh()
        XCTAssertEqual(discarded.first?.pending, [])

        try await owner.withPool("test") { _, storage in
            let damaged = storage.inbox.appending(component: UUID().uuidString)
            try FileManager.default.createDirectory(at: damaged, withIntermediateDirectories: false)
        }
        let shown = try await owner.refresh()
        XCTAssertNotNil(shown.first?.status)
        do { _ = try await owner.leave("test", force: true); XCTFail("left with an unknown file waiting") } catch {}

        do { _ = try await owner.forget("test"); XCTFail("forgot a pool that has its keys") }
        catch let error as EngineError { XCTAssertTrue(error == .NotRunning || error == .AlreadyRunning) }
        owner.setForeground(false)
        try await owner.stop()
        keys.data.withLock { $0 = [:] }
        owner.setForeground(true)
        try await owner.open(observer: observer)
        let missing = try await owner.refresh()
        XCTAssertEqual(missing.first?.missingKeys, true)
        _ = try await owner.forget("test")
        let left = try await owner.refresh()
        XCTAssertTrue(left.isEmpty)
        owner.setForeground(false)
        try await owner.stop()
    }
}
#endif
