// SPDX-License-Identifier: MPL-2.0
#if targetEnvironment(simulator)
import XCTest
import Synchronization
@testable import Puddle

private final class MemoryKeys: KeyStore, Sendable {
    let data = Mutex<[String: Data]>([:])
    func save(id: String, record: Data) { data.withLock { $0[id] = record } }
    func load(id: String) -> Data? { data.withLock { $0[id] } }
    func delete(id: String) { data.withLock { $0[id] = nil } }
}

@MainActor final class EngineTests: XCTestCase {
    func testStopCanRunDuringEnrollment() async throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let owner = EngineOwner { (try Storage(root: root, temporary: root), MemoryKeys(), "none") }
        owner.allow(true)
        try await owner.open(observer: Observer {})
        let started = AsyncStream<Void>.makeStream()
        let release = DispatchSemaphore(value: 0)
        let work = Task {
            try await owner.performEnrollment { _ in
                started.continuation.yield()
                started.continuation.finish()
                if release.wait(timeout: .now() + 5) == .timedOut { throw CancellationError() }
            }
        }
        for await _ in started.stream { break }
        owner.allow(false)
        try await owner.stop()
        release.signal()
        try await work.value
    }

    private func makeAdminAddressAndInvite(name: String = "kmbr.io") throws -> (address: String, invite: String, info: PoolAddress) {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let engine = try Engine(base: root.path, keys: MemoryKeys(), relay: "none")
        _ = try engine.create(name: name, device: "Admin")
        let pool = try engine.start(name: name, changes: nil)
        defer { try? engine.stop(name: name, deadlineMs: 100) }
        let address = try pool.address()
        let invite = try pool.invite(role: .editor, uses: 1, days: 1)
        let info = try inspectAddress(address: address)
        return (address, invite, info)
    }

    func testInspectAddressParsing() throws {
        let sample = try makeAdminAddressAndInvite(name: "kmbr.io")
        XCTAssertEqual(sample.info.name, "kmbr.io")
        XCTAssertEqual(sample.info.pool.count, 64)
        XCTAssertEqual(sample.info.admin.count, 64)
        XCTAssertNotEqual(sample.info.pool, sample.info.admin)

        // Uppercase QR code and surrounding whitespace normalize cleanly.
        let qr = try inspectAddress(address: "  \(sample.address.uppercased())\n")
        XCTAssertEqual(qr, sample.info)
        XCTAssertEqual(try EngineOwner.validatedAddress("  \(sample.address.uppercased())\t"), sample.address)

        // Invites, domain names, whitespace, invalid base32 and oversized strings are rejected.
        XCTAssertThrowsError(try inspectAddress(address: sample.invite)) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Invite was not rejected as address") }
        }
        for bad in ["", "   ", "kmbr.io", "docs.example.org", "puddle2.example.org", "not-a-ticket",
                    "puddle2 bad", "puddle2abc1", "puddle2" + String(repeating: "a", count: 16378)] {
            XCTAssertThrowsError(try inspectAddress(address: bad), bad) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("Bad address not rejected: \(bad)") }
            }
            XCTAssertThrowsError(try EngineOwner.validatedAddress(bad), bad) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("validatedAddress did not reject: \(bad)") }
            }
        }
    }

    func testEnrollmentChecksIdentityAndAddressBeforeNetwork() throws {
        let sample = try makeAdminAddressAndInvite(name: "family")
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = MemoryKeys()
        let engine = try Engine(base: root.path, keys: keys, relay: "none")
        let record = try newPersonalIdentity(name: "First")
        let other = try personalIdentityId(record: newPersonalIdentity(name: "Second"))
        let user = try personalIdentityId(record: record)

        XCTAssertThrowsError(try engine.enrollAddress(address: sample.address, pool: sample.info.pool, admin: sample.info.admin,
                                                      device: "Phone", user: other, record: record)) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Identity mismatch was not rejected") }
        }
        XCTAssertThrowsError(try engine.enrollAddress(address: "docs.example.org", pool: sample.info.pool, admin: sample.info.admin,
                                                      device: "Phone", user: user, record: record)) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Domain was not rejected") }
        }
        XCTAssertThrowsError(try engine.enrollAddress(address: sample.invite, pool: sample.info.pool, admin: sample.info.admin,
                                                      device: "Phone", user: user, record: record)) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Invite was not rejected") }
        }
        XCTAssertThrowsError(try engine.enrollAddress(address: sample.address, pool: other, admin: sample.info.admin,
                                                      device: "Phone", user: user, record: record)) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Mismatched pool ID was not rejected") }
        }
        XCTAssertThrowsError(try engine.enrollAddress(address: sample.address, pool: sample.info.pool, admin: other,
                                                      device: "Phone", user: user, record: record)) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Mismatched admin ID was not rejected") }
        }
        XCTAssertTrue(try engine.pendingDevices().isEmpty)
        XCTAssertTrue(try engine.pools().isEmpty)
        XCTAssertTrue(keys.data.withLock { $0.isEmpty })
    }

    func testApprovalRejectsBadIdentityPinAndAddress() throws {
        let sample = try makeAdminAddressAndInvite(name: "docs.example.org")
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = MemoryKeys()
        let engine = try Engine(base: root.path, keys: keys, relay: "none")
        let record = try newPersonalIdentity(name: "First")
        let user = try personalIdentityId(record: record)
        let other = try personalIdentityId(record: newPersonalIdentity(name: "Other"))
        let pool = sample.info.pool
        let admin = sample.info.admin

        for withdraw in [false, true] {
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: pool, admin: admin,
                                                            device: "Phone", user: other, record: record,
                                                            withdraw: withdraw, storage: nil)) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("Identity mismatch was not rejected") }
            }
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: pool, admin: admin,
                                                            device: "Phone", user: user, record: Data([0]),
                                                            withdraw: withdraw, storage: nil))
            XCTAssertThrowsError(try engine.approvalAddress(address: "docs.example.org", pool: pool, admin: admin,
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: withdraw, storage: nil)) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("Domain was not rejected") }
            }
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.invite, pool: pool, admin: admin,
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: withdraw, storage: nil)) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("Invite was not rejected") }
            }
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: pool, admin: pool,
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: withdraw, storage: nil)) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("Equal pool and admin pin was not rejected") }
            }
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: "not-a-key", admin: admin,
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: withdraw, storage: nil))
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: pool, admin: "not-a-key",
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: withdraw, storage: nil))
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: other, admin: admin,
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: withdraw, storage: nil))
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: pool, admin: other,
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: withdraw, storage: nil))
        }

        XCTAssertNil(try EngineOwner.validatedStorage(nil))
        XCTAssertEqual(try EngineOwner.validatedStorage("  PUDDLE2STORAGE  "), "puddle2storage")
        XCTAssertThrowsError(try EngineOwner.validatedStorage("puddle2storage", withdraw: true)) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Storage withdrawal was not rejected") }
        }
        for badStorage in ["", "   \n", "kmbr.io", "not-a-ticket", "puddle1old", "puddle2.example.org",
                           "puddle2 bad", "puddle2abc1", "puddle2" + String(repeating: "a", count: 16378)] {
            XCTAssertThrowsError(try EngineOwner.validatedStorage(badStorage)) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("Bad storage address was not rejected") }
            }
        }
        for badStorage in ["", "   ", "kmbr.io", "not-a-ticket", "puddle2invalid!"] {
            XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: pool, admin: admin,
                                                            device: "Phone", user: user, record: record,
                                                            withdraw: false, storage: badStorage)) { error in
                guard case EngineError.BadInvite = error else { return XCTFail("Engine did not reject bad storage address") }
            }
        }
        XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: pool, admin: admin,
                                                        device: "Phone", user: user, record: record,
                                                        withdraw: true, storage: "puddle2storage")) { error in
            guard case EngineError.BadInvite = error else { return XCTFail("Engine did not reject withdraw with storage") }
        }

        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appending(component: "pools").path))
        XCTAssertTrue(try engine.pendingDevices().isEmpty)
        XCTAssertTrue(try engine.pools().isEmpty)
        XCTAssertTrue(keys.data.withLock { $0.isEmpty })
    }

    func testApprovalRejectsWithdrawalWithoutPendingRequest() throws {
        let sample = try makeAdminAddressAndInvite(name: "docs.example.org")
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = MemoryKeys()
        let engine = try Engine(base: root.path, keys: keys, relay: "none")
        let record = try newPersonalIdentity(name: "First")
        let user = try personalIdentityId(record: record)

        XCTAssertThrowsError(try engine.approvalAddress(address: sample.address, pool: sample.info.pool, admin: sample.info.admin,
                                                        device: "Phone", user: user, record: record,
                                                        withdraw: true, storage: nil))

        let home = root.appending(component: "pools").appending(component: "docs.example.org")
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appending(component: "config.json").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appending(component: "enrolling").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appending(component: "pending-enrollment.json").path))
        XCTAssertTrue(try engine.pendingDevices().isEmpty)
        XCTAssertTrue(try engine.pools().isEmpty)
        XCTAssertTrue(keys.data.withLock { $0.isEmpty })
    }

    func testBatchAndRestart() async throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let owner = EngineOwner {
            (try Storage(root: root, temporary: root), MemoryKeys(), "none")
        }
        let observer = Observer {}
        owner.allow(true)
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
            owner.allow(false)
            try await owner.stop()
            try await group.waitForAll()
        }

        owner.allow(true)
        try await owner.open(observer: observer)
        let resumed = try await owner.refresh()
        let pending = try XCTUnwrap(resumed.first?.pending)
        XCTAssertFalse(pending.isEmpty)
        let interrupted = try await owner.interrupted("test", large: false)
        XCTAssertEqual(Set(interrupted.map(\.id)), Set(pending.map(\.id)))
        // What the user stopped waits for them.
        let stopped = TransferControl()
        stopped.cancel(byUser: true)
        let again = try await owner.withPool("test") { pool, _ in pool }
        do {
            try await imports.submit(pending[0], pool: again, storage: storage, control: stopped)
            XCTFail("added after it was stopped")
        } catch {}
        let others = try await owner.interrupted("test", large: false)
        XCTAssertEqual(others.count, pending.count - 1)
        XCTAssertFalse(others.contains { $0.id == pending[0].id })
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
        owner.allow(false)
        try await owner.stop()
    }

    func testStaysInFilesWhileEditsAreNotHandedOver() async throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let asked = Mutex(0)
        let owner = EngineOwner(handOver: { _, _ in asked.withLock { $0 += 1 }; return false }) {
            (try Storage(root: root, temporary: root, inFiles: true), MemoryKeys(), "none")
        }
        owner.allow(true)
        try await owner.open(observer: Observer {})
        _ = try await owner.create("test", device: "Simulator")
        // Without telling iOS, which is not part of this.
        try await owner.performEnrollment { try $0.setFilesEnabled(name: "test", on: true) }
        do { try await owner.setFiles("test", false); XCTFail("turned off with edits left in iOS") }
        catch let error as StorageError { XCTAssertEqual(error, .handOver) }
        XCTAssertEqual(asked.withLock { $0 }, 1)
        let rows = try await owner.refresh()
        XCTAssertEqual(rows.first?.inFiles, true)
        XCTAssertEqual(try filesPools(base: root.appending(component: "Pools").path).map(\.name), ["test"])
        do { _ = try await owner.leave("test", force: true); XCTFail("left with edits in iOS") }
        catch let error as StorageError { XCTAssertEqual(error, .handOver) }
        // The user may insist, as iOS may never hand them over.
        let other = try await owner.create("other", device: "Simulator")
        XCTAssertFalse(other.isEmpty)
        try await owner.performEnrollment { try $0.setFilesEnabled(name: "other", on: true) }
        _ = try await owner.refresh()
        _ = try await owner.leave("other", force: true, dropEdits: true)
        let left = try await owner.refresh()
        XCTAssertEqual(left.map(\.id), ["test"])
        // Telling iOS about it fails here, after the engine has turned it off.
        try? await owner.setFiles("test", false, dropEdits: true)
        let off = try await owner.refresh()
        XCTAssertEqual(off.first?.inFiles, false)
        XCTAssertEqual(asked.withLock { $0 }, 2)
        owner.allow(false)
        try await owner.stop()
    }

    func testForgetChangesNothingWhenRefused() async throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = MemoryKeys()
        let asked = Mutex(0)
        let owner = EngineOwner(handOver: { _, _ in asked.withLock { $0 += 1 }; return false }) {
            (try Storage(root: root, temporary: root, inFiles: true), keys, "none")
        }
        owner.allow(true)
        try await owner.open(observer: Observer {})
        _ = try await owner.create("test", device: "Simulator")
        try await owner.performEnrollment { try $0.setFilesEnabled(name: "test", on: true) }
        let rows = try await owner.refresh()
        let device = try XCTUnwrap(rows.first?.status?.importID)
        let storage = try Storage(root: root, temporary: root)
        let file = root.appending(component: "sample")
        try Data("waiting".utf8).write(to: file)
        let item = try Pending.stage(file, device: device, pool: "test", folder: "", storage: storage)
        try await owner.stop()
        let before = try documents()
        func refused(_ problem: String) async throws {
            let (left, now) = (try Pending.all(storage), try documents())
            XCTAssertEqual(left, [item], problem)
            XCTAssertEqual(now, before, problem)
            let pools = try await owner.refresh()
            XCTAssertEqual(pools.map(\.id), ["test"], problem)
            try await owner.stop()
        }
        // The keys are there. iOS is not even asked.
        do { _ = try await owner.forget("test", pending: [item]); XCTFail("forgot a pool that has its keys") }
        catch let error as EngineError { XCTAssertEqual(error, .NotRunning) }
        XCTAssertEqual(asked.withLock { $0 }, 0)
        try await refused("keys")
        // Only the pool's own key is gone, so iOS may have edits that can still be saved.
        keys.data.withLock { all in all = all.filter { $0.key.hasPrefix("files-") || $0.key.hasPrefix("journal-") } }
        XCTAssertEqual(keys.data.withLock { $0.count }, 2)
        do { _ = try await owner.forget("test", pending: [item]); XCTFail("dropped edits that iOS has") }
        catch let error as StorageError { XCTAssertEqual(error, .handOver) }
        XCTAssertEqual(asked.withLock { $0 }, 1)
        try await refused("edits")
        // The user may insist.
        let result = try await owner.forget("test", pending: [item], dropEdits: true)
        let folder = URL(filePath: try XCTUnwrap(result.folder))
        defer { try? FileManager.default.removeItem(at: folder) }
        XCTAssertEqual(try String(contentsOf: folder.appending(component: "sample"), encoding: .utf8), "waiting")
        XCTAssertEqual(try Pending.all(storage), [])
        owner.allow(false)
        try await owner.stop()
    }

    private func documents() throws -> Set<String> {
        try Set(FileManager.default.contentsOfDirectory(atPath: URL.documentsDirectory.path))
    }

    func testDiscardForgetAndDamagedRequest() async throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = MemoryKeys()
        let owner = EngineOwner { (try Storage(root: root, temporary: root), keys, "none") }
        let observer = Observer {}
        owner.allow(true)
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
        owner.allow(false)
        try await owner.stop()
        keys.data.withLock { $0 = [:] }
        owner.allow(true)
        try await owner.open(observer: observer)
        // One that names its pool, one of an older version, and one of another pool.
        let storage = try Storage(root: root, temporary: root)
        for (i, pool) in ["test", nil, "other"].enumerated() {
            let file = root.appending(component: "sample")
            try Data("waiting \(i)".utf8).write(to: file)
            _ = try Pending.stage(file, device: i == 2 ? "other" : device, pool: pool, folder: "", storage: storage)
        }
        let missing = try await owner.refresh()
        XCTAssertEqual(missing.first?.missingKeys, true)
        let unsaved = try XCTUnwrap(missing.first?.pending)
        XCTAssertEqual(unsaved.count, 2)
        let before = try Set(FileManager.default.contentsOfDirectory(atPath: URL.documentsDirectory.path))
        let saved = try await owner.forget("test", pending: unsaved)
        XCTAssertEqual(saved.lost, 0)
        let new = try Set(FileManager.default.contentsOfDirectory(atPath: URL.documentsDirectory.path)).subtracting(before)
        let folder = URL.documentsDirectory.appending(component: try XCTUnwrap(new.first))
        XCTAssertEqual(saved.folder, folder.path)
        defer { try? FileManager.default.removeItem(at: folder) }
        let contents = try ["sample", "sample (2)"].map { try String(contentsOf: folder.appending(component: $0), encoding: .utf8) }
        XCTAssertEqual(Set(contents), ["waiting 0", "waiting 1"])
        XCTAssertEqual(try Pending.readable(storage).map(\.pool), ["other"])
        let left = try await owner.refresh()
        XCTAssertTrue(left.isEmpty)
        owner.allow(false)
        try await owner.stop()
    }
}
#endif
