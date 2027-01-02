// SPDX-License-Identifier: MPL-2.0
import XCTest
@testable import Puddle

final class RulesTests: XCTestCase {
    func testConsoleApprovalPage() {
        let page = "https://console.puddlefs.com/d/ABCD-1234"
        XCTAssertEqual(ConsolePage.approval(page)?.absoluteString, page)
        for address in [
            "http://console.puddlefs.com/d/ABCD-1234",
            "https://console.puddlefs.com:444/d/ABCD-1234",
            "https://console.puddlefs.com@elsewhere.example/d/ABCD-1234",
            "https://console.puddlefs.com/d/ABCD-1234?redirect=example",
            "https://console.puddlefs.com/d/%2F",
            "https://console.puddlefs.com/d/"
        ] {
            XCTAssertNil(ConsolePage.approval(address), address)
        }
    }

    func testNoDoubleStart() {
        var life = Lifecycle()
        XCTAssertEqual(life.request(true), .start)
        XCTAssertNil(life.finished(.start))
        XCTAssertNil(life.request(true))
        XCTAssertEqual(life.request(false), .stop)
        XCTAssertNil(life.request(true))
        XCTAssertEqual(life.finished(.stop), .start)
        XCTAssertNil(life.request(false))
        XCTAssertEqual(life.finished(.start), .stop)
        XCTAssertNil(life.finished(.stop))
    }

    func testSyncInBackground() {
        var life = Lifecycle()
        XCTAssertEqual(life.sync(true), .start)
        XCTAssertNil(life.finished(.start))
        XCTAssertEqual(life.sync(false), .stop)
        XCTAssertNil(life.finished(.stop))
        // Opened during a sync, which must not close the pools when it ends.
        XCTAssertEqual(life.sync(true), .start)
        XCTAssertNil(life.request(true))
        XCTAssertNil(life.finished(.start))
        XCTAssertNil(life.sync(false))
        XCTAssertEqual(life.phase, .running)
        XCTAssertNil(life.sync(true))
        XCTAssertFalse(life.syncing)
        XCTAssertEqual(life.request(false), .stop)
        // Woken while it still closes.
        XCTAssertNil(life.sync(true))
        XCTAssertEqual(life.finished(.stop), .start)
        // Ended before the pools were open.
        XCTAssertNil(life.sync(false))
        XCTAssertEqual(life.finished(.start), .stop)
        XCTAssertNil(life.finished(.stop))
    }

    func testSlowEngine() {
        struct Fake {
            var running = false
            var operation: Lifecycle.Action?
            var stopRequired = false
            mutating func accept(_ action: Lifecycle.Action?, active: Bool) {
                guard let action else { return }
                XCTAssertNil(operation)
                switch action {
                case .start:
                    XCTAssertTrue(active)
                    XCTAssertFalse(running || stopRequired)
                case .stop: XCTAssertTrue(running)
                }
                operation = action
            }
            mutating func finish(_ life: inout Lifecycle) {
                guard let operation else { return }
                self.operation = nil
                running = operation == .start
                if !running { stopRequired = false }
                accept(life.finished(operation), active: life.foreground)
            }
        }
        var life = Lifecycle()
        var engine = Fake()
        var random: UInt64 = 17
        for _ in 0..<10000 {
            random = random &* 6364136223846793005 &+ 1
            if random % 3 == 0 { engine.finish(&life) }
            else {
                let active = random % 3 == 1
                if !active && (engine.running || engine.operation == .start) { engine.stopRequired = true }
                engine.accept(life.request(active), active: active)
            }
            if engine.operation == nil { XCTAssertEqual(engine.running, life.foreground) }
        }
        engine.accept(life.request(false), active: false)
        engine.finish(&life)
        engine.finish(&life)
        XCTAssertFalse(engine.running || engine.stopRequired)
        XCTAssertNil(engine.operation)
    }

    func testInvite() {
        var invite = Invite(text: "  INVITE-DEMO\n")
        XCTAssertEqual(invite.take(), "invite-demo")
        XCTAssertTrue(invite.text.isEmpty)
    }

    func testMessages() {
        XCTAssertTrue(message(EngineError.UnsafeLeave(onlyHere: 0, lastCopies: 0, unindexed: 0, recovery: true)).contains("recovery code"))
        let errors: [EngineError] = [.NotFound, .Exists, .IsFolder, .NotFolder, .NotEmpty, .ReadOnly,
            .DeletesPaused, .Unavailable, .NoSpace, .BadName, .AlreadyRunning, .NotRunning, .BadInvite,
            .ExpiredInvite, .StorageInvite, .KeysMissing, .Cancelled, .Failed, .Waiting, .ChangeDamaged, .Unsaved(files: 2, names: ["photo"]),
            .UnsafeLeave(onlyHere: 1, lastCopies: 2, unindexed: 3, recovery: true), .Other(message: "private")]
        for error in errors {
            let text = message(error)
            XCTAssertFalse(text.isEmpty || text.contains("private") || text.contains("EngineError") || text.contains("puddle"))
        }
        XCTAssertEqual(Set(errors.map(message)).count, errors.count)
    }

    func testSavedMessages() {
        let text = { message(FilesSaved(saved: $0, failed: $1, problem: $2), on: "iPhone") }
        XCTAssertEqual(text(0, 0, nil), "There are no new contents to save.")
        XCTAssertEqual(text(2, 1, .Damaged), "Saved 2 files. Find them in Files under On My iPhone → Puddle. Couldn’t save 1 change. The copy on this iPhone is damaged.")
        XCTAssertTrue(text(0, 2, .NoSpace).contains("free space"))
        let gone = { message(Forgotten(folder: $0, lost: $1), on: "iPhone") }
        XCTAssertNil(gone(nil, 0))
        let drop = { discardQuestion(FilesWaiting(changes: 2, problem: .ChangeDamaged, onlyDamaged: $0)) }
        XCTAssertTrue(drop(true).contains("made since then are kept"))
        XCTAssertTrue(drop(false).hasPrefix("All changes that are still waiting are lost"))
        XCTAssertEqual(gone("x", 2), "Find your saved files in Files under On My iPhone → Puddle. 2 changes from the Files app couldn’t be read, so they weren’t saved.")
        XCTAssertEqual(gone(nil, 1), "1 change from the Files app couldn’t be read, so it wasn’t saved.")
    }

    /// Requests of v0.4.1 have no pool, and that version has to read new ones.
    func testRequestsOfOlderVersions() throws {
        struct Old: Codable { let id: UUID, device, folder, name: String; var destination, problem: String? }
        let old = Old(id: UUID(), device: "d", folder: "", name: "n", destination: nil, problem: nil)
        XCTAssertNil(try JSONDecoder().decode(Pending.self, from: JSONEncoder().encode(old)).pool)
        let new = Pending(id: UUID(), device: "d", folder: "", name: "n", pool: "p")
        XCTAssertEqual(try JSONDecoder().decode(Old.self, from: JSONEncoder().encode(new)).id, new.id)
    }

    func testKeepBoth() throws {
        XCTAssertEqual(try copyName("A.tar.gz", number: 2), "A.tar (2).gz")
        XCTAssertEqual(try copyName("A", number: 3), "A (3)")
        XCTAssertLessThanOrEqual(try copyName(String(repeating: "é", count: 127), number: 12).utf8.count, 255)
        for name in ["", ".", "..", "file/next"] { XCTAssertThrowsError(try childPath("", name)) }
    }

    func testImportDoesNotReplace() throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let storage = try Storage(root: root, temporary: root)
        let file = root.appending(component: "one.txt")
        try Data([1]).write(to: file)
        var request = try Pending.stage(file, device: "device", folder: "", storage: storage)
        var attempts = 0
        let result = try request.submit(storage: storage, exists: { $0 == "one.txt" }) { _, path, base in
            XCTAssertNil(base)
            attempts += 1
            if attempts == 1 {
                XCTAssertEqual(path, "one (2).txt")
                throw EngineError.Exists
            }
            XCTAssertEqual(path, "one (3).txt")
            return .published(version: Data([1]))
        }
        XCTAssertEqual(result, Data([1]))
    }

    func testImportResults() throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let storage = try Storage(root: root, temporary: root)
        let file = root.appending(component: "one")
        try Data([1]).write(to: file)
        var request = try Pending.stage(file, device: "device", folder: "", storage: storage)
        XCTAssertThrowsError(try request.submit(storage: storage, exists: { _ in false }) { _, _, _ in
            throw EngineError.Failed
        })
        var retry = try XCTUnwrap(Pending.all(storage).first)
        XCTAssertEqual(retry.destination, "one")
        for result in [ImportResult.published(version: Data([1])), .accepted(version: Data([1])), .cancelled] {
            let version = try retry.submit(storage: storage, exists: { _ in true }) { _, path, base in
                XCTAssertEqual(path, "one")
                XCTAssertNil(base)
                return result
            }
            XCTAssertEqual(version, result == .cancelled ? nil : Data([1]))
        }
        XCTAssertNil(try Pending.all(storage).first?.destination)
    }
}
