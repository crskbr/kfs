// SPDX-License-Identifier: MPL-2.0
#if targetEnvironment(simulator)
import XCTest
import Security
@testable import KFS

final class StorageTests: XCTestCase {
    func testProtection() throws {
        let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let original = try Storage(root: root, temporary: root)
        let stale = original.previews.appending(component: "old")
        try Data().write(to: stale)
        let partial = original.staging.appending(component: "partial")
        try Data([1]).write(to: partial)
        let pending = try Pending.stage(partial, device: "test", folder: "", storage: original)
        let storage = try Storage(root: root, temporary: root)
        XCTAssertFalse(FileManager.default.fileExists(atPath: partial.path))
        XCTAssertEqual(try Pending.all(storage).map(\.id), [pending.id])
        XCTAssertEqual(try Data(contentsOf: pending.directory(storage).appending(path: "source")), Data([1]))
        XCTAssertFalse(FileManager.default.fileExists(atPath: stale.path))
        for dir in [storage.pools, storage.inbox, storage.previews, storage.staging] {
            XCTAssertEqual(try dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
            if let protection = try Storage.protectionClass(dir) {
                XCTAssertEqual(protection, dir == storage.pools ? .completeUntilFirstUserAuthentication : .complete)
            }
        }
    }

    func testKeys() throws {
        let service = "io.kmbr.kfs.test." + UUID().uuidString
        let store = KeychainStore(service: service)
        let id = "test"
        defer { try? store.delete(id: id) }
        XCTAssertNil(try store.load(id: id))
        try store.save(id: id, record: Data([1]))
        try store.save(id: id, record: Data([2]))
        XCTAssertEqual(try store.load(id: id), Data([2]))
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword,
            kSecAttrService: service, kSecAttrAccount: id, kSecReturnAttributes: true]
        var value: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &value), errSecSuccess)
        let attributes = try XCTUnwrap(value as? [CFString: Any])
        XCTAssertEqual(attributes[kSecAttrAccessible] as? String, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        XCTAssertNotEqual(attributes[kSecAttrSynchronizable] as? Bool, true)
        try store.delete(id: id)
        try store.delete(id: id)
        XCTAssertNil(try store.load(id: id))
    }
}
#endif
