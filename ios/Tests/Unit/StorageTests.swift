// SPDX-License-Identifier: MPL-2.0
#if targetEnvironment(simulator)
import XCTest
import Security
@testable import Puddle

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
                XCTAssertEqual(protection, dir == storage.previews ? .complete : .completeUntilFirstUserAuthentication)
            }
        }
    }

    func testSharedPersonalIdentity() throws {
        // Use the real simulator Keychain under an isolated test service.
        struct Isolated: IdentityKeychain.Items {
            let service = "com.puddlefs.test." + UUID().uuidString
            let system = IdentityKeychain.SystemItems()
            func query(_ input: [CFString: Any]) -> [CFString: Any] {
                var result = input
                result[kSecAttrService] = service
                return result
            }
            func copy(_ q: [CFString: Any]) throws -> Any? { try system.copy(query(q)) }
            func add(_ q: [CFString: Any]) throws { try system.add(query(q)) }
            func delete(_ q: [CFString: Any]) throws { try system.delete(query(q)) }
        }
        let group = IdentityKeychain.sharedGroup
        XCTAssertEqual(group, "XLMQR95K98.com.puddlefs.identity")
        let items = Isolated()
        let store = IdentityKeychain(accessGroup: group, scope: .iCloud, items: items) {
            try personalIdentityId(record: $0)
        }
        let id = try store.create(name: "Test")
        defer { try? store.delete(id: id) }
        XCTAssertEqual(try store.accounts(), [id])
        let record = try XCTUnwrap(store.load(id: id))
        XCTAssertEqual(try personalIdentityId(record: record), id)
        let local = IdentityKeychain(accessGroup: group, scope: .local, items: items) {
            try personalIdentityId(record: $0)
        }
        XCTAssertNil(try local.load(id: id))
        XCTAssertThrowsError(try store.create(name: "Other"))
        try store.delete(id: id)
        XCTAssertNil(try store.load(id: id))
    }

    func testKeys() throws {
        let service = "com.puddlefs.test." + UUID().uuidString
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
