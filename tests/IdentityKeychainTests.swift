// SPDX-License-Identifier: MPL-2.0
import Foundation
import Security

@main
struct IdentityKeychainTests {
    typealias Failure = IdentityKeychain.Failure

    // Synchronous and confined to this test. Never call Security on a real Keychain.
    final class Mock: IdentityKeychain.Items, @unchecked Sendable {
        var rows: [String: Data] = [:]
        var locked = false
        var cloud = false
        var duplicate = false

        func check(_ q: [CFString: Any]) throws {
            precondition(q[kSecAttrAccessGroup] as? String == "test.identities")
            precondition(q[kSecAttrSynchronizable] as? Bool == cloud)
            precondition(q[kSecUseDataProtectionKeychain] as? Bool == true)
            let service = cloud ? "io.kmbr.kfs.identity.sync" : "io.kmbr.kfs.identity.local"
            precondition(q[kSecAttrService] as? String == service)
            if locked { throw Failure.unavailable(errSecInteractionNotAllowed) }
        }

        func copy(_ q: [CFString: Any]) throws -> Any? {
            try check(q)
            if let id = q[kSecAttrAccount] as? String {
                precondition(q[kSecReturnData] as? Bool == true)
                return rows[id]
            }
            precondition(q[kSecReturnData] == nil && q[kSecReturnAttributes] as? Bool == true)
            precondition(q[kSecMatchLimit] as? String == kSecMatchLimitAll as String)
            if rows.isEmpty { return nil }
            return rows.keys.map { [kSecAttrAccount: $0] }
        }

        func add(_ item: [CFString: Any]) throws {
            try check(item)
            let protection = cloud ? kSecAttrAccessibleWhenUnlocked : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            precondition(item[kSecAttrAccessible] as? String == protection as String)
            let id = item[kSecAttrAccount] as! String
            if rows[id] != nil || duplicate { throw Failure.alreadyExists }
            rows[id] = item[kSecValueData] as? Data
        }

        func delete(_ q: [CFString: Any]) throws {
            try check(q)
            rows.removeValue(forKey: q[kSecAttrAccount] as! String)
        }
    }

    static func expect(_ error: Failure, _ operation: () throws -> Void) throws {
        do {
            try operation()
            fatalError("Expected a Keychain failure")
        } catch let failure as Failure {
            precondition(failure == error)
        }
    }

    static func main() throws {
        let a = String(repeating: "a", count: 64)
        let b = String(repeating: "b", count: 64)
        let first = Data([1]), second = Data([2])
        let decode: @Sendable (Data) throws -> String = { record in
            if record == first { return a }
            if record == second { return b }
            throw CocoaError(.fileReadCorruptFile)
        }
        let mock = Mock()
        let local = IdentityKeychain(accessGroup: "test.identities", items: mock, decodeID: decode)
        try local.insert(first)
        let restored = try local.load()
        precondition(restored == first)
        try expect(.alreadyExists) { try local.insert(second) }
        try expect(.invalidRecord) { try local.delete(id: "") }
        precondition(mock.rows == [a: first])
        try local.delete(id: a)

        mock.cloud = true
        let sync = IdentityKeychain(accessGroup: "test.identities", scope: .iCloud, items: mock, decodeID: decode)
        mock.locked = true
        try expect(.unavailable(errSecInteractionNotAllowed)) { _ = try sync.load() }
        try expect(.unavailable(errSecInteractionNotAllowed)) { try sync.insert(first) }
        mock.locked = false
        mock.duplicate = true
        try expect(.alreadyExists) { try sync.insert(first) }
        mock.duplicate = false
        try expect(.invalidRecord) { try sync.insert(Data()) }
        try sync.insert(second)
        let delayed = try sync.load(id: a)
        precondition(delayed == nil && mock.rows == [b: second])
        mock.rows[a] = first
        try expect(.chooseIdentity([a, b])) { _ = try sync.load() }
        let selected = try sync.load(id: a)
        precondition(selected == first)
        mock.rows[a] = second
        try expect(.invalidRecord) { _ = try sync.load(id: a) }
        try sync.delete(id: a)
        precondition(mock.rows == [b: second])
    }
}
