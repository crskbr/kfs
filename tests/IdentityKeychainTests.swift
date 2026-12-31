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
            let service = cloud ? "io.kmbr.puddle.identity.sync" : "io.kmbr.puddle.identity.local"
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
        #if MAC_IDENTITY_TEST
        try roundTrip()
        try domains()
        #endif
    }

    #if MAC_IDENTITY_TEST
    final class MockDomains: IdentityKeychain.Items, @unchecked Sendable {
        var services: [String: [String: Data]] = [:]
        func service(_ q: [CFString: Any]) -> String {
            precondition(q[kSecAttrAccessGroup] as? String == "test.domains")
            precondition(q[kSecAttrSynchronizable] as? Bool == true)
            precondition(q[kSecUseDataProtectionKeychain] as? Bool == true)
            return q[kSecAttrService] as! String
        }
        func copy(_ q: [CFString: Any]) throws -> Any? {
            precondition(q[kSecReturnData] as? Bool == true && q[kSecReturnAttributes] as? Bool == true)
            return services[service(q)]?.map { [kSecAttrAccount: $0.key as Any, kSecValueData: $0.value as Any] }
        }
        func add(_ q: [CFString: Any]) throws {
            precondition(q[kSecAttrAccessible] as? String == kSecAttrAccessibleWhenUnlocked as String)
            let key = service(q)
            services[key, default: [:]][q[kSecAttrAccount] as! String] = q[kSecValueData] as? Data
        }
        func delete(_ q: [CFString: Any]) throws {
            let key = service(q)
            services[key]?[q[kSecAttrAccount] as! String] = nil
        }
    }

    static func domains() throws {
        let a = String(repeating: "a", count: 64), b = String(repeating: "b", count: 64)
        let mock = MockDomains()
        let first = DomainStore(user: a, group: "test.domains", items: mock)
        let other = DomainStore(user: b, group: "test.domains", items: mock)
        let mac = try PoolDomain(verification: "docs.example.org \(a) \(b)")
        let entry = try TrustedDomain(mac.verification)
        try first.save(entry)
        try first.require(entry)
        let secondList = try other.list()
        precondition(secondList.isEmpty)
        let imported = try PoolDomain(verification: first.list()[0].verification)
        precondition(imported == mac)
        let service = mock.services.keys.first!
        mock.services[service]?[entry.id] = Data("docs.example.org \(b) \(a)".utf8)
        do { _ = try first.list(); fatalError("accepted changed IDs under an existing account") }
        catch DomainStore.Failure.invalid {}
        try first.remove(entry)
        let after = try first.list()
        precondition(after.isEmpty)
    }

    static func roundTrip() throws {
        let binary = URL(fileURLWithPath: CommandLine.arguments[1]).standardizedFileURL
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let items = Mock()
        items.cloud = true
        let first = IdentitySync(binary: binary, home: dir.appendingPathComponent("one"), group: "test.identities", items: items)
        let second = IdentitySync(binary: binary, home: dir.appendingPathComponent("two"), group: "test.identities", items: items)
        let process = Process(), output = Pipe()
        process.executableURL = binary
        process.arguments = ["--home", first.home.path, "identity", "create", "Test", "--json"]
        process.standardOutput = output
        try process.run()
        process.waitUntilExit()
        let local = try JSONDecoder().decode(PersonalIdentity.self, from: output.fileHandleForReading.readDataToEndOfFile())
        let wrong = String(repeating: "0", count: 64)
        try expect(.invalidRecord) { try first.publish(id: wrong) }
        precondition(items.rows.isEmpty)
        try first.publish(id: local.id)
        try expect(.alreadyExists) { try first.publish(id: local.id) }
        items.rows[wrong] = items.rows[local.id]
        try expect(.invalidRecord) { _ = try second.restore(id: wrong) }
        let restored = try second.restore(id: local.id)
        precondition(restored.id == local.id && restored.name == "Test")
        do {
            _ = try second.restore(id: local.id)
            fatalError("overwrote an existing identity")
        } catch is CommandError {}
        try first.store.delete(id: local.id)
        let copy = try Data(contentsOf: second.home.appendingPathComponent("identity.bin"))
        precondition(items.rows[wrong] == copy && items.rows[local.id] == nil)
    }
    #endif
}
