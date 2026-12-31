// SPDX-License-Identifier: MPL-2.0
import Foundation
import Security

/// Personal identities only. Pool and device keys stay in their existing local stores.
/// Both apps must supply the same signed Keychain access group. Never fall back to
/// an app's default group when the shared group is unavailable.
struct IdentityKeychain: Sendable {
    enum Scope: Sendable { case local, iCloud }
    enum Failure: Error, Equatable {
        case unavailable(OSStatus)
        case invalidRecord
        case alreadyExists
        case chooseIdentity([String])
    }

    protocol Items: Sendable {
        func copy(_ query: [CFString: Any]) throws -> Any?
        func add(_ item: [CFString: Any]) throws
        func delete(_ query: [CFString: Any]) throws
    }

    struct SystemItems: Items {
        func copy(_ query: [CFString: Any]) throws -> Any? {
            var value: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &value)
            if status == errSecItemNotFound { return nil }
            guard status == errSecSuccess else { throw Failure.unavailable(status) }
            guard let value else { throw Failure.invalidRecord }
            return value
        }

        func add(_ item: [CFString: Any]) throws {
            let status = SecItemAdd(item as CFDictionary, nil)
            if status == errSecDuplicateItem { throw Failure.alreadyExists }
            guard status == errSecSuccess else { throw Failure.unavailable(status) }
        }

        func delete(_ query: [CFString: Any]) throws {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw Failure.unavailable(status)
            }
        }
    }

    private let group: String
    private let scope: Scope
    private let items: any Items
    private let decodeID: @Sendable (Data) throws -> String

    /// Pass the engine's validated record decoder. Never derive the account from a display name.
    init(accessGroup: String, scope: Scope = .local, items: any Items = SystemItems(),
         decodeID: @escaping @Sendable (Data) throws -> String) {
        group = accessGroup
        self.scope = scope
        self.items = items
        self.decodeID = decodeID
    }

    private func query(_ id: String? = nil) throws -> [CFString: Any] {
        guard !group.isEmpty else { throw Failure.unavailable(errSecMissingEntitlement) }
        var q: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrAccessGroup: group,
            kSecAttrService: scope == .iCloud ? "io.kmbr.puddle.identity.sync" : "io.kmbr.puddle.identity.local",
            kSecAttrSynchronizable: scope == .iCloud
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain] = true
        #endif
        if let id {
            guard Self.validID(id) else { throw Failure.invalidRecord }
            q[kSecAttrAccount] = id
        }
        return q
    }

    private static func validID(_ id: String) -> Bool {
        id.utf8.count == 64 && id.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    /// Only fetch metadata when looking for offline creations that later synchronized.
    func accounts() throws -> [String] {
        var q = try query()
        q[kSecMatchLimit] = kSecMatchLimitAll
        q[kSecReturnAttributes] = true
        guard let value = try items.copy(q) else { return [] }
        guard let rows = value as? [[CFString: Any]] else { throw Failure.invalidRecord }
        return try rows.map { row in
            guard let id = row[kSecAttrAccount] as? String, Self.validID(id) else {
                throw Failure.invalidRecord
            }
            return id
        }.sorted()
    }

    /// Supply the previously chosen ID whenever one exists. A missing item can mean
    /// sync hasn't caught up. Never substitute a different identity or create one here.
    func load(id: String? = nil) throws -> Data? {
        let selected: String
        if let id {
            selected = id
        } else {
            let ids = try accounts()
            guard let first = ids.first else { return nil }
            guard ids.count == 1 else { throw Failure.chooseIdentity(ids) }
            selected = first
        }
        var q = try query(selected)
        q[kSecReturnData] = true
        guard let value = try items.copy(q) else { return nil }
        guard let record = value as? Data, (try? decodeID(record)) == selected else {
            throw Failure.invalidRecord
        }
        return record
    }

    /// Explicit creation or restore only. A separate account per public key lets
    /// concurrent offline creations coexist. SecItemAdd never replaces a record.
    func insert(_ record: Data) throws {
        guard let id = try? decodeID(record) else { throw Failure.invalidRecord }
        var q = try query(id)
        guard try accounts().isEmpty else { throw Failure.alreadyExists }
        q[kSecValueData] = record
        q[kSecAttrAccessible] = scope == .iCloud ? kSecAttrAccessibleWhenUnlocked
                                                : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        try items.add(q)
    }

    /// For iCloud this removes the selected credential everywhere it syncs.
    func delete(id: String) throws {
        try items.delete(query(id))
    }
}

#if os(iOS)
extension IdentityKeychain {
    /// Use the same decoder and public ID as the CLI. The caller must explicitly
    /// choose a scope and a provisioned access group before storing a credential.
    static func personal(accessGroup: String, scope: Scope) -> Self {
        Self(accessGroup: accessGroup, scope: scope) { try personalIdentityId(record: $0) }
    }

    func create(name: String) throws -> String {
        var record = try newPersonalIdentity(name: name)
        defer { record.resetBytes(in: 0..<record.count) }
        let id = try personalIdentityId(record: record)
        try insert(record)
        return id
    }
}
#endif

extension IdentityKeychain.Failure: LocalizedError {
    var errorDescription: String? {
        switch self {
        case .unavailable(errSecMissingEntitlement): "This build is missing the shared Puddle Keychain entitlement."
        case .unavailable(let code): "Keychain is unavailable (\(code)). Unlock this device and try again."
        case .invalidRecord: "The identity could not be verified. No replacement was made."
        case .alreadyExists, .chooseIdentity: "An identity already exists in Keychain. Refresh to see the available IDs."
        }
    }
}

extension IdentityKeychain {
    static var sharedGroup: String {
        Bundle.main.object(forInfoDictionaryKey: "PuddleIdentityGroup") as? String ?? ""
    }
}
