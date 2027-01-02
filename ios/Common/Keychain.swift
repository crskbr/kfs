// SPDX-License-Identifier: MPL-2.0
import Foundation
import Security

enum StorageError: Error { case container, keychain, pending, handOver }

final class KeychainStore: KeyStore, Sendable {
    init(service: String) { self.service = service }
    let service: String
    private let accessGroup: String? = nil

    private func query(_ id: String) -> [CFString: Any] {
        var q: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service,
            kSecAttrAccount: id, kSecAttrSynchronizable: false
        ]
        q[kSecAttrAccessGroup] = accessGroup
        return q
    }

    func load(id: String) throws -> Data? {
        var q = query(id)
        q[kSecReturnData] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else { throw StorageError.keychain }
        return data
    }

    func save(id: String, record: Data) throws {
        let q = query(id)
        let fields: [CFString: Any] = [kSecValueData: record,
                                     kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        var status = SecItemUpdate(q as CFDictionary, fields as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(q.merging(fields) { _, new in new } as CFDictionary, nil)
            if status == errSecDuplicateItem {
                status = SecItemUpdate(q as CFDictionary, fields as CFDictionary)
            }
        }
        guard status == errSecSuccess else { throw StorageError.keychain }
    }

    func delete(id: String) throws {
        let status = SecItemDelete(query(id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw StorageError.keychain }
    }
}
