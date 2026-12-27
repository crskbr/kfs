// SPDX-License-Identifier: MPL-2.0
import Foundation
import Security

struct Storage: Sendable {
    let pools: URL
    let inbox: URL
    let staging: URL
    let previews: URL
    let uploads: URL
    static var picked: URL { URL.temporaryDirectory.appending(component: "Picked") }

    static func live() throws -> Storage {
        guard let root = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.io.kmbr.kfs"
        ) else { throw StorageError.container }
        if FileManager.default.fileExists(atPath: picked.path) { try FileManager.default.removeItem(at: picked) }
        return try Storage(root: root, temporary: .temporaryDirectory)
    }

    init(root: URL, temporary: URL) throws {
        pools = root.appending(component: "Pools")
        inbox = root.appending(component: "Imports")
        staging = root.appending(component: "Staging")
        uploads = root.appending(component: "Uploads")
        previews = temporary.appending(component: "Previews")
        let files = FileManager.default
        for dir in [previews, staging] {
            if files.fileExists(atPath: dir.path) { try files.removeItem(at: dir) }
            try Self.prepare(dir, protection: .complete)
        }
        try Self.prepare(inbox, protection: .complete)
        try Self.prepare(uploads, protection: .completeUntilFirstUserAuthentication)
        try Self.prepare(pools, protection: .completeUntilFirstUserAuthentication)
    }

    static func prepare(_ directory: URL, protection: FileProtectionType) throws {
        let files = FileManager.default
        var url = directory
        let attributes: [FileAttributeKey: Any] = [.protectionKey: protection]
        try files.createDirectory(at: url, withIntermediateDirectories: true, attributes: attributes)
        try files.setAttributes(attributes, ofItemAtPath: url.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        url.removeAllCachedResourceValues()
        guard try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
        else { throw StorageError.container }
        let actual = try protectionClass(url)
        #if targetEnvironment(simulator)
        // Simulator uses the Mac filesystem, which can omit this attribute.
        if actual == nil { return }
        #endif
        guard actual == protection else { throw StorageError.container }
    }

    static func protectionClass(_ url: URL) throws -> FileProtectionType? {
        let attr = try FileManager.default.attributesOfItem(atPath: url.path)[.protectionKey]
        if let raw = attr as? String { return FileProtectionType(rawValue: raw) }
        return attr as? FileProtectionType
    }
}

enum StorageError: Error { case container, keychain, pending }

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
