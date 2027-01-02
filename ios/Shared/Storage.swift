// SPDX-License-Identifier: MPL-2.0
import Foundation

struct Storage: Sendable {
    let pools: URL
    let inbox: URL
    let staging: URL
    let previews: URL
    let uploads: URL
    /// Where the Files extension looks, or nil for a test's own folder.
    var files: String? { root == Self.group || inFiles ? pools.path : nil }
    private let root: URL
    /// For a test of what depends on it.
    private let inFiles: Bool
    private static var group: URL? { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) }
    /// For files that wait to be added, also while the device is locked. The keys of the pools
    /// have the same protection.
    static let waiting = FileProtectionType.completeUntilFirstUserAuthentication
    static var picked: URL { URL.temporaryDirectory.appending(component: "Picked") }

    static func live() throws -> Storage {
        guard let root = group else { throw StorageError.container }
        if FileManager.default.fileExists(atPath: picked.path) { try FileManager.default.removeItem(at: picked) }
        return try Storage(root: root, temporary: .temporaryDirectory)
    }

    init(root: URL, temporary: URL, inFiles: Bool = false) throws {
        self.root = root
        self.inFiles = inFiles
        pools = root.appending(component: "Pools")
        inbox = root.appending(component: "Imports")
        staging = root.appending(component: "Staging")
        uploads = root.appending(component: "Uploads")
        previews = temporary.appending(component: "Previews")
        let files = FileManager.default
        for (dir, protection) in [(previews, FileProtectionType.complete), (staging, Self.waiting)] {
            if files.fileExists(atPath: dir.path) { try files.removeItem(at: dir) }
            try Self.prepare(dir, protection: protection)
        }
        try Self.prepare(inbox, protection: Self.waiting)
        try Self.prepare(uploads, protection: .completeUntilFirstUserAuthentication)
        try Self.prepare(pools, protection: .completeUntilFirstUserAuthentication)
    }

    /// Requests of older versions can only be read while the device is unlocked, and only changed then.
    /// So try again each time the pools open.
    func migrate() {
        let files = FileManager.default
        for case let url as URL in files.enumerator(at: inbox, includingPropertiesForKeys: nil) ?? .init()
        where (try? Self.protectionClass(url)) == .complete {
            try? files.setAttributes([.protectionKey: Self.waiting], ofItemAtPath: url.path)
        }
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
