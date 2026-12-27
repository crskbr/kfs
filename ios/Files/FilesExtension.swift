// SPDX-License-Identifier: MPL-2.0
@preconcurrency import FileProvider
import Synchronization
import UniformTypeIdentifiers

/// Shows pools in the Files app. iOS stops it at 20 MiB of memory, so it runs no engine: it
/// reads the list the app keeps, and fetches one file at a time. Each domain is a pool.
final class FilesExtension: NSObject, NSFileProviderReplicatedExtension, @unchecked Sendable {
    private let pool: Pools
    private let manager: NSFileProviderManager?

    required init(domain: NSFileProviderDomain) {
        pool = Pools.open(domain.identifier.rawValue)
        manager = NSFileProviderManager(for: domain)
        super.init()
        if pool.first(), let dir = try? manager?.temporaryDirectoryURL() { Self.clean(dir) }
    }

    func invalidate() {}

    /// Files that were being handed over when an earlier process ended.
    private static func clean(_ dir: URL) {
        let files = FileManager.default
        for url in (try? files.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
        where url.lastPathComponent.hasPrefix("kfs-") || url.lastPathComponent.hasPrefix(".kfs-") {
            try? files.removeItem(at: url)
        }
    }

    func item(for identifier: NSFileProviderItemIdentifier, request: NSFileProviderRequest,
              completionHandler: @escaping (NSFileProviderItem?, Error?) -> Void) -> Foundation.Progress {
        let done = Unchecked(completionHandler)
        Pools.work.async { [pool] in
            do { done.value(try pool.item(identifier), nil) }
            catch { done.value(nil, report(error, identifier)) }
        }
        return Foundation.Progress()
    }

    func fetchContents(for identifier: NSFileProviderItemIdentifier, version requestedVersion: NSFileProviderItemVersion?,
                       request: NSFileProviderRequest,
                       completionHandler: @escaping (URL?, NSFileProviderItem?, Error?) -> Void) -> Foundation.Progress {
        let done = Unchecked(completionHandler)
        let progress = Foundation.Progress(totalUnitCount: 0)
        progress.kind = .file
        progress.fileOperationKind = .downloading
        let transfer = Transfer()
        progress.cancellationHandler = { transfer.cancel() }
        Pools.work.async { [pool, manager] in
            do {
                guard let manager else { throw NSFileProviderError(.providerNotFound) }
                let file = try manager.temporaryDirectoryURL().appending(component: "kfs-\(UUID().uuidString)")
                let item = try pool.fetch(identifier, to: file, transfer: transfer, progress: progress)
                done.value(file, item, nil)
            } catch {
                done.value(nil, nil, progress.isCancelled ? CocoaError(.userCancelled) : report(error, identifier))
            }
        }
        return progress
    }

    func enumerator(for container: NSFileProviderItemIdentifier, request: NSFileProviderRequest) throws -> NSFileProviderEnumerator {
        switch container {
        case .workingSet: return Updates(pool)
        case .trashContainer: throw CocoaError(.featureUnsupported)
        default: return Folder(pool, container)
        }
    }

    // Reading only, so far. An edit is refused with an error, so that iOS keeps it.

    func createItem(basedOn template: NSFileProviderItem, fields: NSFileProviderItemFields, contents url: URL?,
                    options: NSFileProviderCreateItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Foundation.Progress {
        completionHandler(nil, [], false, CocoaError(.fileWriteNoPermission))
        return Foundation.Progress()
    }

    func modifyItem(_ item: NSFileProviderItem, baseVersion: NSFileProviderItemVersion, changedFields: NSFileProviderItemFields,
                    contents: URL?, options: NSFileProviderModifyItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Foundation.Progress {
        let ours: NSFileProviderItemFields = [.contents, .filename, .parentItemIdentifier]
        guard changedFields.isDisjoint(with: ours) else {
            completionHandler(nil, [], false, CocoaError(.fileWriteNoPermission))
            return Foundation.Progress()
        }
        // Tags and dates that only matter on this device.
        let (done, identifier) = (Unchecked(completionHandler), item.itemIdentifier)
        Pools.work.async { [pool] in
            do { done.value(try pool.item(identifier), [], false, nil) }
            catch { done.value(nil, [], false, report(error, identifier)) }
        }
        return Foundation.Progress()
    }

    func deleteItem(identifier: NSFileProviderItemIdentifier, baseVersion: NSFileProviderItemVersion,
                    options: NSFileProviderDeleteItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (Error?) -> Void) -> Foundation.Progress {
        completionHandler(CocoaError(.fileWriteNoPermission))
        return Foundation.Progress()
    }
}

/// Apple's completion handlers may be called on any thread, but do not say so.
struct Unchecked<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

// MARK: Items

final class Item: NSObject, NSFileProviderItem {
    private let item: FilesItem
    init(_ item: FilesItem) { self.item = item }

    static func identifier(_ id: String) -> NSFileProviderItemIdentifier {
        id == "root" ? .rootContainer : NSFileProviderItemIdentifier(id)
    }

    var itemIdentifier: NSFileProviderItemIdentifier { Self.identifier(item.id) }
    var parentItemIdentifier: NSFileProviderItemIdentifier { Self.identifier(item.parent) }
    var filename: String { item.name }
    var contentType: UTType {
        if item.folder { return .folder }
        return UTType(filenameExtension: (item.name as NSString).pathExtension, conformingTo: .data) ?? .data
    }
    var capabilities: NSFileProviderItemCapabilities {
        if item.folder { return [.allowsReading, .allowsContentEnumerating] }
        #if targetEnvironment(simulator)
        // iOS fails to make a locked file on the Mac's file system. Edits are still refused.
        return [.allowsReading, .allowsEvicting, .allowsWriting]
        #else
        return [.allowsReading, .allowsEvicting]
        #endif
    }
    var itemVersion: NSFileProviderItemVersion {
        NSFileProviderItemVersion(contentVersion: item.content, metadataVersion: item.metadata)
    }
    var documentSize: NSNumber? { item.folder ? nil : NSNumber(value: item.size) }
    var contentModificationDate: Date? { Date(timeIntervalSince1970: Double(item.modifiedMs) / 1000) }
    var isUploaded: Bool { !item.onlyHere }
}

private final class Root: NSObject, NSFileProviderItem {
    private let name: String
    init(name: String) { self.name = name }
    var itemIdentifier: NSFileProviderItemIdentifier { .rootContainer }
    var parentItemIdentifier: NSFileProviderItemIdentifier { .rootContainer }
    var filename: String { name }
    var contentType: UTType { .folder }
    var capabilities: NSFileProviderItemCapabilities { [.allowsReading, .allowsContentEnumerating] }
    var itemVersion: NSFileProviderItemVersion {
        NSFileProviderItemVersion(contentVersion: Data([0]), metadataVersion: Data(name.utf8.prefix(100)))
    }
}

/// In words iOS knows. It tries again by itself after some, and after "unreachable" once
/// the app says that has passed.
func report(_ error: Error, _ identifier: NSFileProviderItemIdentifier) -> Error {
    guard let e = error as? EngineError else {
        return error is CocoaError || error is NSFileProviderError ? error : NSFileProviderError(.serverUnreachable)
    }
    switch e {
    case .NotFound: return NSError.fileProviderErrorForNonExistentItem(withIdentifier: identifier)
    case .NotMember, .KeysMissing: return NSFileProviderError(.notAuthenticated)
    case .NoSpace: return CocoaError(.fileWriteOutOfSpace)
    case .Damaged: return CocoaError(.fileReadCorruptFile)
    default: return NSFileProviderError(.serverUnreachable)
    }
}

// MARK: Lists

/// One folder, read in pages.
private final class Folder: NSObject, NSFileProviderEnumerator {
    private let pool: Pools
    private let container: NSFileProviderItemIdentifier
    init(_ pool: Pools, _ container: NSFileProviderItemIdentifier) { (self.pool, self.container) = (pool, container) }

    func invalidate() {}

    func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        let (pool, container, seen) = (pool, container, Unchecked(observer))
        let first = page.rawValue == NSFileProviderPage.initialPageSortedByName as Data
            || page.rawValue == NSFileProviderPage.initialPageSortedByDate as Data
        let after = first ? nil : String(data: page.rawValue, encoding: .utf8)
        let limit = min(max(observer.suggestedPageSize ?? 200, 1), 200)
        Pools.work.async {
            do {
                let parent = container == .rootContainer ? "root" : container.rawValue
                let items = try pool.catalog().children(parent: parent, after: after, limit: UInt32(limit))
                seen.value.didEnumerate(items.map(Item.init))
                let next = items.count == limit ? items.last.map { NSFileProviderPage(Data($0.id.utf8)) } : nil
                seen.value.finishEnumerating(upTo: next)
            } catch { seen.value.finishEnumeratingWithError(report(error, container)) }
        }
    }
}

/// Everything that changed in the pool, which is how iOS learns of it.
private final class Updates: NSObject, NSFileProviderEnumerator {
    private let pool: Pools
    init(_ pool: Pools) { self.pool = pool }

    func invalidate() {}

    /// Nothing is of special interest. Folders are listed when they are opened.
    func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        observer.finishEnumerating(upTo: nil)
    }

    func currentSyncAnchor(completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void) {
        let (pool, done) = (pool, Unchecked(completionHandler))
        Pools.work.async { done.value((try? pool.catalog().anchor()).map { NSFileProviderSyncAnchor($0) }) }
    }

    func enumerateChanges(for observer: NSFileProviderChangeObserver, from anchor: NSFileProviderSyncAnchor) {
        let (pool, seen) = (pool, Unchecked(observer))
        let limit = min(max(observer.suggestedBatchSize ?? 200, 1), 200)
        Pools.work.async {
            do {
                guard let new = try pool.catalog().changes(since: anchor.rawValue, limit: UInt32(limit))
                else { throw NSFileProviderError(.syncAnchorExpired) }
                if !new.updated.isEmpty { seen.value.didUpdate(new.updated.map(Item.init)) }
                if !new.deleted.isEmpty { seen.value.didDeleteItems(withIdentifiers: new.deleted.map(Item.identifier)) }
                seen.value.finishEnumeratingChanges(upTo: NSFileProviderSyncAnchor(new.anchor), moreComing: new.more)
            } catch { seen.value.finishEnumeratingWithError(report(error, .workingSet)) }
        }
    }
}

// MARK: Pools

/// One pool, shared by all extension objects in this process.
final class Pools: Sendable {
    static let work = DispatchQueue(label: "io.kmbr.kfs.files", qos: .userInitiated, attributes: .concurrent)
    private static let all = Mutex<[String: Pools]>([:])

    private struct State {
        var catalog: Catalog?
        var used = false
        var light: LightPool?
        var transfers: [ObjectIdentifier: Transfer] = [:]
    }
    private let id: String
    private let keys = KeychainStore(service: keyService)
    private let state = Mutex(State())

    private init(id: String) { self.id = id }

    static func open(_ id: String) -> Pools {
        all.withLock { pools in
            if pools.isEmpty { Turn.onAsk { Pools.stopAll() } }
            if let pool = pools[id] { return pool }
            let pool = Pools(id: id)
            pools[id] = pool
            return pool
        }
    }

    /// The app wants the pools. Each lets go once its fetches have ended.
    private static func stopAll() {
        work.async {
            for pool in all.withLock({ Array($0.values) }) {
                for transfer in pool.state.withLock({ Array($0.transfers.values) }) { transfer.cancel() }
            }
        }
    }

    /// Whether this is the first extension object for the pool in this process.
    func first() -> Bool { state.withLock { defer { $0.used = true }; return !$0.used } }

    private static func base() throws -> String {
        guard let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
        else { throw NSFileProviderError(.providerNotFound) }
        return root.appending(component: "Pools").path
    }

    func catalog() throws -> Catalog {
        try state.withLock {
            if let catalog = $0.catalog { return catalog }
            let catalog = try Catalog.open(base: Self.base(), pool: id, keys: keys)
            $0.catalog = catalog
            return catalog
        }
    }

    func item(_ identifier: NSFileProviderItemIdentifier) throws -> NSFileProviderItem {
        if identifier == .rootContainer { return Root(name: try catalog().about().name) }
        return Item(try catalog().item(id: identifier.rawValue))
    }

    func fetch(_ identifier: NSFileProviderItemIdentifier, to file: URL, transfer: Transfer, progress: Foundation.Progress) throws -> NSFileProviderItem {
        let catalog = try catalog()
        let before = try catalog.item(id: identifier.rawValue)
        progress.totalUnitCount = Int64(clamping: before.size)
        let light = try take(transfer)
        defer { giveBack(transfer) }
        let timer = DispatchSource.makeTimerSource(queue: Self.work)
        timer.schedule(deadline: .now() + 0.25, repeating: 0.25)
        timer.setEventHandler { progress.completedUnitCount = Int64(clamping: transfer.progress().bytes) }
        timer.resume()
        defer { timer.cancel() }
        try light.fetch(catalog: catalog, item: before.id, destination: file.path, transfer: transfer)
        // The app may have written a newer list in between. Never name the wrong version.
        let after = try catalog.item(id: before.id)
        guard after.content == before.content else {
            try? FileManager.default.removeItem(at: file)
            throw NSFileProviderError(.serverUnreachable)
        }
        return Item(after)
    }

    /// Opening takes the pool's lock, so hold it only while something is being fetched. iOS
    /// may suspend this process at any other time.
    private func take(_ transfer: Transfer) throws -> LightPool {
        let name = try catalog().about().name
        return try state.withLock {
            let light = try $0.light ?? LightPool.open(base: Self.base(), name: name, keys: keys, relay: relays)
            $0.light = light
            $0.transfers[ObjectIdentifier(transfer)] = transfer
            return light
        }
    }

    private func giveBack(_ transfer: Transfer) {
        state.withLock {
            $0.transfers[ObjectIdentifier(transfer)] = nil
            guard $0.transfers.isEmpty, let light = $0.light else { return }
            try? light.close()
            $0.light = nil
        }
    }
}
