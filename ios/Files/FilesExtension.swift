// SPDX-License-Identifier: MPL-2.0
@preconcurrency import FileProvider
import OSLog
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
        where url.lastPathComponent.hasPrefix("puddle-") || url.lastPathComponent.hasPrefix(".puddle-") {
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
        // What iOS fetches by itself can wait until the app is done.
        let person = !request.isSystemRequest
        Pools.work.async { [pool, manager] in
            do {
                guard let manager else { throw NSFileProviderError(.providerNotFound) }
                let file = try manager.temporaryDirectoryURL().appending(component: "puddle-\(UUID().uuidString)")
                let item = try pool.fetch(identifier, to: file, transfer: transfer, progress: progress, ask: person)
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

    // Changes are saved on this device when these answer. The app makes them in the pool
    // when it runs, so a repeated request must do no more than the first one.

    func createItem(basedOn template: NSFileProviderItem, fields: NSFileProviderItemFields, contents url: URL?,
                    options: NSFileProviderCreateItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Foundation.Progress {
        let (done, template) = (Unchecked(completionHandler), Unchecked(template))
        Pools.edits.async { [pool] in
            do {
                done.value(try pool.create(template.value, contents: url, options: options), [], false, nil)
                wakeApp()
            }
            catch { done.value(nil, [], false, report(error, template.value.parentItemIdentifier)) }
        }
        return Foundation.Progress()
    }

    func modifyItem(_ item: NSFileProviderItem, baseVersion: NSFileProviderItemVersion, changedFields: NSFileProviderItemFields,
                    contents: URL?, options: NSFileProviderModifyItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Foundation.Progress {
        let (done, item) = (Unchecked(completionHandler), Unchecked(item))
        Pools.edits.async { [pool] in
            do {
                let new = try pool.change(item.value, base: baseVersion.contentVersion, fields: changedFields, contents: contents)
                done.value(new, [], false, nil)
                if !changedFields.isDisjoint(with: [.contents, .filename, .parentItemIdentifier]) { wakeApp() }
            } catch { done.value(nil, [], false, report(error, item.value.itemIdentifier)) }
        }
        return Foundation.Progress()
    }

    func deleteItem(identifier: NSFileProviderItemIdentifier, baseVersion: NSFileProviderItemVersion,
                    options: NSFileProviderDeleteItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (Error?) -> Void) -> Foundation.Progress {
        let done = Unchecked(completionHandler)
        Pools.edits.async { [pool] in
            do {
                try pool.delete(identifier, base: baseVersion.contentVersion, recursive: options.contains(.recursive))
                done.value(nil)
                wakeApp()
            } catch { done.value(report(error, identifier)) }
        }
        return Foundation.Progress()
    }
}

/// Only the app can pass a change on. iOS decides when it runs, and whether an extension like this
/// one may ask at all. If not, the change waits for the app's own next turn.
private func wakeApp() {
    let log = Logger(subsystem: "com.puddlefs.ios.files", category: "wake")
    do {
        try Wake.ask(short: 0, long: 0)
        log.notice("Asked iOS to run Puddle")
    } catch { log.error("iOS refused to run Puddle: \(error as NSError, privacy: .public)") }
}

/// Apple's completion handlers may be called on any thread, but do not say so.
struct Unchecked<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

// MARK: Items

final class Item: NSObject, NSFileProviderItem {
    private let item: FilesItem
    private let canEdit: Bool
    init(_ item: FilesItem, canEdit: Bool) { (self.item, self.canEdit) = (item, canEdit) }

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
        if item.folder {
            let read: NSFileProviderItemCapabilities = [.allowsReading, .allowsContentEnumerating]
            return canEdit ? read.union([.allowsAddingSubItems, .allowsRenaming, .allowsReparenting, .allowsDeleting]) : read
        }
        if canEdit {
            return [.allowsReading, .allowsEvicting, .allowsWriting, .allowsRenaming, .allowsReparenting, .allowsDeleting]
        }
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
    private let canEdit: Bool
    init(_ about: FilesAbout) { (name, canEdit) = (about.name, about.canEdit) }
    var itemIdentifier: NSFileProviderItemIdentifier { .rootContainer }
    var parentItemIdentifier: NSFileProviderItemIdentifier { .rootContainer }
    var filename: String { name }
    var contentType: UTType { .folder }
    var capabilities: NSFileProviderItemCapabilities {
        canEdit ? [.allowsReading, .allowsContentEnumerating, .allowsAddingSubItems] : [.allowsReading, .allowsContentEnumerating]
    }
    var itemVersion: NSFileProviderItemVersion {
        NSFileProviderItemVersion(contentVersion: Data([0]), metadataVersion: Data([canEdit ? 1 : 0]) + Data(name.utf8.prefix(100)))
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
    case .ReadOnly: return CocoaError(.fileWriteNoPermission)
    case .NotEmpty: return NSFileProviderError(.directoryNotEmpty)
    // A hidden file, or a name other devices cannot have. It stays on this device only.
    case .BadName: return NSFileProviderError(.excludedFromSync)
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
                let canEdit = try pool.catalog().about().canEdit
                let page = try pool.catalog().children(parent: parent, after: after, limit: UInt32(limit))
                seen.value.didEnumerate(page.items.map { Item($0, canEdit: canEdit) })
                seen.value.finishEnumerating(upTo: page.next.map { NSFileProviderPage(Data($0.utf8)) })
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
                let about = try pool.catalog().about()
                // What may be done in the top folder is not in the list of changes.
                seen.value.didUpdate(new.updated.map { Item($0, canEdit: about.canEdit) } + [Root(about)])
                if !new.deleted.isEmpty { seen.value.didDeleteItems(withIdentifiers: new.deleted.map(Item.identifier)) }
                seen.value.finishEnumeratingChanges(upTo: NSFileProviderSyncAnchor(new.anchor), moreComing: new.more)
            } catch { seen.value.finishEnumeratingWithError(report(error, .workingSet)) }
        }
    }
}

// MARK: Pools

/// One pool, shared by all extension objects in this process.
final class Pools: Sendable {
    static let work = DispatchQueue(label: "com.puddlefs.files", qos: .userInitiated, attributes: .concurrent)
    /// One at a time, so that two new items cannot both take a free name.
    static let edits = DispatchQueue(label: "com.puddlefs.files.edits", qos: .userInitiated)
    private static let all = Mutex<[String: Pools]>([:])

    private struct State {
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
            if pools.isEmpty { Turn.files.onAsk { Pools.stopAll() } }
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
        // Not kept: turning the pool off and on again gives it new keys.
        try Catalog.open(base: Self.base(), pool: id, keys: keys)
    }

    func item(_ identifier: NSFileProviderItemIdentifier) throws -> NSFileProviderItem {
        let about = try catalog().about()
        if identifier == .rootContainer { return Root(about) }
        return Item(try catalog().item(id: identifier.rawValue), canEdit: about.canEdit)
    }

    // MARK: Changes

    private func shown(_ item: FilesItem) throws -> NSFileProviderItem {
        Item(item, canEdit: try catalog().about().canEdit)
    }

    private static func id(_ identifier: NSFileProviderItemIdentifier) throws -> String {
        // Files are deleted at once. History keeps them.
        if identifier == .trashContainer { throw CocoaError(.featureUnsupported) }
        return identifier == .rootContainer ? "root" : identifier.rawValue
    }

    private static func modified(_ item: NSFileProviderItem) -> UInt64 {
        let date = (item.contentModificationDate ?? nil) ?? .now
        return UInt64(min(max(date.timeIntervalSince1970, 0), 253_402_300_799) * 1000)
    }

    /// iOS then renames one of the two.
    private func taken(_ parent: String, _ name: String) -> Error {
        guard let other = try? catalog().find(parent: parent, name: name), let item = try? shown(other)
        else { return NSFileProviderError(.serverUnreachable) }
        return NSError.fileProviderErrorForCollision(with: item)
    }

    func create(_ item: NSFileProviderItem, contents: URL?, options: NSFileProviderCreateItemOptions) throws -> NSFileProviderItem? {
        let (catalog, parent, name) = (try catalog(), try Self.id(item.parentItemIdentifier), item.filename)
        let type = item.contentType ?? .data
        // It could lead anywhere on another device.
        if type.conforms(to: .symbolicLink) { throw NSFileProviderError(.excludedFromSync) }
        let folder = type.conforms(to: .directory)
        if !folder && contents == nil {
            // iOS lost track of a file it has no contents of. Without a match it forgets it.
            guard options.contains(.mayAlreadyExist) else { throw CocoaError(.fileReadNoSuchFile) }
            return try catalog.find(parent: parent, name: name).flatMap { $0.folder ? nil : try shown($0) }
        }
        do {
            return try shown(catalog.create(parent: parent, name: name, modifiedMs: Self.modified(item), source: folder ? nil : contents?.path))
        } catch EngineError.Exists { throw taken(parent, name) }
    }

    func change(_ item: NSFileProviderItem, base: Data, fields: NSFileProviderItemFields, contents: URL?) throws -> NSFileProviderItem {
        let (catalog, id) = (try catalog(), item.itemIdentifier.rawValue)
        // Tags and dates only matter on this device.
        guard !fields.isDisjoint(with: [.contents, .filename, .parentItemIdentifier]) else { return try self.item(item.itemIdentifier) }
        let parent = fields.contains(.parentItemIdentifier) ? try Self.id(item.parentItemIdentifier) : nil
        let name = fields.contains(.filename) ? item.filename : nil
        // Without them iOS would take the edit for saved.
        if fields.contains(.contents) && contents == nil { throw CocoaError(.fileReadNoSuchFile) }
        let source = fields.contains(.contents) ? contents?.path : nil
        func save(_ parent: String?, _ name: String?) throws -> NSFileProviderItem {
            try shown(catalog.change(id: id, base: base, parent: parent, name: name, modifiedMs: Self.modified(item), source: source))
        }
        do {
            return try save(parent, name)
        } catch EngineError.Exists {
            throw taken(try parent ?? catalog.item(id: id).parent, item.filename)
        } catch EngineError.BadName {
            // Leaving it out of the pool would delete it for everyone. It keeps its old name
            // and place, which iOS then shows again.
            return try save(nil, nil)
        } catch EngineError.NotFound where source != nil {
            // iOS would now delete the only copy of this edit.
            return try shown(catalog.saveEdit(id: id, base: base, parent: (try? Self.id(item.parentItemIdentifier)) ?? "root",
                                              name: item.filename, modifiedMs: Self.modified(item), source: source!))
        } catch EngineError.NotFound where parent != nil {
            // Either the item is gone, or the folder it should go to.
            _ = try self.item(item.itemIdentifier)
            throw NSError.fileProviderErrorForNonExistentItem(withIdentifier: item.parentItemIdentifier)
        }
    }

    func delete(_ identifier: NSFileProviderItemIdentifier, base: Data, recursive: Bool) throws {
        do { try catalog().remove(id: identifier.rawValue, base: base, recursive: recursive) }
        catch EngineError.Unavailable {
            // It has changed since, and is shown again.
            throw NSError.fileProviderErrorForRejectedDeletion(of: try item(identifier))
        }
    }

    // MARK: Contents

    func fetch(_ identifier: NSFileProviderItemIdentifier, to file: URL, transfer: Transfer, progress: Foundation.Progress, ask: Bool) throws -> NSFileProviderItem {
        let catalog = try catalog()
        let before = try catalog.item(id: identifier.rawValue)
        progress.totalUnitCount = Int64(clamping: before.size)
        if try catalog.waitingContents(id: before.id, destination: file.path) { return try same(before, file) }
        let light = try take(transfer) { ask && !progress.isCancelled }
        defer { giveBack(transfer) }
        let timer = DispatchSource.makeTimerSource(queue: Self.work)
        timer.schedule(deadline: .now() + 0.25, repeating: 0.25)
        timer.setEventHandler { progress.completedUnitCount = Int64(clamping: transfer.progress().bytes) }
        timer.resume()
        defer { timer.cancel() }
        try light.fetch(catalog: catalog, item: before.id, destination: file.path, transfer: transfer)
        return try same(before, file)
    }

    /// The list may have changed in between. Never name the wrong version.
    private func same(_ before: FilesItem, _ file: URL) throws -> NSFileProviderItem {
        let after = try catalog().item(id: before.id)
        guard after.content == before.content else {
            try? FileManager.default.removeItem(at: file)
            throw NSFileProviderError(.serverUnreachable)
        }
        return try shown(after)
    }

    /// Opening takes the pool's lock, so hold it only while something is being fetched. iOS
    /// may suspend this process at any other time. The app may be finishing its work in the
    /// background. It closes the pools within seconds if asked, but not while it is on screen.
    private func take(_ transfer: Transfer, ask: () -> Bool) throws -> LightPool {
        let name = try catalog().about().name
        let end = ContinuousClock.now + .seconds(4)
        while true {
            do {
                return try state.withLock {
                    let light = try $0.light ?? LightPool.open(base: Self.base(), name: name, keys: keys, relay: relays)
                    $0.light = light
                    $0.transfers[ObjectIdentifier(transfer)] = transfer
                    return light
                }
            } catch EngineError.AlreadyRunning where ContinuousClock.now < end && ask() {
                Turn.app.ask()
                Thread.sleep(forTimeInterval: 0.25)
            }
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
