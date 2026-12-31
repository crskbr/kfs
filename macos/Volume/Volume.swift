// SPDX-License-Identifier: MPL-2.0
// The file system macOS loads for the socket of a running puddle. It only forwards: the pool logic is in puddle.
import FSKit
import Foundation
import os

private let log = Logger(subsystem: "io.kmbr.puddle.fs", category: "volume")

@main struct Module: UnaryFileSystemExtension {
    var fileSystem: FileSystem { FileSystem() }
}

private func posix(_ code: Int32) -> NSError { NSError(domain: NSPOSIXErrorDomain, code: Int(code)) }
private func posix(_ failure: Failure) -> NSError { posix(failure.errno) }

/// The socket of a running puddle, which is what gets mounted. Only one in the group container counts.
private func socket(_ resource: FSResource) -> (path: String, id: UUID)? {
    guard let url = (resource as? FSPathURLResource)?.url,
          let group = Bundle.main.object(forInfoDictionaryKey: "PuddleAppGroup") as? String,
          let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else { return nil }
    let name = url.lastPathComponent
    guard url.deletingLastPathComponent().resolvingSymlinksInPath().path == container.resolvingSymlinksInPath().path,
          name.hasSuffix(".sock"), name.utf8.count == 21, let number = UInt64(name.dropLast(5), radix: 16) else { return nil }
    let id = withUnsafeBytes(of: (number.bigEndian, UInt64(0))) { UUID(uuid: $0.load(as: uuid_t.self)) }
    return (container.appendingPathComponent(name).path, id)
}

final class FileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations {
    private let lock = NSLock()
    private var client: Client?

    func probeResource(resource: FSResource, replyHandler reply: @escaping (FSProbeResult?, (any Error)?) -> Void) {
        guard let (_, uuid) = socket(resource) else { return reply(.notRecognized, nil) }
        reply(.usable(name: "puddle", containerID: FSContainerIdentifier(uuid: uuid)), nil)
    }

    func loadResource(resource: FSResource, options: FSTaskOptions, replyHandler reply: @escaping (FSVolume?, (any Error)?) -> Void) {
        guard let (path, uuid) = socket(resource) else { return reply(nil, posix(EINVAL)) }
        let client: Client
        do {
            client = try Client(path: path)
        } catch {
            let code = (error as? Failure)?.errno ?? EIO
            log.error("cannot connect to puddle: \(code)")
            return reply(nil, posix(code))
        }
        client.send(.hello) { result in
            switch result {
            case .failure(let failure):
                log.error("hello failed: \(failure.errno)")
                client.close()
                reply(nil, posix(failure))
            case .success(let hello):
                guard hello.version == wireVersion, hello.root.id == wireRoot, hello.root.dir else {
                    log.error("puddle speaks another version: \(hello.version)")
                    client.close()
                    return reply(nil, posix(EPROTONOSUPPORT))
                }
                let volume = Volume(client: client, uuid: uuid, hello: hello)
                self.lock.lock()
                self.client = client
                self.lock.unlock()
                volume.refreshStatistics {
                    self.containerStatus = .ready
                    reply(volume, nil)
                }
            }
        }
    }

    func unloadResource(resource: FSResource, options: FSTaskOptions, replyHandler reply: @escaping ((any Error)?) -> Void) {
        lock.lock()
        client?.close()
        client = nil
        lock.unlock()
        reply(nil)
    }
}

/// Everything mutable is guarded by the volume's lock.
final class Item: FSItem {
    let id: UInt64
    let kind: Kind
    var isDir: Bool { kind == .folder }
    var attr: Attr
    var removed = false
    /// OPENs that puddle has answered and no CLOSE has undone.
    var opens = 0
    var cacheMode = FSVolume.DataCacheMode.none
    var coherency = FSVolume.KernelCacheCoherencyType.noCache

    init(_ attr: Attr) {
        id = attr.id
        kind = attr.kind
        self.attr = attr
        super.init()
    }

    var identifier: FSItem.Identifier { identify(id) }
}

private func identify(_ id: UInt64) -> FSItem.Identifier {
    id == wireRoot ? .rootDirectory : FSItem.Identifier(rawValue: id) ?? .invalid
}

private func type(_ kind: Kind) -> FSItem.ItemType {
    switch kind {
    case .file: .file
    case .folder: .directory
    case .link: .symlink
    }
}

private func describe(_ a: Attr, removed: Bool = false) -> FSItem.Attributes {
    let out = FSItem.Attributes()
    out.type = type(a.kind)
    out.mode = UInt32(a.dir ? S_IFDIR : a.kind == .link ? S_IFLNK : S_IFREG) | (a.mode & 0o7777)
    out.linkCount = removed ? 0 : a.dir ? 2 : 1
    out.uid = a.uid
    out.gid = a.gid
    out.flags = 0
    out.size = a.size
    out.allocSize = a.used
    out.fileID = identify(a.id)
    out.parentID = a.id == wireRoot ? .parentOfRoot : identify(a.parent)
    let time = timespec(tv_sec: Int(a.secs), tv_nsec: Int(a.nanos))
    out.modifyTime = time
    out.changeTime = time
    out.accessTime = time
    out.birthTime = time
    out.addedTime = time
    out.backupTime = time
    return out
}

final class Volume: FSVolume, FSVolume.Handler, FSVolume.ReadWriteHandler, FSVolume.DataCacheHandler {
    private let client: Client
    private let root: Item
    // Recursive in case FSKit calls back while a lookup is being answered.
    private let lock = NSRecursiveLock()
    private var items: [UInt64: Item]
    /// Ids being forgotten (true) or forgotten (false) since they were last looked up.
    private var forgotten: [UInt64: Bool] = [:]
    /// Ids written since the last synchronize.
    private var written: Set<UInt64> = []
    private var statistics = StatFS()
    private var statisticsAt = DispatchTime(uptimeNanoseconds: 1)
    private var refreshing = false
    private var closed = false

    init(client: Client, uuid: UUID, hello: Hello) {
        self.client = client
        root = Item(hello.root)
        items = [wireRoot: root]
        super.init(volumeID: FSVolume.Identifier(uuid: uuid), volumeName: FSFileName(string: hello.name))
        client.onPush { [weak self] in self?.receive($0) }
    }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    /// The one Item for this id while the kernel holds it. Call with the lock held.
    private func adopt(_ attr: Attr) -> Item {
        if let item = items[attr.id], item.kind == attr.kind {
            item.attr = attr
            return item
        }
        let item = Item(attr)
        items[attr.id] = item
        // A FORGET may have overtaken the request that returned this id. Asking again restarts its pushes.
        if forgotten[attr.id] == false {
            forgotten[attr.id] = nil
            client.send(.getattr(attr.id)) { _ in }
        }
        return item
    }

    private func update(_ item: Item, _ attr: Attr) -> FSItem.Attributes {
        locked {
            item.attr = attr
            return describe(attr, removed: item.removed)
        }
    }

    private func current(_ item: Item) -> FSItem.Attributes {
        locked { describe(item.attr, removed: item.removed) }
    }

    /// Call with the lock held.
    private func drop(_ item: Item) {
        item.removed = true
        if items[item.id] === item { items[item.id] = nil }
    }

    private func receive(_ push: Push) {
        let found: (Item, FSVolume.DataCacheMode, FSVolume.KernelCacheCoherencyType)? = locked {
            guard let item = items[push.id] else { return nil }
            if push.kind == .changed { return (item, item.cacheMode, item.coherency) }
            if item !== root { drop(item) }
            return (item, .none, .noCache)
        }
        guard let (item, mode, coherency) = found else { return }
        // Never .invalidate: that would discard mapped pages not yet written.
        let action: FSVolume.KernelCacheCoherencyAction = push.kind == .changed ? .pushInvalidate : .revoke
        if let error = setCacheState(for: item, cacheMode: mode, coherencyType: coherency, action: action) {
            log.error("cache update for item \(push.id) failed: \((error as NSError).code)")
        }
    }

    private func shutDown() {
        locked { closed = true }
        client.close()
    }

    // MARK: Volume

    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let c = FSVolume.SupportedCapabilities()
        c.supports64BitObjectIDs = true
        c.supports2TBFiles = true
        c.supportsFastStatFS = true
        c.supportsSymbolicLinks = true
        c.caseFormat = .sensitive
        return c
    }

    func refreshStatistics(_ done: @escaping () -> Void) {
        locked { refreshing = true }
        client.send(.statfs) { [self] result in
            locked {
                if case .success(let new) = result { statistics = new }
                statisticsAt = .now()
                refreshing = false
            }
            done()
        }
    }

    // The getter cannot wait, so it answers from the last STATFS and asks for the next one.
    var volumeStatistics: FSStatFSResult {
        let (s, stale) = locked { (statistics, !refreshing && DispatchTime.now() > statisticsAt + 2) }
        if stale { refreshStatistics {} }
        let out = FSStatFSResult(fileSystemTypeName: "puddle")
        out.blockSize = s.blockSize == 0 ? 4096 : Int(s.blockSize)
        out.ioSize = maxData
        out.totalBlocks = s.blocks
        out.freeBlocks = s.free
        out.availableBlocks = s.available
        out.usedBlocks = s.blocks >= s.free ? s.blocks - s.free : 0
        out.totalFiles = s.files
        out.freeFiles = s.freeFiles
        return out
    }

    var maximumLinkCount: Int { 1 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { true }
    var truncatesLongNames: Bool { false }
    var maximumFileSizeInBits: Int { 64 }
    var enableOpenUnlinkEmulation: Bool { false }

    func activateVolume(options: FSTaskOptions, replyHandler reply: @escaping (FSActivateResult?, (any Error)?) -> Void) {
        reply(FSActivateResult(rootItem: root), nil)
    }
    func deactivateVolume(options: FSDeactivateOptions, replyHandler reply: @escaping ((any Error)?) -> Void) {
        shutDown()
        reply(nil)
    }
    func mount(options: FSTaskOptions, replyHandler reply: @escaping ((any Error)?) -> Void) { reply(nil) }
    func unmount(replyHandler reply: @escaping () -> Void) {
        shutDown()
        reply()
    }

    func synchronize(flags: FSSyncFlags, replyHandler reply: @escaping ((any Error)?) -> Void) {
        let (ids, closed): (Set<UInt64>, Bool) = locked {
            defer { written = [] }
            return (written, self.closed)
        }
        // Every answered write is already in the work folder, so there is nothing left after unmount.
        if closed { return reply(nil) }
        let group = DispatchGroup()
        var failed: Failure?
        for id in ids {
            group.enter()
            client.send(.sync(id)) { [self] result in
                if case .failure(let failure) = result, failure.errno != ENOENT {
                    locked {
                        failed = failure
                        _ = written.insert(id)
                    }
                }
                group.leave()
            }
        }
        group.notify(queue: .global()) { [self] in reply(locked { failed }.map { posix($0) }) }
    }

    // MARK: Names

    func lookupItem(named name: FSFileName, in directory: FSItem, context: FSContext, replyHandler reply: @escaping (FSLookupItemResult?, (any Error)?) -> Void) {
        guard let directory = directory as? Item, let text = name.string else { return reply(nil, posix(EINVAL)) }
        client.send(.lookup(directory.id, text)) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let attr):
                // Answered under the lock so a reclaim cannot slip in between.
                locked {
                    let item = adopt(attr)
                    reply(FSLookupItemResult(foundItem: item, itemName: name, itemAttributes: describe(attr)), nil)
                }
            }
        }
    }

    /// Undo every OPEN of this item, then call `done`.
    private func release(_ item: Item, _ done: @escaping () -> Void) {
        let count: Int = locked {
            defer {
                item.opens = 0
                item.cacheMode = .none
                item.coherency = .noCache
            }
            return item.opens
        }
        let group = DispatchGroup()
        for _ in 0 ..< count {
            group.enter()
            client.send(.close(item.id)) { result in
                if case .failure(let failure) = result { log.error("close of item \(item.id) failed: \(failure.errno)") }
                group.leave()
            }
        }
        group.notify(queue: .global(), execute: done)
    }

    func reclaimItem(_ item: FSItem, replyHandler reply: @escaping ((any Error)?) -> Void) {
        guard let item = item as? Item, item !== root else { return reply(nil) }
        locked {
            // Refused when a lookup has returned the item again since the kernel let go of it.
            let reclaimed = item.tryReclaim { [self] in
                if items[item.id] === item { items[item.id] = nil }
                if items[item.id] == nil { forget(item.id) }
            }
            if reclaimed { release(item) {} }
        }
        reply(nil)
    }

    /// Call with the lock held.
    private func forget(_ id: UInt64) {
        forgotten[id] = true
        client.send(.forget(id)) { [self] _ in
            locked {
                if items[id] == nil {
                    forgotten[id] = false
                } else {
                    forgotten[id] = nil
                    client.send(.getattr(id)) { _ in }
                }
            }
        }
    }

    func createItem(named name: FSFileName, type: FSItem.ItemType, in directory: FSItem, attributes new: FSItem.SetAttributesRequest, context: FSContext, replyHandler reply: @escaping (FSCreateItemResult?, (any Error)?) -> Void) {
        guard let directory = directory as? Item, let text = name.string else { return reply(nil, posix(EINVAL)) }
        guard type == .file || type == .directory else { return reply(nil, posix(ENOTSUP)) }
        let folder = type == .directory
        let hasMode = new.isValid(.mode)
        let mode = hasMode ? new.mode & 0o7777 : folder ? 0o755 : 0o644
        new.consumedAttributes = hasMode ? .mode : []
        client.send(.create(directory.id, text, folder: folder, mode: mode)) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let made):
                let parent = update(directory, made.dir)
                locked {
                    let item = adopt(made.item)
                    reply(FSCreateItemResult(newItem: item, newItemName: name, newItemAttributes: describe(made.item), directoryAttributes: parent, freeSpace: nil), nil)
                }
            }
        }
    }

    func createSymbolicLink(named name: FSFileName, in directory: FSItem, attributes: FSItem.SetAttributesRequest, linkContents: FSFileName, context: FSContext, replyHandler reply: @escaping (FSCreateSymlinkResult?, (any Error)?) -> Void) {
        guard let directory = directory as? Item, let text = name.string, let target = linkContents.string else { return reply(nil, posix(EINVAL)) }
        attributes.consumedAttributes = []
        client.send(.symlink(directory.id, text, to: target)) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let made):
                let parent = update(directory, made.dir)
                locked {
                    let item = adopt(made.item)
                    reply(FSCreateSymlinkResult(newItem: item, newItemName: name, newItemAttributes: describe(made.item), directoryAttributes: parent, freeSpace: nil), nil)
                }
            }
        }
    }
    func createLink(to item: FSItem, named name: FSFileName, in directory: FSItem, context: FSContext, replyHandler reply: @escaping (FSCreateLinkResult?, (any Error)?) -> Void) {
        reply(nil, posix(ENOTSUP))
    }
    func readSymbolicLink(_ item: FSItem, context: FSContext, replyHandler reply: @escaping (FSReadSymlinkResult?, (any Error)?) -> Void) {
        guard let item = item as? Item else { return reply(nil, posix(EINVAL)) }
        client.send(.readlink(item.id)) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let link):
                reply(FSReadSymlinkResult(contents: FSFileName(string: link.target), symlinkAttributes: update(item, link.attr)), nil)
            }
        }
    }

    func renameItem(_ item: FSItem, inDirectory source: FSItem, named name: FSFileName, to newName: FSFileName, inDirectory destination: FSItem, overItem: FSItem?, context: FSContext, replyHandler reply: @escaping (FSRenameItemResult?, (any Error)?) -> Void) {
        guard let item = item as? Item, let source = source as? Item, let destination = destination as? Item,
              let from = name.string, let to = newName.string else { return reply(nil, posix(EINVAL)) }
        client.send(.rename(source.id, from, destination.id, to)) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let moved):
                let over: FSItem.Attributes? = locked {
                    guard let over = overItem as? Item, over !== item else { return nil }
                    drop(over)
                    return describe(over.attr, removed: true)
                }
                reply(FSRenameItemResult(newName: newName, renamedItemAttributes: update(item, moved.item),
                                         sourceDirectoryAttributes: update(source, moved.from),
                                         destinationDirectoryAttributes: update(destination, moved.to),
                                         overItemAttributes: over, freeSpace: nil), nil)
            }
        }
    }

    func removeItem(_ item: FSItem, named name: FSFileName, from directory: FSItem, context: FSContext, replyHandler reply: @escaping (FSRemoveItemResult?, (any Error)?) -> Void) {
        guard let item = item as? Item, let directory = directory as? Item, let text = name.string else { return reply(nil, posix(EINVAL)) }
        client.send(.remove(directory.id, text, item.id, folder: item.isDir)) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let gone):
                locked {
                    item.attr = gone.item
                    drop(item)
                }
                reply(FSRemoveItemResult(itemAttributes: current(item), directoryAttributes: update(directory, gone.dir), freeSpace: nil), nil)
            }
        }
    }

    // MARK: Attributes

    func getAttributes(_ wanted: FSItem.GetAttributesRequest, of item: FSItem, context: FSContext, replyHandler reply: @escaping (FSGetAttributesResult?, (any Error)?) -> Void) {
        guard let item = item as? Item else { return reply(nil, posix(EINVAL)) }
        client.send(.getattr(item.id)) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let attr): reply(FSGetAttributesResult(attributes: update(item, attr)), nil)
            }
        }
    }

    // Owner, flags and the other times are accepted and not kept, so that `cp -p` works.
    func setAttributes(_ new: FSItem.SetAttributesRequest, on item: FSItem, context: FSContext, replyHandler reply: @escaping (FSSetAttributesResult?, (any Error)?) -> Void) {
        guard let item = item as? Item else { return reply(nil, posix(EINVAL)) }
        var change = SetAttr()
        var consumed: FSItem.Attribute = []
        if new.isValid(.mode) {
            change.mode = new.mode & 0o7777
            consumed.insert(.mode)
        }
        if new.isValid(.size), item.kind == .file {
            change.size = new.size
            consumed.insert(.size)
        }
        if new.isValid(.modifyTime) {
            change.mtime = (Int64(new.modifyTime.tv_sec), UInt32(clamping: new.modifyTime.tv_nsec))
            consumed.insert(.modifyTime)
        }
        new.consumedAttributes = consumed
        let request: Request<Attr> = consumed.isEmpty ? .getattr(item.id) : .setattr(item.id, change)
        client.send(request) { [self] result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let attr):
                if change.size != nil { locked { _ = written.insert(item.id) } }
                reply(FSSetAttributesResult(attributes: update(item, attr), freeSpace: nil), nil)
            }
        }
    }

    // MARK: Folders

    // Cookies: 0 start, 1 after ".", 2 after "..", otherwise the id of the last entry packed.
    func enumerateDirectory(_ directory: FSItem, startingAt cookie: FSDirectoryCookie, verifier: FSDirectoryVerifier, attributes wanted: FSItem.GetAttributesRequest?, packer: FSDirectoryEntryPacker, context: FSContext, replyHandler reply: @escaping (FSEnumerateDirectoryResult?, (any Error)?) -> Void) {
        guard let directory = directory as? Item else { return reply(nil, posix(EINVAL)) }
        let done = { reply(FSEnumerateDirectoryResult(verifier: 1), nil) }
        let start = cookie.rawValue
        if wanted == nil {
            let parent = directory === root ? .rootDirectory : identify(locked { directory.attr.parent })
            if start == 0, !packer.packEntry(name: FSFileName(string: "."), itemType: .directory, itemID: directory.identifier,
                                             nextCookie: FSDirectoryCookie(1), attributes: nil) { return done() }
            if start <= 1, !packer.packEntry(name: FSFileName(string: ".."), itemType: .directory, itemID: parent,
                                             nextCookie: FSDirectoryCookie(2), attributes: nil) { return done() }
        }
        func page(after: UInt64) {
            client.send(.list(directory.id, after: after)) { result in
                switch result {
                case .failure(let failure): reply(nil, posix(failure))
                case .success(let list):
                    for entry in list.entries {
                        if !packer.packEntry(name: FSFileName(string: entry.name), itemType: type(entry.attr.kind),
                                             itemID: identify(entry.attr.id), nextCookie: FSDirectoryCookie(entry.attr.id),
                                             attributes: wanted == nil ? nil : describe(entry.attr)) { return done() }
                    }
                    if list.more, let last = list.entries.last { page(after: last.attr.id) } else { done() }
                }
            }
        }
        page(after: start > 2 ? start : 0)
    }

    // MARK: Contents

    func open(_ item: FSItem, modes: FSVolume.OpenModes, cacheMode: FSVolume.DataCacheMode, context: FSContext, replyHandler reply: @escaping (FSOpenItemResult?, (any Error)?) -> Void) {
        guard let item = item as? Item else { return reply(nil, posix(EINVAL)) }
        if item.isDir { return reply(FSOpenItemResult(grantedCoherency: .noCache), nil) }
        openOnServer(item, cacheMode) { result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let coherency): reply(FSOpenItemResult(grantedCoherency: coherency), nil)
            }
        }
    }

    func upgrade(_ item: FSItem, cacheMode: FSVolume.DataCacheMode, context: FSContext, replyHandler reply: @escaping (FSUpgradeItemResult?, (any Error)?) -> Void) {
        guard let item = item as? Item else { return reply(nil, posix(EINVAL)) }
        if item.isDir { return reply(FSUpgradeItemResult(grantedCoherency: .noCache), nil) }
        let held: FSVolume.KernelCacheCoherencyType? = locked { item.opens > 0 ? grant(item, cacheMode) : nil }
        if let held { return reply(FSUpgradeItemResult(grantedCoherency: held), nil) }
        // An upgrade after the close that released it needs an OPEN of its own.
        openOnServer(item, cacheMode) { result in
            switch result {
            case .failure(let failure): reply(nil, posix(failure))
            case .success(let coherency): reply(FSUpgradeItemResult(grantedCoherency: coherency), nil)
            }
        }
    }

    private func openOnServer(_ item: Item, _ mode: FSVolume.DataCacheMode, _ done: @escaping (Result<FSVolume.KernelCacheCoherencyType, Failure>) -> Void) {
        client.send(.open(item.id)) { [self] result in
            done(result.map {
                locked {
                    item.opens += 1
                    return grant(item, mode)
                }
            })
        }
    }

    /// Never write-back: a write must reach puddle before it returns, or a remote change could be overwritten.
    private func grant(_ item: Item, _ mode: FSVolume.DataCacheMode) -> FSVolume.KernelCacheCoherencyType {
        item.cacheMode = mode
        switch mode {
        case .readWithCache: item.coherency = .readCache
        case .readWriteWithCache: item.coherency = .writeThrough
        default: item.coherency = .noCache
        }
        return item.coherency
    }

    func close(_ item: FSItem, context: FSContext, replyHandler reply: @escaping () -> Void) {
        guard let item = item as? Item else { return reply() }
        release(item, reply)
    }

    func read(from item: FSItem, at offset: off_t, length: Int, into buffer: FSMutableFileDataBuffer, replyHandler reply: @escaping (FSReadFileResult?, (any Error)?) -> Void) {
        guard let item = item as? Item, offset >= 0 else { return reply(nil, posix(EINVAL)) }
        let wanted = max(0, min(length, Int(buffer.length)))
        func finish(_ done: Int) { reply(FSReadFileResult(bytesRead: done, itemAttributes: current(item)), nil) }
        func more(_ done: Int) {
            let at = UInt64(offset) + UInt64(done)
            client.send(.read(item.id, at, min(wanted - done, maxData))) { [self] result in
                switch result {
                case .failure(let failure):
                    if done > 0 { finish(done) } else { reply(nil, posix(failure)) }
                case .success(let part):
                    _ = buffer.withUnsafeMutableBytes { out in
                        part.data.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: out[done...]))
                    }
                    _ = update(item, part.attr)
                    let total = done + part.data.count
                    if part.data.isEmpty || total >= wanted || at + UInt64(part.data.count) >= part.attr.size { finish(total) } else { more(total) }
                }
            }
        }
        if wanted == 0 { finish(0) } else { more(0) }
    }

    func write(contents: Data, to item: FSItem, at offset: off_t, replyHandler reply: @escaping (FSWriteFileResult?, (any Error)?) -> Void) {
        guard let item = item as? Item, offset >= 0 else { return reply(nil, posix(EINVAL)) }
        func finish(_ done: Int) { reply(FSWriteFileResult(bytesWritten: done, itemAttributes: current(item), freeSpace: nil), nil) }
        func more(_ done: Int) {
            let count = min(contents.count - done, maxData)
            let start = contents.startIndex + done
            client.send(.write(item.id, UInt64(offset) + UInt64(done), contents[start ..< start + count])) { [self] result in
                switch result {
                case .failure(let failure):
                    if done > 0 { finish(done) } else { reply(nil, posix(failure)) }
                case .success(let attr):
                    locked {
                        item.attr = attr
                        _ = written.insert(item.id)
                    }
                    if done + count == contents.count { finish(contents.count) } else { more(done + count) }
                }
            }
        }
        if contents.isEmpty { finish(0) } else { more(0) }
    }
}
