// SPDX-License-Identifier: MPL-2.0
// The messages between this extension and puddle. All integers are big endian.
import Foundation

let wireVersion: UInt32 = 2
let wireRoot: UInt64 = 1
let maxFrame = 2 << 20 + 64 << 10
let maxData = 1 << 20

struct Failure: Error, Equatable {
    let errno: Int32
    init(_ errno: Int32) { self.errno = errno }
}
struct Malformed: Error {}

struct Writer {
    var data = Data()
    mutating func int<T: FixedWidthInteger>(_ value: T) { withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) } }
    mutating func bytes(_ value: Data) {
        int(UInt32(clamping: value.count))
        data.append(value)
    }
    mutating func str(_ value: String) { bytes(Data(value.utf8)) }
}

struct Reader {
    let data: Data
    private var at = 0
    init(_ data: Data) { self.data = data }
    var left: Int { data.count - at }
    mutating func take(_ count: Int) throws -> Data {
        guard count >= 0, count <= left else { throw Malformed() }
        let start = data.startIndex + at
        at += count
        return data[start ..< start + count]
    }
    mutating func int<T: FixedWidthInteger>(_: T.Type = T.self) throws -> T {
        try take(MemoryLayout<T>.size).reduce(0) { $0 << 8 | T(truncatingIfNeeded: $1) }
    }
    mutating func bytes() throws -> Data { try take(Int(try int(UInt32.self))) }
    mutating func str() throws -> String {
        guard let s = String(data: try bytes(), encoding: .utf8) else { throw Malformed() }
        return s
    }
    mutating func flag() throws -> Bool {
        let value: UInt8 = try int()
        guard value <= 1 else { throw Malformed() }
        return value == 1
    }
    func end() throws { guard left == 0 else { throw Malformed() } }
}

enum Kind: UInt8 { case file = 0, folder = 1, link = 2 }

struct Attr: Equatable {
    var id: UInt64, parent: UInt64, kind: Kind, mode: UInt32, uid: UInt32, gid: UInt32
    var size: UInt64, used: UInt64, secs: Int64, nanos: UInt32
    init(_ r: inout Reader) throws {
        id = try r.int(); parent = try r.int()
        guard let kind = Kind(rawValue: try r.int()) else { throw Malformed() }
        self.kind = kind
        mode = try r.int(); uid = try r.int(); gid = try r.int()
        size = try r.int(); used = try r.int(); secs = try r.int(); nanos = try r.int()
        guard id > 0, nanos < 1_000_000_000 else { throw Malformed() }
    }
    var dir: Bool { kind == .folder }
}

struct Hello { let version: UInt32, name: String, root: Attr }
struct StatFS {
    var blockSize: UInt32 = 4096
    var blocks: UInt64 = 0, free: UInt64 = 0, available: UInt64 = 0, files: UInt64 = 0, freeFiles: UInt64 = 0
}
struct Entry { let name: String, attr: Attr }
struct Page { let more: Bool, entries: [Entry] }

struct SetAttr {
    var mode: UInt32?
    var size: UInt64?
    var mtime: (secs: Int64, nanos: UInt32)?
}

struct Push {
    enum Kind: UInt8 { case changed = 1, gone = 2 }
    let kind: Kind, id: UInt64
}

/// One operation: what to send and how to read the answer.
struct Request<Answer> {
    let op: UInt8
    let body: Data
    let decode: (inout Reader) throws -> Answer

    init(_ op: UInt8, _ encode: (inout Writer) -> Void, _ decode: @escaping (inout Reader) throws -> Answer) {
        var w = Writer()
        encode(&w)
        self.op = op
        body = w.data
        self.decode = decode
    }
}

private func nothing(_: inout Reader) {}
private func attr(_ r: inout Reader) throws -> Attr { try Attr(&r) }

extension Request where Answer == Hello {
    static var hello: Self {
        Self(1, { $0.int(wireVersion) }) { r in
            Hello(version: try r.int(), name: try r.str(), root: try Attr(&r))
        }
    }
}

extension Request where Answer == Attr {
    static func lookup(_ dir: UInt64, _ name: String) -> Self { Self(2, { $0.int(dir); $0.str(name) }, attr) }
    static func getattr(_ id: UInt64) -> Self { Self(3, { $0.int(id) }, attr) }
    static func setattr(_ id: UInt64, _ new: SetAttr) -> Self {
        Self(4, { w in
            w.int(id)
            w.int(UInt8((new.mode != nil ? 1 : 0) | (new.size != nil ? 2 : 0) | (new.mtime != nil ? 4 : 0)))
            w.int(new.mode ?? 0)
            w.int(new.size ?? 0)
            w.int(new.mtime?.secs ?? 0)
            w.int(new.mtime?.nanos ?? 0)
        }, attr)
    }
    static func write(_ id: UInt64, _ offset: UInt64, _ data: Data) -> Self { Self(11, { $0.int(id); $0.int(offset); $0.bytes(data) }, attr) }
}

extension Request where Answer == (item: Attr, dir: Attr) {
    static func create(_ dir: UInt64, _ name: String, folder: Bool, mode: UInt32) -> Self {
        Self(5, { $0.int(dir); $0.str(name); $0.int(UInt8(folder ? 1 : 0)); $0.int(mode) }) { r in (try Attr(&r), try Attr(&r)) }
    }
    static func symlink(_ dir: UInt64, _ name: String, to target: String) -> Self {
        Self(16, { $0.int(dir); $0.str(name); $0.str(target) }) { r in (try Attr(&r), try Attr(&r)) }
    }
    static func remove(_ dir: UInt64, _ name: String, _ id: UInt64, folder: Bool) -> Self {
        Self(6, { $0.int(dir); $0.str(name); $0.int(id); $0.int(UInt8(folder ? 1 : 0)) }) { r in (try Attr(&r), try Attr(&r)) }
    }
}

extension Request where Answer == (item: Attr, from: Attr, to: Attr) {
    static func rename(_ from: UInt64, _ name: String, _ to: UInt64, _ newName: String) -> Self {
        Self(7, { $0.int(from); $0.str(name); $0.int(to); $0.str(newName) }) { r in (try Attr(&r), try Attr(&r), try Attr(&r)) }
    }
}

extension Request where Answer == Void {
    static func open(_ id: UInt64) -> Self { Self(8, { $0.int(id) }, nothing) }
    static func close(_ id: UInt64) -> Self { Self(9, { $0.int(id) }, nothing) }
    static func sync(_ id: UInt64) -> Self { Self(12, { $0.int(id) }, nothing) }
    static func forget(_ id: UInt64) -> Self { Self(15, { $0.int(id) }, nothing) }
}

extension Request where Answer == (attr: Attr, data: Data) {
    static func read(_ id: UInt64, _ offset: UInt64, _ length: Int) -> Self {
        Self(10, { $0.int(id); $0.int(offset); $0.int(UInt32(clamping: length)) }) { r in
            let answer = (try Attr(&r), try r.bytes())
            guard answer.1.count <= length else { throw Malformed() }
            return answer
        }
    }
}

extension Request where Answer == (attr: Attr, target: String) {
    static func readlink(_ id: UInt64) -> Self { Self(17, { $0.int(id) }) { r in (try Attr(&r), try r.str()) } }
}

extension Request where Answer == Page {
    static func list(_ dir: UInt64, after: UInt64) -> Self {
        Self(13, { $0.int(dir); $0.int(after) }) { r in
            let more = try r.flag()
            var last = after
            var entries: [Entry] = []
            for _ in 0 ..< (try r.int(UInt32.self)) {
                let entry = Entry(name: try r.str(), attr: try Attr(&r))
                // An id that does not advance would make enumeration loop.
                guard entry.attr.id > last else { throw Malformed() }
                last = entry.attr.id
                entries.append(entry)
            }
            return Page(more: more, entries: entries)
        }
    }
}

extension Request where Answer == StatFS {
    static var statfs: Self {
        Self(14, { _ in }) { r in
            StatFS(blockSize: try r.int(), blocks: try r.int(), free: try r.int(), available: try r.int(), files: try r.int(), freeFiles: try r.int())
        }
    }
}
