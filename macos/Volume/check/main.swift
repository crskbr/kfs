// SPDX-License-Identifier: MPL-2.0
// puddle-check <socket>: every operation against a live puddle, for the tests. Exits 1 at the first mismatch.
import Foundation

func die(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

guard CommandLine.arguments.count == 2 else { die("usage: puddle-check <socket>") }
let client: Client
do { client = try Client(path: CommandLine.arguments[1]) } catch { die("connect: \(error)") }

func attempt<T>(_ request: Request<T>) -> Result<T, Failure> {
    let answered = DispatchSemaphore(value: 0)
    var result: Result<T, Failure>?
    client.send(request) {
        result = $0
        answered.signal()
    }
    answered.wait()
    return result!
}
@discardableResult func call<T>(_ what: String, _ request: Request<T>) -> T {
    switch attempt(request) {
    case .success(let value): return value
    case .failure(let failure): die("\(what): \(String(cString: strerror(failure.errno)))")
    }
}
func refused<T>(_ what: String, _ request: Request<T>, _ errno: Int32) {
    guard case .failure(let failure) = attempt(request), failure.errno == errno else { die("\(what): expected errno \(errno)") }
}
func expect(_ condition: Bool, _ what: String) {
    if !condition { die(what) }
}
func ok(_ what: String) { print("ok \(what)") }

func list(_ dir: UInt64) -> [Entry] {
    var all: [Entry] = []
    while true {
        let page = call("list", .list(dir, after: all.last?.attr.id ?? 0))
        all += page.entries
        if !page.more { return all }
        expect(!page.entries.isEmpty, "list: more without entries")
    }
}
func read(_ id: UInt64, _ size: Int) -> Data {
    var all = Data()
    while true {
        // Asking past the end checks that reads are clamped.
        let part = call("read", .read(id, UInt64(all.count), maxData))
        all += part.data
        if part.data.isEmpty { break }
        expect(all.count <= size, "read: longer than the file")
    }
    return all
}

let hello = call("hello", .hello)
expect(hello.version == wireVersion, "hello: version \(hello.version)")
expect(hello.root.id == wireRoot && hello.root.dir, "hello: root")
ok("hello")

let stat = call("statfs", .statfs)
expect(stat.blockSize > 0 && stat.free <= stat.blocks, "statfs: values")
ok("statfs")

let folderName = "check-\(getpid())"
let folder = call("create folder", .create(wireRoot, folderName, folder: true, mode: 0o755))
expect(folder.item.dir && folder.item.parent == wireRoot && folder.item.id >= 16 && folder.dir.id == wireRoot, "create folder: attributes")
refused("create again", .create(wireRoot, folderName, folder: true, mode: 0o755), EEXIST)
let dir = folder.item.id
let made = call("create file", .create(dir, "file", folder: false, mode: 0o644))
expect(!made.item.dir && made.item.size == 0 && made.item.parent == dir, "create file: attributes")
let file = made.item.id
expect(call("lookup", .lookup(dir, "file")).id == file, "lookup: id")
refused("lookup missing", .lookup(dir, "missing"), ENOENT)
ok("create and lookup")

let content = Data((0 ..< 3 << 20).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ $0 >> 8) })
call("open", .open(file))
var at = 0
while at < content.count {
    let count = min(700_000, content.count - at)
    let attr = call("write", .write(file, UInt64(at), content[at ..< at + count]))
    at += count
    expect(attr.size == UInt64(at), "write: size \(attr.size), expected \(at)")
}
call("sync", .sync(file))
call("close", .close(file))
ok("write 3 MiB")

call("open", .open(file))
expect(read(file, content.count) == content, "read: contents differ")
call("close", .close(file))
ok("read back")

expect(list(wireRoot).contains { $0.name == folderName && $0.attr.id == dir }, "list: folder missing from root")
expect(list(dir).map(\.name) == ["file"], "list: folder contents")
ok("list")

let moved = call("rename", .rename(dir, "file", dir, "renamed"))
expect(moved.item.id == file && moved.from.id == dir && moved.to.id == dir, "rename: attributes")
refused("lookup old name", .lookup(dir, "file"), ENOENT)
expect(call("lookup new name", .lookup(dir, "renamed")).id == file, "rename: id changed")
ok("rename")

let link = call("symlink", .symlink(dir, "link", to: "renamed"))
expect(link.item.kind == .link && link.item.size == 7 && link.item.parent == dir && link.dir.id == dir, "symlink: attributes")
let led = call("readlink", .readlink(link.item.id))
expect(led.target == "renamed" && led.attr == link.item, "readlink: \(led)")
expect(list(dir).contains { $0.name == "link" && $0.attr.kind == .link }, "list: link missing")
refused("symlink over a name", .symlink(dir, "renamed", to: "link"), EEXIST)
refused("symlink out of the pool", .symlink(dir, "out", to: "../../x"), EACCES)
refused("symlink to a private name", .symlink(dir, "out", to: "../.Trash/x"), EACCES)
refused("open a link", .open(link.item.id), EINVAL)
refused("readlink of a file", .readlink(file), EINVAL)
let mine = call("private symlink", .symlink(dir, "._link", to: "/anywhere"))
expect(call("private readlink", .readlink(mine.item.id)).target == "/anywhere", "private readlink")
refused("share a private link", .rename(dir, "._link", dir, "out"), EXDEV)
call("remove link", .remove(dir, "link", link.item.id, folder: false))
call("remove private link", .remove(dir, "._link", mine.item.id, folder: false))
expect(list(dir).map(\.name) == ["renamed"], "remove link: still listed")
ok("symbolic links")

let set = call("setattr", .setattr(file, SetAttr(mode: 0o600, size: 100, mtime: (1_000_000_000, 5))))
// puddle keeps only whether a file is executable, and times to the millisecond.
expect(set.mode == 0o644 && set.size == 100 && set.secs == 1_000_000_000 && set.nanos == 0, "setattr: attributes")
expect(call("getattr", .getattr(file)) == set, "getattr: differs from setattr")
ok("setattr")

refused("remove wrong id", .remove(dir, "renamed", file + 1_000_000, folder: false), ESTALE)
refused("remove folder as file", .remove(wireRoot, folderName, dir, folder: false), EISDIR)
refused("remove file as folder", .remove(dir, "renamed", file, folder: true), ENOTDIR)
call("open", .open(file))
expect(call("remove", .remove(dir, "renamed", file, folder: false)).item.id == file, "remove: attributes")
refused("lookup removed", .lookup(dir, "renamed"), ENOENT)
expect(read(file, 100) == content.prefix(100), "read removed: contents differ")
call("close", .close(file))
call("forget", .forget(file))
ok("open, remove, read")

call("remove folder", .remove(wireRoot, folderName, dir, folder: true))
expect(!list(wireRoot).contains { $0.name == folderName }, "remove: folder still listed")
ok("remove")
client.close()
