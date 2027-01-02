// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreServices
import Darwin
import Foundation
import SwiftUI

struct PuddleStatus: Decodable {
    let version: String?
    let build: UInt64?
    let older: Bool?

    var description: String {
        guard let version else { return "Older than the first Puddle version that reports its build" }
        let detail: String
        if let build, build > 0, build < 253_402_300_800 { // Before year 10000.
            let date = Date(timeIntervalSince1970: TimeInterval(build))
            detail = "built " + date.formatted(date: .abbreviated, time: .omitted)
        } else {
            detail = "unknown build"
        }
        return "Puddle \(version) (\(detail))" + (older == true ? ", older version" : "")
    }
}

struct Peer: Decodable, Identifiable {
    let id: String
    let puddle: PuddleStatus?
    let name: String
    /// "admin", "editor", "reader" or "storage".
    let role: String
    let online: Bool
    let connection: String?
    /// Whether this device may remove it.
    let removable: Bool
    /// Its invite was no longer valid when it joined, so it cannot read the files.
    /// Missing from older versions of puddle.
    let withheld: Bool?
    /// Who removed it, if that does not count and has to be done again.
    let removalUndone: String?
    let files: Int
    let stable: Bool?
    let keeper: Bool?
}

struct TransferSample: Decodable {
    let pid: UInt32
    let sample: UInt64
    let downloaded: UInt64
    let downloads: [DownloadProgress]
}

struct DownloadProgress: Decodable, Identifiable {
    let id: UInt64
    let verified: UInt64
    let total: UInt64

    var fraction: Double { Double(verified) / Double(total) }
}

struct TransferStatus {
    let bytesPerSecond: Double?
    let downloads: [DownloadProgress]
    let secondsRemaining: [UInt64: Double]

    init(current: TransferSample, previous: TransferSample?) {
        downloads = current.downloads.filter { $0.total > 0 && $0.verified < $0.total }
        var interval: Double?
        if let previous, current.pid == previous.pid, current.sample > previous.sample,
           current.sample - previous.sample <= 6_000 {
            interval = Double(current.sample - previous.sample) / 1_000
        }

        func rate(_ now: UInt64?, _ before: UInt64?) -> Double? {
            guard let interval, let now, let before, now > before else { return nil }
            return Double(now - before) / interval
        }

        bytesPerSecond = rate(current.downloaded, previous?.downloaded)
        let prior = Dictionary((previous?.downloads ?? []).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var estimates: [UInt64: Double] = [:]
        for download in downloads {
            guard let old = prior[download.id], old.total == download.total,
                  let speed = rate(download.verified, old.verified) else { continue }
            estimates[download.id] = Double(download.total - download.verified) / speed
        }
        secondsRemaining = estimates
    }
}

struct PoolStatus: Decodable {
    let transfer: TransferSample?
    let updated: UInt64?
    /// This device, as other members see it.
    let id: String
    let puddle: PuddleStatus?
    let device: String
    /// Nil until an admin has let this device into the pool.
    let role: String?
    /// Why this device is not taking part (yet).
    let waiting: String?
    /// Something to know about this device, which takes part all the same.
    let notice: String?
    /// Made in the console, which also manages its devices and their settings.
    let governed: Bool?
    let files: Int
    let uptime: Int
    let shared: Int
    let mount: String?
    /// Whether puddle is set to mount the pool. Nil when that cannot be changed here: the puddle in
    /// Terminal decides or is older, or this Mac cannot read the pool.
    let mountOn: Bool?
    let peers: [Peer]
    // Missing from older versions of puddle, so optional.
    let conflicts: Int?
    let onlyHere: Int?
    let lastCopies: Int?
    let unindexed: Int?
    let unavailable: Int?
    let damaged: Int?
    let replicas: Int?
    let mode: String?
    let availability: Availability?
    let copies: Copies?

    struct Copies: Decodable {
        let target: Int
        let shortItems: Int
        let shortBytes: UInt64?
        var short: Bool { shortItems > 0 || (shortBytes ?? 0) > 0 }
        let usableCapacity: UInt64
    }
    let usedBytes: UInt64?
    let inventory: Inventory?

    struct Inventory: Decodable {
        let held: Int
        let needsBackup: Int
    }

    let cacheLimit: Int?
    /// Whether the user set a space limit. Missing from older versions of puddle.
    let cacheLimited: Bool?
    /// Older daemons report offload instead of availability.
    let offload: Bool?
    /// Days old versions are kept in this pool. Nil means forever.
    let historyDays: Int?
    /// Files deleted on this Mac before puddle stopped to ask. Nil while it has not.
    let deletesPaused: Int?
    let overwritesPaused: Int?

    var deviceAvailability: Availability {
        availability ?? (offload == true ? .unstable : .stable)
    }
}

/// `puddle up --status --json`: whether this Mac is signed in to the console.
struct ConsoleLink: Decodable, Equatable {
    static let console = URL(string: "https://console.puddlefs.com")!

    let linked: Bool
    /// The console removed this Mac. Missing when it did not.
    let ended: Bool?
    let url: String?

    /// Where to manage this Mac: its own console, if that is not the usual one.
    var page: URL { url.flatMap(Self.webPage) ?? Self.console }

    private static func webPage(_ text: String) -> URL? {
        guard let url = URL(string: text), url.scheme == "https", url.host() != nil else { return nil }
        return url
    }

    /// The page to approve this Mac on, from a line of `puddle up --json`. The service chose
    /// it, so nothing but a page of the console itself is opened.
    static func approvalPage(from line: String) -> URL? {
        struct Line: Decodable { let link: String }
        guard let text = try? JSONDecoder().decode(Line.self, from: Data(line.utf8)).link,
              let url = webPage(text), url.host() == console.host(), url.port == nil, url.user() == nil,
              url.path().hasPrefix("/d/") else { return nil }
        return url
    }
}

/// One entry of `puddle pools --json`.
struct Pool: Decodable, Identifiable {
    let name: String
    /// Missing while the pool is starting or has failed.
    let status: PoolStatus?
    let lowDisk: Bool?
    let error: String?
    var id: String { name }
    var folder: URL? { status?.mount.map { URL(fileURLWithPath: $0, isDirectory: true) } }
    /// The user unmounted it. It keeps running, and may still be mounted while files in it are open.
    var unmounted: Bool { status?.mountOn == false }
    /// The Puddle file system extension is off, so puddle cannot mount the pool yet. puddle retries by itself.
    var waitsForExtension: Bool { error?.contains("turn on the Puddle file system extension") == true }
}

/// One entry exposed in the shared read-only Puddle root volume (`puddle root status --json`).
struct RootEntry: Decodable, Identifiable, Equatable {
    let name: String
    let kind: String
    let target: String?
    let pool: String?
    var id: String { name }
}

/// Add the shared volume once. Removing it in Finder is a user preference.
actor FinderFavorite {
    private let key = "addedSharedVolumeToFavorites"
    private var attempted = false
    private let defaults: UserDefaults
    private let insert: @Sendable (URL) -> Bool

    init(suite: String? = nil, insert: @escaping @Sendable (URL) -> Bool = { FinderFavorite.insertIfMissing($0) }) {
        defaults = suite.map { UserDefaults(suiteName: $0)! } ?? .standard
        self.insert = insert
    }

    func add(_ folder: URL, manually: Bool = false) -> Bool {
        if !manually && (attempted || defaults.bool(forKey: key)) { return true }
        attempted = true
        guard insert(folder) else { return false }
        defaults.set(true, forKey: key)
        return true
    }

    // SharedFileList is deprecated. Keep this best-effort and never edit Finder's files.
    private static func insertIfMissing(_ folder: URL) -> Bool {
        guard let list = LSSharedFileListCreate(nil, kLSSharedFileListFavoriteItems.takeUnretainedValue(), nil)?.takeRetainedValue(),
              let items = LSSharedFileListCopySnapshot(list, nil)?.takeRetainedValue() as? [LSSharedFileListItem] else { return false }
        let flags = UInt32(kLSSharedFileListNoUserInteraction | kLSSharedFileListDoNotMountVolumes)
        for item in items {
            if let url = LSSharedFileListItemCopyResolvedURL(item, flags, nil)?.takeRetainedValue() as URL?,
               url.standardizedFileURL.path == folder.standardizedFileURL.path { return true }
        }
        return PuddleAppendFavorite(list, folder as CFURL)
    }
}

/// Live status of the shared Puddle root volume (`puddle root status --json`).
struct RootStatus: Decodable, Equatable {
    let enabled: Bool
    let mounted: Bool
    let path: String
    let error: String?
    let entries: [RootEntry]

    var folder: URL? { mounted ? URL(fileURLWithPath: path, isDirectory: true) : nil }
    var waitsForExtension: Bool { error?.contains("turn on the Puddle file system extension") == true }

    static func toggleArguments(enabled: Bool) -> [String] {
        ["root", enabled ? "on" : "off"]
    }
}

/// What `puddle create --json` prints. The code is shown once and never kept.
struct NewPool: Decodable, Identifiable {
    let name: String
    let recovery: String
    var id: String { name }
}

/// One file in `puddle history --json`: a version replaced, or a file deleted.
struct FileChange: Decodable, Identifiable {
    let path: String
    let deleted: Bool
    let version: String
    let size: Int
    /// Milliseconds since 1970.
    let replaced: Int
    let replacedBy: String
    var id: String { path }
}

struct HistoryReply: Decodable {
    let files: [FileChange]
}

struct CommandError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

extension CommandError {
    /// What puddle wrote before it failed. The first line is the message; technical causes follow it.
    init(output: String) {
        var text = output.split(separator: "\n").first.map(String.init) ?? ""
        if text.hasPrefix("Error: ") { text.removeFirst(7) }
        message = text.isEmpty ? "puddle failed" : text
    }
}

/// Roles a device can be given, in the order the app offers them.
enum DeviceRole: String, CaseIterable, Identifiable, Decodable {
    case editor, reader, storage, admin
    var id: String { rawValue }

    var title: String { rawValue.capitalized }

    var detail: String {
        switch self {
        case .editor: return "Can read files and change them."
        case .reader: return "Can read files, but not change them."
        case .storage: return "Holds encrypted copies it cannot read."
        case .admin: return "Can also invite and remove devices."
        }
    }
}

enum Availability: String, Decodable {
    case stable, unstable
}

/// How `--cache` is passed to `puddle set`.
enum CacheSetting: Equatable {
    case bytes(Int)
    case `default`

    var argument: String {
        switch self {
        case .bytes(let n): return String(n)
        case .default: return "default"
        }
    }
}

/// Editable values in the settings sheet, used to decide what changed on Save.
struct PoolSettings: Equatable {
    static let gigabyte = 1_073_741_824.0

    var gb: Double
    var limitSpace: Bool
    var copies: Int
    var availability: Availability
    var history: Int

    /// True when saving `self` over `original` sends `--cache <bytes>` using `gb`.
    func sendsCacheBytes(from original: PoolSettings) -> Bool {
        if availability == .unstable {
            return limitSpace && (!original.limitSpace || gb != original.gb)
        }
        return gb != original.gb
    }

    /// The `--cache` value to send when saving `self` over `original`, or nil to leave it untouched.
    func cacheChange(from original: PoolSettings) -> CacheSetting? {
        if availability == .unstable && !limitSpace {
            return (original.availability != .unstable || original.limitSpace) ? .default : nil
        }
        return sendsCacheBytes(from: original) ? .bytes(Int(gb * Self.gigabyte)) : nil
    }
}

extension PoolSettings {
    init(status: PoolStatus?) {
        availability = status?.deviceAvailability ?? .stable
        gb = Double(status?.cacheLimit ?? 0) / Self.gigabyte
        limitSpace = status?.cacheLimited ?? false
        copies = status?.mode == "extend" ? 0 : status?.copies?.target ?? (status?.mode == nil ? 2 : status?.replicas ?? 2)
        history = status?.historyDays ?? 0
    }
}

/// Creating a pool defaults to two copies, and zero is Extend. The sheet confirms any reduction first.
func storageArguments(copies: Int, previous: Int = 2) -> [String] {
    guard copies != previous else { return [] }
    var args = copies == 0 ? ["--mode", "extend"] : ["--mode", "replicate", "--replicas", String(copies)]
    // One copy always needs it, also when that is one more than before.
    if copies < previous || copies == 1 { args.append("--acknowledge-risk") }
    return args
}

/// Arguments of `puddle set` that change `original` into `updated`. Empty when nothing changed.
func settingsArguments(pool: String, from original: PoolSettings, to updated: PoolSettings) -> [String] {
    var changes: [String] = []
    if let cache = updated.cacheChange(from: original) { changes += ["--cache", cache.argument] }
    changes += storageArguments(copies: updated.copies, previous: original.copies)
    if updated.availability != original.availability { changes += ["--availability", updated.availability.rawValue] }
    if updated.history != original.history {
        changes += ["--history", updated.history == 0 ? "forever" : String(updated.history)]
    }
    return changes.isEmpty ? [] : ["--pool=\(pool)", "set"] + changes
}

/// "Editor" for "editor", and "waiting" while a device has no role yet.
func roleTitle(_ role: String?) -> String {
    guard let role else { return "waiting" }
    return DeviceRole(rawValue: role)?.title ?? role
}

/// "3 hours ago" for a time in milliseconds since 1970.
func timeAgo(_ ms: Int, now: Date = Date()) -> String {
    let formatter = RelativeDateTimeFormatter()
    formatter.unitsStyle = .full
    formatter.dateTimeStyle = .named
    return formatter.localizedString(for: Date(timeIntervalSince1970: Double(ms) / 1000), relativeTo: now)
}

/// The recovery code in lines of four groups, so it fits in a window. The text of the code is unchanged.
func codeLines(_ code: String) -> String {
    let groups = code.split(separator: "-")
    return stride(from: 0, to: groups.count, by: 4)
        .map { groups[$0..<min($0 + 4, groups.count)].joined(separator: "-") }
        .joined(separator: "\n")
}

func copyToClipboard(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}

/// The /puddle synthetic link is a system-wide manifest entry, but its destination is
/// deliberately the current user's default shared root. Keep planning separate from
/// authorization so tests can exercise conflicts without touching /etc.
enum RootShortcutManifest {
    static let linkName = "puddle"
    static let managedName = "com.puddlefs.root"

    static func data(target: URL) throws -> Data {
        let path = target.standardizedFileURL.path
        guard path.hasPrefix("/"), !path.contains("\n"), !path.contains("\r"), !path.contains("\t") else {
            throw CommandError(message: "The shared root path cannot be represented safely in macOS synthetic.d.")
        }
        return Data("puddle\t\(path)\n".utf8)
    }

    /// True means this exact dedicated file already owns the requested link.
    static func checkInstall(target: URL, syntheticConf: Data?, otherManifests: [Data], managed: Data?) throws -> Bool {
        let wanted = try data(target: target)
        let sources = [syntheticConf].compactMap { $0 } + otherManifests
        for bytes in sources {
            guard let text = String(data: bytes, encoding: .utf8) else {
                throw CommandError(message: "A macOS synthetic link manifest is not UTF-8. Puddle left it untouched.")
            }
            for line in text.split(whereSeparator: \.isNewline) {
                let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
                if fields.first == Substring(linkName) {
                    throw CommandError(message: "Another macOS synthetic link already claims /puddle. Puddle left it untouched.")
                }
            }
        }
        if let managed {
            guard managed == wanted else {
                throw CommandError(message: "Puddle's synthetic.d entry exists but does not exactly match this user's shared root. It was left untouched.")
            }
            return true
        }
        return false
    }

    static func checkRemoval(target: URL, managed: Data?) throws -> Bool {
        guard let managed else { return false }
        guard managed == (try data(target: target)) else {
            throw CommandError(message: "The /puddle manifest no longer exactly matches the entry installed by Puddle. It was left untouched.")
        }
        return true
    }
}

enum RootShortcutShell {
    private static func quote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Fixed shell operations with every path and payload passed as a POSIX single-quoted
    /// literal. SettingsTests exercises these exact commands against temporary directories.
    static func command(enabled: Bool, directory: String, managedFile: String, payload: String) -> String {
        let dir = quote(directory), file = quote(managedFile), data = quote(payload)
        if enabled {
            return "set -eu; if [ -e \(file) ] || [ -L \(file) ]; then [ -f \(file) ] && [ ! -L \(file) ] && printf %s \(data) | /usr/bin/cmp -s - \(file) || exit 73; exit 0; fi; if [ -L \(dir) ]; then exit 75; fi; /bin/mkdir -p \(dir); (umask 022; set -C; printf %s \(data) > \(file))"
        }
        return "set -eu; [ -f \(file) ] && [ ! -L \(file) ] && printf %s \(data) | /usr/bin/cmp -s - \(file) || exit 74; /bin/rm \(file)"
    }
}

/// Settings row for the optional system-level /puddle shortcut. The admin prompt is
/// shown only after the user accepts the explanation; the manifest contains one
/// exact, app-owned file and removal checks that same exact content.
struct RootShortcutSettings: View {
    let root: RootStatus?
    private let target = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Puddle-Root/Puddle", isDirectory: true)
    @LocalState private var installed = false
    @LocalState private var message: String?
    @LocalState private var busy = false

    init(root: RootStatus? = nil) { self.root = root }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle("Use /puddle shortcut", isOn: Binding(get: { installed }, set: { enabled in
                Task { await change(enabled) }
            })).disabled(busy || (!installed && (root?.enabled != true || root?.path != target.path)))
            Text("Creates the system-wide /puddle link to this Mac user's read-only shared Puddle root. Administrator authorization is required. Restart your Mac to add or remove the link.")
                .font(.caption).foregroundStyle(.secondary)
            if let message { Text(message).font(.caption).foregroundStyle(.secondary) }
        }
        .task { installed = Self.ownedEntryMatches(target: target) }
    }

    private static let manifestDirectory = URL(fileURLWithPath: "/etc/synthetic.d", isDirectory: true)
    private static let syntheticConf = URL(fileURLWithPath: "/etc/synthetic.conf")
    private static var managedFile: URL { manifestDirectory.appendingPathComponent(RootShortcutManifest.managedName) }

    private static func readOptional(_ url: URL) throws -> Data? {
        do { return try readRegular(url) }
        catch {
            let ns = error as NSError
            if ns.domain == NSPOSIXErrorDomain && ns.code == Int(ENOENT) { return nil }
            throw error
        }
    }

    private static func readRegular(_ url: URL) throws -> Data {
        var info = stat()
        guard lstat(url.path, &info) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        guard (info.st_mode & S_IFMT) == S_IFREG else {
            throw CommandError(message: "A synthetic link manifest is not a regular file. Puddle left it untouched.")
        }
        return try Data(contentsOf: url)
    }

    private static func directoryEntries(_ url: URL) throws -> [URL] {
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            if errno == ENOENT { return [] }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            throw CommandError(message: "The macOS synthetic.d path is not a real directory. Puddle left it untouched.")
        }
        return try FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)
    }

    private static func checkRootNameAvailable(target: URL, managedOwned: Bool) throws {
        var info = stat()
        if lstat("/puddle", &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFLNK else {
                throw CommandError(message: "/puddle already exists and is not a symbolic link. Puddle left it untouched.")
            }
            var bytes = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
            let n = readlink("/puddle", &bytes, bytes.count - 1)
            guard n >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            guard managedOwned, String(cString: bytes) == target.path else {
                throw CommandError(message: "/puddle already exists without Puddle's exact matching manifest. Puddle left it untouched.")
            }
        } else if errno != ENOENT {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }

    private static func ownedEntryMatches(target: URL) -> Bool {
        do { return try RootShortcutManifest.checkRemoval(target: target, managed: readOptional(managedFile)) }
        catch { return false }
    }

    @MainActor
    private func change(_ enabled: Bool) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let managed = try Self.readOptional(Self.managedFile)
            if enabled {
                guard root?.enabled == true, root?.path == target.path else {
                    throw CommandError(message: "Enable the default Shared Puddle Volume first. The /puddle shortcut cannot point to a disabled or custom root.")
                }
                let conf = try Self.readOptional(Self.syntheticConf)
                let others = try Self.directoryEntries(Self.manifestDirectory)
                let otherData = try others.filter { $0 != Self.managedFile }.map { try Self.readRegular($0) }
                if try RootShortcutManifest.checkInstall(target: target, syntheticConf: conf, otherManifests: otherData, managed: managed) {
                    try Self.checkRootNameAvailable(target: target, managedOwned: true)
                    installed = true
                    return
                }
                try Self.checkRootNameAvailable(target: target, managedOwned: false)
            } else if try !RootShortcutManifest.checkRemoval(target: target, managed: managed) {
                installed = false
                return
            }

            let verb = enabled ? "add" : "remove"
            let explanation = enabled
                ? "Puddle will add a single /puddle synthetic link for your account at:\n\n\(target.path)\n\nThis requires administrator authorization. The link is global, points to this user's read-only Puddle root, and takes effect after a Mac restart."
                : "Puddle will remove only its exact /etc/synthetic.d/\(RootShortcutManifest.managedName) entry for this user's /puddle link. Administrator authorization is required. Restart your Mac to remove /puddle."
            let alert = NSAlert()
            alert.messageText = "\(verb.capitalized) the /puddle shortcut?"
            alert.informativeText = explanation
            alert.addButton(withTitle: enabled ? "Continue to Administrator Authorization" : "Continue to Administrator Authorization")
            alert.addButton(withTitle: "Cancel")
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            try Self.authorizedChange(enabled: enabled, target: target)
            installed = enabled
            message = "Restart your Mac for /puddle to \(enabled ? "appear" : "be removed")."
        } catch {
            installed = Self.ownedEntryMatches(target: target)
            message = error.localizedDescription
        }
    }

    /// Pass only a prebuilt, POSIX-quoted command to the administrator prompt.
    /// It never edits synthetic.conf and refuses to replace an existing manifest.
    private static func authorizedChange(enabled: Bool, target: URL) throws {
        let payload = String(decoding: try RootShortcutManifest.data(target: target), as: UTF8.self)
        let command = RootShortcutShell.command(enabled: enabled,
            directory: manifestDirectory.path, managedFile: managedFile.path, payload: payload)
        let script = #"""
        on run argv
            do shell script (item 1 of argv) with administrator privileges
        end run
        """#
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script, command]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw CommandError(message: "Administrator authorization did not install the Puddle /puddle shortcut (status \(process.terminationStatus)).")
        }
    }
}

/// Runs the bundled `puddle` and talks to it through its command line, so the app
/// and the terminal always agree about which pools exist.
@MainActor
final class Engine: ObservableObject {
    static let shared = Engine()

    @Published private(set) var pools: [Pool] = []
    let finderFavorite = FinderFavorite()
    @Published private(set) var root: RootStatus?
    @Published private(set) var transfers: [String: TransferStatus] = [:]
    @Published private(set) var loaded = false
    @Published private(set) var problem: String?
    /// Nil until puddle has said.
    @Published private(set) var link: ConsoleLink?
    /// The page on which the user approves this Mac, while puddle waits for that.
    @Published private(set) var approvalPage: URL?
    @Published private(set) var signingIn = false
    private var signInProcess: Process?

    /// True while a pool or the shared root waits for the user to turn on the Puddle file system extension.
    var needsFileSystemExtension: Bool { pools.contains(where: \.waitsForExtension) || root?.waitsForExtension == true }

    private static let binary = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/puddle")
    static let log = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/Puddle.log")

    private var transferSamples: [String: PoolStatus] = [:]
    private var refreshSequence = 0
    private var appliedRefresh = 0
    private var daemon: Process?
    /// puddle stops when this pipe closes, so it cannot outlive a crashed app.
    private var lifeline: Pipe?
    private var onExit: ((Bool) -> Void)?
    private var quitting = false
    // Includes detached commands that have been scheduled but have yet to launch.
    private var commands = 0
    /// Pools whose pause in deleting the user has been asked about.
    private var asked: Set<String> = []
    /// The same for the pause in changing files.
    private var askedOverwrites: Set<String> = []

    func start() {
        launch()
        Task {
            do {
                _ = try await run("root", "default")
            } catch {
                problem = "Puddle could not set up its default Finder volume: \(error.localizedDescription)"
            }
            while !quitting {
                await refresh(checkAlerts: true)
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func launch() {
        guard !quitting, daemon == nil else { return }
        let process = Process()
        let input = Pipe()
        process.executableURL = Self.binary
        process.arguments = ["start", "--exit-with-stdin"]
        process.standardInput = input
        FileManager.default.createFile(atPath: Self.log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        // The log names files, so keep it out of Time Machine like the pools.
        var log = Self.log
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? log.setResourceValues(values)
        let output = FileHandle(forWritingAtPath: Self.log.path) ?? .nullDevice
        process.standardOutput = output
        process.standardError = output
        process.terminationHandler = { _ in
            Task { @MainActor in self.exited() }
        }
        do {
            try process.run()
            daemon = process
            lifeline = input
        } catch {
            problem = "Puddle could not start: \(error.localizedDescription)"
            relaunchLater()
        }
    }

    private func exited() {
        let clean = daemon?.terminationReason == .exit && daemon?.terminationStatus == 0
        daemon = nil
        lifeline = nil
        if let onExit {
            self.onExit = nil
            return onExit(clean)
        }
        guard !quitting else { return }
        let text = (try? String(contentsOf: Self.log, encoding: .utf8)) ?? ""
        let last = text.split(separator: "\n").last.map(String.init) ?? "no details"
        problem = last.contains("already running")
            ? "Puddle is also running in Terminal. This app shows its pools and takes over when it stops."
            : "Puddle stopped and will restart. \(last)"
        relaunchLater()
    }

    private func relaunchLater() {
        Task {
            try? await Task.sleep(for: .seconds(5))
            launch()
            try? await Task.sleep(for: .seconds(2))
            if daemon != nil { problem = nil }
        }
    }

    /// Unmount everything, then call `done`.
    func stop(done: @escaping (Bool) -> Void) {
        quitting = true
        cancelSignIn()
        guard let daemon else { return done(commands == 0) }
        onExit = { [weak self] clean in done(clean && self?.commands == 0) }
        daemon.terminate()
        Task {
            try? await Task.sleep(for: .seconds(20))
            guard let onExit else { return }
            self.onExit = nil
            onExit(false)
        }
    }

    func refresh(checkAlerts: Bool = false) async {
        refreshSequence += 1
        let sequence = refreshSequence
        let text = try? await run("pools", "--json")
        let rootText = try? await run("root", "status", "--json")
        let linkText = try? await run("up", "--status", "--json")
        guard sequence > appliedRefresh else { return }
        appliedRefresh = sequence
        let previousFolder = root?.folder
        root = rootText.flatMap { try? decode(RootStatus.self, $0) }
        let newLink = linkText.flatMap { try? decode(ConsoleLink.self, $0) }
        if link != newLink { link = newLink }
        if let folder = root?.folder, folder != previousFolder {
            Task { _ = await finderFavorite.add(folder) }
        }
        guard let text, let list = try? decode([Pool].self, text) else {
            transfers = [:]
            transferSamples = [:]
            return
        }
        if checkAlerts {
            await PoolNotifications.shared.refresh(list)
            guard sequence == appliedRefresh else { return }
        }
        var samples: [String: PoolStatus] = [:]
        var transferStatus: [String: TransferStatus] = [:]
        let now = Date().timeIntervalSince1970
        for pool in list {
            guard pool.error == nil, let status = pool.status, status.role != nil, status.waiting == nil,
                  let sample = status.transfer, let updated = status.updated,
                  abs(now - Double(updated) / 1_000) < 4 else { continue }
            let previous = transferSamples[pool.name]
            if let previous, previous.id == status.id, previous.transfer?.pid == sample.pid,
               previous.transfer?.sample == sample.sample {
                // Commands can refresh the window between daemon status writes.
                transferStatus[pool.name] = transfers[pool.name]
            } else {
                transferStatus[pool.name] = TransferStatus(current: sample, previous: previous?.id == status.id ? previous?.transfer : nil)
            }
            samples[pool.name] = status
        }
        transferSamples = samples
        transfers = transferStatus
        pools = list
        loaded = true
        for pool in list {
            if pool.status?.deletesPaused == nil {
                asked.remove(pool.name)
            } else if asked.insert(pool.name).inserted {
                Task { await askAboutDeletes(pool) }
            }
            if pool.status?.overwritesPaused == nil {
                askedOverwrites.remove(pool.name)
            } else if askedOverwrites.insert(pool.name).inserted {
                Task { await askAboutOverwrites(pool) }
            }
        }
    }

    private func askAboutDeletes(_ pool: Pool) async {
        guard let files = pool.status?.deletesPaused else { return }
        let alert = Updater.makeAlert("Delete more files from \(pool.name)?",
                                      "\(files) files were deleted on this Mac in a short time, so Puddle stopped there. Every device in the pool loses them. You can bring them back.")
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Bring Them Back")
        alert.addButton(withTitle: "Allow Deleting")
        alert.addButton(withTitle: "Decide Later")
        let answer = await Updater.onRunLoop { alert.runModal() }
        guard answer != .alertThirdButtonReturn else { return }
        do {
            let text = try await answerDeletes(pool, undo: answer == .alertFirstButtonReturn)
            await Updater.alert(pool.name, text)
        } catch {
            await Updater.alert("Puddle could not do that", error.localizedDescription)
        }
    }

    private func askAboutOverwrites(_ pool: Pool) async {
        guard let files = pool.status?.overwritesPaused else { return }
        let alert = Updater.makeAlert("Change more files in \(pool.name)?",
                                      "\(files) files were changed on this Mac in a short time, so Puddle stopped there. If you did not expect this, a program may be damaging your files. You can put back what they held before.")
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Put Them Back")
        alert.addButton(withTitle: "Allow Changes")
        alert.addButton(withTitle: "Decide Later")
        let answer = await Updater.onRunLoop { alert.runModal() }
        guard answer != .alertThirdButtonReturn else { return }
        do {
            let text = try await answerOverwrites(pool, undo: answer == .alertFirstButtonReturn)
            await Updater.alert(pool.name, text)
        } catch {
            await Updater.alert("Puddle could not do that", error.localizedDescription)
        }
    }

    /// Puts back what files held before they were changed on this Mac, or allows more changes for a while.
    func answerOverwrites(_ pool: Pool, undo: Bool) async throws -> String {
        let text = try await run("--pool=\(pool.name)", "overwrites", undo ? "undo" : "allow")
        await refresh()
        return text
    }

    /// Brings back the files deleted on this Mac, or allows more to be deleted for a while.
    func answerDeletes(_ pool: Pool, undo: Bool) async throws -> String {
        let text = try await run("--pool=\(pool.name)", "deletes", undo ? "undo" : "allow")
        await refresh()
        return text
    }

    /// puddle writes its JSON with snake_case keys.
    private func decode<T: Decodable>(_ type: T.Type, _ text: String) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(type, from: Data(text.utf8))
    }

    /// Creates the pool. The caller shows its recovery code once.
    func create(_ name: String, copies: Int) async throws -> NewPool {
        let text = try await run(["create", "--json"] + storageArguments(copies: copies) + ["--", name])
        let pool = try decode(NewPool.self, text)
        await refresh()
        return pool
    }

    func join(_ invite: String, localName: String = "") async throws {
        var args = ["join"]
        if !localName.isEmpty { args += ["--local-name", localName] }
        args += ["--", "-"]
        _ = try await run(args, input: invite)
        await refresh()
    }

    func inspectTicket(_ value: String) async throws -> InspectedTicket {
        let text = try await run(["inspect-ticket", "--json"], input: value)
        return try decode(InspectedTicket.self, text)
    }

    /// Fails if this Mac only stores the pool, as its recovery code may then not be entered here.
    func checkRecovery(from address: String) async throws {
        _ = try await run(["recover", "--check", "--from", address])
    }

    /// Adds this Mac to a pool as an admin. The code goes to puddle on standard input, never as an argument.
    func recover(from address: String, code: String) async throws -> String {
        let text = try await run(["recover", "--from", address], input: code)
        await refresh()
        return text
    }

    /// An invite for one device, to be sent privately.
    func invite(_ pool: Pool, role: DeviceRole, uses: Int, days: Int) async throws -> String {
        try await run(["--pool=\(pool.name)", "invite", "--role", role.rawValue, "--uses", String(uses), "--days", String(days)])
    }

    /// Where to find the pool, for recovering it on another device.
    func address(_ pool: Pool) async throws -> String {
        try await run("--pool=\(pool.name)", "address")
    }

    /// Versions replaced and files deleted that the pool still keeps.
    func history(_ pool: Pool) async throws -> [FileChange] {
        let text = try await run("--pool=\(pool.name)", "history", "--json")
        return try decode(HistoryReply.self, text).files
    }

    /// Brings back the version listed by `history`. Returns puddle's line saying what was restored.
    func restore(_ pool: Pool, _ change: FileChange) async throws -> String {
        try await restore(pool: pool.name, path: change.path, version: change.version)
    }

    func restore(pool: String, path: String, version: String) async throws -> String {
        let text = try await run(["--pool=\(pool)", "restore", "--", path, version])
        await refresh()
        return text
    }

    /// Copies and versions of a file or folder, given its full path in a mounted pool.
    func info(_ path: String) async throws -> FileInfo {
        try decode(FileInfo.self, try await run("info", "--json", "--", path))
    }

    func keep(_ path: String, enabled: Bool) async throws {
        _ = try await run(["keep"] + (enabled ? [] : ["--stop"]) + ["--", path])
    }

    /// The device gets no further changes, but may keep what it already has.
    func remove(_ pool: Pool, _ peer: Peer) async throws {
        _ = try await run(["--pool=\(pool.name)", "remove", "--", peer.id])
        await refresh()
    }

    /// Sends only what changed, so an untouched limit is never rounded.
    func configure(_ pool: Pool, from original: PoolSettings, to updated: PoolSettings) async throws {
        let arguments = settingsArguments(pool: pool.name, from: original, to: updated)
        guard !arguments.isEmpty else { return }
        _ = try await run(arguments)
        await refresh()
    }

    /// Shows the pool in Finder or takes it away. It keeps syncing either way.
    func mount(_ pool: Pool, enabled: Bool) async throws {
        _ = try await run("--pool=\(pool.name)", "set", "--mount", enabled ? "on" : "off")
        await refresh()
    }

    /// Leaves the pool and returns puddle's line saying where the files went.
    func leave(_ pool: Pool, force: Bool, loseUnsaved: Bool = false) async throws -> String {
        let text = try await run(["--pool=\(pool.name)", "leave"] + (force ? ["--force"] : []) + (loseUnsaved ? ["--lose-unsaved"] : []))
        await refresh()
        return text
    }

    /// Open the console for the user to approve this Mac, and wait until they have. Returns
    /// without an error if the user cancels.
    func signIn() async throws {
        guard !quitting, !signingIn else { return }
        signingIn = true
        let process = Process()
        defer {
            signingIn = false
            approvalPage = nil
            signInProcess = nil
        }
        let (out, err) = (Pipe(), Pipe())
        process.executableURL = Self.binary
        process.arguments = ["up", "--json"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = out
        process.standardError = err
        try process.run()
        signInProcess = process
        for try await line in out.fileHandleForReading.bytes.lines {
            if approvalPage == nil, let page = ConsoleLink.approvalPage(from: line) {
                approvalPage = page
                NSWorkspace.shared.open(page)
            }
        }
        let failure = try await Task.detached {
            let text = String(decoding: try err.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self)
            process.waitUntilExit()
            return process.terminationStatus == 0 ? nil : text
        }.value
        if let failure { throw CommandError(output: failure) }
        await refresh()
    }

    func cancelSignIn() { signInProcess?.terminate() }

    func signOut() async throws {
        _ = try await run("down")
        await refresh()
    }

    private func run(_ arguments: String...) async throws -> String {
        try await run(arguments)
    }

    /// `input`, if given, is written to puddle's standard input and then closed.
    private func run(_ arguments: [String], input: String? = nil) async throws -> String {
        guard !quitting else { throw CancellationError() }
        commands += 1
        defer { commands -= 1 }
        let binary = Self.binary
        return try await Task.detached {
            let process = Process()
            let (out, err, feed) = (Pipe(), Pipe(), Pipe())
            process.executableURL = binary
            process.arguments = arguments
            process.standardInput = input == nil ? FileHandle.nullDevice : feed
            process.standardOutput = out
            process.standardError = err
            try process.run()
            if let input {
                // puddle reads this line first. If it has already exited, the write simply fails.
                try? feed.fileHandleForWriting.write(contentsOf: Data((input + "\n").utf8))
                try? feed.fileHandleForWriting.close()
            }
            // Errors are a line or two, so reading one pipe after the other cannot block.
            let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            let failure = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            guard process.terminationStatus == 0 else {
                throw CommandError(output: failure)
            }
            return text.trimmingCharacters(in: .whitespacesAndNewlines)
        }.value
    }
}

/// Only include counts and fixed labels. Errors, names and paths can contain private data.
func diagnostics(_ pools: [Pool]) -> String {
    let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "development"
    let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "unknown"
    let os = ProcessInfo.processInfo.operatingSystemVersion
    var lines = ["Puddle \(version) (build \(build))", "macOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
                 "Pools: \(pools.count)"]
    for (index, pool) in pools.enumerated() {
        lines.append("\nPool \(index + 1)")
        guard let s = pool.status else {
            lines.append(pool.error == nil ? "Starting" : "Startup failed")
            continue
        }
        let role = s.role.flatMap(DeviceRole.init(rawValue:))?.title ?? "Unknown"
        lines.append("Role: \(role)")
        lines.append("Waiting: \(s.waiting != nil), mounted: \(s.mount != nil)")
        lines.append("Peers online: \(s.peers.filter(\.online).count) of \(s.peers.count)")
        lines.append("Files: \(s.files)")
        if let used = s.usedBytes { lines.append("Pool data stored: \(used) bytes") }
        for (label, count) in [("Only here", s.onlyHere), ("Files or blobs needing backup", s.inventory?.needsBackup),
                               ("Unindexed", s.unindexed), ("Unavailable", s.unavailable), ("Damaged", s.damaged),
                               ("Replica target", s.replicas)] {
            if let count { lines.append("\(label): \(count)") }
        }
    }
    return lines.joined(separator: "\n") + "\n"
}

/// Public fields only. A personal ID, a device ID and a pool ID have the same
/// printed form, but are never interchangeable when enrolling a device.
struct PersonalIdentity: Decodable, Identifiable {
    let id: String
    let name: String

    static func checkBackup(_ url: URL, outside folders: [URL]) throws {
        let parent = url.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL
        let components = parent.pathComponents.map { $0.lowercased() }
        for folder in folders {
            let root = folder.resolvingSymlinksInPath().standardizedFileURL
            if components.starts(with: root.pathComponents.map { $0.lowercased() }) {
                throw CommandError(message: "Choose a private backup location outside Puddle.")
            }
        }
    }

    static func validID(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

struct EnrollmentPermission: Decodable, Identifiable {
    let id: String
    let role: DeviceRole

    static let roles: [DeviceRole] = [.reader, .editor, .admin]

    static func arguments(pool: String, id: String, role: DeviceRole?) throws -> [String] {
        guard PersonalIdentity.validID(id) else { throw CommandError(message: "Check the full personal ID.") }
        let prefix = ["--pool=\(pool)", "enrollment"]
        guard let role else { return prefix + ["disable", id] }
        guard roles.contains(role) else { throw CommandError(message: "Use an invite for a storage device.") }
        return prefix + ["allow", id, "--role", role.rawValue]
    }
}

/// One active personally enrolled device from `puddle --pool NAME enrollment devices --json`.
struct EnrolledDevice: Decodable, Identifiable, Equatable {
    let user: String
    let device: String
    let name: String
    let role: String
    let admin: String
    var id: String { device }

    struct Group: Identifiable, Equatable {
        let user: String
        let devices: [EnrolledDevice]
        var id: String { user }
    }

    static func arguments(pool: String) -> [String] {
        ["--pool=\(pool)", "enrollment", "devices", "--json"]
    }

    static func revokeArguments(pool: String, user: String) throws -> [String] {
        guard PersonalIdentity.validID(user) else { throw CommandError(message: "Check the full personal ID.") }
        return ["--pool=\(pool)", "enrollment", "revoke", user]
    }

    static func grouped(_ devices: [EnrolledDevice]) -> [Group] {
        var byUser: [String: [EnrolledDevice]] = [:]
        for item in devices {
            byUser[item.user, default: []].append(item)
        }
        return byUser.keys.sorted().map { user in
            let sorted = (byUser[user] ?? []).sorted {
                let order = $0.name.localizedCaseInsensitiveCompare($1.name)
                if order != .orderedSame { return order == .orderedAscending }
                return $0.device < $1.device
            }
            return Group(user: user, devices: sorted)
        }
    }
}

/// One persistent user entry from `puddle --pool=NAME users list --json`.
struct PoolUser: Decodable, Identifiable, Equatable {
    let id: String
    let name: String?
    /// Active enrollment role issued by this admin, if any.
    let role: DeviceRole?
    /// Active personally enrolled devices for this identity.
    let devices: Int
    /// Current signed enrollment permissions across admins for this identity.
    let issuers: Int

    struct RoleConfirmation: Identifiable, Equatable {
        let user: PoolUser
        let role: DeviceRole
        var resetDevices = false
        var id: String { "\(user.id)-\(role.rawValue)" }

        var title: String {
            if resetDevices { return "Remove linked devices and allow \(role.title) enrollment?" }
            if role == .admin {
                return user.role == nil
                    ? "Grant Admin enrollment on this Mac?"
                    : "Replace enrollment role with Admin?"
            }
            return user.role == nil
                ? "Allow future \(role.title) enrollment?"
                : "Replace future enrollment role with \(role.title)?"
        }

        var confirmTitle: String {
            if resetDevices { return "Reset Devices" }
            if role == .admin {
                return user.role == nil ? "Grant Admin Role" : "Replace with Admin"
            }
            return user.role == nil ? "Allow \(role.title)" : "Replace with \(role.title)"
        }

        var message: String {
            var paragraphs: [String] = []
            if resetDevices {
                paragraphs.append("All linked devices for this ID will be removed. The new pool key expires all outstanding invites. Other people’s permissions renew automatically. This person must enroll again through this Mac as \(role.title). Check older and invited devices separately.")
            } else if let current = user.role {
                paragraphs.append("Replaces this Mac’s future enrollment role from \(current.title) to \(role.title) for new devices enrolling through this Mac only.")
            } else {
                paragraphs.append("Allows anyone holding this personal identity to enroll future devices through this Mac as \(role.title) until you disable or revoke enrollment.")
            }
            if role == .admin {
                paragraphs.append("An admin can invite and remove devices, rotate the pool key and manage enrollment.")
            }
            if !resetDevices {
                paragraphs.append("Current devices keep their existing roles. Permissions issued by other admins are unaffected.")
            }
            if let label = user.displayName {
                paragraphs.append("\(label)\n\(user.id)")
            } else {
                paragraphs.append(user.id)
            }
            return paragraphs.joined(separator: "\n\n")
        }
    }

    static let maxNameBytes = 64

    var displayName: String? {
        guard let name, !name.isEmpty else { return nil }
        return name
    }

    static func validName(_ name: String) -> Bool {
        !name.isEmpty
            && name.utf8.count <= maxNameBytes
            && name.precomposedStringWithCanonicalMapping.utf8.count <= maxNameBytes
            && name.trimmingCharacters(in: .whitespacesAndNewlines) == name
            && !name.unicodeScalars.contains {
                $0.properties.generalCategory == .control || (0x2028...0x202e).contains($0.value)
                    || (0x2066...0x2069).contains($0.value)
            }
    }

    static func listArguments(pool: String) -> [String] {
        ["--pool=\(pool)", "users", "list", "--json"]
    }

    static func nameArguments(pool: String, id: String, name: String) throws -> [String] {
        guard PersonalIdentity.validID(id) else { throw CommandError(message: "Check the full personal ID.") }
        guard validName(name) else {
            throw CommandError(message: "Choose a name of 1–64 UTF-8 bytes without control characters or surrounding spaces.")
        }
        return ["--pool=\(pool)", "users", "name", id, "--name=\(name)"]
    }

    static func unnameArguments(pool: String, id: String) throws -> [String] {
        guard PersonalIdentity.validID(id) else { throw CommandError(message: "Check the full personal ID.") }
        return ["--pool=\(pool)", "users", "unname", id]
    }

    static func roleArguments(pool: String, id: String, role: DeviceRole, resetDevices: Bool = false) throws -> [String] {
        guard PersonalIdentity.validID(id) else { throw CommandError(message: "Check the full personal ID.") }
        guard EnrollmentPermission.roles.contains(role) else {
            throw CommandError(message: "Use an invite for a storage device.")
        }
        return ["--pool=\(pool)", "users", "role", id, "--role", role.rawValue] + (resetDevices ? ["--reset-devices"] : [])
    }

    static func disableArguments(pool: String, id: String) throws -> [String] {
        guard PersonalIdentity.validID(id) else { throw CommandError(message: "Check the full personal ID.") }
        return ["--pool=\(pool)", "users", "disable", id]
    }

    static func sorted(_ users: [PoolUser]) -> [PoolUser] {
        users.sorted { lhs, rhs in
            switch (lhs.displayName, rhs.displayName) {
            case let (a?, b?):
                let order = a.localizedCaseInsensitiveCompare(b)
                if order != .orderedSame { return order == .orderedAscending }
                return lhs.id < rhs.id
            case (_?, nil):
                return true
            case (nil, _?):
                return false
            case (nil, nil):
                return lhs.id < rhs.id
            }
        }
    }

    static func namesByID(_ users: [PoolUser]) -> [String: String] {
        var result: [String: String] = [:]
        for user in users {
            if let label = user.displayName {
                result[user.id] = label
            }
        }
        return result
    }
}

/// One pending explicit-approval request from `puddle --pool=NAME enrollment requests --json`.
struct EnrollmentRequest: Decodable, Identifiable, Equatable {
    let user: String
    let device: String
    let name: String
    var id: String { device }

    struct ApprovalConfirmation: Identifiable, Equatable {
        let request: EnrollmentRequest
        let role: DeviceRole
        let userName: String?
        var id: String { "\(request.device)-\(role.rawValue)" }

        var title: String {
            role == .admin ? "Approve this device as Admin?" : "Approve this device as \(role.title)?"
        }

        var confirmTitle: String {
            "Approve as \(role.title)"
        }

        var message: String {
            var paragraphs = [
                "Confirm both full IDs independently with the requester before approving. This approves only this one device as \(role.title) and does not allow other future devices."
            ]
            if role == .admin {
                paragraphs.append("An admin can invite and remove devices, rotate the pool key and manage enrollment.")
            }
            let person = userName.map { "\($0)\n\(request.user)" } ?? request.user
            paragraphs.append("Personal ID\n\(person)")
            paragraphs.append("Device ID\n\(request.device)")
            paragraphs.append("Claimed device name\n\(request.name)")
            return paragraphs.joined(separator: "\n\n")
        }
    }

    static func listArguments(pool: String) -> [String] {
        ["--pool=\(pool)", "enrollment", "requests", "--json"]
    }

    static func approveArguments(pool: String, device: String, user: String, role: DeviceRole) throws -> [String] {
        guard PersonalIdentity.validID(device) else {
            throw CommandError(message: "Check the full device ID.")
        }
        guard EnrollmentPermission.roles.contains(role) else {
            throw CommandError(message: "Use an invite for a storage device.")
        }
        guard PersonalIdentity.validID(user) else { throw CommandError(message: "Check the full personal ID.") }
        return ["--pool=\(pool)", "enrollment", "approve", device, "--user", user, "--role", role.rawValue]
    }

    static func declineArguments(pool: String, device: String) throws -> [String] {
        guard PersonalIdentity.validID(device) else {
            throw CommandError(message: "Check the full device ID.")
        }
        return ["--pool=\(pool)", "enrollment", "decline", device]
    }

    static func sorted(_ requests: [EnrollmentRequest]) -> [EnrollmentRequest] {
        requests.sorted { lhs, rhs in
            let order = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
            if order != .orderedSame { return order == .orderedAscending }
            if lhs.user != rhs.user { return lhs.user < rhs.user }
            return lhs.device < rhs.device
        }
    }
}

struct InspectedTicket: Decodable, Equatable {
    let kind: String
    let name: String
    let pool: String
    let admin: String?
}

enum EnrollMode: Equatable {
    case enroll
    case request
    case withdraw

    var flags: [String] {
        switch self {
        case .enroll: return []
        case .request: return ["--request"]
        case .withdraw: return ["--withdraw"]
        }
    }

    static func validatedAddress(_ address: String) throws -> String {
        guard let normalized = InviteCode.address(from: address) else {
            throw CommandError(message: "Ask the admin for a public address from Copy Address or puddle address (starting with puddle2).")
        }
        return normalized
    }

    static func validatedStorage(_ storage: String?) throws -> String? {
        guard let storage else { return nil }
        guard let normalized = InviteCode.address(from: storage) else {
            throw CommandError(message: "Ask for the storage device’s public address from puddle address.")
        }
        return normalized
    }

    func directArguments(address: String, identity: PersonalIdentity, viaStorage: String? = nil) throws -> [String] {
        guard PersonalIdentity.validID(identity.id) else {
            throw CommandError(message: "Check the full personal ID.")
        }
        let normalizedAddress = try Self.validatedAddress(address)
        var args = ["enroll"] + flags
        if let storage = try Self.validatedStorage(viaStorage) {
            guard self == .request else {
                throw CommandError(message: "Storage forwarding is only available for Request Approval.")
            }
            guard storage != normalizedAddress else {
                throw CommandError(message: "Use a separate storage device address, not the admin address.")
            }
            args += ["--via-storage", storage]
        }
        args += ["--identity-id", identity.id, "--", "-"]
        return args
    }
}

enum EnrollmentResult: Equatable {
    case enrolled(message: String)
    case pending(device: String?, message: String)
    case other(message: String)

    static let pendingPrefix = "Pending approval for device "

    static func parse(_ output: String) -> EnrollmentResult {
        let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix(pendingPrefix) {
            let rest = trimmed.dropFirst(pendingPrefix.count)
            let candidate = String(rest.prefix(64))
            let after = rest.dropFirst(64).first
            let boundary = after.map { !$0.isASCII || (!$0.isLetter && !$0.isNumber) } ?? true
            let device = PersonalIdentity.validID(candidate) && boundary ? candidate : nil
            return .pending(device: device, message: trimmed)
        }
        if trimmed.lowercased().hasPrefix("pending approval") {
            return .pending(device: nil, message: trimmed)
        }
        if trimmed.hasPrefix("Enrolled ") {
            return .enrolled(message: trimmed)
        }
        return .other(message: trimmed)
    }

    var pendingDevice: String? {
        if case let .pending(device, _) = self { return device }
        return nil
    }

    var isPending: Bool {
        if case .pending = self { return true }
        return false
    }

    var message: String {
        switch self {
        case let .enrolled(text), let .pending(_, text), let .other(text):
            return text
        }
    }
}

struct PendingEnrollment: Decodable, Identifiable, Equatable {
    let pool: String
    let device: String
    let user: String
    let admin: String?
    var id: String { device }

    static func cancelArguments(device: String) throws -> [String] {
        guard PersonalIdentity.validID(device) else {
            throw CommandError(message: "Check the full pending device ID.")
        }
        return ["enrollment", "cancel", device]
    }
}

extension Engine {
    func personalIdentity() async throws -> PersonalIdentity? {
        let text = try await run("identity", "status", "--json")
        return try decode(PersonalIdentity?.self, text)
    }

    func createIdentity(_ name: String) async throws -> PersonalIdentity {
        let text = try await run("identity", "create", "--json", "--", name)
        return try decode(PersonalIdentity.self, text)
    }

    func backupIdentity(to url: URL) async throws {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let folders = pools.compactMap(\.folder) + [root?.folder].compactMap { $0 } + [
            home.appendingPathComponent("Library/Puddle"),
            home.appendingPathComponent("Library/Puddle-Root"),
            home.appendingPathComponent(".puddle"),
            home.appendingPathComponent("puddle"),
        ]
        try await Task.detached { try PersonalIdentity.checkBackup(url, outside: folders) }.value
        _ = try await run("identity", "backup", "--", url.path)
    }

    func setSharedRoot(_ enabled: Bool) async throws {
        _ = try await run(RootStatus.toggleArguments(enabled: enabled))
        await refresh()
    }

    func recoverIdentity(from url: URL) async throws -> PersonalIdentity {
        let code = try await Task.detached {
            guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
                throw CommandError(message: "Select a regular backup file.")
            }
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            guard let data = try file.read(upToCount: 257), data.count <= 256,
                  let line = String(data: data, encoding: .ascii)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  line.hasPrefix("puddle-user-1-"), !line.contains(where: { $0.isWhitespace }) else {
                throw CommandError(message: "Choose a Puddle personal identity backup.")
            }
            return line
        }.value
        let text = try await run(["identity", "recover", "--json"], input: code)
        return try decode(PersonalIdentity.self, text)
    }

    func forgetIdentity(_ id: String) async throws {
        _ = try await run("identity", "forget", "--", id)
    }

    func pendingEnrollments() async throws -> [PendingEnrollment] {
        let text = try await run("enrollment", "pending", "--json")
        return try decode([PendingEnrollment].self, text)
    }

    func cancelPendingEnrollment(device: String) async throws -> String {
        try await run(PendingEnrollment.cancelArguments(device: device))
    }

    func enroll(address: String, identity: PersonalIdentity, mode: EnrollMode = .enroll, viaStorage: String? = nil, localName: String = "") async throws -> EnrollmentResult {
        let normalized = try EnrollMode.validatedAddress(address)
        var arguments = try mode.directArguments(address: normalized, identity: identity, viaStorage: viaStorage)
        if !localName.isEmpty { arguments.insert(contentsOf: ["--local-name", localName], at: 1) }
        let text = try await run(arguments, input: normalized)
        let result = EnrollmentResult.parse(text)
        if mode != .withdraw && !result.isPending {
            await refresh()
        }
        return result
    }

    func permissions(_ pool: Pool) async throws -> [EnrollmentPermission] {
        let text = try await run("--pool=\(pool.name)", "enrollment", "list", "--json")
        return try decode([EnrollmentPermission].self, text)
    }

    func setPermission(_ pool: Pool, id: String, role: DeviceRole?) async throws {
        _ = try await run(EnrollmentPermission.arguments(pool: pool.name, id: id, role: role))
    }

    func enrollmentRequests(_ pool: Pool) async throws -> [EnrollmentRequest] {
        let text = try await run(EnrollmentRequest.listArguments(pool: pool.name))
        return try decode([EnrollmentRequest].self, text)
    }

    func approveEnrollmentRequest(_ pool: Pool, device: String, user: String, role: DeviceRole) async throws -> String {
        let text = try await run(EnrollmentRequest.approveArguments(pool: pool.name, device: device, user: user, role: role))
        await refresh()
        return text
    }

    func declineEnrollmentRequest(_ pool: Pool, device: String) async throws -> String {
        try await run(EnrollmentRequest.declineArguments(pool: pool.name, device: device))
    }

    func users(_ pool: Pool) async throws -> [PoolUser] {
        let text = try await run(PoolUser.listArguments(pool: pool.name))
        return try decode([PoolUser].self, text)
    }

    func nameUser(_ pool: Pool, id: String, name: String) async throws -> String {
        try await run(PoolUser.nameArguments(pool: pool.name, id: id, name: name))
    }

    func unnameUser(_ pool: Pool, id: String) async throws -> String {
        try await run(PoolUser.unnameArguments(pool: pool.name, id: id))
    }

    func setUserRole(_ pool: Pool, id: String, role: DeviceRole, resetDevices: Bool) async throws -> String {
        try await run(PoolUser.roleArguments(pool: pool.name, id: id, role: role, resetDevices: resetDevices))
    }

    func disableUser(_ pool: Pool, id: String) async throws -> String {
        try await run(PoolUser.disableArguments(pool: pool.name, id: id))
    }

    func enrolledDevices(_ pool: Pool) async throws -> [EnrolledDevice] {
        let text = try await run(EnrolledDevice.arguments(pool: pool.name))
        return try decode([EnrolledDevice].self, text)
    }

    func revokeEnrollment(_ pool: Pool, user: String) async throws -> String {
        let text = try await run(EnrolledDevice.revokeArguments(pool: pool.name, user: user))
        await refresh()
        return text
    }
}
