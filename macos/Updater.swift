// SPDX-License-Identifier: MPL-2.0
import AppKit
import CryptoKit
import Security
import SwiftUI

/// Finds newer builds of the app on GitHub and installs one when the user asks. It never restarts
/// by itself, because that stops every pool while files in it may be open.
@MainActor
final class Updater: ObservableObject {
    static let shared = Updater()

    /// `Puddle.json`, published beside `Puddle.dmg` for each numbered release.
    private struct Release: Decodable {
        /// The time of the commit it was built from, in seconds since 1970.
        let build: Int
        /// Of Puddle.dmg, in lowercase hex.
        let sha256: String
    }

    private struct Staged {
        let app: URL
        /// Holds `app`, and is on the same disk as the installed app.
        let folder: URL
    }

    @Published private var release: Release?
    @Published private(set) var busy = false
    /// While a check the user asked for waits for an answer.
    @Published private(set) var checking = false
    @Published var automatic = UserDefaults.standard.object(forKey: "checkForUpdates") as? Bool ?? true {
        didSet {
            UserDefaults.standard.set(automatic, forKey: "checkForUpdates")
            if automatic { Task { try? await look() } }
        }
    }

    private var staged: Staged?

    var available: Bool { release != nil }

    /// False for a build made outside git or for Intel, as only Apple silicon builds are published.
    let supported: Bool = {
        #if arch(arm64)
        return build(of: .main) > 0 && feed != nil
        #else
        return false
        #endif
    }()

    private static let feed = (Bundle.main.infoDictionary?["PuddleUpdates"] as? String).flatMap(URL.init(string:))

    nonisolated private static func build(of bundle: Bundle) -> Int {
        bundle.infoDictionary?["PuddleBuild"] as? Int ?? 0
    }

    func start() {
        guard supported else { return }
        Task {
            while true {
                // Being offline is normal, so only a check the user asked for reports errors.
                if automatic { try? await look() }
                try? await Task.sleep(for: .seconds(6 * 60 * 60))
            }
        }
    }

    private func look() async throws {
        guard supported, !busy, let feed = Self.feed else { return }
        let (data, response) = try await URLSession.shared.data(for: Self.request(feed))
        try Self.expectSuccess(response)
        let newest = try JSONDecoder().decode(Release.self, from: data)
        release = newest.build > Self.build(of: .main) ? newest : nil
    }

    /// Checks because the user asked, and always says what it found.
    func check() async {
        guard !busy, !checking else { return }
        do {
            checking = true
            defer { checking = false }
            try await look()
        } catch {
            return await Self.alert("Puddle could not check for updates", error.localizedDescription)
        }
        guard available else { return await Self.alert("Puddle is up to date", "You have the newest version.") }
        let alert = Self.makeAlert("A new version of Puddle is available",
                                   "Puddle will restart. Your pools close for a moment, so save open files first.")
        alert.addButton(withTitle: "Update and Restart")
        alert.addButton(withTitle: "Later")
        if await Self.onRunLoop({ alert.runModal() }) == .alertFirstButtonReturn { await install() }
    }

    /// Downloads and checks the new app while the pools keep running, then quits.
    /// `finish` puts it in place once they have stopped.
    func install() async {
        guard !busy, let feed = Self.feed else { return }
        busy = true
        defer { busy = false }
        do {
            // The build found earlier may have been replaced by a newer one since.
            let (data, response) = try await URLSession.shared.data(for: Self.request(feed))
            try Self.expectSuccess(response)
            let newest = try JSONDecoder().decode(Release.self, from: data)
            guard newest.build > Self.build(of: .main) else { return release = nil }
            staged = try await Self.stage(newest, from: feed.deletingLastPathComponent().appendingPathComponent("Puddle.dmg"))
            await Self.onRunLoop { NSApp.terminate(nil) }
        } catch {
            await Self.alert("Puddle was not updated", error.localizedDescription)
        }
    }

    nonisolated static func canReplace(clean: Bool, mounts: String?, inUse: Bool) -> Bool {
        guard clean, !inUse, let mounts else { return false }
        return !mounts.contains(" (puddle,") && !mounts.contains(" (puddle)")
    }

    /// One pid is enough. A negative result means the check itself failed.
    nonisolated static func executableInUse(_ binary: URL) -> Bool {
        var pid: pid_t = 0
        return proc_listpidspath(UInt32(PROC_ALL_PIDS), 0, binary.path, 0, &pid, Int32(MemoryLayout<pid_t>.size)) != 0
    }

    private func readyToReplace(_ installed: URL, clean: Bool) -> Bool {
        guard clean else { return false }
        let mount = Process(), output = Pipe()
        mount.executableURL = URL(fileURLWithPath: "/sbin/mount")
        mount.standardOutput = output
        do { try mount.run() } catch { return false }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        mount.waitUntilExit()
        guard mount.terminationStatus == 0, !data.isEmpty else { return false }
        // Check the executable itself, including commands started outside this app.
        let binary = installed.appendingPathComponent("Contents/Helpers/puddle")
        return Self.canReplace(clean: clean, mounts: String(data: data, encoding: .utf8), inUse: Self.executableInUse(binary))
    }

    /// Swap only after a clean shutdown, then reopen once this process ends.
    func finish(clean: Bool) {
        guard let staged else { return }
        self.staged = nil
        let installed = Bundle.main.bundleURL
        guard readyToReplace(installed, clean: clean) else {
            try? FileManager.default.removeItem(at: staged.folder)
            Self.makeAlert("Update postponed", "Puddle could not confirm that every pool and command stopped. Close open files and try updating again later.").runModal()
            return
        }
        if renamex_np(staged.app.path, installed.path, UInt32(RENAME_SWAP)) != 0 {
            Self.makeAlert("Puddle was not updated", String(cString: strerror(errno))).runModal()
        }
        try? FileManager.default.removeItem(at: staged.folder)
        let opener = Process()
        opener.executableURL = URL(fileURLWithPath: "/bin/sh")
        opener.arguments = ["-c", "while kill -0 \"$1\" 2>/dev/null; do sleep 0.2; done; exec open \"$2\"",
                            "sh", String(ProcessInfo.processInfo.processIdentifier), installed.path]
        try? opener.run()
    }

    nonisolated private static func stage(_ release: Release, from address: URL) async throws -> Staged {
        let files = FileManager.default
        let installed = Bundle.main.bundleURL
        // Also the case when it runs from the disk image, or from the read-only copy macOS makes of a new download.
        guard files.isWritableFile(atPath: installed.path),
              files.isWritableFile(atPath: installed.deletingLastPathComponent().path)
        else { throw CommandError(message: "Puddle cannot replace itself here. Move it to Applications, or install the new version by hand.") }

        let (image, response) = try await URLSession.shared.download(for: request(address))
        defer { try? files.removeItem(at: image) }
        try expectSuccess(response)
        let hash = SHA256.hash(data: try Data(contentsOf: image, options: .mappedIfSafe))
        guard hash.map({ String(format: "%02x", $0) }).joined() == release.sha256 else {
            // Also seen for a moment while a new build is being published.
            throw CommandError(message: "The download does not match its checksum. Try again in a few minutes.")
        }

        let folder = try files.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: installed, create: true)
        do {
            let (disk, app) = (folder.appendingPathComponent("disk"), folder.appendingPathComponent("Puddle.app"))
            try files.createDirectory(at: disk, withIntermediateDirectories: false)
            try run("/usr/bin/hdiutil", "attach", "-quiet", "-readonly", "-nobrowse", "-noautoopen",
                    "-mountpoint", disk.path, image.path)
            defer { try? run("/usr/bin/hdiutil", "detach", "-quiet", "-force", disk.path) }
            try run("/usr/bin/ditto", disk.appendingPathComponent("Puddle.app").path, app.path)
            try verify(app, release)
            return Staged(app: app, folder: folder)
        } catch {
            try? files.removeItem(at: folder)
            throw error
        }
    }

    nonisolated private static func verify(_ app: URL, _ release: Release) throws {
        guard let bundle = Bundle(url: app), bundle.bundleIdentifier == Bundle.main.bundleIdentifier,
              build(of: bundle) == release.build
        else { throw CommandError(message: "The download is not the version it should be.") }
        let needs = bundle.infoDictionary?["LSMinimumSystemVersion"] as? String ?? "0"
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let has = "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
        guard has.compare(needs, options: .numeric) != .orderedAscending else {
            throw CommandError(message: "The new version needs macOS \(needs).")
        }
        // A copy signed with a Developer ID only accepts updates from the same developer.
        var requirement: SecRequirement?
        if let team = try team(of: Bundle.main.bundleURL) {
            let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
            try expect(SecRequirementCreateWithString(text as CFString, [], &requirement))
        }
        let flags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSCheckAllArchitectures)
        try expect(SecStaticCodeCheckValidity(try code(at: app), flags, requirement))
    }

    /// Nil for an app signed for local use only.
    nonisolated private static func team(of app: URL) throws -> String? {
        var info: CFDictionary?
        try expect(SecCodeCopySigningInformation(try code(at: app), SecCSFlags(rawValue: kSecCSSigningInformation), &info))
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }

    nonisolated private static func code(at app: URL) throws -> SecStaticCode {
        var code: SecStaticCode?
        try expect(SecStaticCodeCreateWithPath(app as CFURL, [], &code))
        guard let code else { throw CommandError(message: "The app's signature could not be read.") }
        return code
    }

    nonisolated private static func expect(_ status: OSStatus) throws {
        guard status != errSecSuccess else { return }
        let reason = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
        throw CommandError(message: "The app's signature is not valid: \(reason)")
    }

    /// Never from a cache, which could pair an old checksum with a new download.
    nonisolated private static func request(_ url: URL) -> URLRequest {
        URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData)
    }

    nonisolated private static func expectSuccess(_ response: URLResponse) throws {
        if let status = (response as? HTTPURLResponse)?.statusCode, status != 200 {
            throw CommandError(message: "GitHub answered with error \(status). Try again later.")
        }
    }

    nonisolated private static func run(_ tool: String, _ arguments: String...) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw CommandError(message: "The download could not be unpacked.")
        }
    }

    static func alert(_ title: String, _ detail: String) async {
        let alert = makeAlert(title, detail)
        _ = await onRunLoop { alert.runModal() }
    }

    static func makeAlert(_ title: String, _ detail: String) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = detail
        NSApp.activate()
        return alert
    }

    /// For calls that wait in a run loop of their own, as alerts and quitting do. Made straight from
    /// a task, they would block every other task, including the one that notices puddle has stopped.
    static func onRunLoop<T>(_ action: @escaping @MainActor () -> T) async -> T {
        await withCheckedContinuation { done in
            RunLoop.main.perform { done.resume(returning: MainActor.assumeIsolated(action)) }
        }
    }
}

/// In the window, the Puddle menu and the menu bar icon's menu.
struct UpdateButton: View {
    @ObservedObject private var updater = Updater.shared

    var body: some View {
        Button(updater.busy ? "Updating…" : updater.checking ? "Checking for Updates…"
               : updater.available ? "Update Puddle…" : "Check for Updates…") {
            Task { await updater.check() }
        }
        .disabled(updater.busy || updater.checking)
    }
}
