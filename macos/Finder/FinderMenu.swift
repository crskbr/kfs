// SPDX-License-Identifier: MPL-2.0
import Cocoa
import FinderSync

/// The struct. `statfs` is also the name of a function, which gets in the way.
private typealias Mount = Darwin.statfs

/// Adds "KFS Info and History…" to the menu Finder shows for files in a mounted pool. It
/// runs in a sandbox and only passes the paths on; the app does the rest.
@objc(FinderMenu)
final class FinderMenu: FIFinderSync {
    private var timer: Timer?

    override init() {
        super.init()
        watchPools()
        // Pools come and go while Finder keeps this running.
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.watchPools() }
    }

    /// Finder does not look below a folder into what is mounted there, so each pool has to
    /// be named. The sandbox hides ~/Library/KFS, but not the list of mounts.
    private func watchPools() {
        let count = getfsstat(nil, 0, MNT_NOWAIT)
        guard count > 0 else { return }
        // Room for a few that are mounted in between.
        var mounts = [Mount](repeating: Mount(), count: Int(count) + 8)
        let found = getfsstat(&mounts, Int32(mounts.count * MemoryLayout<Mount>.stride), MNT_NOWAIT)
        guard found >= 0 else { return }
        let pools = mounts.prefix(Int(found)).filter { text($0.f_fstypename) == "nfs" && text($0.f_mntfromname).hasSuffix("nfs.sock>:/") }
        let folders = Set(pools.map { URL(fileURLWithPath: text($0.f_mntonname), isDirectory: true) })
        let controller = FIFinderSyncController.default()
        if controller.directoryURLs != folders { controller.directoryURLs = folders }
    }

    /// The text in one of the fixed-size C arrays of `statfs`.
    private func text<T>(_ field: T) -> String {
        withUnsafeBytes(of: field) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }

    override func menu(for kind: FIMenuKind) -> NSMenu? {
        guard kind == .contextualMenuForItems || kind == .contextualMenuForContainer else { return nil }
        let menu = NSMenu()
        menu.addItem(withTitle: "KFS Info and History…", action: #selector(showInfo(_:)), keyEquivalent: "")
        return menu
    }

    @objc func showInfo(_: AnyObject?) {
        let controller = FIFinderSyncController.default()
        var chosen = controller.selectedItemURLs() ?? []
        if chosen.isEmpty, let folder = controller.targetedURL() { chosen = [folder] }
        var link = URLComponents()
        link.scheme = "kfs"
        link.host = "info"
        link.queryItems = chosen.prefix(10).map { URLQueryItem(name: "path", value: $0.path) }
        if let url = link.url, !chosen.isEmpty { NSWorkspace.shared.open(url) }
    }
}
