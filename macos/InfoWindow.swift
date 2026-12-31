// SPDX-License-Identifier: MPL-2.0
import AppKit
import SwiftUI

/// What `puddle info --json` prints for a file or a folder.
struct FileInfo: Decodable {
    struct Device: Decodable {
        let name: String
        let role: String?
        let this: Bool
        let online: Bool
        /// "full", "part" or "none".
        let holds: String
        /// When it was last heard from, in milliseconds since 1970.
        let heard: Int?
    }

    struct Version: Decodable {
        let version: String
        let size: Int
        let modified: Int
        let by: String
        let current: Bool?
    }

    let pool: String
    let path: String
    let folder: Bool
    let kept: Bool?
    let inherited: Bool?
    let keepStatus: String?
    /// "stored", "copying", "saving" or "missing".
    let state: String
    let summary: String
    let detail: String
    // Only for a file.
    let size: Int?
    let modified: Int?
    /// The path its versions are kept under. Differs from `path` for a conflict copy.
    let record: String?
    let devices: [Device]?
    let versions: [Version]?
    // Only for a folder.
    let pending: [String]?
}

/// One window for each file, opened from Finder, the pool menu or by dropping a file.
@MainActor
enum InfoWindow {
    private static var open: [String: NSWindow] = [:]
    private static let closer = Closer()

    private final class Closer: NSObject, NSWindowDelegate {
        func windowWillClose(_ notification: Notification) {
            guard let window = notification.object as? NSWindow else { return }
            open = open.filter { $0.value !== window }
            // Removing the view also ends its refreshing.
            window.contentView = nil
        }
    }

    /// Handles `puddle://info?path=…`, which the Finder extension opens.
    static func show(link: URL) {
        guard link.scheme == "puddle", link.host() == "info",
              let query = URLComponents(url: link, resolvingAgainstBaseURL: false)?.queryItems
        else { return }
        for case let path? in query.filter({ $0.name == "path" }).prefix(10).map(\.value) where path.hasPrefix("/") {
            show(path: path)
        }
    }

    static func show(path: String) {
        NSApp.activate()
        if let window = open[path] { return window.makeKeyAndOrderFront(nil) }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 440, height: 520),
                              styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.title = "\((path as NSString).lastPathComponent) Info"
        window.contentView = NSHostingView(rootView: InfoView(path: path).environmentObject(Engine.shared))
        window.contentMinSize = NSSize(width: 380, height: 320)
        window.center()
        open[path] = window
        window.delegate = closer
        window.makeKeyAndOrderFront(nil)
    }
}

struct InfoView: View {
    @EnvironmentObject private var engine: Engine
    let path: String
    @LocalState private var info: FileInfo?
    @LocalState private var error: String?
    @LocalState private var note: String?
    @LocalState private var busy = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                if let info {
                    status(info)
                    if let kept = info.kept {
                        VStack(alignment: .leading, spacing: 4) {
                            Toggle("Keep on this Mac", isOn: Binding(get: { kept }, set: setKept))
                                .disabled(busy || info.inherited == true)
                            if let progress = info.keepStatus {
                                Text(progress).font(.callout).foregroundStyle(.secondary)
                            }
                        }
                    }
                    if let devices = info.devices, !devices.isEmpty { copies(devices) }
                    if let versions = info.versions, !versions.isEmpty { history(info, versions) }
                    if let pending = info.pending, !pending.isEmpty { waiting(pending) }
                } else if error == nil {
                    ProgressView().frame(maxWidth: .infinity)
                }
                if let error {
                    Text(error).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                }
                if let note {
                    Text(note).font(.callout).foregroundStyle(.secondary)
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(minWidth: 380, minHeight: 320)
        .task {
            while !Task.isCancelled {
                await load()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: path)).resizable().frame(width: 40, height: 40).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text((path as NSString).lastPathComponent).font(.title3.bold()).lineLimit(2).truncationMode(.middle)
                if let info {
                    Text(subtitle(info)).font(.callout).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
                }
            }
        }
    }

    private func subtitle(_ info: FileInfo) -> String {
        let folders = info.path.split(separator: "/").dropLast().map(String.init)
        var parts = [([info.pool] + folders).joined(separator: " › ")]
        if let size = info.size { parts.append(bytes(size)) }
        if let modified = info.modified { parts.append("changed \(timeAgo(modified))") }
        return parts.joined(separator: " · ")
    }

    private func status(_ info: FileInfo) -> some View {
        let (symbol, color): (String, Color) = switch info.state {
        case "stored": ("checkmark.circle.fill", .green)
        case "copying": ("arrow.up.circle", .secondary)
        case "saving": ("clock", .secondary)
        default: ("exclamationmark.circle.fill", .orange)
        }
        return HStack(alignment: .top, spacing: 10) {
            Image(systemName: symbol).font(.title2).foregroundStyle(color).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(info.summary).font(.headline)
                if !info.detail.isEmpty {
                    Text(info.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    private func copies(_ devices: [FileInfo.Device]) -> some View {
        section("Copies") {
            ForEach(Array(devices.enumerated()), id: \.offset) { _, device in
                line(device.this ? "\(device.name) (this device)" : device.name, about(device)) {
                    switch device.holds {
                    case "full": Text("Full copy").foregroundStyle(device.online ? Color.green : .secondary)
                    case "part": Text("Part of it").foregroundStyle(.secondary)
                    default: Text("No copy").foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func about(_ device: FileInfo.Device) -> String {
        let role = roleTitle(device.role)
        if device.online { return role }
        guard let heard = device.heard else { return "\(role) · offline" }
        return "\(role) · offline, last heard from \(timeAgo(heard))"
    }

    private func history(_ info: FileInfo, _ versions: [FileInfo.Version]) -> some View {
        let role = engine.pools.first { $0.name == info.pool }?.status?.role
        return section("History") {
            // There can be thousands.
            LazyVStack(alignment: .leading) {
                ForEach(Array(versions.enumerated()), id: \.offset) { _, version in
                    line(date(version.modified), "\(version.by) · \(bytes(version.size))") {
                        if version.current == true {
                            Text("Current").foregroundStyle(.secondary)
                        } else if role == "admin" || role == "editor" {
                            Button("Restore") { restore(info, version) }.disabled(busy)
                        }
                    }
                }
            }
        }
    }

    private func waiting(_ paths: [String]) -> some View {
        section("Not on a storage device") {
            ForEach(paths.prefix(200), id: \.self) { Text($0).font(.callout).lineLimit(1).truncationMode(.middle) }
            if paths.count > 200 { Text("and more").font(.callout).foregroundStyle(.secondary) }
        }
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            content()
        }
    }

    private func line(_ title: String, _ detail: String, @ViewBuilder trailing: () -> some View) -> some View {
        VStack(spacing: 6) {
            Divider()
            HStack {
                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                    Text(detail).font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                trailing().font(.callout)
            }
        }
    }

    private func bytes(_ n: Int) -> String { ByteCountFormatter.string(fromByteCount: Int64(n), countStyle: .file) }

    private func date(_ ms: Int) -> String {
        Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .abbreviated, time: .shortened)
    }

    private func load() async {
        do {
            info = try await engine.info(path)
            error = nil
        } catch {
            // Also shown while the pool is still starting; the next try clears it.
            info = nil
            self.error = error.localizedDescription
        }
    }

    private func setKept(_ enabled: Bool) {
        busy = true
        note = nil
        Task {
            do {
                try await engine.keep(path, enabled: enabled)
                await load()
            } catch {
                note = error.localizedDescription
            }
            busy = false
        }
    }

    private func restore(_ info: FileInfo, _ version: FileInfo.Version) {
        busy = true
        Task {
            do {
                note = try await engine.restore(pool: info.pool, path: info.record ?? info.path, version: version.version)
                await load()
            } catch {
                note = error.localizedDescription
            }
            busy = false
        }
    }
}
