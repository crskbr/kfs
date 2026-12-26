// SPDX-License-Identifier: MPL-2.0
import FileProvider
import SwiftUI
import UIKit

@main
struct MemoryApp: App {
    @State private var status = "Ready"
    @State private var table = ""
    @State private var running = false
    @State private var export: URL?

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                ScrollView([.horizontal, .vertical]) {
                    Text(table).font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                }
                .navigationTitle("KFS Memory Spike")
                .safeAreaInset(edge: .top) {
                    HStack {
                        Text(status)
                        Spacer()
                        Button("Run") { Task { await run() } }.disabled(running)
                        if let export { ShareLink(item: export) }
                    }.padding()
                }
            }
            .task {
                if ProcessInfo.processInfo.environment["KFS_MEMORY_RUN"] == "1" { await run() }
            }
        }
    }

    @MainActor
    private func run() async {
        guard !running else { return }
        running = true
        export = nil
        UIApplication.shared.isIdleTimerDisabled = true
        defer {
            running = false
            UIApplication.shared.isIdleTimerDisabled = false
        }
        status = "Generating synthetic pools"
        let output = URL.documentsDirectory.appending(path: "kfs-memory-results.txt")
        let done = URL.documentsDirectory.appending(path: "kfs-memory-done.txt")
        try? fileManager.removeItem(at: done)
        do {
            let group = try groupDirectory()
            let fixtures = group.appending(path: "fixtures")
            let log = group.appending(path: "measurements.tsv")
            let request = group.appending(path: "request.json")
            try columns.write(to: log, atomically: true, encoding: .utf8)
            defer {
                try? fileManager.removeItem(at: request)
                try? fileManager.removeItem(at: fixtures)
                if let files = try? fileManager.contentsOfDirectory(at: group, includingPropertiesForKeys: nil) {
                    for marker in files where marker.lastPathComponent.hasPrefix("claim-") || marker.lastPathComponent.hasPrefix("done-") {
                        try? fileManager.removeItem(at: marker)
                    }
                }
            }
            let domain = try await readyDomain()
            try await prepareFixtures(fixtures)
            var complete = true
            for step in Step.all {
                status = step.name
                let state = try await measure(step, domain: domain, request: request, log: log, group: group)
                table = try display(log)
                if state != "finished" { complete = false }
                if state == "timed out" { break }
            }
            status = complete ? "Finished" : "Finished with interrupted or failed steps"
            try finish(log: log, output: output, done: done)
        } catch {
            status = "Failed: \(error.localizedDescription)"
            if let group = try? groupDirectory() {
                try? finish(log: group.appending(path: "measurements.tsv"), output: output, done: done)
            }
        }
    }

    private func prepareFixtures(_ fixtures: URL) async throws {
        try await Task.detached(priority: .userInitiated) {
            if fileManager.fileExists(atPath: fixtures.path) { try fileManager.removeItem(at: fixtures) }
            try fileManager.createDirectory(at: fixtures, withIntermediateDirectories: true)
            if let error = fixtures.path.withCString(kfs_memory_prepare) {
                defer { kfs_ios_spike_free(error) }
                throw CocoaError(.fileWriteUnknown, userInfo: [NSLocalizedDescriptionKey: String(cString: error)])
            }
            for count in [1000, 10000, 100000] {
                try fileManager.copyItem(at: fixtures.appending(path: "pool-\(count)"),
                                         to: fixtures.appending(path: "pool-\(count)-copy"))
            }
        }.value
    }

    @MainActor
    private func readyDomain() async throws -> NSFileProviderDomain {
        let id = NSFileProviderDomainIdentifier(rawValue: "kfs-memory")
        let domain = NSFileProviderDomain(identifier: id, displayName: "KFS Memory Spike")
        domain.supportsSyncingTrash = false
        try await NSFileProviderManager.add(domain)
        let deadline = ContinuousClock.now + .seconds(300)
        while ContinuousClock.now < deadline {
            if try await NSFileProviderManager.domains().contains(where: { $0.identifier == id && $0.userEnabled }) {
                status = "Generating synthetic pools"
                return domain
            }
            status = "Enable KFS Memory Spike in Files → Browse → … → Edit"
            try await Task.sleep(for: .seconds(1))
        }
        throw CocoaError(.userCancelled, userInfo: [NSLocalizedDescriptionKey: "File Provider location was not enabled in Files"])
    }

    @MainActor
    private func measure(_ step: Step, domain: NSFileProviderDomain, request: URL, log: URL, group: URL) async throws -> String {
        let id = UUID()
        let done = group.appending(path: "done-\(id)")
        try JSONEncoder().encode(Request(id: id, domain: domain.identifier.rawValue, step: step)).write(to: request, options: .atomic)
        guard let manager = NSFileProviderManager(for: domain) else { throw CocoaError(.fileNoSuchFile) }
        defer {
            try? fileManager.removeItem(at: request)
        }
        func trigger() {
            // These requests go through fileproviderd to the replicated extension.
            manager.getUserVisibleURL(for: .rootContainer) { _, _ in }
            manager.signalEnumerator(for: .workingSet) { _ in }
        }
        trigger()
        var latest = ""
        var lastUpdate = ContinuousClock.now
        let began = lastUpdate
        var lastTrigger = began
        var state = ""
        while ContinuousClock.now - began < .seconds(300) {
            let rows = try String(contentsOf: log, encoding: .utf8).split(separator: "\n")
            if let row = rows.last, row.hasPrefix(step.name + "\t") {
                let parts = row.split(separator: "\t")
                if parts.count == 8 {
                    if row != latest {
                        latest = String(row)
                        lastUpdate = .now
                    }
                    if parts[1] != "started", parts[1] != "sample", fileManager.fileExists(atPath: done.path) {
                        state = String(parts[1])
                        break
                    }
                }
            }
            if ContinuousClock.now - lastUpdate > .seconds(25) { break }
            if latest.isEmpty && ContinuousClock.now - lastTrigger > .seconds(1) {
                lastTrigger = .now
                trigger()
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        if state.isEmpty {
            state = latest.isEmpty ? "extension did not start" : "interrupted (possible kill)"
            if !latest.isEmpty && ContinuousClock.now - began >= .seconds(300) {
                state = "timed out"
            }
            let values = latest.split(separator: "\t").dropFirst(2).joined(separator: "\t")
            try append("\(step.name)\t\(state)\t\(values)\n", to: log)
        }
        try? await Task.sleep(for: .milliseconds(300))
        return state
    }

    private func display(_ log: URL) throws -> String {
        let rows = try String(contentsOf: log, encoding: .utf8).split(separator: "\n")
        return (["Step                             After MiB   Peak MiB       ms  State"] + rows.dropFirst().compactMap { row in
            let f = row.split(separator: "\t")
            guard f.count >= 2, f[1] != "started", f[1] != "sample" else { return nil }
            let name = String(f[0]).padding(toLength: 32, withPad: " ", startingAt: 0)
            guard f.count == 8, let after = Double(f[4]), let peak = Double(f[5]), let ms = Int(f[3]) else {
                return "\(name)     —          —          —  \(f[1])"
            }
            return name + String(format: "%10.2f %10.2f %8d  ", after / 1_048_576, peak / 1_048_576, ms) + f[1]
        }).joined(separator: "\n")
    }

    @MainActor
    private func finish(log: URL, output: URL, done: URL) throws {
        table = try display(log)
        let raw = try String(contentsOf: log, encoding: .utf8)
        let result = "\(status)\n\n\(table)\n\n\(raw)"
        try result.write(to: output, atomically: true, encoding: .utf8)
        export = output
        let token = ProcessInfo.processInfo.environment["KFS_MEMORY_TOKEN"] ?? "manual"
        try (token + "\n" + status + "\n").write(to: done, atomically: true, encoding: .utf8)
    }
}
