// SPDX-License-Identifier: MPL-2.0
import FileProvider

/// Tells iOS which pools the Files app shows, and when to look at them again.
actor FilesApp {
    static let shared = FilesApp()
    private var anchors: [String: Data] = [:]

    /// Make the places in the Files app match the pools turned on. Removing one also
    /// removes the readable copies that iOS kept of its files, and edits it still has. So none
    /// is removed while a pool that is turned on cannot be read.
    func match(_ base: String) async throws {
        let wanted = Result { try filesPools(base: base) }
        let shown = try await NSFileProviderManager.domains()
        if let wanted = try? wanted.get() {
            for domain in shown where !wanted.contains(where: { $0.id == domain.identifier.rawValue }) {
                try await NSFileProviderManager.remove(domain)
                anchors[domain.identifier.rawValue] = nil
            }
        }
        for pool in try readableFilesPools(base: base) where !shown.contains(where: { $0.identifier.rawValue == pool.id }) {
            try await NSFileProviderManager.add(Self.domain(pool))
        }
        _ = try wanted.get()
    }

    /// Give iOS a moment to pass on edits that it still has.
    func handOver(_ base: String, _ name: String) async -> Bool {
        guard let pool = (try? readableFilesPools(base: base))?.first(where: { $0.name == name }) else { return false }
        let domain = Self.domain(pool)
        guard let shown = try? await NSFileProviderManager.domains() else { return false }
        guard shown.contains(where: { $0.identifier == domain.identifier }) else { return true }
        guard let manager = NSFileProviderManager(for: domain) else { return false }
        // Waiting for iOS cannot be cancelled, so leave it behind when time is up.
        let (first, end) = AsyncStream.makeStream(of: Bool.self)
        Task {
            do { try await manager.waitForChanges(below: .rootContainer); end.yield(true) }
            catch { end.yield(false) }
            end.finish()
        }
        Task { try? await Task.sleep(for: .seconds(5)); end.finish() }
        for await ready in first { return ready }
        return false
    }

    /// Call when a list may have changed.
    func changed(_ base: String) async {
        for pool in (try? readableFilesPools(base: base)) ?? [] {
            guard let catalog = try? Catalog.open(base: base, pool: pool.id, keys: KeychainStore(service: keyService)),
                  let anchor = try? catalog.anchor(), anchors[pool.id] != anchor,
                  let manager = NSFileProviderManager(for: Self.domain(pool)) else { continue }
            do {
                try await manager.signalEnumerator(for: .workingSet)
                anchors[pool.id] = anchor
            } catch {}
        }
    }

    /// The pools are free again, so what the extension could not do meanwhile can go on.
    func released(_ base: String) async {
        for pool in (try? readableFilesPools(base: base)) ?? [] {
            try? await NSFileProviderManager(for: Self.domain(pool))?
                .signalErrorResolved(NSFileProviderError(.serverUnreachable))
        }
    }

    private static func domain(_ pool: FilesPool) -> NSFileProviderDomain {
        NSFileProviderDomain(identifier: NSFileProviderDomainIdentifier(pool.id), displayName: pool.name)
    }
}
