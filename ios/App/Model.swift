// SPDX-License-Identifier: MPL-2.0
import SwiftUI

#if DEBUG && targetEnvironment(simulator)
import Synchronization

/// UI test pools live only for this process. Never put test keys in a user's store.
private final class TestKeys: KeyStore, Sendable {
    let records = Mutex<[String: Data]>([:])
    func save(id: String, record: Data) throws { records.withLock { $0[id] = record } }
    func load(id: String) throws -> Data? { records.withLock { $0[id] } }
    func delete(id: String) throws { records.withLock { $0[id] = nil } }
}

let filesTesting = CommandLine.arguments.contains("-files-pool")
let uiTesting = filesTesting || CommandLine.arguments.contains("-test-pool")
#endif

@MainActor var deviceKind: String { UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone" }

@MainActor @Observable final class Model {
    let owner = EngineOwner {
        #if DEBUG && targetEnvironment(simulator)
        if uiTesting, !filesTesting {
            let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
            return (try Storage(root: root, temporary: root), TestKeys(), "none")
        }
        #endif
        return (try Storage.live(), KeychainStore(service: keyService), relays)
    }
    let console = ConsoleModel()
    private var life = Lifecycle()
    private var assertion = UIBackgroundTaskIdentifier.invalid
    private var revision = 0
    private var refreshing = false
    private var dirty = false
    private var watcher: Task<Void, Never>?
    var rows: [Summary] = []
    var loaded = false
    var issue: String?
    var notice: String?
    var changes = 0
    var transfer: TransferControl?
    var preview: URL?
    var ready: Bool { life.foreground && life.phase == .running && issue == nil }

    func scene(_ phase: ScenePhase) {
        if phase == .active {
            let syncing = life.syncing
            let action = life.request(true)
            if syncing { owner.allow(true) }
            advance(action)
            // A sync had opened the pools already.
            if syncing && ready { Task { await arrived() } }
        } else if phase == .background {
            // iOS also says this when it starts the app only to sync.
            guard !life.syncing else { return }
            console.pause()
            BackgroundSync.schedule()
            owner.allow(false)
            revision += 1
            if let transfer {
                transfer.cancel()
                UIApplication.shared.isIdleTimerDisabled = false
            }
            preview = nil
            if assertion == .invalid && life.phase != .stopped {
                assertion = UIApplication.shared.beginBackgroundTask { [weak self] in
                    self?.endAssertion()
                }
            }
            advance(life.request(false))
        }
    }

    private func endAssertion() {
        guard assertion != .invalid else { return }
        UIApplication.shared.endBackgroundTask(assertion)
        assertion = .invalid
    }

    private func advance(_ action: Lifecycle.Action?) {
        guard let action else { return }
        if action == .start { owner.allow(true, background: !life.foreground) }
        Task { [self] in
            do {
                switch action {
                case .start:
                    issue = nil
                    try await open()
                case .stop: try await owner.stop()
                }
            } catch is CancellationError {
            } catch { issue = message(error) }
            if action == .stop { endAssertion() }
            advance(life.finished(action))
            if ready { await arrived() }
        }
    }

    private func arrived() async {
        await refresh()
        watch()
        console.resume(owner) { [weak self] in await self?.refresh(quietly: true) }
        await matchFiles()
    }

    /// Pass on what was changed here, mostly in the Files app, and hear what others changed.
    /// Says whether every change from the Files app is in its pool, and whether another device
    /// of every pool was online. Ends early when everything is done, when the task is
    /// cancelled, and when the app comes to the front.
    func sync(for limit: Duration) async -> (applied: Bool, met: Bool) {
        guard !life.foreground && !life.syncing else { return (false, false) }
        let start = ContinuousClock.now
        advance(life.sync(true))
        var met: ContinuousClock.Instant?
        var done = false
        var consoleWork: Task<Void, Never>?
        var consolePolled = false
        while life.syncing && !Task.isCancelled && start.duration(to: .now) < limit {
            try? await Task.sleep(for: .milliseconds(500))
            guard life.phase == .running, issue == nil else {
                if issue != nil { break }
                continue
            }
            if consoleWork == nil {
                consoleWork = Task {
                    _ = await console.step(owner)
                    consolePolled = true
                }
            }
            guard let rows = try? await owner.refresh() else { continue }
            await applyConsoleFiles(rows)
            let open = rows.filter { $0.status != nil && !$0.waiting }
            done = rows.allSatisfy { $0.leaving || ($0.status != nil && ($0.filesWaiting?.changes ?? 0) == 0) }
            if open.isEmpty && consolePolled && rows.isEmpty {
                // The poll may have just delivered a pool. Give the engine a chance to open it.
                if (try? await owner.refresh().isEmpty) == true { break }
                continue
            }
            if open.isEmpty { continue }
            if met == nil, open.allSatisfy({ ($0.status?.onlinePeers ?? 0) > 0 }) { met = .now }
            // The others need a moment to say what is new.
            let shared = open.allSatisfy { $0.status?.onlyHere == 0 && $0.status?.unindexed == 0 }
            if done, shared, let met, met.duration(to: .now) > .seconds(8) { break }
        }
        consoleWork?.cancel()
        if !life.foreground { owner.allow(false) }
        advance(life.sync(false))
        // Of its own, as waiting in a cancelled task returns at once.
        await Task {
            while !life.foreground && life.phase != .stopped { try? await Task.sleep(for: .milliseconds(50)) }
        }.value
        return (done, met != nil)
    }

    /// After a pool was left, or an earlier attempt was interrupted.
    func matchFiles() async {
        guard let base = try? await owner.filesBase() else { return }
        do { try await FilesApp.shared.match(base) } catch { notice = "The Files app couldn’t be updated. Puddle tries again when you next open it." }
        await FilesApp.shared.changed(base)
    }

    private func updateFiles() async {
        if let base = try? await owner.filesBase() { await FilesApp.shared.changed(base) }
    }

    private func open() async throws {
        try await owner.open(observer: Observer { [weak self] in
            Task { @MainActor in
                self?.invalidate()
                await self?.updateFiles()
            }
        })
    }

    func tryAgain() {
        guard life.foreground && life.phase == .running else { return }
        issue = nil
        Task {
            do { try await open() } catch { if !(error is CancellationError) { issue = message(error) } }
            if ready { await arrived() }
        }
    }

    /// The engine reports changed files. Devices that come and go, or that finish
    /// copying a file from here, show only in the status.
    private func watch() {
        watcher?.cancel()
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(3))
                guard let self, self.ready, !Task.isCancelled else { return }
                await self.refresh(quietly: true)
            }
        }
    }

    func invalidate() {
        guard ready, !dirty else { return }
        dirty = true
        Task {
            try? await Task.sleep(for: .milliseconds(300))
            await refresh()
        }
    }

    /// Quietly means that the lists are read again only if a status changed.
    func refresh(quietly: Bool = false) async {
        guard ready else { dirty = false; return }
        if refreshing { if !quietly { dirty = true }; return }
        refreshing = true
        defer { refreshing = false }
        var quiet = quietly
        repeat {
            if dirty { quiet = false }
            dirty = false
            let before = revision
            do {
                let next = try await owner.refresh()
                guard revision == before && ready else { continue }
                await applyConsoleFiles(next)
                guard revision == before && ready else { continue }
                if quiet && loaded && rows == next { continue }
                rows = next
                loaded = true
                changes += 1
            } catch is CancellationError {
            } catch { if before == revision { issue = message(error) } }
        } while dirty && ready
    }

    private func applyConsoleFiles(_ rows: [Summary]) async {
        if (try? await owner.matchConsoleFiles(rows)) == true {
            await matchFiles()
            invalidate()
        }
    }

    func report(_ error: Error) {
        if error is CancellationError { return }
        if let e = error as? EngineError {
            switch e {
            case .NotRunning, .Cancelled: return
            default: break
            }
        }
        notice = message(error)
        invalidate()
    }

    func transferring(total: Int = 1, _ work: (TransferControl) async throws -> Void) async {
        guard transfer == nil, ready else {
            notice = "Puddle wasn’t ready. Nothing was changed. Please try again."
            return
        }
        let control = TransferControl(total: total)
        transfer = control
        UIApplication.shared.isIdleTimerDisabled = true
        defer {
            UIApplication.shared.isIdleTimerDisabled = false
            transfer = nil
            invalidate()
        }
        do { try await work(control) }
        catch { report(error) }
    }
}

@main
struct PuddleApp: App {
    @State private var model: Model
    @Environment(\.scenePhase) private var phase

    init() {
        let model = Model()
        _model = State(initialValue: model)
        BackgroundSync.register(model)
    }

    var body: some Scene {
        WindowGroup {
            PoolsView().environment(model)
        }
        .onChange(of: phase, initial: true) { _, value in
            #if DEBUG
            if NSClassFromString("XCTestCase") != nil { return }
            #endif
            model.scene(value)
        }
    }
}
