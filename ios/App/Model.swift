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
    /// Each time the app starts to work in the background, and each time it comes to the front.
    private var round = 0
    private var staying: Task<Void, Never>?
    private var yielding = false
    private var resuming = false
    /// Once in each round, in case it cannot be written down that one failed.
    private var resumed: Set<UUID> = []
    private let longAdd = LongAdd()
    var rows: [Summary] = []
    var loaded = false
    var issue: String?
    var notice: String?
    var changes = 0
    var transfer: TransferControl?
    var preview: URL?
    var ready: Bool { life.foreground && working }
    /// Also in the background, until the app closes its pools.
    private var working: Bool { (life.foreground || life.syncing) && life.phase == .running && issue == nil }
    var inFront: Bool { life.foreground }
    var closed: Bool { life.phase == .stopped }

    init() { longAdd.stop = { [weak self] in self?.stopStaying() ?? false } }

    func scene(_ phase: ScenePhase) {
        if phase == .active {
            let syncing = life.syncing
            // Ends the work in the background, and leaves the pools open.
            round += 1
            resumed = []
            let action = life.request(true)
            if syncing {
                owner.allow(true)
                if life.phase != .stopping { endAssertion() }
            }
            longAdd.opened()
            if transfer != nil { UIApplication.shared.isIdleTimerDisabled = true }
            advance(action)
            // The pools were open already.
            if syncing && ready { Task { await arrived() } }
        } else if phase == .inactive {
            // The last moment in which iOS takes a request for more time.
            if life.foreground { longAdd.leaving() }
        } else if phase == .background {
            // iOS also says this when it starts the app only to sync.
            guard !life.syncing else { return }
            console.pause()
            BackgroundSync.schedule()
            revision += 1
            UIApplication.shared.isIdleTimerDisabled = false
            if let transfer, !transfer.adding { transfer.cancel() }
            preview = nil
            if assertion == .invalid && life.phase != .stopped {
                assertion = UIApplication.shared.beginBackgroundTask { [weak self] in self?.expired() }
            }
            if assertion != .invalid && issue == nil && life.stay() {
                owner.allow(true, background: true)
                stay()
                return
            }
            owner.allow(false)
            transfer?.cancel()
            advance(life.request(false))
        }
    }

    /// iOS gives about half a minute after the user leaves, and more to an add that it shows.
    private func stay() {
        let end = ContinuousClock.now + .seconds(25)
        staying = Task {
            // The pools are open and connected, so what is new elsewhere is mostly here.
            let watch = await settle(SyncWatch(patience: .seconds(5), hearing: .seconds(3)), large: true) { [self] in
                longAdd.active || (.now < end && UIApplication.shared.backgroundTimeRemaining > 8)
            }
            if !life.foreground { BackgroundSync.goOn(watch) }
        }
    }

    /// The time is up sooner than expected. The pools should be closed before iOS suspends the app.
    private func expired() {
        let current = assertion
        if longAdd.active { return endAssertion() }
        staying?.cancel()
        Task {
            try? await Task.sleep(for: .seconds(2))
            if assertion == current { endAssertion() }
        }
    }

    /// Someone opens a file in the Files app, which needs the pool.
    func letGo() {
        guard life.syncing && !longAdd.active else { return }
        yielding = true
    }

    /// The user stopped an add in what iOS shows of it, or iOS did.
    private func stopStaying() -> Bool {
        guard life.syncing || life.phase == .stopping else { return false }
        staying?.cancel()
        return true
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
            if action == .stop {
                // What stopped is written down next, and why. iOS may end the app right after this.
                let end = ContinuousClock.now + .seconds(1)
                while transfer != nil && .now < end { try? await Task.sleep(for: .milliseconds(20)) }
                endAssertion()
                longAdd.closed()
            }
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
    /// Ends early when everything is done, when the task is cancelled, and when the app
    /// comes to the front.
    func sync(for limit: Duration, large: Bool) async -> SyncWatch {
        let watch = SyncWatch(patience: .seconds(15), hearing: .seconds(8))
        guard !life.foreground && !life.syncing else { return watch }
        let end = ContinuousClock.now + limit
        advance(life.sync(true))
        return await settle(watch, large: large) { .now < end }
    }

    /// Work on with nothing on screen for as long as `goOn` says and there is something to do,
    /// then close the pools.
    private func settle(_ start: SyncWatch, large: Bool, while goOn: () -> Bool) async -> SyncWatch {
        // The app may have come to the front before this began.
        guard life.syncing else { return start }
        round += 1
        resumed = []
        yielding = false
        let (mine, began) = (round, ContinuousClock.now)
        var watch = start
        var consoleWork: Task<Void, Never>?
        var consolePolled = false
        var filesWork: Task<Void, Never>?
        func going() -> Bool { round == mine && !Task.isCancelled && !yielding && goOn() }
        while going() {
            try? await Task.sleep(for: .milliseconds(500))
            guard going() else { break }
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
            guard going() else { break }
            // iOS may take seconds to hand over its edits, which must not hold up the end.
            if filesWork == nil {
                filesWork = Task {
                    await applyConsoleFiles(rows)
                    filesWork = nil
                }
            }
            if rows.isEmpty {
                // The poll may have just delivered a pool. Give the engine a chance to open it.
                if consolePolled, (try? await owner.refresh().isEmpty) == true { break }
                continue
            }
            let over = watch.note(rows.map { SyncWatch.Look($0) }, at: began.duration(to: .now))
            for row in rows where watch.synced.contains(row.id) {
                if let id = row.status?.importID { BackgroundSync.note(id) }
            }
            resumeAdds(rows, large: large)
            if over && transfer == nil && !resuming && !longAdd.active { break }
        }
        consoleWork?.cancel()
        filesWork?.cancel()
        guard round == mine else { return watch }
        transfer?.cancel()
        owner.allow(false)
        revision += 1
        advance(life.sync(false))
        // Of its own, as waiting in a cancelled task returns at once.
        await Task {
            while round == mine && life.phase != .stopped { try? await Task.sleep(for: .milliseconds(50)) }
        }.value
        return watch
    }

    /// Go on with files whose adding stopped because the app had to. One pool at a time.
    private func resumeAdds(_ rows: [Summary], large: Bool) {
        guard transfer == nil, !resuming,
              let row = rows.first(where: { $0.canEdit && $0.pending.contains { $0.resumes(large: large) && !resumed.contains($0.id) } }) else { return }
        resuming = true
        Task {
            let found = (try? await owner.interrupted(row.id, large: large)) ?? []
            let items = found.filter { !resumed.contains($0.id) }
            defer { resuming = false }
            // The user has started another. This is looked at again after it.
            guard transfer == nil, working else { return }
            resumed.formUnion((items.isEmpty ? row.pending : items).map(\.id))
            if !items.isEmpty { await submit(items, pool: row.id, asked: false) }
            // Looks for more.
            invalidate()
        }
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
                resumeAdds(next, large: true)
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

    /// `asked` is false for an add that goes on by itself. iOS only lets what the user started
    /// go on for longer after they leave.
    func transferring(total: Int = 1, addingTo pool: String? = nil, asked: Bool = true,
                      _ work: (TransferControl) async throws -> Void) async {
        guard transfer == nil, working else {
            notice = "Puddle wasn’t ready. Nothing was changed. Please try again."
            return
        }
        let control = TransferControl(total: total, adding: pool != nil)
        transfer = control
        UIApplication.shared.isIdleTimerDisabled = life.foreground
        if let pool, asked { longAdd.start(self, pool, control) }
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
    private static weak var current: Model?

    init() {
        let model = Model()
        _model = State(initialValue: model)
        BackgroundSync.register(model)
        Self.current = model
        Turn.app.onAsk { Task { @MainActor in PuddleApp.current?.letGo() } }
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
