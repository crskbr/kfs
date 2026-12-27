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

let uiTesting = CommandLine.arguments.contains("-test-pool")
#endif

@MainActor var deviceKind: String { UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone" }

@MainActor @Observable final class Model {
    let owner = EngineOwner {
        #if DEBUG && targetEnvironment(simulator)
        if uiTesting {
            let root = URL.temporaryDirectory.appending(component: UUID().uuidString)
            return (try Storage(root: root, temporary: root), TestKeys(), "none")
        }
        #endif
        return (try Storage.live(), KeychainStore(service: "io.kmbr.kfs.ios"), "default")
    }
    private var life = Lifecycle()
    private var assertion = UIBackgroundTaskIdentifier.invalid
    private var revision = 0
    private var refreshing = false
    private var dirty = false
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
            advance(life.request(true))
        } else if phase == .background {
            owner.setForeground(false)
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
        if action == .start { owner.setForeground(true) }
        Task { [self] in
            do {
                switch action {
                case .start:
                    issue = nil
                    try await self.owner.open(observer: Observer { [weak self] in
                        Task { @MainActor in self?.invalidate() }
                    })
                case .stop: try await owner.stop()
                }
            } catch is CancellationError {
            } catch { issue = message(error) }
            if action == .stop { endAssertion() }
            advance(life.finished(action))
            if ready { await refresh() }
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

    func refresh() async {
        guard ready else { dirty = false; return }
        if refreshing { dirty = true; return }
        refreshing = true
        defer { refreshing = false }
        repeat {
            dirty = false
            let before = revision
            do {
                let next = try await owner.refresh()
                guard revision == before && ready else { continue }
                rows = next
                loaded = true
                changes += 1
            } catch is CancellationError {
            } catch { if before == revision { issue = message(error) } }
        } while dirty && ready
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
        guard transfer == nil, ready else { return }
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
struct KFSApp: App {
    @State private var model = Model()
    @Environment(\.scenePhase) private var phase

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
