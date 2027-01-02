// SPDX-License-Identifier: MPL-2.0
import BackgroundTasks
import UIKit

/// Lets iOS keep the app running after the user leaves, until the files they added are on
/// another device. iOS shows it with its progress and a way to stop it.
@MainActor final class LongAdd {
    private var work: Task<Void, Never>?
    private var task: BGContinuedProcessingTask?
    private var control: TransferControl?
    /// Where files were added since the work began. An earlier add may still be on its way to other
    /// devices when the next one starts, also in another pool.
    private var pools: Set<String> = []
    private var controls: [TransferControl] = []
    private var asked = false
    private var finished = true
    private var result = false
    /// Closes the pools if the app works in the background. False if it does not.
    var stop: () -> Bool = { false }

    /// iOS lets the app run for it.
    var active: Bool { task != nil && !finished }

    func start(_ model: Model, _ pool: String, _ control: TransferControl) {
        self.control = control
        pools.insert(pool)
        controls.append(control)
        guard work == nil else { return }
        (pools, controls) = ([pool], [control])
        (asked, finished, result) = (false, false, false)
        work = Task { [weak self, weak model] in
            // Most adds are over before iOS has shown anything.
            try? await Task.sleep(for: .seconds(1))
            guard let self, let model else { return }
            let done = await self.follow(model)
            // Whoever cancelled it has seen to the rest, and another may have begun.
            guard !Task.isCancelled else { return }
            (self.finished, self.result) = (true, done && !self.controls.contains { $0.failed })
            (self.work, self.control) = (nil, nil)
            // In the background the pools are closed first.
            if model.inFront { self.complete() }
        }
    }

    /// The user may be about to leave.
    func leaving() { if work != nil && !finished && !asked { ask() } }

    func opened() { if finished { complete() } }

    /// The pools are closed, so there is nothing left to do with the time.
    func closed() {
        cancel()
        complete()
    }

    private func cancel() {
        work?.cancel()
        (work, control) = (nil, nil)
        finished = true
    }

    private func complete() {
        task?.setTaskCompleted(success: result)
        task = nil
    }

    private func follow(_ model: Model) async -> Bool {
        var (peak, shown) = (UInt64(0), 0.0)
        var before: (Double?, UInt64, Int)?
        var moved = ContinuousClock.now
        while !Task.isCancelled {
            var (left, alone, online) = (UInt64(0), false, false)
            for pool in pools {
                guard let status = try? await model.owner.withPool(pool, { pool, _ in try pool.status() }) else { return false }
                left += status.onlyHereBytes
                guard status.onlyHere > 0 || status.unindexed > 0 else { continue }
                alone = true
                if status.onlinePeers > 0 { online = true }
            }
            let adding = control != nil && model.transfer === control
            if !adding && !alone { return true }
            let fraction = adding ? try? await control?.fraction() : nil
            let now = (fraction, left, control?.completed ?? 0)
            if before == nil || before! != now { (before, moved) = (now, .now) }
            // Nobody can take the files now, or they have stopped taking them.
            if moved.duration(to: .now) > .seconds(adding || online ? 90 : 15) { return false }
            if !asked {
                // iOS takes this only from the app in front.
                guard model.inFront else { return false }
                if adding || online { ask() }
            }
            peak = max(peak, left)
            // Adding is the first half, and the way to another device the second.
            let sent = peak == 0 ? 0 : 1 - Double(left) / Double(peak)
            shown = max(shown, adding ? (fraction ?? 0) / 2 : 0.5 + sent / 2)
            if let task {
                task.progress.totalUnitCount = 1000
                task.progress.completedUnitCount = Int64(shown * 1000)
                task.updateTitle(Self.title, subtitle: adding ? Self.adding : "Sending to your other devices")
            }
            try? await Task.sleep(for: .seconds(1))
        }
        return false
    }

    private static let title = "Adding files to Puddle"
    private static let adding = "Preparing"

    private func ask() {
        asked = true
        // One name for each request, as a handler can only be registered once.
        let id = "com.puddlefs.ios.add." + UUID().uuidString
        let known = BGTaskScheduler.shared.register(forTaskWithIdentifier: id, using: .main) { [weak self] task in
            nonisolated(unsafe) let task = task
            MainActor.assumeIsolated {
                guard let self, let task = task as? BGContinuedProcessingTask, !self.finished, self.task == nil
                else { return task.setTaskCompleted(success: true) }
                self.task = task
                task.expirationHandler = { @Sendable [weak self] in
                    Task { @MainActor in self?.stopped() }
                }
            }
        }
        guard known else { return }
        let request = BGContinuedProcessingTaskRequest(identifier: id, title: Self.title, subtitle: Self.adding)
        // Without it there is still the half minute that every app gets.
        request.strategy = .fail
        try? BGTaskScheduler.shared.submit(request)
    }

    /// iOS does not say whether the user stopped it, so take it that they did. Adding again what they
    /// stopped would be worse than waiting for them.
    private func stopped() {
        guard task != nil else { return }
        control?.cancel(byUser: true)
        cancel()
        result = false
        // In the background the pools are closed first.
        if !stop() { complete() }
    }
}
