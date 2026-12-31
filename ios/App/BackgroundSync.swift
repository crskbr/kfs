// SPDX-License-Identifier: MPL-2.0
import BackgroundTasks
import UIKit

/// iOS decides when to wake the app, from how often it is used, the battery and the network.
/// It never does after the user has closed the app in the app switcher.
@MainActor enum BackgroundSync {
    /// About half a minute, a few times a day or more.
    private static let refresh = "io.kmbr.puddle.ios.refresh"
    /// Minutes, while nobody uses the device. For large files.
    private static let long = "io.kmbr.puddle.ios.sync"
    private static let last = "lastBackgroundSync"

    /// Before the app has finished launching.
    static func register(_ model: Model) {
        #if DEBUG
        if NSClassFromString("XCTestCase") != nil { return }
        #endif
        for (id, limit) in [(refresh, Duration.seconds(22)), (long, .seconds(600))] {
            BGTaskScheduler.shared.register(forTaskWithIdentifier: id, using: .main) { task in
                nonisolated(unsafe) let task = task
                MainActor.assumeIsolated { run(task, model, limit) }
            }
        }
    }

    static func schedule() {
        let soon = BGAppRefreshTaskRequest(identifier: refresh)
        soon.earliestBeginDate = .now + 15 * 60
        let idle = BGProcessingTaskRequest(identifier: long)
        idle.earliestBeginDate = .now + 60 * 60
        idle.requiresNetworkConnectivity = true
        // Fails in the simulator, and where the user has turned background refresh off.
        for request in [soon, idle] { try? BGTaskScheduler.shared.submit(request) }
    }

    private static func run(_ task: BGTask, _ model: Model, _ limit: Duration) {
        schedule()
        let work = Task {
            let (applied, met) = await model.sync(for: limit)
            if applied && met { UserDefaults.standard.set(Date.now, forKey: last) }
            task.setTaskCompleted(success: applied)
        }
        // The pools are closed first, which takes up to about three seconds.
        // iOS may call this on any thread.
        task.expirationHandler = { @Sendable in work.cancel() }
    }

    static var state: String {
        if UIApplication.shared.backgroundRefreshStatus != .available { return "Off in Settings" }
        guard let date = UserDefaults.standard.object(forKey: last) as? Date else { return "Not yet" }
        return date.formatted(.relative(presentation: .named))
    }
}
