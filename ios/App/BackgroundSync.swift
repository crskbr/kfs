// SPDX-License-Identifier: MPL-2.0
import BackgroundTasks
import UIKit

/// iOS decides when to wake the app, from how often it is used, the battery and the network.
/// It never does after the user has closed the app in the app switcher.
@MainActor enum BackgroundSync {
    private static let last = "lastBackgroundSyncs"

    /// Before the app has finished launching.
    static func register(_ model: Model) {
        #if DEBUG
        if NSClassFromString("XCTestCase") != nil { return }
        #endif
        for (id, limit) in [(Wake.short, Duration.seconds(22)), (Wake.long, .seconds(600))] {
            BGTaskScheduler.shared.register(forTaskWithIdentifier: id, using: .main) { task in
                nonisolated(unsafe) let task = task
                MainActor.assumeIsolated { run(task, model, limit) }
            }
        }
    }

    private static let (shortWait, longWait) = (TimeInterval(15 * 60), TimeInterval(60 * 60))

    static func schedule() { try? Wake.ask(short: shortWait, long: longWait) }

    /// Soon if there was not enough time for what had to be done. A short run cannot add a large file.
    static func goOn(_ watch: SyncWatch) {
        try? Wake.ask(short: watch.unfinished ? 60 : nil, long: watch.unfinished || watch.large ? 60 : nil)
    }

    private static func run(_ task: BGTask, _ model: Model, _ limit: Duration) {
        // The other kind may be due soon, as after an edit in the Files app.
        let long = task.identifier == Wake.long
        try? Wake.ask(short: long ? nil : shortWait, long: long ? longWait : nil)
        let work = Task {
            let watch = await model.sync(for: limit, large: long)
            if !model.inFront { goOn(watch) }
            task.setTaskCompleted(success: watch.applied)
        }
        // The pools are closed first, which takes up to about three seconds.
        // iOS may call this on any thread.
        task.expirationHandler = { @Sendable in work.cancel() }
    }

    /// A pool, by its `importID`, is in step with another device.
    static func note(_ pool: String) {
        var all = UserDefaults.standard.dictionary(forKey: last) ?? [:]
        all[pool] = Date.now
        UserDefaults.standard.set(all, forKey: last)
    }

    static func state(_ pool: String) -> String {
        if let date = UserDefaults.standard.dictionary(forKey: last)?[pool] as? Date {
            return date.formatted(.relative(presentation: .named))
        }
        return UIApplication.shared.backgroundRefreshStatus == .available ? "Not yet" : "Off in Settings"
    }
}
