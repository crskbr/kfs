// SPDX-License-Identifier: MPL-2.0
import BackgroundTasks
import Foundation

let appGroup = "group.com.puddlefs"
let keyService = "com.puddlefs.ios"

/// What iOS wakes the app for. The Files extension asks for these as well.
enum Wake {
    /// About half a minute, a few times a day or more.
    static let short = "com.puddlefs.ios.refresh"
    /// Minutes, while nobody uses the device. For large files.
    static let long = "com.puddlefs.ios.sync"

    /// The earliest time for each kind, in seconds. A later request replaces an earlier one of its
    /// kind, and nil leaves that as it is. Fails in the simulator, and where the user has turned
    /// background refresh off.
    static func ask(short soon: TimeInterval?, long idle: TimeInterval?) throws {
        var requests: [BGTaskRequest] = []
        if let soon {
            let request = BGAppRefreshTaskRequest(identifier: short)
            request.earliestBeginDate = .now + soon
            requests.append(request)
        }
        if let idle {
            let request = BGProcessingTaskRequest(identifier: long)
            request.earliestBeginDate = .now + idle
            request.requiresNetworkConnectivity = true
            requests.append(request)
        }
        let results = requests.map { request in Result { try BGTaskScheduler.shared.submit(request) } }
        for result in results { try result.get() }
    }
}

/// Tests in the simulator stay on this machine.
#if targetEnvironment(simulator)
let relays = "none"
#else
let relays = "default"
#endif

/// The app and the Files extension take turns with a pool. The app goes first: it asks,
/// and the extension stops what it is doing. With nothing on screen the app lets the extension go
/// first when someone opens a file.
enum Turn: String {
    /// Who is asked.
    case files = "com.puddlefs.ios.turn", app = "com.puddlefs.ios.turn.app"
    private var name: CFString { rawValue as CFString }

    func ask() {
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
                                             CFNotificationName(name), nil, nil, true)
    }

    /// Call once per process.
    func onAsk(_ handler: @escaping @convention(c) () -> Void) {
        let observer = unsafeBitCast(handler, to: UnsafeRawPointer.self)
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), observer, { _, observer, _, _, _ in
            unsafeBitCast(observer!, to: (@convention(c) () -> Void).self)()
        }, name, nil, .deliverImmediately)
    }
}
