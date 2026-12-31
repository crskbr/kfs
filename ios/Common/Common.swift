// SPDX-License-Identifier: MPL-2.0
import Foundation

let appGroup = "group.io.kmbr.puddle"
let keyService = "io.kmbr.puddle.ios"

/// Tests in the simulator stay on this machine.
#if targetEnvironment(simulator)
let relays = "none"
#else
let relays = "default"
#endif

/// The app and the Files extension take turns with a pool. The app goes first: it asks,
/// and the extension stops what it is doing.
enum Turn {
    private static var name: CFString { "io.kmbr.puddle.ios.turn" as CFString }

    static func ask() {
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
                                             CFNotificationName(name), nil, nil, true)
    }

    /// Call once per process.
    static func onAsk(_ handler: @escaping @convention(c) () -> Void) {
        let observer = unsafeBitCast(handler, to: UnsafeRawPointer.self)
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), observer, { _, observer, _, _, _ in
            unsafeBitCast(observer!, to: (@convention(c) () -> Void).self)()
        }, name, nil, .deliverImmediately)
    }
}
