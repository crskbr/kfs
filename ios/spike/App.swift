// SPDX-License-Identifier: MPL-2.0
import UIKit

@main
final class App: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        self.window = window

        DispatchQueue.global().async {
            let documents = URL.documentsDirectory
            let home = documents.appending(path: "spike-pool")
            let reopen = FileManager.default.fileExists(atPath: home.appending(path: "config.json").path)
            let message: String
            if let error = home.path.withCString(kfs_ios_spike) {
                message = "FAIL \(String(cString: error))"
                kfs_ios_spike_free(error)
            } else if reopen {
                message = "PASS reopen: write slot retained and Core::read matched saved bytes without a work file"
            } else {
                message = "PASS create: work import stored, index saved, gossip accepted, Core::read matched bytes"
            }
            print(message)
            do {
                try (message + "\n").write(to: documents.appending(path: "result.txt"), atomically: true, encoding: .utf8)
            } catch {
                print("FAIL writing result: \(error)")
            }
        }
        return true
    }
}
