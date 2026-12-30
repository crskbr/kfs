// Run with swiftc -import-objc-header macos/FinderFavorite.h ios/Shared/IdentityKeychain.swift ios/Shared/TrustedDomains.swift macos/IdentitySync.swift macos/{Alerts,Engine,MainView,InfoWindow,Updater,InviteCode,InviteScanner}.swift tests/AlertTests.swift -o target/alerts && target/alerts
import Foundation

@main
struct AlertTests {
    static func main() throws {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        func pool(_ extra: String = "", low: Bool = false, role: String = "editor", peer: String = "storage",
                  online: Bool = false, uptime: Int = 100, id: String = "here") -> Pool {
            let json = """
            {"name":"private","low_disk":\(low), "status":{"id":"\(id)","device":"Mac","role":"\(role)",
            "uptime":\(uptime),"files":2,"shared":1,\(extra)
            "peers":[{"id":"away","name":"server","role":"\(peer)","online":\(online),"removable":false,"files":0}]}}
            """
            return try! decoder.decode(Pool.self, from: Data(json.utf8))
        }
        var history = AlertHistory()
        func check(_ pool: Pool, _ seconds: Double, _ expected: Set<PoolAlert> = [], line: UInt = #line) {
            let actual = history.update([pool], now: Date(timeIntervalSince1970: seconds))
            precondition(actual == expected, "At line \(line) expected \(expected), got \(actual)")
        }
        let issues = #""conflicts":1,"only_here":2,"#
        let healthy = #""conflicts":0,"only_here":0,"#
        let stopped = try decoder.decode(Pool.self, from: Data(#"{"name":"private","low_disk":true}"#.utf8))
        precondition(history.update([stopped], now: Date(timeIntervalSince1970: 0)) == [.disk])
        check(pool(issues, low: true), 0, [.conflict])
        check(pool(issues, low: true), 3599)
        check(pool(issues, low: true), 3600, [.single])
        let saved = try JSONEncoder().encode(history)
        precondition(!String(decoding: saved, as: UTF8.self).contains("private"))
        history = try decoder.decode(AlertHistory.self, from: saved)
        check(pool(issues, low: true, uptime: 1), 86400)
        check(pool(issues, low: true), 86460, [.quiet])
        check(pool(issues, low: true), 86461)
        check(pool(healthy, online: true), 86462)
        check(pool(issues, low: true, role: "storage", peer: "reader"), 86463, [.disk])
        check(pool(healthy, peer: "reader"), 86464)
        check(pool(#""last_copies":1,"#, peer: "reader"), 86465)
        check(pool(#""last_copies":1,"#, peer: "reader"), 200000, [.single])
        check(pool(issues, low: true), 200001, [.disk, .conflict])
        check(pool(healthy, online: true), 200002)
        check(pool(healthy), 300000)
        let previous = history
        check(pool(healthy), 386400, [.quiet])
        history.retry(.quiet, previous: previous)
        check(pool(healthy), 386460, [.quiet])
        check(pool(healthy), 386461)

        // Two pools share one banner, but resolving one must not reset the other.
        let first = pool(issues)
        let second = pool(issues, id: "another")
        let now = Date()
        precondition(history.update([first, second], now: now) == [.conflict])
        precondition(history.update([pool(healthy), second], now: now).isEmpty)
        precondition(history.update([first, second], now: now) == [.conflict])
    }
}
