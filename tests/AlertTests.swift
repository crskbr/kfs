// Run with swiftc -import-objc-header macos/FinderFavorite.h ios/Shared/IdentityKeychain.swift macos/IdentitySync.swift macos/{Alerts,Engine,MainView,InfoWindow,Updater,InviteCode,InviteScanner}.swift tests/AlertTests.swift -o target/alerts && target/alerts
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
            let actual = history.update([pool], now: Date(timeIntervalSince1970: seconds)).alerts
            precondition(actual == expected, "At line \(line) expected \(expected), got \(actual)")
        }
        let issues = #""conflicts":1,"only_here":2,"#
        let healthy = #""conflicts":0,"only_here":0,"#
        let stopped = try decoder.decode(Pool.self, from: Data(#"{"name":"private","low_disk":true}"#.utf8))
        precondition(history.update([stopped], now: Date(timeIntervalSince1970: 0)).alerts == [.disk])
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

        // Extend is satisfied by one copy. Replicate can be short even with a backup.
        let extend = pool(#""only_here":1,"copies":{"target":1,"short_items":0,"usable_capacity":1024},"#, online: true)
        check(extend, 390000)
        check(extend, 394000)
        let replicate = pool(#""only_here":0,"copies":{"target":3,"short_items":1,"usable_capacity":1024},"#, online: true)
        check(replicate, 395000)
        check(replicate, 398600, [.single])

        let oldVersions = pool(#""mode":"replicate","copies":{"target":2,"short_items":0,"short_bytes":42,"usable_capacity":1024},"#, online: true)
        check(extend, 398601)
        check(oldVersions, 398602)
        check(oldVersions, 402202, [.single])

        // Two pools share one banner, but resolving one must not reset the other.
        let first = pool(issues)
        let second = pool(issues, id: "another")
        let now = Date()
        precondition(history.update([first, second], now: now).alerts == [.conflict])
        precondition(history.update([pool(healthy), second], now: now).alerts.isEmpty)
        precondition(history.update([first, second], now: now).alerts == [.conflict])

        try newDevices(decoder)
    }

    static func newDevices(_ decoder: JSONDecoder) throws {
        func peer(_ id: String, _ role: String = "editor") -> String {
            #"{"id":"\#(id)","name":"name-\#(id)","role":"\#(role)","online":false,"removable":true,"files":0}"#
        }
        func pool(_ peers: [String], id: String = "here", uptime: Int = 100, extra: String = "") -> Pool {
            let json = """
            {"name":"private","low_disk":false,"status":{"id":"\(id)","device":"Mac","role":"admin",\(extra)
            "uptime":\(uptime),"files":0,"shared":0,"peers":[\(peers.joined(separator: ","))]}}
            """
            return try! decoder.decode(Pool.self, from: Data(json.utf8))
        }
        let now = Date(timeIntervalSince1970: 0)
        var history = AlertHistory()
        func new(_ pools: [Pool]) -> [NewDevice] { history.update(pools, now: now).devices }

        // The first look is silent, also right after the pool starts. So is a history
        // saved before members were recorded.
        history = try decoder.decode(AlertHistory.self, from: Data(#"{"incidents":{}}"#.utf8))
        precondition(new([pool([peer("a")], uptime: 1)]).isEmpty)
        let added = new([pool([peer("a"), peer("b")], uptime: 1, extra: #""governed":true,"#)])
        precondition(added.map(\.deviceID) == ["b"] && added[0].poolID == "here" && added[0].identifier == "device/here/b")
        precondition(added[0].message == ("New device in “private”",
            "“name-b” was added and can read the pool’s files. If you did not add it, remove it in the console."))
        precondition(new([pool([peer("a"), peer("b")])]).isEmpty)

        // A missing or waiting status, or a shorter list of members, forgets nothing.
        let stopped = try decoder.decode(Pool.self, from: Data(#"{"name":"private"}"#.utf8))
        precondition(new([stopped]).isEmpty)
        precondition(new([pool([], extra: #""waiting":"for the key","#)]).isEmpty)
        precondition(new([pool([])]).isEmpty)
        precondition(new([pool([peer("a"), peer("b")])]).isEmpty)

        // Each device has a notification of its own, in the pool that has it.
        precondition(new([pool([peer("a"), peer("b")]), pool([], id: "other")]).isEmpty)
        let two = new([pool([peer("a"), peer("b"), peer("c"), peer("d", "storage")]), pool([peer("c")], id: "other")])
        precondition(two.map(\.identifier) == ["device/here/c", "device/here/d", "device/other/c"])
        precondition(two[1].message.1 == "“name-d” was added and holds encrypted copies. It cannot read the files."
            + " If you did not add it, choose Devices from the pool’s menu in Puddle to remove it.")

        // What was seen is saved, without names.
        let saved = try JSONEncoder().encode(history)
        precondition(!String(decoding: saved, as: UTF8.self).contains("name-"))
        precondition(!String(decoding: saved, as: UTF8.self).contains("private"))
        history = try decoder.decode(AlertHistory.self, from: saved)
        let all = [peer("a"), peer("b"), peer("c"), peer("d", "storage")]
        precondition(new([pool(all), pool([peer("c")], id: "other")]).isEmpty)

        // A notification that could not be posted is due again, and only that one.
        let failed = new([pool(all + [peer("e"), peer("f")]), pool([peer("c")], id: "other")])
        history.retry(failed[0])
        precondition(new([pool(all + [peer("e"), peer("f")]), pool([peer("c")], id: "other")]) == [failed[0]])

        // A pool is forgotten once it is gone and every other pool can be seen.
        precondition(new([stopped]).isEmpty)
        precondition(new([pool([peer("c"), peer("g")], id: "other")]).map(\.deviceID) == ["g"])
        precondition(new([pool(all + [peer("h")])]).isEmpty)
    }
}
