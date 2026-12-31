// SPDX-License-Identifier: MPL-2.0
import Foundation

@main
struct SettingsTests {
    static func main() async throws {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let mount = scratch.appendingPathComponent("pool")
        try FileManager.default.createDirectory(at: mount, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let alias = scratch.appendingPathComponent("alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: mount)
        for folder in [mount, alias] {
            do {
                try PersonalIdentity.checkBackup(folder.appendingPathComponent("backup"), outside: [mount])
                fatalError("Allowed a backup in a pool")
            } catch is CommandError {}
        }
        try PersonalIdentity.checkBackup(scratch.appendingPathComponent("pool-copy"), outside: [mount])
        let user = String(repeating: "ab", count: 32)
        let identity = try decoder.decode(PersonalIdentity.self, from: Data(#"{"name":"Chris","id":"\#(user)"}"#.utf8))
        precondition(identity.id == user && identity.name == "Chris")
        precondition(PersonalIdentity.validID(user))
        for bad in [String(user.dropLast()), user.uppercased(), user + "a", String(repeating: "x", count: 64)] {
            precondition(!PersonalIdentity.validID(bad))
        }
        let poolID = String(repeating: "cd", count: 32)
        let adminID = String(repeating: "ef", count: 32)
        let record = PoolDNSRecord(name: "_puddle.team.example.org.", value: "public", pool: poolID, peer: adminID)
        precondition(record.line == "_puddle.team.example.org. 300 IN TXT \"public\"")
        let saved = try PoolDomain(verification: record.verification)
        precondition(saved.id == "team.example.org" && saved.ids.pool == poolID && saved.ids.admin == adminID)
        let normalized = try PoolDomain(verification: "Team.Example.ORG. \(poolID) \(adminID)")
        precondition(normalized == saved)
        precondition(saved.arguments(forgetting: false) == ["domain", "trust", "--", saved.id, poolID, adminID])
        precondition(saved.arguments(forgetting: true) == ["domain", "forget", "--", saved.id, poolID, adminID])
        let domainEnroll = try saved.enrollment(identity: identity)
        precondition(domainEnroll == ["enroll", "--identity-id", user, "--require-saved",
            "--expect", poolID, "--admin", adminID, "--", saved.id])
        let domainRequest = try saved.enrollment(identity: identity, mode: .request)
        precondition(domainRequest == ["enroll", "--request", "--identity-id", user, "--require-saved",
            "--expect", poolID, "--admin", adminID, "--", saved.id])
        let domainWithdraw = try saved.enrollment(identity: identity, mode: .withdraw)
        precondition(domainWithdraw == ["enroll", "--withdraw", "--identity-id", user, "--require-saved",
            "--expect", poolID, "--admin", adminID, "--", saved.id])
        let storageAddress = "puddle2storageaddress"
        let domainViaStorage = try saved.enrollment(identity: identity, mode: .request, viaStorage: "  \(storageAddress)\n")
        precondition(domainViaStorage == [
            "enroll", "--request", "--via-storage", storageAddress, "--identity-id", user, "--require-saved",
            "--expect", poolID, "--admin", adminID, "--", saved.id,
        ])
        precondition((try? saved.enrollment(identity: identity, mode: .enroll, viaStorage: storageAddress)) == nil)
        precondition((try? saved.enrollment(identity: identity, mode: .withdraw, viaStorage: storageAddress)) == nil)
        let directAddress = "puddle2exampleaddress"
        let directEnroll = try EnrollMode.enroll.directArguments(address: directAddress, identity: identity)
        precondition(directEnroll == ["enroll", "--identity-id", user, "--", "-"])
        let directRequest = try EnrollMode.request.directArguments(address: directAddress, identity: identity)
        precondition(directRequest == ["enroll", "--request", "--identity-id", user, "--", "-"])
        let directViaStorage = try EnrollMode.request.directArguments(address: directAddress, identity: identity, viaStorage: " \(storageAddress) ")
        precondition(directViaStorage == ["enroll", "--request", "--via-storage", storageAddress, "--identity-id", user, "--", "-"])
        let directWithdraw = try EnrollMode.withdraw.directArguments(address: directAddress, identity: identity)
        precondition(directWithdraw == ["enroll", "--withdraw", "--identity-id", user, "--", "-"])
        precondition((try? EnrollMode.enroll.directArguments(address: directAddress, identity: identity, viaStorage: storageAddress)) == nil)
        precondition((try? EnrollMode.withdraw.directArguments(address: directAddress, identity: identity, viaStorage: storageAddress)) == nil)
        precondition((try? EnrollMode.request.directArguments(address: directAddress, identity: identity, viaStorage: directAddress)) == nil)
        for badStorage in ["", "   ", "http://example.org", "puddle1old", "puddle2 bad", "puddle2" + String(repeating: "a", count: 16378)] {
            precondition((try? EnrollMode.request.directArguments(address: directAddress, identity: identity, viaStorage: badStorage)) == nil)
            precondition((try? saved.enrollment(identity: identity, mode: .request, viaStorage: badStorage)) == nil)
        }
        for badAddress in ["", "http://example.org", "puddle1old", "puddle2 bad", "puddle2" + String(repeating: "a", count: 16378)] {
            precondition((try? EnrollMode.request.directArguments(address: badAddress, identity: identity)) == nil)
        }
        let badIdentity = try decoder.decode(PersonalIdentity.self, from: Data(#"{"name":"Bad","id":"--help"}"#.utf8))
        precondition((try? EnrollMode.request.directArguments(address: directAddress, identity: badIdentity)) == nil)
        for invalid in ["", record.line, "team.example.org \(poolID) \(poolID)", record.verification + " extra",
                        "/bad.example \(poolID) \(adminID)"] {
            precondition((try? PoolDomain(verification: invalid)) == nil)
        }
        let permissions = try decoder.decode([EnrollmentPermission].self, from: Data(#"[{"id":"\#(user)","role":"editor"}]"#.utf8))
        precondition(permissions.first?.role == .editor && permissions.first?.id == user)
        let allow = try EnrollmentPermission.arguments(pool: "-work", id: user, role: .reader)
        precondition(allow == ["--pool=-work", "enrollment", "allow", user, "--role", "reader"])
        let disable = try EnrollmentPermission.arguments(pool: "work", id: user, role: nil)
        precondition(disable == ["--pool=work", "enrollment", "disable", user])
        precondition((try? EnrollmentPermission.arguments(pool: "work", id: user, role: .storage)) == nil)
        precondition((try? EnrollmentPermission.arguments(pool: "work", id: "--help", role: nil)) == nil)
        let otherUser = String(repeating: "12", count: 32)
        let otherAdmin = String(repeating: "34", count: 32)
        let devA = String(repeating: "56", count: 32)
        let devB = String(repeating: "78", count: 32)
        let devC = String(repeating: "9a", count: 32)

        let requestsJSON = """
        [
          {"user":"\(user)","device":"\(devB)","name":"MacBook"},
          {"user":"\(otherUser)","device":"\(devC)","name":"ipad"},
          {"user":"\(otherUser)","device":"\(devA)","name":"MacBook"}
        ]
        """
        let decodedRequests = try decoder.decode([EnrollmentRequest].self, from: Data(requestsJSON.utf8))
        precondition(decodedRequests.count == 3)
        precondition(decodedRequests[0] == EnrollmentRequest(user: user, device: devB, name: "MacBook"))
        precondition(decodedRequests[0].id == devB)
        let sortedRequests = EnrollmentRequest.sorted(decodedRequests)
        precondition(sortedRequests.map(\.device) == [devC, devA, devB])
        let emptyRequests = try decoder.decode([EnrollmentRequest].self, from: Data("[]".utf8))
        precondition(emptyRequests.isEmpty)
        precondition((try? decoder.decode([EnrollmentRequest].self, from: Data(#"[{"user":"\#(user)","device":"\#(devA)"}]"#.utf8))) == nil)
        precondition(EnrollmentRequest.listArguments(pool: "-work") == ["--pool=-work", "enrollment", "requests", "--json"])
        let approveReaderArgs = try EnrollmentRequest.approveArguments(pool: "-work", device: devA, user: user, role: .reader)
        precondition(approveReaderArgs == ["--pool=-work", "enrollment", "approve", devA, "--user", user, "--role", "reader"])
        let approveEditorArgs = try EnrollmentRequest.approveArguments(pool: "work", device: devA, user: user, role: .editor)
        precondition(approveEditorArgs == ["--pool=work", "enrollment", "approve", devA, "--user", user, "--role", "editor"])
        let approveAdminArgs = try EnrollmentRequest.approveArguments(pool: "work", device: devA, user: user, role: .admin)
        precondition(approveAdminArgs == ["--pool=work", "enrollment", "approve", devA, "--user", user, "--role", "admin"])
        precondition((try? EnrollmentRequest.approveArguments(pool: "work", device: devA, user: user, role: .storage)) == nil)
        let declineArgs = try EnrollmentRequest.declineArguments(pool: "-work", device: devB)
        precondition(declineArgs == ["--pool=-work", "enrollment", "decline", devB])
        for bad in ["", "--help", devC.uppercased(), String(devA.dropLast()), devA + "a",
                    String(repeating: "x", count: 64), "\(devA)\n"] {
            precondition((try? EnrollmentRequest.approveArguments(pool: "work", device: bad, user: user, role: .reader)) == nil)
            precondition((try? EnrollmentRequest.declineArguments(pool: "work", device: bad)) == nil)
        }
        let approveReader = EnrollmentRequest.ApprovalConfirmation(request: decodedRequests[0], role: .reader, userName: "Chris")
        precondition(approveReader.title == "Approve this device as Reader?")
        precondition(!approveReader.title.contains("MacBook"))
        precondition(approveReader.message.contains("Confirm both full IDs independently"))
        precondition(approveReader.message.contains("only this one device as Reader"))
        precondition(!approveReader.message.contains("rotate the pool key"))
        precondition(approveReader.message.contains("Chris\n\(user)"))
        precondition(approveReader.message.contains(devB))
        precondition(approveReader.message.contains("MacBook"))
        let approveAdmin = EnrollmentRequest.ApprovalConfirmation(request: decodedRequests[1], role: .admin, userName: nil)
        precondition(approveAdmin.title == "Approve this device as Admin?")
        precondition(approveAdmin.message.contains("rotate the pool key"))
        precondition(approveAdmin.message.contains(otherUser))
        precondition(approveAdmin.message.contains(devC))

        let pendingText = "Pending approval for device \(devA). Ask an admin to approve it, then repeat this command."
        let parsedPending = EnrollmentResult.parse(pendingText)
        precondition(parsedPending == .pending(device: devA, message: pendingText))
        precondition(parsedPending.isPending && parsedPending.pendingDevice == devA && parsedPending.message == pendingText)
        precondition(EnrollmentResult.parse("Pending approval for device \(devA)") == .pending(device: devA, message: "Pending approval for device \(devA)"))
        precondition(EnrollmentResult.parse("  Pending approval for device \(devA) in \"work\"\n") == .pending(device: devA, message: "Pending approval for device \(devA) in \"work\""))
        let badLongID = EnrollmentResult.parse("Pending approval for device \(devA)a")
        precondition(badLongID == .pending(device: nil, message: "Pending approval for device \(devA)a") && badLongID.isPending)
        let badCaseID = EnrollmentResult.parse("Pending approval for device \(devC.uppercased())")
        precondition(badCaseID == .pending(device: nil, message: "Pending approval for device \(devC.uppercased())") && badCaseID.isPending)
        let genericPending = EnrollmentResult.parse("Pending approval on admin")
        precondition(genericPending == .pending(device: nil, message: "Pending approval on admin") && genericPending.isPending)
        let enrolledText = "Enrolled in \"work\" as reader. Start puddle to mount it."
        let parsedEnrolled = EnrollmentResult.parse(enrolledText)
        precondition(parsedEnrolled == .enrolled(message: enrolledText) && !parsedEnrolled.isPending && parsedEnrolled.pendingDevice == nil)
        let withdrawnText = "Withdrew pending request for device \(devA)."
        let parsedWithdrawn = EnrollmentResult.parse(withdrawnText)
        precondition(parsedWithdrawn == .other(message: withdrawnText) && !parsedWithdrawn.isPending && parsedWithdrawn.pendingDevice == nil)
        let rosterJSON = """
        [
          {"user":"\(user)","device":"\(devB)","name":"MacBook","role":"editor","admin":"\(otherAdmin)"},
          {"user":"\(otherUser)","device":"\(devC)","name":"iPad","role":"reader","admin":"\(adminID)"},
          {"user":"\(user)","device":"\(devA)","name":"MacBook","role":"admin","admin":"\(adminID)"}
        ]
        """
        let roster = try decoder.decode([EnrolledDevice].self, from: Data(rosterJSON.utf8))
        precondition(roster.count == 3)
        precondition(roster[0] == EnrolledDevice(user: user, device: devB, name: "MacBook", role: "editor", admin: otherAdmin))
        precondition(roster[1].id == devC && roleTitle(roster[1].role) == "Reader")
        precondition(roster[2].id == devA && roleTitle(roster[2].role) == "Admin")
        let groups = EnrolledDevice.grouped(roster)
        precondition(groups.map(\.user) == [otherUser, user])
        precondition(groups[0].devices.map(\.device) == [devC])
        precondition(groups[1].devices.map(\.device) == [devA, devB])
        precondition(groups[1].devices.map(\.admin) == [adminID, otherAdmin])
        let emptyRoster = try decoder.decode([EnrolledDevice].self, from: Data("[]".utf8))
        precondition(emptyRoster.isEmpty)
        precondition((try? decoder.decode([EnrolledDevice].self, from: Data(#"[{"user":"\#(user)","device":"\#(devA)","name":"Mac","role":"editor"}]"#.utf8))) == nil)
        precondition(EnrolledDevice.arguments(pool: "-work") == ["--pool=-work", "enrollment", "devices", "--json"])
        let revokeDashPool = try EnrolledDevice.revokeArguments(pool: "-work", user: user)
        precondition(revokeDashPool == ["--pool=-work", "enrollment", "revoke", user])
        let revokeWork = try EnrolledDevice.revokeArguments(pool: "work", user: otherUser)
        precondition(revokeWork == ["--pool=work", "enrollment", "revoke", otherUser])
        for bad in ["", "--help", user.uppercased(), String(user.dropLast()), user + "a",
                    String(repeating: "x", count: 64), "\(user)\n"] {
            precondition((try? EnrolledDevice.revokeArguments(pool: "work", user: bad)) == nil)
        }

        let thirdUser = String(repeating: "bc", count: 32)
        let usersJSON = """
        [
          {"id":"\(otherUser)","name":null,"role":null,"devices":2,"issuers":1},
          {"id":"\(user)","name":"bob","role":"editor","devices":1,"issuers":2},
          {"id":"\(thirdUser)","name":"Alice","role":"admin","devices":0,"issuers":1},
          {"id":"\(devA)","devices":3,"issuers":0}
        ]
        """
        let decodedUsers = try decoder.decode([PoolUser].self, from: Data(usersJSON.utf8))
        precondition(decodedUsers.count == 4)
        precondition(decodedUsers[0] == PoolUser(id: otherUser, name: nil, role: nil, devices: 2, issuers: 1))
        precondition(decodedUsers[1] == PoolUser(id: user, name: "bob", role: .editor, devices: 1, issuers: 2))
        precondition(decodedUsers[2] == PoolUser(id: thirdUser, name: "Alice", role: .admin, devices: 0, issuers: 1))
        precondition(decodedUsers[3] == PoolUser(id: devA, name: nil, role: nil, devices: 3, issuers: 0))
        let sortedUsers = PoolUser.sorted(decodedUsers)
        precondition(sortedUsers.map(\.id) == [thirdUser, user, otherUser, devA])
        let namesByID = PoolUser.namesByID(decodedUsers)
        precondition(namesByID == [thirdUser: "Alice", user: "bob"])
        let emptyUsers = try decoder.decode([PoolUser].self, from: Data("[]".utf8))
        precondition(emptyUsers.isEmpty)
        precondition((try? decoder.decode([PoolUser].self, from: Data(#"[{"id":"\#(user)","devices":1}]"#.utf8))) == nil)
        precondition((try? decoder.decode([PoolUser].self, from: Data(#"[{"id":"\#(user)","role":"owner","devices":1,"issuers":1}]"#.utf8))) == nil)

        precondition(PoolUser.listArguments(pool: "-work") == ["--pool=-work", "users", "list", "--json"])
        let nameDashPool = try PoolUser.nameArguments(pool: "-work", id: user, name: "Alice")
        precondition(nameDashPool == ["--pool=-work", "users", "name", user, "--name=Alice"])
        let nameDashLabel = try PoolUser.nameArguments(pool: "work", id: user, name: "--admin")
        precondition(nameDashLabel == ["--pool=work", "users", "name", user, "--name=--admin"])
        let maxASCII = String(repeating: "a", count: 64)
        let maxMultibyte = String(repeating: "é", count: 32)
        precondition(maxMultibyte.utf8.count == 64)
        let nameMaxASCII = try PoolUser.nameArguments(pool: "work", id: user, name: maxASCII)
        precondition(nameMaxASCII == ["--pool=work", "users", "name", user, "--name=\(maxASCII)"])
        let nameMaxMultibyte = try PoolUser.nameArguments(pool: "work", id: user, name: maxMultibyte)
        precondition(nameMaxMultibyte == ["--pool=work", "users", "name", user, "--name=\(maxMultibyte)"])
        for badName in ["", "   ", " Alice", "Alice ", String(repeating: "a", count: 65),
                        String(repeating: "é", count: 33), "Alice\nBob", "Alice\tBob",
                        "Alice\u{0000}Bob", "Alice\u{001B}Bob", "Alice\u{007F}Bob"] {
            precondition(!PoolUser.validName(badName))
            precondition((try? PoolUser.nameArguments(pool: "work", id: user, name: badName)) == nil)
        }
        let unnameArgs = try PoolUser.unnameArguments(pool: "-work", id: user)
        precondition(unnameArgs == ["--pool=-work", "users", "unname", user])
        let roleReader = try PoolUser.roleArguments(pool: "-work", id: user, role: .reader)
        precondition(roleReader == ["--pool=-work", "users", "role", user, "--role", "reader"])
        let roleEditor = try PoolUser.roleArguments(pool: "work", id: user, role: .editor)
        precondition(roleEditor == ["--pool=work", "users", "role", user, "--role", "editor"])
        let roleAdmin = try PoolUser.roleArguments(pool: "work", id: user, role: .admin)
        precondition(roleAdmin == ["--pool=work", "users", "role", user, "--role", "admin"])
        precondition((try? PoolUser.roleArguments(pool: "work", id: user, role: .storage)) == nil)
        let disableUserArgs = try PoolUser.disableArguments(pool: "-work", id: user)
        precondition(disableUserArgs == ["--pool=-work", "users", "disable", user])
        for bad in ["", "--help", user.uppercased(), String(user.dropLast()), user + "a",
                    String(repeating: "x", count: 64), "\(user)\n"] {
            precondition((try? PoolUser.nameArguments(pool: "work", id: bad, name: "Alice")) == nil)
            precondition((try? PoolUser.unnameArguments(pool: "work", id: bad)) == nil)
            precondition((try? PoolUser.roleArguments(pool: "work", id: bad, role: .reader)) == nil)
            precondition((try? PoolUser.disableArguments(pool: "work", id: bad)) == nil)
        }

        let reset = PoolUser.RoleConfirmation(user: decodedUsers[0], role: .reader, resetDevices: true)
        precondition(reset.message.contains("expires all outstanding invites") && !reset.message.contains("keep their existing roles"))
        let resetArgs = try PoolUser.roleArguments(pool: "work", id: user, role: .reader, resetDevices: true)
        precondition(resetArgs == ["--pool=work", "users", "role", user, "--role", "reader", "--reset-devices"])
        precondition(!PoolUser.validName("spoof\u{202e}"))

        // Shared Puddle root volume status JSON and CLI arguments.
        let rootJSON = """
        {
          "enabled": true,
          "mounted": true,
          "path": "/Users/me/Library/Puddle-Root/Puddle",
          "error": null,
          "entries": [
            {"name": "family", "kind": "pool", "target": "/Users/me/Library/Puddle/family", "pool": "family"},
            {"name": "kmbr.io", "kind": "domain", "target": "/Users/me/Library/Puddle/family", "pool": "family"},
            {"name": "photos.example.org", "kind": "not_joined", "target": null, "pool": null}
          ]
        }
        """
        let rootStatus = try decoder.decode(RootStatus.self, from: Data(rootJSON.utf8))
        precondition(rootStatus.enabled && rootStatus.mounted && rootStatus.folder?.path == "/Users/me/Library/Puddle-Root/Puddle")
        precondition(!rootStatus.waitsForExtension && rootStatus.entries.count == 3)
        precondition(rootStatus.entries[1] == RootEntry(name: "kmbr.io", kind: "domain", target: "/Users/me/Library/Puddle/family", pool: "family"))
        precondition(rootStatus.entries[2].kind == "not_joined" && rootStatus.entries[2].target == nil)
        let rootWaitingJSON = """
        {"enabled":true,"mounted":false,"path":"/Users/me/Library/Puddle-Root/Puddle","error":"turn on the Puddle file system extension in System Settings","entries":[]}
        """
        let rootWaiting = try decoder.decode(RootStatus.self, from: Data(rootWaitingJSON.utf8))
        precondition(rootWaiting.waitsForExtension && rootWaiting.folder == nil)
        // Simulate Finder without changing the real sidebar or app preferences.
        let suite = "puddle.tests." + UUID().uuidString
        defer { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let unavailable = FinderFavorite(suite: suite) { _ in false }
        let failed = await unavailable.add(mount)
        precondition(!failed)
        let favorite = FinderFavorite(suite: suite) { folder in
            FileManager.default.createFile(atPath: folder.appendingPathComponent("favorite").path, contents: nil)
        }
        let marker = mount.appendingPathComponent("favorite")
        let added = await favorite.add(mount)
        precondition(added && FileManager.default.fileExists(atPath: marker.path))
        try FileManager.default.removeItem(at: marker)
        let relaunched = FinderFavorite(suite: suite) { _ in fatalError("Re-added a removed Favorite") }
        _ = await relaunched.add(mount)
        let restored = await favorite.add(mount, manually: true)
        precondition(restored && FileManager.default.fileExists(atPath: marker.path))

        precondition(RootStatus.toggleArguments(enabled: true) == ["root", "on"])
        precondition(RootStatus.toggleArguments(enabled: false) == ["root", "off"])

        // Pending enrollment JSON and cancel arguments.
        let pendingJSON = """
        [
          {"pool":"kmbr.io","device":"\(devA)","user":"\(user)","admin":"\(adminID)"},
          {"pool":"work","device":"\(devB)","user":"\(user)","admin":null}
        ]
        """
        let decodedPending = try decoder.decode([PendingEnrollment].self, from: Data(pendingJSON.utf8))
        precondition(decodedPending.count == 2)
        precondition(decodedPending[0] == PendingEnrollment(pool: "kmbr.io", device: devA, user: user, admin: adminID))
        precondition(decodedPending[1].admin == nil && decodedPending[1].id == devB)
        let cancelArgs = try PendingEnrollment.cancelArguments(device: devA)
        precondition(cancelArgs == ["enrollment", "cancel", devA])
        for bad in ["", "--help", devC.uppercased(), String(devA.dropLast())] {
            precondition((try? PendingEnrollment.cancelArguments(device: bad)) == nil)
        }
        let grantAdmin = PoolUser.RoleConfirmation(user: decodedUsers[0], role: .admin)
        precondition(grantAdmin.title.contains("Admin"))
        precondition(grantAdmin.message.contains("rotate the pool key"))
        precondition(grantAdmin.message.contains("Current devices keep their existing roles"))
        precondition(grantAdmin.message.contains("other admins are unaffected"))
        precondition(grantAdmin.message.contains(otherUser))
        let replaceReader = PoolUser.RoleConfirmation(user: decodedUsers[1], role: .reader)
        precondition(replaceReader.title.contains("Replace"))
        precondition(replaceReader.message.contains("from Editor to Reader"))
        precondition(replaceReader.message.contains("Current devices keep their existing roles"))
        precondition(replaceReader.message.contains("other admins are unaffected"))
        precondition(replaceReader.message.contains("bob\n\(user)"))
        let gib = Int(PoolSettings.gigabyte)

        func decodeStatus(_ extra: String) throws -> PoolStatus {
            let json = """
            {"id":"here","device":"Mac","role":"editor","uptime":10,"files":1,"shared":1,\(extra)"peers":[]}
            """
            return try decoder.decode(PoolStatus.self, from: Data(json.utf8))
        }

        // Older puddle omits recent and cache_limited (and even older ones omit offload).
        let oldest = try decodeStatus("")
        precondition(oldest.offloadMode == .off)
        precondition(oldest.cacheLimited == nil)
        precondition(!PoolSettings(status: oldest).limitSpace)

        let olderOff = try decodeStatus(#""offload":false,"cache_limit":\#(10 * gib),"#)
        precondition(olderOff.offloadMode == .off)
        precondition(!PoolSettings(status: olderOff).limitSpace)

        let olderOn = try decodeStatus(#""offload":true,"cache_limit":\#(10 * gib),"#)
        precondition(olderOn.offloadMode == .on)
        precondition(!PoolSettings(status: olderOn).limitSpace)

        // Unmounting is offered only by a puddle that reports it.
        precondition(oldest.mountOn == nil)
        for (value, unmounted) in [("true", false), ("false", true), ("null", false)] {
            let status = try decodeStatus("\"mount_on\":\(value),")
            precondition(Pool(name: "docs", status: status, lowDisk: nil, error: nil).unmounted == unmounted)
        }

        // New fields decode into all three modes and limitSpace only starts on in .recent.
        let newOff = try decodeStatus(#""offload":false,"recent":false,"cache_limited":true,"cache_limit":\#(10 * gib),"#)
        precondition(newOff.offloadMode == .off)
        precondition(!PoolSettings(status: newOff).limitSpace)

        let offWithRecent = try decodeStatus(#""offload":false,"recent":true,"cache_limited":true,"#)
        precondition(offWithRecent.offloadMode == .off)
        precondition(!PoolSettings(status: offWithRecent).limitSpace)

        let newOn = try decodeStatus(#""offload":true,"recent":false,"cache_limited":true,"cache_limit":\#(10 * gib),"#)
        precondition(newOn.offloadMode == .on)
        precondition(!PoolSettings(status: newOn).limitSpace)

        let recentUnbounded = try decodeStatus(#""offload":true,"recent":true,"cache_limited":false,"cache_limit":\#(10 * gib),"#)
        precondition(recentUnbounded.offloadMode == .recent)
        precondition(!PoolSettings(status: recentUnbounded).limitSpace)

        let recentLimited = try decodeStatus(#""offload":true,"recent":true,"cache_limited":true,"cache_limit":\#(10 * gib),"#)
        precondition(recentLimited.offloadMode == .recent)
        precondition(PoolSettings(status: recentLimited).limitSpace)
        precondition(PoolSettings(status: recentLimited).gb == 10)

        func check(_ from: PoolSettings, _ to: PoolSettings, _ expected: [String], line: UInt = #line) {
            let actual = settingsArguments(pool: "docs", from: from, to: to)
            precondition(actual == expected, "At line \(line) expected \(expected), got \(actual)")
        }

        let off = PoolSettings(gb: 10, limitSpace: false, copies: 0, offload: .off, history: 0)
        let on = PoolSettings(gb: 10, limitSpace: false, copies: 0, offload: .on, history: 0)
        let recentOff = PoolSettings(gb: 10, limitSpace: false, copies: 0, offload: .recent, history: 0)
        let recentOn = PoolSettings(gb: 10, limitSpace: true, copies: 0, offload: .recent, history: 0)

        // Untouched settings send nothing.
        check(off, off, [])
        check(on, on, [])
        check(recentOff, recentOff, [])
        check(recentOn, recentOn, [])

        // Turning the limit off in .recent sends --cache default.
        check(recentOn, recentOff, ["--pool=docs", "set", "--cache", "default"])

        // Turning the limit on in .recent sends the GB value even if the number was not edited.
        check(recentOff, recentOn, ["--pool=docs", "set", "--cache", "\(10 * gib)"])

        // Editing GB while the limit stays on sends the new GB value.
        var recent20 = recentOn
        recent20.gb = 20
        check(recentOn, recent20, ["--pool=docs", "set", "--cache", "\(20 * gib)"])

        // Switching to .recent with limit off must send --cache default.
        check(off, recentOff, ["--pool=docs", "set", "--cache", "default", "--offload", "recent"])
        check(on, recentOff, ["--pool=docs", "set", "--cache", "default", "--offload", "recent"])

        // Switching to .recent with limit on sends GB even if not edited.
        check(off, recentOn, ["--pool=docs", "set", "--cache", "\(10 * gib)", "--offload", "recent"])
        check(on, recentOn, ["--pool=docs", "set", "--cache", "\(10 * gib)", "--offload", "recent"])

        // Switching from .recent to another mode does not send --cache unless GB was edited.
        check(recentOn, off, ["--pool=docs", "set", "--offload", "off"])
        check(recentOff, on, ["--pool=docs", "set", "--offload", "on"])
        var off25 = off
        off25.gb = 25
        check(recentOn, off25, ["--pool=docs", "set", "--cache", "\(25 * gib)", "--offload", "off"])

        // Other modes send only what changed.
        check(off, on, ["--pool=docs", "set", "--offload", "on"])
        var edited = off
        edited.gb = 15
        edited.copies = 2
        edited.history = 30
        check(off, edited, ["--pool=docs", "set", "--cache", "\(15 * gib)", "--replicas", "2", "--history", "30"])
        check(edited, PoolSettings(gb: 15, limitSpace: false, copies: 2, offload: .off, history: 0),
              ["--pool=docs", "set", "--history", "forever"])

        // Validation helper matches when --cache <bytes> will be sent.
        precondition(!recentOff.sendsCacheBytes(from: off))
        precondition(recentOn.sendsCacheBytes(from: off))
        precondition(recentOn.sendsCacheBytes(from: recentOff))
        precondition(!recentOff.sendsCacheBytes(from: recentOn))
        precondition(!recentOn.sendsCacheBytes(from: recentOn))
        precondition(!off.sendsCacheBytes(from: recentOn))
        precondition(off25.sendsCacheBytes(from: recentOn))

        // The optional /puddle manifest plans without touching system files, and its exact
        // privileged shell operation is exercised only in this temporary fixture.
        let target = scratch.appendingPathComponent("user's shared root", isDirectory: true)
        let manifest = try RootShortcutManifest.data(target: target)
        let firstInstall = try RootShortcutManifest.checkInstall(target: target, syntheticConf: nil, otherManifests: [], managed: nil)
        let repeatedInstall = try RootShortcutManifest.checkInstall(target: target, syntheticConf: nil, otherManifests: [], managed: manifest)
        precondition(!firstInstall && repeatedInstall)
        for other in [Data("puddle\t/other/root\n".utf8), Data("puddle\n".utf8)] {
            precondition((try? RootShortcutManifest.checkInstall(target: target, syntheticConf: other, otherManifests: [], managed: nil)) == nil)
            precondition((try? RootShortcutManifest.checkInstall(target: target, syntheticConf: nil, otherManifests: [other], managed: nil)) == nil)
            precondition((try? RootShortcutManifest.checkInstall(target: target, syntheticConf: other, otherManifests: [], managed: manifest)) == nil)
        }
        let removable = try RootShortcutManifest.checkRemoval(target: target, managed: manifest)
        precondition(removable)
        precondition((try? RootShortcutManifest.checkRemoval(target: target, managed: Data("puddle\t/other/root\n".utf8))) == nil)

        let fixtureDir = scratch.appendingPathComponent("synthetic.d ' $(touch injected)", isDirectory: true)
        let fixtureFile = fixtureDir.appendingPathComponent(RootShortcutManifest.managedName)
        func runShortcut(_ enabled: Bool, _ payload: String) -> Int32 {
            let command = RootShortcutShell.command(enabled: enabled, directory: fixtureDir.path,
                managedFile: fixtureFile.path, payload: payload)
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/sh")
            process.arguments = ["-c", command]
            try! process.run()
            process.waitUntilExit()
            return process.terminationStatus
        }
        let payload = String(decoding: manifest, as: UTF8.self)
        precondition(runShortcut(true, payload) == 0)
        let installedBytes = try Data(contentsOf: fixtureFile)
        precondition(installedBytes == manifest)
        precondition(runShortcut(true, payload) == 0) // idempotent only for exact ownership
        let foreign = Data("another owner's entry\n".utf8)
        try foreign.write(to: fixtureFile)
        precondition(runShortcut(true, payload) != 0)
        let clobberCheck = try Data(contentsOf: fixtureFile)
        precondition(clobberCheck == foreign) // never clobber
        precondition(runShortcut(false, payload) != 0)
        let removalCheck = try Data(contentsOf: fixtureFile)
        precondition(removalCheck == foreign) // never remove foreign data
        try manifest.write(to: fixtureFile)
        precondition(runShortcut(false, payload) == 0)
        precondition(!FileManager.default.fileExists(atPath: fixtureFile.path))

        let symlinkTarget = scratch.appendingPathComponent("foreign manifest")
        try foreign.write(to: symlinkTarget)
        try FileManager.default.createSymbolicLink(at: fixtureFile, withDestinationURL: symlinkTarget)
        precondition(runShortcut(true, payload) != 0)
        precondition(runShortcut(false, payload) != 0)
        let symlinkTargetBytes = try Data(contentsOf: symlinkTarget)
        let linkDestination = try FileManager.default.destinationOfSymbolicLink(atPath: fixtureFile.path)
        precondition(symlinkTargetBytes == foreign)
        precondition(URL(fileURLWithPath: linkDestination).standardizedFileURL == symlinkTarget.standardizedFileURL)
        precondition(!FileManager.default.fileExists(atPath: scratch.appendingPathComponent("injected").path))
    }
}
