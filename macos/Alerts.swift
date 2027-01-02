import AppKit
import UserNotifications

enum PoolAlert: String, Codable {
    case conflict, disk, single, quiet

    var delay: TimeInterval {
        switch self {
        case .conflict, .disk: return 0
        case .single: return 3600
        case .quiet: return 24 * 3600
        }
    }

    var message: (String, String) {
        switch self {
        case .conflict: return ("Conflicting edits", "Both versions were kept. Look for conflict copies in Finder and compare them.")
        case .disk: return ("Disk almost full", "Free up space on this Mac so Puddle can keep saving files.")
        case .single: return ("Files need stable storage", "Bring a stable device online or add one to the pool.")
        case .quiet: return ("Storage device offline", "Choose Devices from the pool’s menu in Puddle, then check the device’s power and connection.")
        }
    }
}

/// A member of a pool that was not there the last time this Mac looked.
struct NewDevice: Equatable {
    /// This device's ID in the pool, which tells pools apart. Names need not be unique.
    let poolID: String
    let deviceID: String
    let pool: String
    let name: String
    let role: String
    let withheld: Bool
    /// The pool was made in the console.
    let governed: Bool
    let removable: Bool

    var identifier: String { "device/\(poolID)/\(deviceID)" }

    var message: (String, String) {
        let what = role == "storage" ? "was added and holds encrypted copies. It cannot read the files."
            : withheld ? "was added but has not been given the pool’s key."
            : "was added and can read the pool’s files."
        let remove = governed ? "remove it in the console."
            : removable ? "choose Devices from the pool’s menu in Puddle to remove it."
            : "ask an admin of the pool to remove it."
        return ("New device in “\(pool)”", "“\(name)” \(what) If you did not add it, \(remove)")
    }
}

struct AlertHistory: Codable, Equatable {
    struct Incident: Codable, Equatable {
        let since: Date
        var sent = false
    }

    struct Due {
        var alerts = Set<PoolAlert>()
        var devices: [NewDevice] = []
    }

    // Keep only short device IDs, times and delivery state in preferences.
    private var incidents: [String: Incident] = [:]
    /// The other members seen in each pool. Missing from history saved by older versions.
    private var members: [String: Set<String>]?

    // Retry only the newly due incidents of the failed kind.
    mutating func retry(_ kind: PoolAlert, previous: AlertHistory) {
        for key in incidents.keys where key.hasPrefix(kind.rawValue + "/") && previous.incidents[key]?.sent != true {
            incidents[key]?.sent = false
        }
    }

    // Report a device again whose notification could not be posted.
    mutating func retry(_ device: NewDevice) {
        members?[device.poolID]?.remove(device.deviceID)
    }

    mutating func update(_ pools: [Pool], now: Date) -> Due {
        var active = Set<String>()
        var present = Set<String>()
        var due = Due()
        var incomplete = false
        func check(_ kind: PoolAlert, _ present: Bool?, _ id: String = "") {
            let key = "\(kind.rawValue)/\(id)"
            guard let present else {
                active.insert(key)
                return
            }
            guard present else {
                incidents.removeValue(forKey: key)
                return
            }
            active.insert(key)
            var incident = incidents[key] ?? Incident(since: now)
            if incident.since > now { incident = Incident(since: now) }
            if !incident.sent && now.timeIntervalSince(incident.since) >= kind.delay {
                due.alerts.insert(kind)
                incident.sent = true
            }
            incidents[key] = incident
        }

        let low = pools.contains { $0.lowDisk == true }
        let unknown = pools.contains { $0.lowDisk == nil }
        check(.disk, low || !unknown ? low : nil)
        for pool in pools {
            guard let s = pool.status, s.role != nil, s.waiting == nil else {
                incomplete = true
                continue
            }
            // The first look at a pool only records its members. IDs are kept while the pool is,
            // so a device missing from one status is not new when it is back.
            present.insert(s.id)
            let known = members?[s.id]
            if let known {
                due.devices += s.peers.filter { !known.contains($0.id) }.map {
                    NewDevice(poolID: s.id, deviceID: $0.id, pool: pool.name, name: $0.name, role: $0.role,
                              withheld: $0.withheld == true, governed: s.governed == true, removable: $0.removable)
                }
            }
            members = (members ?? [:]).merging([s.id: (known ?? []).union(s.peers.map(\.id))]) { $1 }
            if s.role != "storage" { check(.conflict, s.conflicts.map { $0 > 0 }, s.id) }
            // After launch, allow time to hear from peers before acting on saved timers.
            if s.uptime < 60 {
                incomplete = true
                continue
            }
            let needsBackup = s.inventory.map { $0.needsBackup > 0 } ?? ((s.onlyHere ?? 0) > 0 || (s.lastCopies ?? 0) > 0)
            check(.single, s.copies?.short ?? (s.mode == nil ? needsBackup : nil), s.id)
            for peer in s.peers where (peer.stable ?? (peer.keeper == true || peer.role == "storage")) && peer.withheld != true {
                check(.quiet, !peer.online, "\(s.id)/\(peer.id)")
            }
        }
        if !incomplete {
            incidents = incidents.filter { active.contains($0.key) }
            members = members?.filter { present.contains($0.key) }
        }
        return due
    }
}

@MainActor
final class PoolNotifications: ObservableObject {
    static let shared = PoolNotifications()
    private let center = UNUserNotificationCenter.current()
    private let defaults = UserDefaults.standard
    private let key = "poolAlertHistory"
    private var history: AlertHistory
    private var retryAfter = Date.distantPast
    /// Counts the times the switch was turned, so that a refresh that waited across one saves nothing.
    private var turned = 0
    @Published private(set) var enabled = UserDefaults.standard.bool(forKey: "poolAlerts")

    private init() {
        history = defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(AlertHistory.self, from: $0) } ?? AlertHistory()
    }

    func toggle() async {
        turned += 1
        if enabled {
            enabled = false
            history = AlertHistory()
            retryAfter = .distantPast
            defaults.removeObject(forKey: key)
            center.removeAllDeliveredNotifications()
        } else {
            do {
                enabled = try await center.requestAuthorization(options: [.alert])
                if !enabled {
                    await Updater.alert("Pool Notifications are off",
                                        "Allow Puddle in System Settings → Notifications, then turn on Pool Notifications again.")
                }
            } catch { await Updater.alert("Could not turn on Pool Notifications", error.localizedDescription) }
        }
        defaults.set(enabled, forKey: "poolAlerts")
    }

    func refresh(_ pools: [Pool]) async {
        guard enabled, Date() >= retryAfter else { return }
        var next = history
        let turned = turned
        let due = next.update(pools, now: Date())
        guard next != history || !due.alerts.isEmpty || !due.devices.isEmpty else { return }
        func post(_ identifier: String, _ message: (String, String)) async -> Bool {
            let content = UNMutableNotificationContent()
            // Notifications drop format characters, which pool and device names may hold.
            content.title = message.0.replacingOccurrences(of: "%", with: "%%")
            content.body = message.1.replacingOccurrences(of: "%", with: "%%")
            do {
                try await center.add(UNNotificationRequest(identifier: identifier, content: content, trigger: nil))
                return true
            } catch {
                retryAfter = Date().addingTimeInterval(60)
                NSLog("Could not post Puddle notification: %@", error.localizedDescription)
                return false
            }
        }
        for kind in due.alerts {
            if !(await post(kind.rawValue, kind.message)) { next.retry(kind, previous: history) }
            guard enabled, turned == self.turned else { return }
        }
        for device in due.devices {
            if !(await post(device.identifier, device.message)) { next.retry(device) }
            guard enabled, turned == self.turned else { return }
        }
        history = next
        defaults.set(try? JSONEncoder().encode(history), forKey: key)
    }
}
