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

struct AlertHistory: Codable, Equatable {
    struct Incident: Codable, Equatable {
        let since: Date
        var sent = false
    }

    // Keep only short device IDs, times and delivery state in preferences.
    private var incidents: [String: Incident] = [:]

    // Retry only the newly due incidents of the failed kind.
    mutating func retry(_ kind: PoolAlert, previous: AlertHistory) {
        for key in incidents.keys where key.hasPrefix(kind.rawValue + "/") && previous.incidents[key]?.sent != true {
            incidents[key]?.sent = false
        }
    }

    mutating func update(_ pools: [Pool], now: Date) -> Set<PoolAlert> {
        var active = Set<String>()
        var due = Set<PoolAlert>()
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
                due.insert(kind)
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
        if !incomplete { incidents = incidents.filter { active.contains($0.key) } }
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
    @Published private(set) var enabled = UserDefaults.standard.bool(forKey: "poolAlerts")

    private init() {
        history = defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(AlertHistory.self, from: $0) } ?? AlertHistory()
    }

    func toggle() async {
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
        let due = next.update(pools, now: Date())
        guard next != history || !due.isEmpty else { return }
        for kind in due {
            let content = UNMutableNotificationContent()
            (content.title, content.body) = kind.message
            do {
                try await center.add(UNNotificationRequest(identifier: kind.rawValue, content: content, trigger: nil))
            } catch {
                next.retry(kind, previous: history)
                retryAfter = Date().addingTimeInterval(60)
                NSLog("Could not post Puddle notification: %@", error.localizedDescription)
            }
            guard enabled else { return }
        }
        history = next
        defaults.set(try? JSONEncoder().encode(history), forKey: key)
    }
}
