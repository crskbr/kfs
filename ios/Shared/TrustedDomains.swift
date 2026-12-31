// SPDX-License-Identifier: MPL-2.0
import CryptoKit
import Foundation
import Security

struct TrustedDomain: Identifiable, Equatable, Sendable {
    let name: String
    let pool: String
    let admin: String
    var verification: String { "\(name) \(pool) \(admin)" }
    // Separate accounts preserve both values when offline devices disagree.
    var id: String { SHA256.hash(data: Data(verification.utf8)).map { String(format: "%02x", $0) }.joined() }

    static func validID(_ id: String) -> Bool {
        id.utf8.count == 64 && id.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    init(_ text: String) throws {
        guard text.utf8.count <= 512 else { throw DomainStore.Failure.invalid }
        let fields = text.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        guard fields.count == 3, fields[0].utf8.allSatisfy({ $0 < 128 }) else { throw DomainStore.Failure.invalid }
        let domain = fields[0].lowercased()
        name = domain.hasSuffix(".") ? String(domain.dropLast()) : domain
        pool = fields[1]
        admin = fields[2]
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard name.utf8.count <= 64, labels.count > 1, labels.allSatisfy({ label in
            (1...63).contains(label.count) && label.first != "-" && label.last != "-" &&
            label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }), let last = labels.last, last.contains(where: { $0.isLetter }), last != "local", last != "localhost",
        Self.validID(pool), Self.validID(admin), pool != admin else { throw DomainStore.Failure.invalid }
    }
}

struct DomainStore: Sendable {
    enum Failure: LocalizedError {
        case invalid, conflict, changed
        var errorDescription: String? {
            switch self {
            case .invalid: "Check the domain, pool ID and admin device ID."
            case .conflict: "Different IDs are saved for this domain. Verify both IDs with the admin and remove the obsolete entry."
            case .changed: "The saved domain changed. Refresh and check the IDs again."
            }
        }
    }
    let user: String
    var group = IdentityKeychain.sharedGroup
    var items: any IdentityKeychain.Items = IdentityKeychain.SystemItems()

    private func query(_ id: String? = nil) throws -> [CFString: Any] {
        guard !group.isEmpty, TrustedDomain.validID(user) else { throw Failure.invalid }
        var q: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrAccessGroup: group,
            kSecAttrService: "io.kmbr.puddle.domains.v1." + user, kSecAttrSynchronizable: true
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain] = true
        #endif
        if let id { q[kSecAttrAccount] = id }
        return q
    }

    func list() throws -> [TrustedDomain] {
        var q = try query()
        q[kSecMatchLimit] = kSecMatchLimitAll
        q[kSecReturnAttributes] = true
        q[kSecReturnData] = true
        guard let result = try items.copy(q) else { return [] }
        guard let rows = result as? [[CFString: Any]], rows.count <= 256 else { throw Failure.invalid }
        return try rows.map { row in
            guard let data = row[kSecValueData] as? Data, data.count <= 512,
                  let text = String(data: data, encoding: .utf8) else { throw Failure.invalid }
            let entry = try TrustedDomain(text)
            guard entry.id == row[kSecAttrAccount] as? String, entry.verification == text else { throw Failure.invalid }
            return entry
        }.sorted { $0.verification < $1.verification }
    }

    func require(_ entry: TrustedDomain) throws {
        let matches = try list().filter { $0.name == entry.name }
        guard matches.contains(entry) else { throw Failure.changed }
        guard matches.count == 1 else { throw Failure.conflict }
    }

    func save(_ entry: TrustedDomain) throws {
        let rows = try list()
        guard !rows.contains(where: { $0.name == entry.name && $0 != entry }) else { throw Failure.conflict }
        if rows.contains(entry) { return }
        guard rows.count < 256 else { throw Failure.invalid }
        var q = try query(entry.id)
        q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlocked
        q[kSecValueData] = Data(entry.verification.utf8)
        try items.add(q)
    }

    func remove(_ entry: TrustedDomain) throws {
        try items.delete(query(entry.id))
    }
}
