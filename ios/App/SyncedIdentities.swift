// SPDX-License-Identifier: MPL-2.0
import SwiftUI

/// The app can create and verify a personal credential without joining any pool.
/// Never give the Files extension access to the shared personal Keychain group.
struct SyncedIdentities: View {
    @State private var ids: [String]?
    @State private var name = ""
    @State private var busy = false
    @State private var issue: String?
    @State private var creating = false
    @State private var removing: String?

    var body: some View {
        Form {
            Section("iCloud Keychain") {
                Text("Enable Passwords & Keychain in iCloud on both devices. Compare the full public ID on your Mac before granting enrollment. Pool and device keys stay local.")
                if let ids {
                    if ids.isEmpty {
                        Text("No identity is visible yet. If you saved one elsewhere, allow time for sync and refresh.")
                    }
                    ForEach(ids, id: \.self) { id in
                        VStack(alignment: .leading, spacing: 8) {
                            Text(id).font(.body.monospaced()).textSelection(.enabled)
                            HStack {
                                ShareLink(item: id) { Label("Share Public ID", systemImage: "square.and.arrow.up") }
                                Spacer()
                                Button("Remove…", role: .destructive) { removing = id }
                            }.buttonStyle(.borderless)
                        }
                    }
                }
                if let issue { Text(issue) }
                if busy { ProgressView() }
                Button("Refresh") { refresh() }
            }
            if ids?.isEmpty == true {
                Section("New personal identity") {
                    TextField("Your name", text: $name)
                    Button("Create in iCloud Keychain") { creating = true }
                        .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            Section {
                Text("Use the Mac app to enroll with this identity. Joining here still requires an invitation.")
            }
        }
        .navigationTitle("Personal Identity")
        .disabled(busy)
        .onAppear { refresh() }
        .alert("Remove from iCloud Keychain on all synced devices?",
               isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
               presenting: removing) { id in
            Button("Cancel", role: .cancel) {}
            Button("Remove", role: .destructive) { refresh(delete: id) }
        } message: { id in
            Text("Without another copy you may lose this identity permanently. Local Mac copies, devices and permissions remain active.\n\n\(id)")
        }
        .alert("Create a new identity in iCloud Keychain?", isPresented: $creating) {
            Button("Cancel", role: .cancel) {}
            Button("Create") { refresh(create: name) }
        } message: {
            Text("Anyone with this identity can enroll where permitted. If another identity arrives later, both IDs may appear.")
        }
    }

    private func refresh(create: String? = nil, delete: String? = nil) {
        guard !busy else { return }
        busy = true
        ids = nil
        issue = nil
        let store = IdentityKeychain.personal(accessGroup: IdentityKeychain.sharedGroup, scope: .iCloud)
        Task {
            defer { busy = false }
            do {
                ids = try await Task.detached {
                    if let create { _ = try store.create(name: create) }
                    if let delete { try store.delete(id: delete) }
                    return try store.accounts().map { id in
                        guard var record = try store.load(id: id) else { throw IdentityKeychain.Failure.invalidRecord }
                        record.resetBytes(in: 0..<record.count)
                        return id
                    }
                }.value
            } catch { issue = error.localizedDescription }
        }
    }
}
