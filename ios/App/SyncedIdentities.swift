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
                            NavigationLink("Join by Domain") { DomainEnrollment(user: id) }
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
                NavigationLink("Pending Devices") { PendingDevices() }
                Text("Join by Domain uses the selected identity and contacts the admin who enabled enrollment. You can still join with an invitation.")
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

private struct DomainEnrollment: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let user: String
    @State private var entries: [TrustedDomain] = []
    @State private var details = ""
    @State private var device = deviceKind
    @State private var busy = false
    @State private var issue: String?
    @State private var selected: TrustedDomain?
    @State private var enrolled: String?
    @State private var action = Action.save
    enum Action: String { case save = "Trust and Sync", remove = "Remove from iCloud", join = "Enroll This Device" }

    var body: some View {
        Form {
            Section("Personal ID") {
                Text(user).font(.footnote.monospaced()).textSelection(.enabled)
                TextField("Device name", text: $device)
            }
            Section("Trusted domains in iCloud Keychain") {
                ForEach(entries) { entry in
                    VStack(alignment: .leading, spacing: 8) {
                        Text(entry.name).font(.headline)
                        Text(entry.verification).font(.caption.monospaced()).textSelection(.enabled)
                        if entries.contains(where: { $0.name == entry.name && $0 != entry }) {
                            Text("Conflicting IDs. Check with the admin before removing an entry.")
                        } else {
                            Button("Enroll This Device") { action = .join; selected = entry }
                                .disabled(!model.ready || device.isEmpty)
                        }
                        Button("Remove…", role: .destructive) { action = .remove; selected = entry }
                    }.buttonStyle(.borderless)
                }
                Button("Refresh") { refresh() }
            }
            Section("Add a domain") {
                Text("Paste verification details received directly from the admin. Never trust IDs from DNS alone.")
                TextField("Domain, pool ID and admin ID", text: $details, axis: .vertical)
                    .autocorrectionDisabled().textInputAutocapitalization(.never)
                Button("Review…") {
                    do { action = .save; selected = try TrustedDomain(details) }
                    catch { issue = error.localizedDescription }
                }.disabled(details.isEmpty)
            }
            if busy { ProgressView() }
            if let issue { Text(issue) }
        }
        .navigationTitle("Join by Domain").disabled(busy)
        .navigationBarBackButtonHidden(busy).interactiveDismissDisabled(busy)
        .onAppear { refresh() }
        .alert("Device enrolled", isPresented: Binding(get: { enrolled != nil }, set: { if !$0 { enrolled = nil } })) {
            Button("Done") { dismiss() }
        } message: { Text("Open \(enrolled ?? "the pool") in Pools.") }
        .alert(action.rawValue, isPresented: Binding(get: { selected != nil }, set: { if !$0 { selected = nil } }),
               presenting: selected) { entry in
            Button("Cancel", role: .cancel) {}
            Button(action.rawValue, role: action == .remove ? .destructive : nil) { refresh(entry, action) }
        } message: { entry in
            Text("\(entry.name)\nPool\n\(entry.pool)\nAdmin\n\(entry.admin)\n\n\(action == .remove ? "Removes the synced entry everywhere. Existing memberships stay active." : "Check both IDs with the admin.")")
        }
    }

    private func refresh(_ entry: TrustedDomain? = nil, _ operation: Action? = nil) {
        guard !busy else { return }
        busy = true
        issue = nil
        let store = DomainStore(user: user)
        Task {
            defer { busy = false }
            do {
                if let entry, operation == .join {
                    try await model.owner.enroll(entry, user: user, device: device)
                    model.invalidate()
                    enrolled = entry.name
                    return
                }
                entries = try await Task.detached {
                    if let entry, operation == .save { try store.save(entry) }
                    if let entry, operation == .remove { try store.remove(entry) }
                    return try store.list()
                }.value
                if operation == .save { details = "" }
            } catch EngineError.Exists { issue = "This pool or name is already on this device." }
            catch is EngineError { issue = "Enrollment failed. Check DNS, the admin’s availability and your permission, then retry with the same identity." }
            catch { issue = error.localizedDescription }
        }
    }
}

private struct PendingDevices: View {
    @Environment(Model.self) private var model
    @State private var pending: [String: String]?
    @State private var selected: String?
    @State private var busy = false
    @State private var issue: String?

    var body: some View {
        Form {
            Section {
                Text("Retry enrollment with the same identity and domain to reuse these keys. If you want to discard them, ask the admin to remove the device first if it was admitted.")
                if let pending {
                    if pending.isEmpty { Text("No pending devices") }
                    ForEach(pending.keys.sorted(), id: \.self) { name in
                        if let id = pending[name] {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(name).font(.headline)
                                Text(id).font(.footnote.monospaced()).textSelection(.enabled)
                                Button("Discard Keys…", role: .destructive) { selected = name }
                            }.buttonStyle(.borderless)
                        }
                    }
                }
                if let issue { Text(issue) }
                if busy { ProgressView() }
                Button("Refresh") { refresh() }
            }
        }
        .navigationTitle("Pending Devices").disabled(busy)
        .onAppear { refresh() }
        .alert("Discard this device’s pending keys?",
               isPresented: Binding(get: { selected != nil }, set: { if !$0 { selected = nil } }),
               presenting: selected) { name in
            Button("Cancel", role: .cancel) {}
            Button("Discard Keys", role: .destructive) { refresh(discard: name) }
        } message: { name in
            Text("\(name)\n\(pending?[name] ?? "")\nThis cannot revoke membership or remove the personal identity.")
        }
    }

    private func refresh(discard: String? = nil) {
        guard !busy else { return }
        busy = true
        issue = nil
        Task {
            defer { busy = false }
            do {
                if let discard, let id = pending?[discard] {
                    try await model.owner.cancelEnrollment(name: discard, device: id)
                }
                pending = try await model.owner.pendingDevices()
            } catch { issue = message(error) }
        }
    }
}
