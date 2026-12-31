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
                Text("Join by Domain uses the selected identity to enroll automatically or request one-device approval from the saved admin. You can still join with an invitation.")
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
    @State private var pending: [String: String] = [:]
    @State private var details = ""
    @State private var useStorage = false
    @State private var storageAddress = ""
    @State private var device = deviceKind
    @State private var busy = false
    @State private var issue: String?
    @State private var status: String?
    @State private var prompt: Prompt?
    @State private var enrolled: String?

    private struct Prompt {
        let entry: TrustedDomain
        let action: Action
        let viaStorage: String?
    }

    private enum Action: String, Sendable {
        case save = "Trust and Sync"
        case remove = "Remove from iCloud"
        case join = "Enroll This Device"
        case request = "Request Approval"
        case check = "Check Approval"
        case withdraw = "Withdraw Request"
    }

    private var trimmedDevice: String { device.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedStorage: String { storageAddress.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var activeStorage: String? { useStorage ? trimmedStorage : nil }
    private var canContactAdmin: Bool { model.ready && !trimmedDevice.isEmpty }
    private var canRequestApproval: Bool { canContactAdmin && (!useStorage || !trimmedStorage.isEmpty) }

    var body: some View {
        Form {
            Section("Personal ID") {
                Text(user).font(.footnote.monospaced()).textSelection(.enabled)
                TextField("Device name", text: $device)
            }
            Section("Offline admin (optional)") {
                Toggle("Queue via storage device", isOn: $useStorage)
                if useStorage {
                    TextField("Trusted storage address", text: $storageAddress, axis: .vertical)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                    Text("Use the storage device’s public address from puddle address and verify it independently. Storage cannot approve or read files, but can delay or drop requests. Withdraw Request contacts the admin directly.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Section("Trusted domains in iCloud Keychain") {
                ForEach(entries) { entry in
                    let conflict = entries.contains(where: { $0.name == entry.name && $0 != entry })
                    let pendingID = pending[entry.name]
                    VStack(alignment: .leading, spacing: 8) {
                        Text(entry.name).font(.headline)
                        Text(entry.verification).font(.caption.monospaced()).textSelection(.enabled)
                        if let pendingID {
                            Label("Pending — not joined yet", systemImage: "hourglass")
                                .font(.subheadline).foregroundStyle(.secondary)
                            Text("Pending device ID").font(.caption).foregroundStyle(.secondary)
                            Text(pendingID).font(.caption.monospaced()).textSelection(.enabled)
                            Text("For approval, verify both IDs with the admin and tap Check Approval. An expired request may be submitted again. For automatic enrollment, retry Enroll This Device.")
                                .font(.caption).foregroundStyle(.secondary)
                            ShareLink(item: pendingID) {
                                Label("Share Pending Device ID", systemImage: "square.and.arrow.up")
                            }
                        }
                        if conflict {
                            Text("Conflicting IDs. Check with the admin before removing an entry.")
                        } else {
                            if pendingID != nil {
                                Button(useStorage ? "Check via Storage" : "Check Approval") {
                                    refresh(entry, .check, viaStorage: activeStorage)
                                }.disabled(!canRequestApproval)
                            } else {
                                Button(useStorage ? "Request via Storage" : "Request Approval") {
                                    prompt = Prompt(entry: entry, action: .request, viaStorage: activeStorage)
                                }.disabled(!canRequestApproval)
                            }
                            Button("Enroll This Device") { prompt = Prompt(entry: entry, action: .join, viaStorage: nil) }
                                .disabled(!canContactAdmin || useStorage)
                            if pendingID != nil {
                                Button("Withdraw Request", role: .destructive) {
                                    prompt = Prompt(entry: entry, action: .withdraw, viaStorage: nil)
                                }.disabled(!canContactAdmin)
                            }
                        }
                        Button("Remove…", role: .destructive) { prompt = Prompt(entry: entry, action: .remove, viaStorage: nil) }
                    }.buttonStyle(.borderless)
                }
                Button("Refresh") { refresh() }
            }
            Section("Add a domain") {
                Text("Paste verification details received directly from the admin. Never trust IDs from DNS alone.")
                TextField("Domain, pool ID and admin ID", text: $details, axis: .vertical)
                    .autocorrectionDisabled().textInputAutocapitalization(.never)
                Button("Review…") {
                    do { prompt = Prompt(entry: try TrustedDomain(details), action: .save, viaStorage: nil) }
                    catch { issue = error.localizedDescription }
                }.disabled(details.isEmpty)
            }
            if busy { ProgressView() }
            if let status { Text(status).textSelection(.enabled) }
            if let issue { Text(issue) }
        }
        .navigationTitle("Join by Domain").disabled(busy)
        .navigationBarBackButtonHidden(busy).interactiveDismissDisabled(busy)
        .onAppear { refresh() }
        .onChange(of: model.ready) { _, ready in
            if ready { refresh() }
        }
        .alert("Device enrolled", isPresented: Binding(get: { enrolled != nil }, set: { if !$0 { enrolled = nil } })) {
            Button("Done") { dismiss() }
        } message: { Text("Open \(enrolled ?? "the pool") in Pools.") }
        .alert(prompt?.action.rawValue ?? "",
               isPresented: Binding(get: { prompt != nil }, set: { if !$0 { prompt = nil } }),
               presenting: prompt) { item in
            Button("Cancel", role: .cancel) {}
            Button(item.action.rawValue,
                   role: (item.action == .remove || item.action == .withdraw) ? .destructive : nil) {
                refresh(item.entry, item.action, viaStorage: item.viaStorage)
            }
        } message: { item in
            Text(alertMessage(for: item))
        }
    }

    private func alertMessage(for item: Prompt) -> String {
        var lines = [item.entry.name, "Pool", item.entry.pool, "Admin", item.entry.admin]
        if item.action == .withdraw, let id = pending[item.entry.name] {
            lines += ["Pending device", id]
        }
        let detail = switch item.action {
        case .remove:
            "Removes the synced entry everywhere. Existing memberships stay active."
        case .request:
            item.viaStorage != nil
                ? "Queues one-device approval on the storage device for this admin. Verify the storage address and both IDs independently. Storage can delay or drop requests."
                : "Requests one-device approval from this admin. Check both IDs with the admin."
        case .withdraw:
            "Withdraws the pending approval request from this admin and discards local pending keys."
        case .save, .join, .check:
            "Check both IDs with the admin."
        }
        return lines.joined(separator: "\n") + "\n\n" + detail
    }

    private func reloadPending() async {
        guard model.ready else { return }
        if let next = try? await model.owner.pendingDevices() {
            pending = next
        }
    }

    private func refresh(_ entry: TrustedDomain? = nil, _ operation: Action? = nil, viaStorage: String? = nil) {
        guard !busy else { return }
        busy = true
        issue = nil
        status = nil
        let store = DomainStore(user: user)
        let deviceName = trimmedDevice
        Task {
            defer { busy = false }
            do {
                if let entry, let operation {
                    switch operation {
                    case .join:
                        try await model.owner.enroll(entry, user: user, device: deviceName)
                        await reloadPending()
                        model.invalidate()
                        enrolled = entry.name
                        return
                    case .request, .check:
                        if let id = try await model.owner.approval(entry, user: user, device: deviceName, viaStorage: viaStorage) {
                            pending[entry.name] = id
                            await reloadPending()
                            if viaStorage != nil {
                                status = operation == .check
                                    ? "Still pending approval via storage for \(entry.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin."
                                    : "Approval queued via storage for \(entry.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin, then tap Check via Storage after they approve."
                            } else {
                                status = operation == .check
                                    ? "Still pending approval for \(entry.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin."
                                    : "Approval requested for \(entry.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin, then tap Check Approval."
                            }
                        } else {
                            pending[entry.name] = nil
                            await reloadPending()
                            model.invalidate()
                            enrolled = entry.name
                        }
                        return
                    case .withdraw:
                        if let id = try await model.owner.approval(entry, user: user, device: deviceName, withdraw: true) {
                            pending[entry.name] = id
                            await reloadPending()
                            status = "Still pending approval for \(entry.name). Not joined yet."
                        } else {
                            pending[entry.name] = nil
                            await reloadPending()
                            status = "Approval request withdrawn for \(entry.name)."
                        }
                        return
                    case .save, .remove:
                        break
                    }
                }
                entries = try await Task.detached {
                    if let entry, operation == .save { try store.save(entry) }
                    if let entry, operation == .remove { try store.remove(entry) }
                    return try store.list()
                }.value
                if operation == .save { details = "" }
                if model.ready {
                    do { pending = try await model.owner.pendingDevices() }
                    catch is CancellationError {}
                }
            } catch EngineError.Exists {
                await reloadPending()
                issue = "This pool or name is already on this device."
            } catch EngineError.BadName {
                await reloadPending()
                issue = "Check the device name and try again."
            } catch EngineError.BadInvite {
                await reloadPending()
                issue = viaStorage != nil
                    ? "Check the storage address. Use a public address from puddle address on a separate storage device for this pool."
                    : "Check the domain verification details and selected identity."
            } catch is EngineError {
                await reloadPending()
                issue = switch operation {
                case .withdraw:
                    "Could not withdraw the request. Check DNS and the admin’s availability, or tap Check Approval if the device was already admitted."
                case .request, .check:
                    viaStorage != nil
                        ? "Could not complete the request through storage. Check DNS and the storage device’s availability, or check with the admin. If declined, discard the local keys in Pending Devices."
                        : "Could not complete the request. Check with the admin before retrying. If declined, discard the local keys in Pending Devices."
                default:
                    "Enrollment failed. Check DNS, the admin’s availability and your permission, then retry with the same identity."
                }
            } catch is CancellationError {
                await reloadPending()
                issue = "Cancelled. Refresh and retry with the same identity."
            } catch {
                await reloadPending()
                issue = error.localizedDescription
            }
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
                Text("Retry enrollment, check approval, or withdraw a request in Join by Domain with the same identity and domain to reuse these keys. Discarding keys here is local only and does not withdraw an approval request from the admin.")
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
            Text("\(name)\n\(pending?[name] ?? "")\nThis only discards local keys. It does not withdraw a pending approval request from the admin, revoke membership, or remove the personal identity. Use Withdraw Request in Join by Domain to cancel a request.")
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
