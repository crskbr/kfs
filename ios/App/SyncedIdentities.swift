// SPDX-License-Identifier: MPL-2.0
import SwiftUI
import VisionKit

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
                            NavigationLink("Join with Admin Address") { AddressEnrollment(user: id) }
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
                Text("Join with Admin Address uses the selected identity to enroll automatically or request one-device approval from an admin’s public address. You can still join with an invitation.")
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

private struct AddressEnrollment: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let user: String
    @State private var address = ""
    @State private var pending: [String: String] = [:]
    @State private var useStorage = false
    @State private var storageAddress = ""
    @State private var device = deviceKind
    @State private var scanTarget: ScanTarget?
    @State private var busy = false
    @State private var issue: String?
    @State private var status: String?
    @State private var prompt: Prompt?
    @State private var enrolled: String?

    private enum ScanTarget: String, Identifiable {
        case admin = "Scan admin address"
        case storage = "Scan storage address"
        var id: String { rawValue }
    }

    private struct Prompt {
        let address: String
        let info: PoolAddress
        let action: Action
        let viaStorage: String?
    }

    private enum Action: String, Sendable {
        case join = "Enroll This Device"
        case request = "Request Approval"
        case check = "Check Approval"
        case withdraw = "Withdraw Request"
    }

    private var trimmedAddress: String { address.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedDevice: String { device.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedStorage: String { storageAddress.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var activeStorage: String? { useStorage ? trimmedStorage : nil }
    private var parsedAddress: PoolAddress? {
        guard !trimmedAddress.isEmpty else { return nil }
        return try? inspectAddress(address: trimmedAddress)
    }
    private var pendingID: String? {
        guard let name = parsedAddress?.name else { return nil }
        return pending[name]
    }
    private var canContactAdmin: Bool { model.ready && !trimmedDevice.isEmpty && parsedAddress != nil }
    private var canRequestApproval: Bool { canContactAdmin && (!useStorage || !trimmedStorage.isEmpty) }

    var body: some View {
        Form {
            Section("Personal ID") {
                Text(user).font(.footnote.monospaced()).textSelection(.enabled)
                TextField("Device name", text: $device)
            }
            Section("Admin public address") {
                if DataScannerViewController.isSupported {
                    Button("Scan QR code", systemImage: "qrcode.viewfinder") { scanTarget = .admin }
                }
                TextField("Paste admin address", text: $address, axis: .vertical)
                    .autocorrectionDisabled().textInputAutocapitalization(.never)
                if let info = parsedAddress {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(info.name).font(.headline)
                        Text("Pool ID").font(.caption).foregroundStyle(.secondary)
                        Text(info.pool).font(.caption.monospaced()).textSelection(.enabled)
                        Text("Admin ID").font(.caption).foregroundStyle(.secondary)
                        Text(info.admin).font(.caption.monospaced()).textSelection(.enabled)
                        Text("Compare both IDs with the admin before continuing.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if let pendingID {
                        VStack(alignment: .leading, spacing: 6) {
                            Label("Pending — not joined yet", systemImage: "hourglass")
                                .font(.subheadline).foregroundStyle(.secondary)
                            Text("Pending device ID").font(.caption).foregroundStyle(.secondary)
                            Text(pendingID).font(.caption.monospaced()).textSelection(.enabled)
                            Text("For approval, verify both IDs with the admin and tap Check Approval. An expired request may be submitted again. For automatic enrollment, retry Enroll This Device.")
                                .font(.caption).foregroundStyle(.secondary)
                            ShareLink(item: pendingID) {
                                Label("Share Pending Device ID", systemImage: "square.and.arrow.up")
                            }
                        }.buttonStyle(.borderless)
                    }
                } else if !trimmedAddress.isEmpty {
                    Text("Ask the admin for a public address from Copy Address or puddle address (starting with puddle2).")
                        .font(.caption).foregroundStyle(.red)
                } else {
                    Text("Ask the admin to share their public address from Copy Address or puddle address.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Section("Offline admin (optional)") {
                Toggle("Queue via storage device", isOn: $useStorage)
                if useStorage {
                    if DataScannerViewController.isSupported {
                        Button("Scan storage QR code", systemImage: "qrcode.viewfinder") { scanTarget = .storage }
                    }
                    TextField("Trusted storage address", text: $storageAddress, axis: .vertical)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                    Text("Use the storage device’s public address from puddle address and verify it independently. Storage cannot approve or read files, but can delay or drop requests. Withdraw Request contacts the admin directly.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if let info = parsedAddress {
                Section {
                    if pendingID != nil {
                        Button(useStorage ? "Check via Storage" : "Check Approval") {
                            prompt = Prompt(address: trimmedAddress, info: info, action: .check, viaStorage: activeStorage)
                        }.disabled(!canRequestApproval)
                    } else {
                        Button(useStorage ? "Request via Storage" : "Request Approval") {
                            prompt = Prompt(address: trimmedAddress, info: info, action: .request, viaStorage: activeStorage)
                        }.disabled(!canRequestApproval)
                    }
                    Button("Enroll This Device") {
                        prompt = Prompt(address: trimmedAddress, info: info, action: .join, viaStorage: nil)
                    }.disabled(!canContactAdmin || useStorage)
                    if pendingID != nil {
                        Button("Withdraw Request", role: .destructive) {
                            prompt = Prompt(address: trimmedAddress, info: info, action: .withdraw, viaStorage: nil)
                        }.disabled(!canContactAdmin)
                    }
                }
            }
            if busy { ProgressView() }
            if let status { Text(status).textSelection(.enabled) }
            if let issue { Text(issue) }
        }
        .navigationTitle("Join with Admin Address").disabled(busy)
        .navigationBarBackButtonHidden(busy).interactiveDismissDisabled(busy)
        .onAppear { Task { await reloadPending() } }
        .onChange(of: model.ready) { _, ready in
            if ready { Task { await reloadPending() } }
        }
        .sheet(item: $scanTarget) { target in
            NavigationStack {
                Scanner { value in
                    scanTarget = nil
                    if let value {
                        switch target {
                        case .admin: address = value
                        case .storage: storageAddress = value
                        }
                    } else {
                        issue = "Can’t use the camera. Check camera access in Settings or paste the address."
                    }
                }
                .navigationTitle(target.rawValue).navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Cancel") { scanTarget = nil } }
            }
        }
        .alert("Device enrolled", isPresented: Binding(get: { enrolled != nil }, set: { if !$0 { enrolled = nil } })) {
            Button("Done") { dismiss() }
        } message: { Text("Open \(enrolled ?? "the pool") in Pools.") }
        .alert(prompt?.action.rawValue ?? "",
               isPresented: Binding(get: { prompt != nil }, set: { if !$0 { prompt = nil } }),
               presenting: prompt) { item in
            Button("Cancel", role: .cancel) {}
            Button(item.action.rawValue, role: item.action == .withdraw ? .destructive : nil) {
                run(item)
            }
        } message: { item in
            Text(alertMessage(for: item))
        }
    }

    private func alertMessage(for item: Prompt) -> String {
        var lines = [item.info.name, "Pool", item.info.pool, "Admin", item.info.admin]
        if item.action == .withdraw, let id = pending[item.info.name] {
            lines += ["Pending device", id]
        }
        let detail = switch item.action {
        case .request:
            item.viaStorage != nil
                ? "Compare both IDs with the admin and verify the storage address independently before queueing approval on the storage device. Storage can delay or drop requests."
                : "Compare both IDs with the admin before requesting one-device approval."
        case .withdraw:
            "Compare both IDs with the admin. Withdraws the pending approval request from this admin and discards local pending keys."
        case .join, .check:
            "Compare both IDs with the admin before continuing."
        }
        return lines.joined(separator: "\n") + "\n\n" + detail
    }

    private func reloadPending() async {
        guard model.ready else { return }
        if let next = try? await model.owner.pendingDevices() {
            pending = next
        }
    }

    private func run(_ item: Prompt) {
        guard !busy else { return }
        busy = true
        issue = nil
        status = nil
        let deviceName = trimmedDevice
        Task {
            defer { busy = false }
            do {
                switch item.action {
                case .join:
                    let joinedName = try await model.owner.enroll(
                        address: item.address, pool: item.info.pool, admin: item.info.admin,
                        user: user, device: deviceName)
                    await reloadPending()
                    model.invalidate()
                    enrolled = joinedName
                case .request, .check:
                    if let id = try await model.owner.approval(
                        address: item.address, pool: item.info.pool, admin: item.info.admin,
                        user: user, device: deviceName, viaStorage: item.viaStorage) {
                        pending[item.info.name] = id
                        await reloadPending()
                        if item.viaStorage != nil {
                            status = item.action == .check
                                ? "Still pending approval via storage for \(item.info.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin."
                                : "Approval queued via storage for \(item.info.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin, then tap Check via Storage after they approve."
                        } else {
                            status = item.action == .check
                                ? "Still pending approval for \(item.info.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin."
                                : "Approval requested for \(item.info.name). Not joined yet. Confirm your full Personal ID and pending device ID with the admin, then tap Check Approval."
                        }
                    } else {
                        pending[item.info.name] = nil
                        await reloadPending()
                        model.invalidate()
                        enrolled = item.info.name
                    }
                case .withdraw:
                    if let id = try await model.owner.approval(
                        address: item.address, pool: item.info.pool, admin: item.info.admin,
                        user: user, device: deviceName, withdraw: true) {
                        pending[item.info.name] = id
                        await reloadPending()
                        status = "Still pending approval for \(item.info.name). Not joined yet."
                    } else {
                        pending[item.info.name] = nil
                        await reloadPending()
                        status = "Approval request withdrawn for \(item.info.name)."
                    }
                }
            } catch EngineError.Exists {
                await reloadPending()
                issue = "This pool or name is already on this device."
            } catch EngineError.BadName {
                await reloadPending()
                issue = "Check the device name and try again."
            } catch EngineError.BadInvite {
                await reloadPending()
                issue = item.viaStorage != nil
                    ? "Check the storage address. Use a public address from puddle address on a separate storage device for this pool."
                    : "Check the admin’s public address and selected identity."
            } catch is EngineError {
                await reloadPending()
                issue = switch item.action {
                case .withdraw:
                    "Could not withdraw the request. Check the admin’s availability, or tap Check Approval if the device was already admitted."
                case .request, .check:
                    item.viaStorage != nil
                        ? "Could not complete the request through storage. Check the storage device’s availability, or check with the admin. If declined, discard the local keys in Pending Devices."
                        : "Could not complete the request. Check with the admin before retrying. If declined, discard the local keys in Pending Devices."
                case .join:
                    "Enrollment failed. Check the admin’s availability and your permission, then retry with the same identity and address."
                }
            } catch is CancellationError {
                await reloadPending()
                issue = "Cancelled. Retry with the same identity and address."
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
                Text("Retry enrollment, check approval, or withdraw a request in Join with Admin Address with the same identity and address to reuse these keys. Discarding keys here is local only and does not withdraw an approval request from the admin.")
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
            Text("\(name)\n\(pending?[name] ?? "")\nThis only discards local keys. It does not withdraw a pending approval request from the admin, revoke membership, or remove the personal identity. Use Withdraw Request in Join with Admin Address to cancel a request.")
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
