// SPDX-License-Identifier: MPL-2.0
import SwiftUI
import VisionKit
import UniformTypeIdentifiers

enum Enrollment: String, Identifiable {
    case join = "Join a pool", create = "Create a pool"
    var id: String { rawValue }
}

struct PoolsView: View {
    @Environment(Model.self) private var model
    @State private var adding: Enrollment?
    @State private var path: [Location] = []

    @ViewBuilder private var versionFooter: some View {
        if let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, !version.isEmpty {
            Text("Puddle \(version)").font(.footnote).foregroundStyle(.secondary)
        }
    }

    var body: some View {
        @Bindable var model = model
        NavigationStack(path: $path) {
            Group {
                if let issue = model.issue {
                    ContentUnavailableView {
                        Label("Can’t open pools", systemImage: "lock.trianglebadge.exclamationmark")
                    } description: { Text(issue) } actions: {
                        Button("Try again") { model.tryAgain() }.buttonStyle(.borderedProminent)
                    }
                } else if !model.loaded {
                    ProgressView("Opening pools…")
                } else if model.rows.isEmpty {
                    ContentUnavailableView {
                        Label(model.console.linked ? "No pools yet" : "Welcome to Puddle", systemImage: "square.stack.3d.up")
                    } description: {
                        if model.console.linked {
                            Text("Add this device to a pool in the console. It will appear here.")
                        } else {
                            Text("Sign in to connect this device to your pools.")
                        }
                    } actions: {
                        if model.console.linked {
                            Link("Manage in Console", destination: ConsolePage.home).buttonStyle(.borderedProminent)
                        } else if model.console.state != nil {
                            SignInControls()
                        } else if let problem = model.console.problem {
                            Text(problem)
                        } else {
                            ProgressView()
                        }
                    }
                    .safeAreaInset(edge: .bottom) { versionFooter.padding(.bottom, 12) }
                } else {
                    List {
                        Section {
                            ForEach(model.rows) { row in
                                NavigationLink(value: Location(pool: row.id, folder: "")) {
                                    VStack(alignment: .leading, spacing: 5) {
                                        Text(row.id).font(.headline)
                                        PoolStateView(row: row).font(.subheadline).foregroundStyle(.secondary)
                                    }.padding(.vertical, 4)
                                }
                            }
                        } footer: {
                            versionFooter.frame(maxWidth: .infinity).padding(.top, 8)
                        }
                    }
                    .refreshable { await model.refresh() }

                }
            }
            .navigationTitle("Pools")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Menu("Add pool", systemImage: "plus") {
                        Button("Join a pool") { adding = .join }
                        Button("Create a pool") { adding = .create }
                    }
                    NavigationLink { ConsoleSettings() } label: {
                        Label("Settings", systemImage: "gearshape")
                    }
                }
                ToolbarItem(placement: .topBarLeading) {
                    NavigationLink { SyncedIdentities() } label: {
                        Label("Personal Identity", systemImage: "person.crop.circle")
                    }
                }
            }
            .navigationDestination(for: Location.self) { location in
                if let row = model.rows.first(where: { $0.id == location.pool }) {
                    Browser(row: row, folder: location.folder)
                }
            }
        }
        .onChange(of: model.rows.map(\.id)) { _, ids in
            if let first = path.first, !ids.contains(first.pool) { path = [] }
        }
        .sheet(item: $adding) { EnrollmentView(mode: $0) }
        .alert("Puddle", isPresented: Binding(get: { model.notice != nil }, set: { if !$0 { model.notice = nil } })) {
            Button("OK") { model.notice = nil }
        } message: { Text(model.notice ?? "") }
        .safeAreaInset(edge: .bottom) {
            if let transfer = model.transfer { TransferBar(control: transfer) }
        }
        .modifier(PreviewPresenter())
    }
}

struct PoolStateView: View {
    @Environment(Model.self) private var model
    let row: Summary

    var body: some View {
        if row.leaving { Text("Leaving paused") }
        else if let error = row.problem { Text(error) }
        else if !model.ready { Text("Connecting…") }
        else if row.waiting { Text("Waiting for another device to let you in.") }
        else if let status = row.status {
            Text(status.onlinePeers == 1 ? "1 other device online" : "\(status.onlinePeers) other devices online")
            if let n = status.needsBackup, n > 0 {
                Text("\(fileCount(n)) \(n == 1 ? "has" : "have") no backup online").foregroundStyle(.orange)
            }
            if !row.pending.isEmpty { Text("Some files still need to be added.") }
        }
    }
}

struct EnrollmentView: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scene
    let mode: Enrollment
    @State private var invite = Invite()
    @State private var name = ""
    @State private var device = deviceKind
    @State private var errorText: String?
    @State private var busy = false
    @State private var scanning = false
    @State private var code = ""

    var body: some View {
        NavigationStack {
            if code.isEmpty {
                Form {
                    if mode == .join {
                        Section {
                            NavigationLink("Join with Personal Identity") { SyncedIdentities() }
                        }
                        Section("Invite") {
                            if DataScannerViewController.isSupported {
                                Button("Scan QR code", systemImage: "qrcode.viewfinder") { scanning = true }
                            } else {
                                Text("The camera scanner isn’t available here. Paste your invite below.")
                                    .foregroundStyle(.secondary)
                            }
                            SecureField("Paste invite", text: $invite.text)
                                .autocorrectionDisabled().textInputAutocapitalization(.never)
                        }
                    } else {
                        Section {
                            TextField("Pool name", text: $name).autocorrectionDisabled()
                        } footer: {
                            Text("You’ll see the recovery code only once. Save it before closing the app.")
                        }
                    }
                    Section("Device name") { TextField("Device name", text: $device) }
                    if let errorText { Text(errorText).foregroundStyle(.red) }
                    Button(mode == .join ? "Join" : "Create") { submit() }
                        .disabled(!model.ready || device.isEmpty || (mode == .join ? invite.text.isEmpty : name.isEmpty))
                }
                .disabled(busy)
                .navigationTitle(mode.rawValue).navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }.disabled(busy)
                    }
                }
                .sheet(isPresented: $scanning) {
                    NavigationStack {
                        Scanner { value in
                            scanning = false
                            if let value { invite.text = value }
                            else { errorText = "Can’t use the camera. Check camera access in Settings or paste an invite." }
                        }
                        .navigationTitle("Scan invite").navigationBarTitleDisplayMode(.inline)
                        .toolbar { Button("Cancel") { scanning = false } }
                    }
                }
            } else {
                Recovery(code: code) { code = ""; dismiss() }
            }
        }
        .interactiveDismissDisabled(busy || !code.isEmpty)
        .onChange(of: scene) { _, value in
            if value == .background { invite.text = ""; scanning = false }
        }
        .onDisappear { invite.text = ""; code = "" }
    }

    private func submit() {
        busy = true
        errorText = nil
        let secret = invite.take()
        Task {
            defer { busy = false }
            do {
                let deviceName = device.trimmingCharacters(in: .whitespacesAndNewlines)
                if mode == .create {
                    let recovery = try await model.owner.create(name.trimmingCharacters(in: .whitespacesAndNewlines),
                                                                 device: deviceName)
                    #if DEBUG && targetEnvironment(simulator)
                    code = uiTesting ? Array(repeating: "DEMO", count: 14).joined(separator: "-") : recovery
                    #else
                    code = recovery
                    #endif
                } else {
                    try await model.owner.join(secret, device: deviceName)
                    dismiss()
                }
                model.invalidate()
            } catch EngineError.Exists { errorText = "A pool with that name is already on this device." }
            catch { errorText = message(error) }
        }
    }
}

private struct Recovery: View {
    @Environment(\.scenePhase) private var scene
    let code: String
    let done: () -> Void
    @State private var checking = false
    @State private var answer = ""
    @State private var copied = false
    @State private var index = Int.random(in: 1..<14)
    private var groups: [String] { code.components(separatedBy: "-") }

    var body: some View {
        Form {
            if scene != .active {
                Text("Recovery code hidden")
            } else if checking && groups.indices.contains(index) {
                Section("Check your copy") {
                    Text("Which four characters come after \(groups[index - 1])?")
                    SecureField("Next four characters", text: $answer).autocorrectionDisabled()
                    Button("Done", action: done)
                        .disabled(answer.trimmingCharacters(in: .whitespaces).uppercased() != groups[index].uppercased())
                    Button("Show code again") { answer = ""; checking = false }
                }
            } else {
                Text("Anyone with this code can take control of the pool. Save it somewhere private before closing the app.")
                Section {
                    Text(code).font(.body.monospaced()).privacySensitive()
                    Button(copied ? "Copied for one minute" : "Copy code", systemImage: "doc.on.doc") {
                        UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: code]],
                            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
                        copied = true
                    }
                }
                Button("I’ve saved the code") { checking = true }
            }
        }
        .navigationTitle("Recovery code").navigationBarTitleDisplayMode(.inline)
    }
}

struct Scanner: UIViewControllerRepresentable {
    let complete: (String?) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(complete) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])])
        scanner.delegate = context.coordinator
        Task {
            do { try scanner.startScanning() }
            catch { context.coordinator.finish(nil) }
        }
        return scanner
    }

    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}
    static func dismantleUIViewController(_ controller: DataScannerViewController, coordinator: Coordinator) {
        controller.stopScanning()
    }

    @MainActor final class Coordinator: DataScannerViewControllerDelegate {
        var callback: ((String?) -> Void)?
        init(_ complete: @escaping (String?) -> Void) { callback = complete }
        func finish(_ value: String?) { callback?(value); callback = nil }

        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            for case .barcode(let code) in items {
                if let value = code.payloadStringValue { finish(value); break }
            }
        }

        func dataScanner(_ scanner: DataScannerViewController,
                         becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            finish(nil)
        }
    }
}
