// SPDX-License-Identifier: MPL-2.0
import SwiftUI

enum ConsolePage {
    static let home = URL(string: "https://console.puddlefs.com")!

    static func approval(_ text: String) -> URL? {
        let prefix = home.absoluteString + "/d/"
        guard text.hasPrefix(prefix) else { return nil }
        let code = text.dropFirst(prefix.count)
        guard (1...32).contains(code.utf8.count),
              code.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 })
        else { return nil }
        return URL(string: text)
    }
}

@MainActor @Observable final class ConsoleModel {
    private(set) var state: ConsoleState?
    private(set) var busy = false
    private(set) var problem: String?
    private var revision = 0
    private var watch: Task<Void, Never>?
    private var action: Task<Void, Never>?
    private var poll: Task<ConsoleState, Error>?

    var linked: Bool { state == .linked }

    func resume(_ owner: EngineOwner, changed: @escaping @MainActor () async -> Void) {
        pause()
        watch = Task { [weak self] in
            while let self, !Task.isCancelled {
                let shouldRefresh = await self.step(owner)
                if shouldRefresh && !Task.isCancelled { await changed() }
                do { try await Task.sleep(for: .seconds(5)) } catch { return }
            }
        }
    }

    func pause() {
        watch?.cancel()
        watch = nil
        action?.cancel()
    }

    /// Returns true when a console step may have published a pool or changed its settings.
    func step(_ owner: EngineOwner) async -> Bool {
        let before = revision
        guard !busy, poll == nil, !Task.isCancelled else { return false }
        do {
            let local = try await owner.console { engine, _ in try engine.consoleState() }
            guard revision == before, !Task.isCancelled else { return false }
            state = local
            guard local != .signedOut && local != .disconnected && local != .otherPasskeys else { return false }
            guard poll == nil else { return false }
            let work = Task {
                try await owner.console { engine, transfer in try engine.consoleStep(transfer: transfer) }
            }
            poll = work
            defer { poll = nil }
            let next = try await withTaskCancellationHandler {
                try await work.value
            } onCancel: {
                work.cancel()
            }
            guard revision == before, !Task.isCancelled else { return false }
            state = next
            problem = nil
        } catch is CancellationError {
        } catch EngineError.Cancelled {
        } catch {
            if revision == before && !Task.isCancelled {
                problem = "Can’t reach the console. Puddle will try again."
            }
        }
        return !Task.isCancelled && linked
    }

    func signIn(_ owner: EngineOwner) {
        guard !busy else { return }
        if case let .waiting(approval) = state {
            open(approval)
            return
        }
        revision += 1
        busy = true
        problem = nil
        action = Task {
            defer { busy = false }
            do {
                let name = deviceKind
                let next = try await owner.console { engine, transfer in
                    try engine.consoleBegin(name: name, transfer: transfer)
                }
                guard !Task.isCancelled else { return }
                state = next
                if case let .waiting(approval) = next { open(approval) }
            } catch is CancellationError {
            } catch EngineError.Cancelled {
            } catch { problem = message(error) }
        }
    }

    func cancel(_ owner: EngineOwner) {
        end(owner) { try $0.consoleCancel() }
    }

    func signOut(_ owner: EngineOwner) {
        end(owner) { engine in
            try engine.consoleSignOut()
            return .signedOut
        }
    }

    private func end(_ owner: EngineOwner, _ work: @escaping @Sendable (Engine) throws -> ConsoleState) {
        guard !busy else { return }
        poll?.cancel()
        revision += 1
        busy = true
        problem = nil
        action = Task {
            defer { busy = false }
            do {
                state = try await owner.console { engine, _ in try work(engine) }
            } catch { problem = "Couldn’t clear sign-in. Try again." }
        }
    }

    private func open(_ approval: String) {
        guard let url = ConsolePage.approval(approval) else {
            problem = "Can’t open this sign-in link. Cancel and try again."
            return
        }
        UIApplication.shared.open(url) { [weak self] opened in
            if !opened { self?.problem = "Can’t open the browser. Try again." }
        }
    }
}

struct SignInControls: View {
    @Environment(Model.self) private var model

    var body: some View {
        let console = model.console
        if case .waiting = console.state {
            Text("Approve this device in your browser, then come back here.")
            Button("Open Sign-In Page") { console.signIn(model.owner) }
                .buttonStyle(.borderedProminent).disabled(!model.ready || console.busy)
            Button("Cancel") { console.cancel(model.owner) }.disabled(!model.ready || console.busy)
        } else if console.state == .otherPasskeys {
            Text("The console has different passkeys from the ones this device trusts. If you replaced them, sign out here and sign in again.")
            Button("Sign Out", role: .destructive) { console.signOut(model.owner) }
                .disabled(!model.ready || console.busy)
        } else {
            if console.state == .expired { Text("The sign-in link expired. Try again.") }
            if console.state == .disconnected { Text("This device was removed from the console. Sign in again to reconnect.") }
            Button("Sign In") { console.signIn(model.owner) }
                .buttonStyle(.borderedProminent).disabled(!model.ready || console.busy)
        }
        if console.busy { ProgressView() }
        if let problem = console.problem { Text(problem).foregroundStyle(.secondary) }
    }
}

struct ConsoleSettings: View {
    @Environment(Model.self) private var model
    @State private var confirm = false

    var body: some View {
        Form {
            Section {
                if model.console.linked {
                    LabeledContent("Console", value: "Signed in")
                    Link("Manage in Console", destination: ConsolePage.home)
                    Button("Sign Out", role: .destructive) { confirm = true }
                        .disabled(!model.ready || model.console.busy)
                    if let problem = model.console.problem { Text(problem).foregroundStyle(.secondary) }
                } else if model.console.state != nil {
                    SignInControls()
                } else {
                    ProgressView()
                    if let problem = model.console.problem { Text(problem).foregroundStyle(.secondary) }
                }
            } footer: {
                Text("The console sees your device name and pool details such as names, sizes, and storage use. It never sees file names or contents.")
            }
        }
        .navigationTitle("Settings").navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Sign out of the console?", isPresented: $confirm, titleVisibility: .visible) {
            Button("Sign Out", role: .destructive) { model.console.signOut(model.owner) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Leave all console-managed pools before signing out. Other pools stay on this device.")
        }
    }
}
