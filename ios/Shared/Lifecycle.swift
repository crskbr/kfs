// SPDX-License-Identifier: MPL-2.0

/// A trip through the background always owes a stop, even if we are already
/// back in front when the previous start completes. Only coming back before the work
/// that `stay` allows has ended leaves the engine running.
struct Lifecycle {
    enum Phase { case stopped, starting, running, stopping }
    enum Action { case start, stop }
    private(set) var phase: Phase = .stopped
    private(set) var foreground = false
    /// iOS has woken the app for a while to sync, with nothing on screen.
    private(set) var syncing = false
    private var owesStop = false

    mutating func request(_ active: Bool) -> Action? {
        foreground = active
        if active { syncing = false }
        if !active && phase != .stopped { owesStop = true }
        return next()
    }

    /// Asking for a sync does nothing in front, where the engine runs anyway. If the app
    /// comes to the front meanwhile, the end of the sync leaves the engine running.
    mutating func sync(_ on: Bool) -> Action? {
        syncing = on && !foreground
        if !syncing && !foreground && phase != .stopped { owesStop = true }
        return next()
    }

    /// The app leaves the front, but goes on with its work for a while. That ends like a sync.
    /// False if it has to close, or is closing already.
    mutating func stay() -> Bool {
        guard foreground, !owesStop, phase == .running || phase == .starting else { return false }
        foreground = false
        syncing = true
        return true
    }

    mutating func finished(_ action: Action) -> Action? {
        switch action {
        case .start: phase = .running
        case .stop:
            phase = .stopped
            owesStop = false
        }
        return next()
    }

    private mutating func next() -> Action? {
        guard phase != .starting && phase != .stopping else { return nil }
        if owesStop {
            phase = .stopping
            return .stop
        }
        if (foreground || syncing) && phase != .running {
            phase = .starting
            return .start
        }
        return nil
    }
}
