// SPDX-License-Identifier: MPL-2.0

/// A trip through the background always owes a stop, even if we are already
/// back in front when the previous start completes.
struct Lifecycle {
    enum Phase { case stopped, starting, running, stopping }
    enum Action { case start, stop }
    private(set) var phase: Phase = .stopped
    private(set) var foreground = false
    private var owesStop = false

    mutating func request(_ active: Bool) -> Action? {
        foreground = active
        if !active && phase != .stopped { owesStop = true }
        return next()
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
        if foreground && phase != .running {
            phase = .starting
            return .start
        }
        return nil
    }
}
