// SPDX-License-Identifier: MPL-2.0
import Foundation

func fileCount(_ n: UInt64) -> String { n == 1 ? "1 file" : "\(n) files" }

func message(_ error: Error) -> String {
    if let storage = error as? StorageError {
        switch storage {
        case .container: return "Can’t protect your files. Unlock this device and try again."
        case .keychain: return "Can’t access your keys. Unlock this device and try again."
        case .handOver: return "Puddle couldn’t check whether iOS still has changes from the Files app, so nothing was changed. Try again in a moment."
        case .pending: return "Finish adding your files before leaving this pool."
        }
    }
    guard let e = error as? EngineError else { return "Couldn’t finish. Check available space and try again." }
    switch e {
    case .NotFound: return "This item is no longer here."
    case .Exists: return "That name is already in use."
    case .IsFolder: return "That’s a folder. Choose a file instead."
    case .NotFolder: return "This folder is no longer available."
    case .NotEmpty: return "This folder still has files in it."
    case .ReadOnly: return "You can only view files in this pool."
    case .DeletesPaused: return "Many files were deleted recently. Review the deletions before deleting more."
    case .Unavailable: return "Not available right now: no device that has this file is online"
    case .NoSpace: return "There isn’t enough free space on this device."
    case .BadName: return "Choose another name: a shorter one, without slashes, that no system file has."
    case .AlreadyRunning: return "This pool is already open. Try again in a moment."
    case .NotRunning: return "This pool is reconnecting."
    case .BadInvite: return "That invite isn’t valid. Scan it again or paste the whole invite."
    case .ExpiredInvite: return "That invite has expired. Ask for a new one."
    case .StorageInvite: return "That invite is for storage. Ask for a reader or editor invite."
    case .KeysMissing: return "The keys for this pool are missing from this device."
    case .NotMember: return "This device is no longer in this pool."
    case .Damaged: return "This file is damaged and can’t be opened."
    case .Cancelled: return "Cancelled."
    case .Waiting: return "Changes made in the Files app are not in the pool yet. Keep Puddle open until they finish. If they’re stuck, save copies in the pool’s details before discarding changes."
    case .ChangeDamaged: return "Some changes made in the Files app are damaged and can’t be added to the pool. Save copies of the files that wait, then discard the changes."
    case .Failed: return "The pool stopped unexpectedly. Close the app and try again."
    case let .Unsaved(files, names):
        let listed = names.map { "“\($0)”" }.joined(separator: ", ")
        let more = files > names.count ? " and \(files - UInt64(names.count)) more" : ""
        return "The copies of \(fileCount(files)) on this device are damaged and can’t be saved: \(listed)\(more). Your other files are saved, and nothing was deleted yet. If you leave now, the damaged copies are deleted."
    case let .UnsafeLeave(only, last, pending, recovery):
        var warnings: [String] = []
        if recovery { warnings.append("The only recovery code is on this device. Leaving will delete it. Save it in the console first.") }
        if only > 0 { warnings.append("Only on this device: \(fileCount(only)).") }
        if last > 0 { warnings.append("Last known copies from other devices: \(fileCount(last)).") }
        if pending > 0 { warnings.append("Still being added: \(fileCount(pending)).") }
        return (warnings + ["Other devices may lose access. Leave anyway?"]).joined(separator: "\n")
    case .Other: return "Couldn’t finish. Please try again."
    }
}

func message(_ result: FilesSaved, on device: String) -> String {
    var lines: [String] = []
    if result.saved > 0 {
        lines.append("Saved \(fileCount(result.saved)). Find \(result.saved == 1 ? "it" : "them") in Files under On My \(device) → Puddle.")
    }
    if result.failed > 0 {
        lines.append("Couldn’t save \(result.failed == 1 ? "1 change" : "\(result.failed) changes").")
        if result.problem == .NoSpace { lines.append(message(EngineError.NoSpace)) }
        else if result.problem != .Damaged && result.problem != .ChangeDamaged { lines.append("Please try again.") }
        else { lines.append("The copy on this \(device) is damaged.") }
    }
    return lines.isEmpty ? "There are no new contents to save." : lines.joined(separator: " ")
}

/// After removing a pool without its keys. Nil if there is nothing to say.
func message(_ result: Forgotten, on device: String) -> String? {
    var lines: [String] = []
    if result.folder != nil { lines.append("Find your saved files in Files under On My \(device) → Puddle.") }
    if result.lost > 0 {
        lines.append(result.lost == 1 ? "1 change from the Files app couldn’t be read, so it wasn’t saved."
            : "\(result.lost) changes from the Files app couldn’t be read, so they weren’t saved.")
    }
    return lines.isEmpty ? nil : lines.joined(separator: " ")
}

/// Before going on although iOS could not hand over its edits.
func editsQuestion(_ action: String) -> String {
    "Puddle couldn’t check whether iOS still has changes from the Files app. If you \(action) now, any it still has are lost. You can also cancel and try again in a moment."
}

/// Before giving up on changes from the Files app.
func discardQuestion(_ waiting: FilesWaiting) -> String {
    waiting.onlyDamaged
        ? "The damaged changes are lost, unless you saved copies of their files. Changes you made since then are kept."
        : "All changes that are still waiting are lost, unless you saved copies of their files."
}

struct Invite {
    var text = ""
    mutating func take() -> String {
        defer { text = "" }
        return text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }
}
