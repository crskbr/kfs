// SPDX-License-Identifier: MPL-2.0
import Foundation

/// Only the signed app talks to Keychain. The bundled helper validates the same
/// binary record as iOS, and publishes a local copy without replacing any file.
struct IdentitySync: Sendable {
    let binary: URL
    let home: URL
    let group: String
    var items: any IdentityKeychain.Items = IdentityKeychain.SystemItems()

    static var app: Self {
        Self(binary: Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/puddle"),
             home: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".puddle"),
             group: IdentityKeychain.sharedGroup)
    }

    var store: IdentityKeychain {
        IdentityKeychain(accessGroup: group, scope: .iCloud, items: items) {
            try validate($0).id
        }
    }

    private func validate(_ record: Data, install: String? = nil) throws -> PersonalIdentity {
        guard (69...132).contains(record.count) else { throw IdentityKeychain.Failure.invalidRecord }
        let process = Process(), input = Pipe(), output = Pipe()
        process.executableURL = binary
        process.arguments = ["--home", home.path, "identity", "keychain-record", "--json"]
            + (install.map { ["--install", $0] } ?? [])
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        try? input.fileHandleForWriting.write(contentsOf: record)
        try? input.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            if install != nil { throw CommandError(message: "Could not install the identity. Check for an existing local copy.") }
            throw IdentityKeychain.Failure.invalidRecord
        }
        return try JSONDecoder().decode(PersonalIdentity.self, from: data)
    }

    func publish(id: String) throws {
        let fd = open(home.appendingPathComponent("identity.bin").path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw CommandError(message: "Cannot open the local identity.") }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o077 == 0,
              var data = try file.read(upToCount: 133) else { throw IdentityKeychain.Failure.invalidRecord }
        defer { data.resetBytes(in: 0..<data.count) }
        guard try validate(data).id == id else { throw IdentityKeychain.Failure.invalidRecord }
        try store.insert(data)
    }

    func restore(id: String) throws -> PersonalIdentity {
        guard var data = try store.load(id: id) else {
            throw CommandError(message: "The selected identity is unavailable. Allow time for sync and refresh.")
        }
        defer { data.resetBytes(in: 0..<data.count) }
        return try validate(data, install: id)
    }
}
