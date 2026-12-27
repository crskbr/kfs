
// SPDX-License-Identifier: MPL-2.0
// Appended to the generated bindings for both the host and iOS.
// Cancellation signals Rust. Always await its answer, even after cancellation,
// so that callers know whether an import was accepted.
extension Transfer {
    fileprivate func perform<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    continuation.resume(with: Result { try work() })
                }
            }
        } onCancel: {
            self.cancel()
        }
    }
}

extension Pool {
    public func importFile(source: String, path: String, base: Data?, transfer: Transfer) async throws -> ImportResult {
        try await transfer.perform { try self.importFile(source: source, path: path, base: base, transfer: transfer) }
    }

    public func exportFile(path: String, destination: String, transfer: Transfer) async throws {
        try await transfer.perform { try self.exportFile(path: path, destination: destination, transfer: transfer) }
    }
}
