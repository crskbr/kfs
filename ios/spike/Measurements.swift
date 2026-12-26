// SPDX-License-Identifier: MPL-2.0
import Foundation

let groupID = "group.io.kmbr.kfs.spike"
let fileManager = FileManager.default
let columns = "step\tstate\tpid\tms\tfootprint_bytes\tpeak_bytes\tavailable_bytes\tmin_available_bytes\n"

struct Step: Codable {
    let name: String
    let kind: UInt32
    let workers: UInt32
    let files: UInt32

    static let all = [Step(name: "Empty extension", kind: 0, workers: 0, files: 0)]
        + [UInt32(1), 2].flatMap { workers in
            [Step(name: "Endpoint (\(workers)w)", kind: 1, workers: workers, files: 0),
             Step(name: "Endpoint + store (\(workers)w)", kind: 2, workers: workers, files: 0)]
            + [UInt32(1000), 10000, 100000].map { files in
                Step(name: "Node \(files) files (\(workers)w)", kind: 3, workers: workers, files: files)
            }
        }
        + [Step(name: "Read 500 MB (1 MiB ranges)", kind: 4, workers: 1, files: 1),
           Step(name: "Seal 500 MB", kind: 5, workers: 0, files: 0)]
}

struct Request: Codable {
    let id: UUID
    let domain: String
    let step: Step
}

func groupDirectory() throws -> URL {
    guard let url = fileManager.containerURL(forSecurityApplicationGroupIdentifier: groupID) else {
        throw CocoaError(.fileNoSuchFile, userInfo: [NSLocalizedDescriptionKey: "Spike app group is unavailable"])
    }
    return url
}

func append(_ text: String, to url: URL) throws {
    let handle = try FileHandle(forWritingTo: url)
    defer { try? handle.close() }
    try handle.seekToEnd()
    try handle.write(contentsOf: Data(text.utf8))
    try handle.synchronize()
}
