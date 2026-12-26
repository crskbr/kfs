// SPDX-License-Identifier: MPL-2.0
import Foundation

@main
struct TransferTests {
    static func status(pid: UInt32 = 12, time: UInt64 = 1000, bytes: UInt64 = 500, verified: UInt64 = 100,
                       id: UInt64 = 3, total: UInt64 = 1000) -> TransferSample {
        TransferSample(pid: pid, sample: time, downloaded: bytes,
                       downloads: [DownloadProgress(id: id, verified: verified, total: total)])
    }

    static func main() throws {
        let before = status()
        let running = status(time: 3000, bytes: 1500, verified: 300)
        let result = TransferStatus(current: running, previous: before)
        precondition(result.bytesPerSecond == 500)
        precondition(result.downloads.first?.fraction == 0.3)
        precondition(result.secondsRemaining[3] == 7)

        let first = TransferStatus(current: running, previous: nil)
        precondition(first.downloads.count == 1 && first.bytesPerSecond == nil && first.secondsRemaining.isEmpty)
        let decoded = try JSONDecoder().decode(TransferSample.self, from: Data(
            #"{"pid":12,"sample":3000,"downloaded":1500,"downloads":[{"id":3,"verified":300,"total":1000}]}"#.utf8))
        precondition(TransferStatus(current: decoded, previous: before).secondsRemaining[3] == 7)

        for discontinuity in [status(pid: 13, time: 3000, bytes: 1500, verified: 300),
                              status(time: 3000, bytes: 100, verified: 50),
                              status(time: 8000, bytes: 1500, verified: 300),
                              status(time: 999, bytes: 1500, verified: 300),
                              before] {
            let result = TransferStatus(current: discontinuity, previous: before)
            precondition(result.bytesPerSecond == nil && result.secondsRemaining.isEmpty)
        }
        let different = TransferStatus(current: status(time: 3000, bytes: 1500, verified: 300, id: 4), previous: before)
        precondition(different.bytesPerSecond == 500 && different.secondsRemaining.isEmpty)
        let complete = TransferStatus(current: status(time: 3000, bytes: 1500, verified: 1000), previous: before)
        precondition(complete.downloads.isEmpty && complete.secondsRemaining.isEmpty)
    }
}
