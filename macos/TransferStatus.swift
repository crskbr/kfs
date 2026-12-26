struct TransferSample: Decodable {
    let pid: UInt32
    let sample: UInt64
    let downloaded: UInt64
    let downloads: [DownloadProgress]
}

struct DownloadProgress: Decodable, Identifiable {
    let id: UInt64
    let verified: UInt64
    let total: UInt64

    var fraction: Double { Double(verified) / Double(total) }
}

struct TransferStatus {
    let bytesPerSecond: Double?
    let downloads: [DownloadProgress]
    let secondsRemaining: [UInt64: Double]

    init(current: TransferSample, previous: TransferSample?) {
        downloads = current.downloads.filter { $0.total > 0 && $0.verified < $0.total }
        var interval: Double?
        if let previous, current.pid == previous.pid, current.sample > previous.sample,
           current.sample - previous.sample <= 6_000 {
            interval = Double(current.sample - previous.sample) / 1_000
        }

        func rate(_ now: UInt64?, _ before: UInt64?) -> Double? {
            guard let interval, let now, let before, now > before else { return nil }
            return Double(now - before) / interval
        }

        bytesPerSecond = rate(current.downloaded, previous?.downloaded)
        let prior = Dictionary((previous?.downloads ?? []).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var estimates: [UInt64: Double] = [:]
        for download in downloads {
            guard let old = prior[download.id], old.total == download.total,
                  let speed = rate(download.verified, old.verified) else { continue }
            estimates[download.id] = Double(download.total - download.verified) / speed
        }
        secondsRemaining = estimates
    }
}
