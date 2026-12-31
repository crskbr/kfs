// SPDX-License-Identifier: MPL-2.0
import Foundation
import dnssd

/// Use the device's resolver, including any per-domain VPN configuration.
/// DNS-SD dispatches callbacks synchronously here, only inside ProcessResult.
final class DomainDNS {
    enum Failure: LocalizedError {
        case unavailable, invalid
        var errorDescription: String? {
            switch self {
            case .unavailable: "Could not find the pool’s TXT record. Check the domain and network."
            case .invalid: "The domain returned invalid or excessive TXT data."
            }
        }
    }

    private var records: [String] = []
    private var failure: Failure?
    private var done = false

    // A single TXT record may contain several length-prefixed strings.
    static func decode(_ bytes: [UInt8]) throws -> String {
        var output: [UInt8] = []
        var parts = 0
        var index = 0
        while index < bytes.count {
            let length = Int(bytes[index])
            index += 1
            parts += 1
            guard parts <= 255, index + length <= bytes.count, output.count + length <= 255 else {
                throw Failure.invalid
            }
            output.append(contentsOf: bytes[index..<(index + length)])
            index += length
        }
        guard !output.isEmpty, let value = String(bytes: output, encoding: .ascii) else { throw Failure.invalid }
        return value
    }

    static func lookup(_ entry: TrustedDomain) throws -> [String] {
        let result = DomainDNS()
        var query: DNSServiceRef?
        let status = DNSServiceQueryRecord(&query, 0, 0, "_puddle.\(entry.name).", 16, 1,
            { _, flags, _, error, _, type, rrclass, length, data, _, context in
                guard let context else { return }
                let state = Unmanaged<DomainDNS>.fromOpaque(context).takeUnretainedValue()
                guard state.failure == nil else { return }
                guard error == 0, flags & UInt32(kDNSServiceFlagsAdd) != 0 else {
                    state.failure = .unavailable
                    return
                }
                guard type == 16, rrclass == 1, state.records.count < 4, length <= 510, let data,
                      let text = try? DomainDNS.decode(Array(UnsafeRawBufferPointer(start: data, count: Int(length)))) else {
                    state.failure = .invalid
                    return
                }
                state.records.append(text)
                state.done = flags & UInt32(kDNSServiceFlagsMoreComing) == 0
            }, Unmanaged.passUnretained(result).toOpaque())
        guard status == 0, let query else { throw Failure.unavailable }
        defer { DNSServiceRefDeallocate(query) }
        var socket = pollfd(fd: DNSServiceRefSockFD(query), events: Int16(POLLIN), revents: 0)
        guard socket.fd >= 0 else { throw Failure.unavailable }
        let deadline = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
        while !result.done {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline, poll(&socket, 1, Int32((deadline - now) / 1_000_000)) > 0,
                  socket.revents & Int16(POLLIN) != 0, DNSServiceProcessResult(query) == 0 else {
                throw Failure.unavailable
            }
            if let failure = result.failure { throw failure }
        }
        return result.records
    }
}
