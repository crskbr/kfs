// SPDX-License-Identifier: MPL-2.0
// One connection to puddle. Requests may be sent from any thread and each is answered exactly once.
import Foundation

final class Client {
    private struct Pending {
        let deadline: DispatchTime
        let finish: (Result<Reader, Failure>) -> Void
    }

    private let fd: Int32
    private let timeout: Double
    private let lock = NSLock()
    private var pending: [UInt64: Pending] = [:]
    private var lastTag: UInt64 = 0
    private var dead = false
    private var push: ((Push) -> Void)?
    // Writing on its own queue means `send` never blocks, so an answer can send the next request.
    private let writing = DispatchQueue(label: "puddle.write")
    private let failing = DispatchQueue(label: "puddle.fail")
    private let pushing = DispatchQueue(label: "puddle.push")
    private let timer: DispatchSourceTimer

    init(path: String, timeout: Double = 150) throws {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let name = Array(path.utf8)
        guard name.count < MemoryLayout.size(ofValue: address.sun_path) else { throw Failure(ENAMETOOLONG) }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: name) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure(errno) }
        var on: Int32 = 1
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0,
              withUnsafePointer(to: &address, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, size) } }) == 0
        else {
            let code = errno
            Darwin.close(fd)
            throw Failure(code)
        }
        self.fd = fd
        self.timeout = timeout
        timer = DispatchSource.makeTimerSource(queue: failing)
        timer.schedule(deadline: .now() + min(1, timeout), repeating: min(1, timeout))
        timer.setEventHandler { [weak self] in self?.expire() }
        timer.resume()
        Thread.detachNewThread { self.receive() }
    }

    /// Called on a serial queue of its own, so the handler may wait for other requests.
    func onPush(_ handler: @escaping (Push) -> Void) {
        lock.lock()
        push = handler
        lock.unlock()
    }

    /// `done` runs on the reader thread for an answer, so it sees answers and pushes in order. It must not block.
    func send<T>(_ request: Request<T>, _ done: @escaping (Result<T, Failure>) -> Void) {
        let finish: (Result<Reader, Failure>) -> Void = { result in
            switch result {
            case .failure(let failure):
                done(.failure(failure))
            case .success(var reader):
                do {
                    let answer = try request.decode(&reader)
                    try reader.end()
                    done(.success(answer))
                } catch {
                    self.close()
                    done(.failure(Failure(ENXIO)))
                }
            }
        }
        lock.lock()
        if dead {
            lock.unlock()
            failing.async { finish(.failure(Failure(ENXIO))) }
            return
        }
        lastTag += 1
        let tag = lastTag
        pending[tag] = Pending(deadline: .now() + timeout, finish: finish)
        lock.unlock()

        var frame = Writer()
        frame.int(UInt32(clamping: 9 + request.body.count))
        frame.int(tag)
        frame.int(request.op)
        frame.data.append(request.body)
        guard frame.data.count - 4 <= maxFrame else {
            failing.async { self.take(tag)?.finish(.failure(Failure(EINVAL))) }
            return
        }
        writing.async { self.transmit(frame.data) }
    }

    func close() {
        lock.lock()
        if dead { return lock.unlock() }
        dead = true
        let left = Array(pending.values)
        pending = [:]
        push = nil
        // The reader closes the descriptor; this only wakes it and any blocked write.
        shutdown(fd, SHUT_RDWR)
        lock.unlock()
        timer.cancel()
        failing.async { for p in left { p.finish(.failure(Failure(ENXIO))) } }
    }

    private var isDead: Bool {
        lock.lock()
        defer { lock.unlock() }
        return dead
    }

    private func take(_ tag: UInt64) -> Pending? {
        lock.lock()
        defer { lock.unlock() }
        return pending.removeValue(forKey: tag)
    }

    private func expire() {
        lock.lock()
        let now = DispatchTime.now()
        let late = pending.filter { $0.value.deadline <= now }
        for tag in late.keys { pending[tag] = nil }
        lock.unlock()
        for p in late.values { p.finish(.failure(Failure(ETIMEDOUT))) }
    }

    private func transmit(_ frame: Data) {
        if isDead { return }
        let sent = frame.withUnsafeBytes { buffer -> Bool in
            var at = 0
            while at < buffer.count {
                let n = Darwin.write(fd, buffer.baseAddress! + at, buffer.count - at)
                if n > 0 { at += n } else if errno != EINTR { return false }
            }
            return true
        }
        if !sent { close() }
    }

    private func fill(_ count: Int) -> Data? {
        var data = Data(count: count)
        let full = data.withUnsafeMutableBytes { buffer -> Bool in
            var at = 0
            while at < count {
                let n = Darwin.read(fd, buffer.baseAddress! + at, count - at)
                if n > 0 { at += n } else if n == 0 || errno != EINTR { return false }
            }
            return true
        }
        return full ? data : nil
    }

    private func receive() {
        while !isDead, autoreleasepool(invoking: { receiveOne() }) {}
        close()
        // Queued after every write, so no write can reach a reused descriptor.
        writing.async { Darwin.close(self.fd) }
    }

    private func receiveOne() -> Bool {
        guard let head = fill(4) else { return false }
        var h = Reader(head)
        guard let length = try? h.int(UInt32.self), length <= maxFrame, let body = fill(Int(length)) else { return false }
        var r = Reader(body)
        do {
            let tag: UInt64 = try r.int()
            if tag == 0 {
                guard let kind = Push.Kind(rawValue: try r.int()) else { return false }
                let message = Push(kind: kind, id: try r.int())
                try r.end()
                lock.lock()
                let handler = push
                lock.unlock()
                if let handler { pushing.async { handler(message) } }
                return true
            }
            let code: Int32 = try r.int(Int32.self)
            guard code >= 0, code == 0 || r.left == 0 else { return false }
            lock.lock()
            let known = tag <= lastTag
            let waiting = pending.removeValue(forKey: tag)
            lock.unlock()
            // A known tag that no longer waits has timed out.
            guard known else { return false }
            waiting?.finish(code == 0 ? .success(r) : .failure(Failure(code)))
            return true
        } catch {
            return false
        }
    }
}
