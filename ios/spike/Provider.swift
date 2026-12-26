// SPDX-License-Identifier: MPL-2.0
import FileProvider
import Foundation
import os
import UniformTypeIdentifiers

private struct Sample {
    let time = DispatchTime.now().uptimeNanoseconds
    let footprint: UInt64
    let available: Int

    init() {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        footprint = status == KERN_SUCCESS ? info.phys_footprint : 0
        available = os_proc_available_memory()
    }
}

// Use a bounded sampler: one pair of extrema, with progress synced twice per second.
private final class Measurement {
    let start = Sample()
    let queue = DispatchQueue(label: "kfs.spike.memory.samples")
    var peak: UInt64 = 0
    var minimum = Int.max
    var after: Sample?
    var lastRecord: UInt64 = 0

    func update(_ sample: Sample) {
        peak = max(peak, sample.footprint)
        minimum = min(minimum, sample.available)
    }

    func record(_ step: Step, _ state: String, _ sample: Sample, to log: URL) throws {
        let ms = (sample.time - start.time) / 1_000_000
        try append("\(step.name)\t\(state)\t\(getpid())\t\(ms)\t\(sample.footprint)\t\(peak)\t\(sample.available)\t\(minimum)\n", to: log)
    }

    func checkpoint() {
        queue.sync {
            let sample = Sample()
            update(sample)
            after = sample
        }
    }
}

private func measure(_ step: Step, at group: URL) throws {
    let log = group.appending(path: "measurements.tsv")
    let measurement = Measurement()
    measurement.update(measurement.start)
    try measurement.record(step, "started", measurement.start, to: log)

    let timer = DispatchSource.makeTimerSource(queue: measurement.queue)
    timer.schedule(deadline: .now(), repeating: .milliseconds(5), leeway: .milliseconds(1))
    timer.setEventHandler {
        let sample = Sample()
        guard measurement.after == nil else { return }
        measurement.update(sample)
        if sample.time - measurement.lastRecord >= 500_000_000 {
            measurement.lastRecord = sample.time
            do {
                try measurement.record(step, "sample", sample, to: log)
            } catch {
                NSLog("KFS sample sync: %@", String(describing: error))
            }
        }
    }
    timer.resume()
    let context = Unmanaged.passUnretained(measurement).toOpaque()
    let error = group.appending(path: "fixtures").path.withCString {
        kfs_memory_step($0, step.kind, step.workers, step.files, context) { context in
            Unmanaged<Measurement>.fromOpaque(context!).takeUnretainedValue().checkpoint()
        }
    }
    timer.cancel()
    try measurement.queue.sync {
        let after = measurement.after ?? Sample()
        measurement.update(after)
        if let error {
            defer { kfs_ios_spike_free(error) }
            let message = String(cString: error).replacingOccurrences(of: "\n", with: " ")
                .replacingOccurrences(of: "\t", with: " ")
            try measurement.record(step, "failed: \(message)", after, to: log)
        } else {
            try measurement.record(step, "finished", after, to: log)
        }
    }
}

final class Provider: NSObject, NSFileProviderReplicatedExtension {
    private static let work = DispatchQueue(label: "kfs.spike.provider")
    private let domainID: String

    required init(domain: NSFileProviderDomain) {
        domainID = domain.identifier.rawValue
        super.init()
        checkRequest()
    }

    private func checkRequest() {
        let id = domainID
        Self.work.async {
            do {
                let group = try groupDirectory()
                guard let data = try? Data(contentsOf: group.appending(path: "request.json")),
                      let request = try? JSONDecoder().decode(Request.self, from: data),
                      request.domain == id else { return }
                // A system relaunch after a kill must not retry this stage.
                let claim = group.appending(path: "claim-\(request.id)")
                let fd = open(claim.path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR)
                guard fd >= 0 else { return }
                close(fd)
                try measure(request.step, at: group)
                try Data().write(to: group.appending(path: "done-\(request.id)"), options: .atomic)
                // Release the allocator and runtime before the next domain is activated.
                _exit(0)
            } catch {
                NSLog("KFS memory spike: %@", String(describing: error))
            }
        }
    }

    func invalidate() {}

    func item(for identifier: NSFileProviderItemIdentifier, request: NSFileProviderRequest,
              completionHandler: @escaping (NSFileProviderItem?, Error?) -> Void) -> Progress {
        checkRequest()
        if identifier == .rootContainer {
            completionHandler(RootItem(), nil)
        } else {
            completionHandler(nil, NSFileProviderError(.noSuchItem))
        }
        return Progress()
    }

    func enumerator(for containerItemIdentifier: NSFileProviderItemIdentifier,
                    request: NSFileProviderRequest) throws -> NSFileProviderEnumerator {
        checkRequest()
        return EmptyEnumerator()
    }

    func fetchContents(for itemIdentifier: NSFileProviderItemIdentifier, version: NSFileProviderItemVersion?,
                       request: NSFileProviderRequest,
                       completionHandler: @escaping (URL?, NSFileProviderItem?, Error?) -> Void) -> Progress {
        completionHandler(nil, nil, NSFileProviderError(.noSuchItem))
        return Progress()
    }

    func createItem(basedOn itemTemplate: NSFileProviderItem, fields: NSFileProviderItemFields,
                    contents: URL?, options: NSFileProviderCreateItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        completionHandler(nil, fields, false, CocoaError(.fileWriteNoPermission))
        return Progress()
    }

    func modifyItem(_ item: NSFileProviderItem, baseVersion: NSFileProviderItemVersion,
                    changedFields: NSFileProviderItemFields, contents: URL?, options: NSFileProviderModifyItemOptions,
                    request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        completionHandler(nil, changedFields, false, CocoaError(.fileWriteNoPermission))
        return Progress()
    }

    func deleteItem(identifier: NSFileProviderItemIdentifier, baseVersion: NSFileProviderItemVersion,
                    options: NSFileProviderDeleteItemOptions, request: NSFileProviderRequest,
                    completionHandler: @escaping (Error?) -> Void) -> Progress {
        completionHandler(CocoaError(.fileWriteNoPermission))
        return Progress()
    }
}

private final class RootItem: NSObject, NSFileProviderItem {
    let itemIdentifier = NSFileProviderItemIdentifier.rootContainer
    let parentItemIdentifier = NSFileProviderItemIdentifier.rootContainer
    let filename = "KFS Memory Spike"
    let contentType = UTType.folder
    let itemVersion = NSFileProviderItemVersion(contentVersion: Data([0]), metadataVersion: Data([0]))
    let capabilities: NSFileProviderItemCapabilities = [.allowsReading, .allowsContentEnumerating]
}

private final class EmptyEnumerator: NSObject, NSFileProviderEnumerator {
    func invalidate() {}

    func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        observer.finishEnumerating(upTo: nil)
    }

    func enumerateChanges(for observer: NSFileProviderChangeObserver, from anchor: NSFileProviderSyncAnchor) {
        observer.finishEnumeratingChanges(upTo: anchor, moreComing: false)
    }

    func currentSyncAnchor(completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void) {
        completionHandler(NSFileProviderSyncAnchor(Data([0])))
    }
}
