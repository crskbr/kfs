// SPDX-License-Identifier: MPL-2.0

/// Says when a sync in the background is over. Each pool is looked at on its own, so that one
/// nobody else has open does not hold up the others, or hide that they are in step.
struct SyncWatch {
    struct Look {
        let id: String
        /// It runs, and this device is a member.
        var open = true
        var online = true
        /// Every change from the Files app is in the pool.
        var applied = true
        /// Those changes cannot go on without the user.
        var stuck = false
        /// Another device has everything made here.
        var shared = true
        /// Files wait for their interrupted adding to go on.
        var adding = false
        /// Some of those need a long run.
        var large = false
    }
    /// How long to wait for another device of a pool. Three times that if only this one has something.
    let patience: Duration
    /// The others need a moment to say what is new.
    let hearing: Duration
    /// Since when another device of a pool is online.
    private var met: [String: Duration] = [:]
    /// Pools that are in step with another device.
    private(set) var synced: Set<String> = []
    private(set) var applied = true
    /// More time soon would help.
    private(set) var unfinished = false
    /// A long run would.
    private(set) var large = false

    init(patience: Duration, hearing: Duration) { (self.patience, self.hearing) = (patience, hearing) }

    /// True once there is nothing left to wait for.
    mutating func note(_ pools: [Look], at now: Duration) -> Bool {
        var over = true
        applied = true
        unfinished = false
        large = false
        synced = []
        for pool in pools {
            let waits = pool.open && !pool.applied && !pool.stuck
            if waits { applied = false }
            if pool.open && pool.adding { unfinished = true }
            if pool.open && pool.large { large = true }
            guard pool.open && pool.online else {
                met[pool.id] = nil
                if waits { unfinished = true }
                // Changes from the Files app need no other device to get into the pool.
                if waits || now < (pool.open && !pool.shared ? patience * 3 : patience) { over = false }
                continue
            }
            let since = met[pool.id] ?? now
            met[pool.id] = since
            let done = !waits && pool.shared
            if !done { unfinished = true }
            if !done || now - since < hearing { over = false }
            else if pool.applied { synced.insert(pool.id) }
        }
        return over
    }
}

extension SyncWatch.Look {
    init(_ row: Summary) {
        id = row.id
        open = row.status != nil && !row.waiting && !row.leaving
        online = (row.status?.onlinePeers ?? 0) > 0
        applied = (row.filesWaiting?.changes ?? 0) == 0
        stuck = row.filesWaiting?.problem != nil
        shared = row.status?.onlyHere == 0 && row.status?.unindexed == 0
        adding = row.canEdit && row.pending.contains { $0.resumes(large: false) }
        large = row.canEdit && row.pending.contains { $0.resumes(large: true) && !$0.resumes(large: false) }
    }
}
