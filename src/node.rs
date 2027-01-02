// SPDX-License-Identifier: MPL-2.0
//! The daemon: keeps the member list and the file index in step with other devices.
//! `storage` holds the blobs and the files being edited, `join` lets devices in, and
//! `control` answers the command line.
pub mod control;
pub mod deletes;
pub(crate) mod enrollments;
mod info;
mod join;
pub(crate) mod light;
mod list_copy;
mod offline;
pub mod overwrites;
mod share;
mod spared;
mod spelling;
mod stop;
#[cfg(test)]
mod stop_tests;
pub mod storage;
pub(crate) mod tasks;
#[cfg(test)]
pub(crate) mod testing;
mod verify;
mod worklist;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey,
    address_lookup::memory::MemoryLookup, endpoint::{QuicTransportConfig, QuicTransportConfigBuilder, presets}, protocol::Router,
};
use iroh_blobs::{
    BlobFormat, Hash, HashAndFormat,
    api::Store,
    store::{
        GcConfig, ProtectOutcome,
        fs::{FsStore, options::{CrashConsistency, Options}},
    },
};
use iroh_gossip::{Event, Gossip, GossipSender, TopicId};
use n0_future::{BufferedStreamExt, StreamExt};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

use crate::{
    config::{Config, alpn, write_durable, write_private},
    crypto::{self, Key, SealKey},
    gate::Gate,
    index::{Body, FileBody, Index, Keep, Past, Record, TAG_PREFIX, Tree},
    members::{KeyId, Log, Ring, Role, View},
    settings,
    share::Made,
    swarm::Swarm,
    wire::{self, Announcement, GossipMsg, Holds, MAX_BUCKET, MAX_ROOT, Peer, Root, Signed},
};
pub use join::recover;
pub(crate) use join::{enroll_with, approval_with};
pub use join::ApprovalResult;
#[cfg(feature = "cli")]
pub use join::{enroll, request_approval};
#[cfg(feature = "cli")]
pub use join::{PendingSummary, all_pending_enrollments, cancel_pending_enrollment, pending_enrollment};
#[cfg(feature = "cli")]
pub use share::get;
pub(crate) use spared::is_aside;
pub use storage::{Exported, export};

/// What a device whose key is withheld tells its user.
const WITHHELD: &str = "the invite this device used had expired, was cancelled, was used by others too, or came from a device without access, so it gets no \
    access to the files; leave this pool and join again with a new invite";
/// What a device is told that was removed, when that has to be done again.
const UNDONE: &str = "an admin removed this device, so it gets no new keys; leave this pool, and ask for a new invite if that was a mistake";
/// What a device is told that others do not list. It may be right that they do not know it yet,
/// so it goes on: what is changed here is kept, and shared once a member knows it. Once its own
/// list drops it too it has no role any more, and waits with this.
const UNLISTED: &str = "the devices that this one can reach do not have it in their member list, so changes made here are not shared. Its invite \
    stops counting if the device that made it is removed by one that had not heard of it. If this is still so once every device of the pool has \
    been online, leave this pool, which saves your files, and join again with a new invite";
/// Why a copy restored from a backup changes nothing about the members.
const RESTORED: &str = "this copy of the pool was restored from a backup, so it cannot change the members, invites or settings of the pool until it has \
    heard from another device of the pool. If no other device is left, run `puddle members --alone`";
/// Exists while the above holds.
const RESTORED_FILE: &str = "restored.json";
const HEARTBEAT: Duration = Duration::from_secs(10);
/// How long a bulk import may put off the next announcement.
const GATHER_MAX: Duration = Duration::from_secs(10);
/// How old the times in `peers.bin` may get. After a crash, a device whose clock is wrong
/// goes by them until it hears from someone.
const PEERS_SAVED_AFTER: Duration = Duration::from_secs(3600);
/// How long after a device first announces that its copies do not count it may drop one.
/// By the end of the first `OFFLINE_AFTER` every member has heard that, or takes the device
/// for offline. A member that dropped a copy just before then has announced so by the end
/// of the second, or is offline to this device.
const NOT_COUNTED_AFTER: Duration = Duration::from_secs(2 * wire::OFFLINE_AFTER.as_secs() + HEARTBEAT.as_secs());
/// How often the blob store collects the copies that nothing keeps any more.
const GC_EVERY: Duration = Duration::from_secs(30);
/// How long a computer keeps a copy after announcing that it no longer lists it. By the end of
/// `OFFLINE_AFTER` every member has heard that, or takes the computer for offline. One that
/// dropped its own copy just before, relying on the computer's, still answers a proof until its
/// blob store collects it. Twice both, with heartbeats to spare.
const WITHDRAWN_FOR: Duration = Duration::from_secs(2 * (wire::OFFLINE_AFTER.as_secs() + GC_EVERY.as_secs() + HEARTBEAT.as_secs()));

fn withdrawn_for() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(secs) = std::env::var("PUDDLE_TEST_WITHDRAWN_SECS").ok().and_then(|v| v.parse().ok()) {
        return Duration::from_secs(secs);
    }
    WITHDRAWN_FOR
}

/// How much one member may make others fetch and keep, for its list of files and for each
/// list of blobs. Enough for several million files.
const MAX_INDEX: u64 = 4 << 30;
const MAX_LIST: u64 = 256 << 20;
/// Announcements being loaded at once, per device and for all that are not members (yet).
const MAX_LOADS: usize = 3;
const MAX_STRANGERS: usize = 8;

#[derive(Clone, Copy, Default)]
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub struct Discovery {
    /// Advertise and find devices on the local network using mDNS
    #[cfg_attr(feature = "cli", arg(long))]
    pub local_discovery: bool,
    /// Publish and look up addresses on the public BitTorrent DHT
    #[cfg_attr(feature = "cli", arg(long))]
    pub dht: bool,
    // Older scripts explicitly requested what is now the default.
    #[cfg(feature = "cli")]
    #[arg(long, hide = true, conflicts_with_all = ["local_discovery", "dht"])]
    no_discovery: bool,
}

pub struct Settings {
    pub transient: bool,
    pub control: bool,
    pub home: PathBuf,
    /// Files being written or edited, and names that are never shared.
    pub work: PathBuf,
    pub relay: RelayMode,
    pub discovery: Discovery,
    /// Given as flags to `puddle start`. They win over settings.json until restart.
    flags: settings::Saved,
    saved: RwLock<settings::Saved>,
    /// Whether this device is there to hold copies, see `View::keeps_copies`.
    storage: AtomicBool,
    governed_client: AtomicBool,
    /// Whether the console told this device to keep every file. Without a limit it then uses
    /// the free space of its disk.
    keeps_all: AtomicBool,
    /// Set while a malformed settings.json is being ignored, so it is reported once.
    bad: AtomicBool,
}

impl Settings {
    pub fn new(home: PathBuf, work: PathBuf, relay: RelayMode, discovery: Discovery, flags: settings::Saved) -> Self {
        let set = Self {
            transient: false,
            control: false,
            home,
            work,
            relay,
            discovery,
            flags,
            saved: Default::default(),
            storage: AtomicBool::new(false),
            governed_client: AtomicBool::new(false),
            keeps_all: AtomicBool::new(false),
            bad: AtomicBool::new(false),
        };
        set.reload();
        set
    }

    /// The limit someone set, if any.
    fn cache_set(&self) -> Option<u64> {
        self.flags.cache.or(self.saved.read().unwrap().cache)
    }

    /// Bytes for files other members added, on this device, for this pool.
    pub fn cache_limit(&self) -> u64 {
        self.cache_set().unwrap_or(if self.whole_disk() { u64::MAX } else { settings::DEFAULT_CACHE })
    }

    /// Whether only the free space of the disk limits what is kept here.
    pub fn whole_disk(&self) -> bool {
        self.keeps_all.load(Ordering::Relaxed) && self.cache_set().is_none()
    }

    /// Whether copies leave this device once a storage device has them. A storage device
    /// exists to keep copies, so it ignores the setting.
    pub fn offload(&self) -> bool {
        !self.storage.load(Ordering::Relaxed)
            && self.flags.offload.or(self.saved.read().unwrap().offload).unwrap_or(false)
    }

    /// Offload that keeps recently used files: the least recently used leave only when space
    /// is needed. It means nothing without `offload`.
    pub fn recent(&self) -> bool {
        self.offload() && self.flags.recent.or(self.saved.read().unwrap().recent).unwrap_or(false)
    }

    /// Whether `cache_limit` applies. Recent mode has no limit unless one was set, and neither
    /// has a device that the console told to keep every file.
    pub fn cache_limited(&self) -> bool {
        !self.recent() && !self.whole_disk() || self.cache_set().is_some()
    }

    /// Whether the pool should be mounted, where `puddle start` does not decide that.
    pub fn mount(&self) -> bool {
        self.saved.read().unwrap().mount.unwrap_or(true)
    }

    /// Timed copies must be withdrawn from replica counts before they can expire.
    pub fn cache_days(&self) -> u32 {
        if self.transient || self.storage.load(Ordering::Relaxed) { return 0 }
        self.flags.cache_days.or(self.saved.read().unwrap().cache_days).filter(|&n| settings::valid_cache_days(n)).unwrap_or(0)
    }

    /// Whether this device takes a copy only when servers cannot. Means nothing while its
    /// copies do not count. A phone never does.
    pub fn fallback(&self) -> bool {
        !self.transient && self.saved.read().unwrap().fallback.unwrap_or(false)
    }

    /// Whether to tell other members not to count on the copies here.
    pub fn uncounted(&self) -> bool {
        self.transient || self.governed_client.load(Ordering::Relaxed) || self.offload() || self.cache_days() != 0
    }

    /// Pick up changes made by `puddle set`. A missing file means the defaults. A damaged
    /// one keeps the current values, and is reported once until it is fixed.
    pub fn reload(&self) {
        match settings::load(&self.home) {
            Ok(saved) => {
                self.bad.store(false, Ordering::Relaxed);
                *self.saved.write().unwrap() = saved;
            }
            Err(e) if !self.bad.swap(true, Ordering::Relaxed) => tracing::warn!("{e:#}"),
            Err(_) => {}
        }
    }
}

struct Membership {
    log: Log,
    view: View,
    ring: Ring,
    role: Option<Role>,
}

/// Blobs referenced by one decoded snapshot manifest.
#[derive(Default)]
struct Snapshot {
    /// Every `(blob hash, sealed size)` directly named by the manifest.
    blobs: Vec<(Hash, u64)>,
    /// Chunked files in the snapshot, so their chunk lists are fetched and kept wanted.
    chunked: Vec<FileBody>,
}

#[derive(Default)]
struct State {
    index: Index,
    /// Versions that others replaced without putting them in the history.
    spared: spared::Spared,
    /// Counts changes to `index`, so that work derived from it knows when it is stale.
    generation: u64,
    /// The generation that is safely on disk and announced.
    published: u64,
    /// Every blob the pool needs, with its size. Empty until first computed.
    wanted: HashMap<Hash, u64>,
    /// Those that only old versions need. On a storage device, as the online editors say.
    past: HashSet<Hash>,
    /// On a storage device: editors heard from in an earlier run whose `wanted` list is not
    /// loaded yet, with that announcement. It is None if `peers.bin` could not be read.
    awaited: HashMap<EndpointId, Option<Signed>>,
    /// What earlier runs heard from each device. Its lists may be gone from the store, but the
    /// next start still needs its address.
    heard_before: Vec<Signed>,
    /// False while some listing or snapshot could not be read, so `wanted` has gaps.
    wanted_known: bool,
    /// On a storage device: every editor's list was read and all are empty, so nothing is
    /// wanted. `wanted_known` stays false then, and eviction keeps everything.
    wanted_empty: bool,
    /// The index version used for wanted and mine.
    wanted_generation: u64,
    /// Counts the changes of `wanted` and `past`.
    wanted_revision: u64,
    /// Blobs of files this device added or changed last.
    mine: HashSet<Hash>,
    /// File blobs stored here, whole or in part.
    blobs: storage::Blobs,
    /// Complete copies here that turned out to be unreadable or changed. Nobody is told
    /// that they are complete, or others could drop a good copy because of one.
    damaged: HashSet<Hash>,
    staged: HashMap<String, storage::Staged>,
    /// Blobs named by each snapshot manifest read so far.
    snapshots: HashMap<Hash, Snapshot>,
    /// Unique `(chunk hash, sealed size)` pairs named by each chunk list read so far.
    chunks: storage::ChunkRefs,
    /// Wanted blobs of editors who left or were removed, kept on storage devices for at
    /// least 30 days and while any remaining editor might not understand chunked files.
    departed_wanted: HashMap<Hash, u64>,
    /// Timestamp (local `now_ms`) of the most recent captured departure.
    departed_since: u64,
    /// The file list came from its copy, which may not name the latest files here. They are kept
    /// until this time.
    keep_unknown: Option<u64>,
    /// True if `departed.bin` was damaged on disk, so storage must never evict.
    departed_damaged: bool,
    /// On a computer: copies left out of the listing so that they can be dropped, with when the
    /// first announcement without each went out. A restart lists them all again.
    withdrawn: HashMap<Hash, Option<Instant>>,
    peers: HashMap<EndpointId, Peer>,
    /// A newer signed claim invalidated a listing we might otherwise rely on. Keep
    /// the sequence even if loading fails or an older fetch finishes out of order.
    unconfirmed: HashMap<EndpointId, u64>,
    /// Newest sequence number being processed per peer.
    pending: HashMap<EndpointId, u64>,
    /// How many of its announcements are being loaded.
    loads: HashMap<EndpointId, usize>,
    /// Index buckets already merged. Merging again would change nothing.
    merged: HashSet<Hash>,
    /// Listing blobs kept on behalf of each peer, so others can get them from here.
    kept: HashMap<EndpointId, HashSet<Hash>>,
    /// The same for the last announcement that could not be fetched in full, so that the
    /// next attempt does not start from nothing.
    tried: HashMap<EndpointId, HashSet<Hash>>,
}

impl State {
    /// Only full copies on non-transient members count. Callers choose the time
    /// window. A phone can still supply a download, as can a peer updating its list.
    fn copies<'a>(&'a self, peers: impl IntoIterator<Item = &'a Peer>, hash: &'a Hash) -> impl Iterator<Item = &'a Peer> {
        peers.into_iter().filter(move |p| {
            p.ann.stable && !p.ann.transient && p.complete.contains(hash) && !self.unconfirmed.contains_key(&p.ann.addr.id)
        })
    }

    fn backed_up(&self, hash: &Hash) -> bool {
        let live = self.peers.values().filter(|p| p.online() && !self.pending.contains_key(&p.ann.addr.id));
        self.copies(live, hash).next().is_some()
    }

    fn list_blob(&self, hash: &Hash, stopping: bool) -> bool {
        // Avoid leaving an old reader counting our copy after we go away. Only
        // extend the window to members heard live during this session.
        let peers = self.peers.values().filter(|p| p.online() || stopping && p.last_seen.is_some());
        self.copies(peers, hash).next().is_none()
    }

    fn confirmed(&mut self, id: EndpointId, seq: u64) -> bool {
        if self.unconfirmed.get(&id).is_none_or(|&n| n > seq) { return false }
        self.unconfirmed.remove(&id);
        true
    }

    fn cache_used(&self) -> u64 {
        self.blobs.bytes.min(u128::from(u64::MAX)) as u64
    }

    /// Whether `pred` holds for every blob of `f` (its list and every chunk when chunked).
    /// Returns false if `f` is chunked and its chunk list has not been read yet.
    fn all_blobs(&self, f: &FileBody, mut pred: impl FnMut(&Hash) -> bool) -> bool {
        if !pred(&f.hash) {
            return false;
        }
        if !f.is_chunked() {
            return true;
        }
        let Some(chunks) = self.chunks.get(&f.hash) else { return false };
        chunks.iter().all(|(h, _)| pred(h))
    }

    /// Calls `visit` with `(hash, sealed_size)` for every known blob of `f`.
    /// Returns false if `f` is chunked and its chunk list has not been read yet.
    fn for_file_blobs(&self, f: &FileBody, mut visit: impl FnMut(Hash, u64)) -> bool {
        visit(f.hash, f.sealed());
        if !f.is_chunked() {
            return true;
        }
        let Some(chunks) = self.chunks.get(&f.hash) else { return false };
        for &(h, s) in chunks {
            visit(h, s);
        }
        true
    }

    /// Whether this device holds a complete copy of `f` (list and every chunk when chunked).
    fn has_file(&self, f: &FileBody) -> bool {
        self.all_blobs(f, |h| self.holds_blob(h))
    }

    fn holds_blob(&self, h: &Hash) -> bool {
        self.blobs.get(h).is_some_and(|b| b.complete) && !self.damaged.contains(h)
    }

    /// What the current files need, for a report. A storage device goes by the editors that are
    /// online. With all of them away it does not know what is old, so it goes by what they last said.
    #[cfg(feature = "service")]
    fn current(&self, storage: bool) -> impl Iterator<Item = (&Hash, u64)> {
        let away = storage && !self.peers.values().any(|p| p.online() && !p.wanted.is_empty());
        let was_old = move |h: &Hash| {
            let mut says = self.peers.values().filter(|p| p.wanted.contains_key(h)).peekable();
            says.peek().is_some() && says.all(|p| p.past.as_ref().is_some_and(|past| past.contains(h)))
        };
        self.wanted.iter().filter(move |(h, _)| !self.past.contains(*h) && !(away && was_old(h))).map(|(h, &s)| (h, s))
    }

    /// Whether every blob of `f` has a complete copy on some online, non-transient peer.
    fn file_backed_up(&self, f: &FileBody) -> bool {
        self.all_blobs(f, |h| self.backed_up(h))
    }

    /// Whether every blob of `f` is complete here or on some online peer.
    fn file_available(&self, f: &FileBody) -> bool {
        self.all_blobs(f, |h| {
            self.holds_blob(h)
                || self.peers.values().any(|p| p.online() && p.complete.contains(h))
        })
    }
}

/// A read-write lock that bumps a counter on every write, so caches derived from its
/// contents know when they may be stale without relying on call sites to remember.
struct Tracked<T>(RwLock<(T, u64)>);

struct TrackedRead<'a, T>(std::sync::RwLockReadGuard<'a, (T, u64)>);
struct TrackedWrite<'a, T>(std::sync::RwLockWriteGuard<'a, (T, u64)>);

impl<T: Default> Default for Tracked<T> {
    fn default() -> Self {
        Self(RwLock::new((T::default(), 1)))
    }
}

impl<T> Tracked<T> {
    fn new(value: T) -> Self {
        Self(RwLock::new((value, 1)))
    }

    fn read(&self) -> std::sync::LockResult<TrackedRead<'_, T>> {
        self.0.read().map(TrackedRead).map_err(|e| std::sync::PoisonError::new(TrackedRead(e.into_inner())))
    }

    fn write(&self) -> std::sync::LockResult<TrackedWrite<'_, T>> {
        fn bump<T>(mut g: std::sync::RwLockWriteGuard<'_, (T, u64)>) -> TrackedWrite<'_, T> {
            g.1 = g.1.wrapping_add(1).max(1);
            TrackedWrite(g)
        }
        self.0.write().map(bump).map_err(|e| std::sync::PoisonError::new(bump(e.into_inner())))
    }
}

impl<T> TrackedRead<'_, T> {
    fn version(guard: &Self) -> u64 {
        guard.0.1
    }
}

impl<T> std::ops::Deref for TrackedRead<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0.0
    }
}

impl<T> std::ops::Deref for TrackedWrite<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0.0
    }
}

impl<T> std::ops::DerefMut for TrackedWrite<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0.0
    }
}

const STATUS_MAX_AGE: Duration = Duration::from_secs(60);

#[derive(Clone, PartialEq, Eq)]
struct StatusKey {
    state: u64,
    tree: u64,
    role: Option<Role>,
    readable: bool,
    online: Vec<EndpointId>,
    target: usize,
    extends: bool,
    transient: bool,
    uncounted: bool,
    counted: Vec<EndpointId>,
    boxes: Vec<(EndpointId, u64)>,
}

#[derive(Clone)]
struct StatusCounts {
    copies: Option<CopiesStatus>,
    files: usize,
    shared: usize,
    only_here: usize,
    only_here_bytes: u64,
    last_copies: usize,
    unsure: usize,
    damaged: usize,
    cached: u64,
    peer_files: HashMap<EndpointId, usize>,
    inventory: Option<Inventory>,
    peer_inventory: HashMap<EndpointId, usize>,
    #[cfg(feature = "service")]
    pool_size: u64,
    /// The encrypted size of the current files, as a storage device counts it.
    #[cfg(feature = "service")]
    stored_size: Option<u64>,
    #[cfg(feature = "service")]
    copy_progress: Option<(u8, u64)>,
    #[cfg(feature = "service")]
    holds_bytes: u64,
    used_bytes: u64,
    #[cfg(feature = "service")]
    complete: bool,
}

struct CachedCounts {
    key: StatusKey,
    counts: Arc<StatusCounts>,
    at: Instant,
}

#[cfg(test)]
thread_local! { static REBUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

pub struct Core {
    pub(crate) tasks: tasks::Tasks,
    /// Self-reference for spawning background read-ahead from `&self`. Never holds a strong count.
    weak: std::sync::OnceLock<std::sync::Weak<Core>>,
    router: Router,
    stopped: std::sync::OnceLock<watch::Receiver<Option<Duration>>>,
    socket: Mutex<Option<PathBuf>>,
    last: tokio::sync::Mutex<Published>,
    pub set: Settings,
    key: SecretKey,
    seal: SealKey,
    pool: EndpointId,
    name: String,
    device: String,
    ep: Endpoint,
    gate: Gate,
    lookup: MemoryLookup,
    store: Store,
    swarm: Arc<Swarm>,
    gossip: GossipSender,
    // Whoever needs several of these at once takes them in this order: members, tree,
    // state. Any other order can end in a deadlock.
    members: RwLock<Membership>,
    member_writer: Mutex<()>,
    #[cfg(feature = "service")]
    order_gate: Mutex<()>,
    approvals: Mutex<join::ApprovalRate>,
    cache_gate: tokio::sync::Mutex<()>,
    marks: RwLock<offline::Marks>,
    tree: Tracked<Tree>,
    state: Tracked<State>,
    /// What `peers.bin` says, and since when. Taken before `state`.
    saved_peers: Mutex<Option<(Vec<String>, Instant)>>,
    /// The last status, for the command line and the Mac app. Leaf lock only.
    pub(crate) latest: Mutex<Option<serde_json::Value>>,
    /// Cached blob/file counts for `status()`, taken only as a leaf lock after `state`.
    status_counts: Mutex<Option<CachedCounts>>,
    room: Mutex<storage::Room>,
    /// Decoded chunk lists for reading, bounded LRU by memory. Leaf lock only.
    chunk_lists: Mutex<storage::ListCache>,
    /// Sequential read-ahead state per chunked file `(next_offset, window_bytes)`. Leaf lock only.
    chunk_reads: Mutex<HashMap<Hash, (u64, u64)>>,
    /// Chunk lists that recently failed to fetch or decode, so one bad list does not spin. Leaf lock only.
    list_skip: Mutex<HashMap<Hash, Instant>>,
    /// The snapshot being shown instead of the live pool.
    checkout: RwLock<Option<control::Checkout>>,
    /// Files deleted here lately. Taken before the tree, and let go of before the rest.
    deletes: Mutex<deletes::Deletes>,
    /// Files changed here lately. Locked in the same order as `deletes`.
    overwrites: Mutex<overwrites::Overwrites>,
    /// Links made on this device. Holding it, take no other lock.
    shares: Mutex<Vec<Made>>,
    /// File writes share this gate. Namespace changes and publication take it exclusively.
    pub mount_gate: tokio::sync::RwLock<()>,
    /// Imports asked for through `Files` that may copy and encrypt at once.
    pub(crate) imports: tokio::sync::Semaphore,
    /// One lock per file being fetched for editing.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    staging: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Held while `work.json` or its log is written.
    worklog: Mutex<()>,
    /// Files in `work` that a program has open, by inode number.
    pub pins: Mutex<HashMap<u64, usize>>,
    /// Copies that failed recently, so one bad file cannot block the rest: when, and how often.
    skip: Mutex<HashMap<Hash, (Instant, u32)>>,
    /// Blobs being copied, with their size. Eviction leaves these alone.
    inflight: Mutex<HashMap<Hash, u64>>,
    /// When this run first announced that its copies do not count. None while they do.
    uncounted_since: Mutex<Option<Instant>>,
    /// Until when others may still take this device for one that keeps everything.
    keeper_until: Mutex<Instant>,
    /// When this run started, or last became a computer or a server.
    tier_since: Mutex<Instant>,
    /// Pace of the rounds that free space when the disk runs low in recent mode.
    pressure: Mutex<storage::Pressure>,
    stalls: Mutex<storage::Stalls>,
    dirty: Notify,
    publish: Notify,
    /// Wakes `check_loop` when reading a copy failed.
    suspect: Notify,
    /// One repair at a time: each needs room for a second copy.
    mending: tokio::sync::Mutex<()>,
    /// One pass at a time decides what to drop.
    evicting: tokio::sync::Mutex<()>,
    /// Devices that listed a blob as complete but could not show it, and when.
    doubted: Mutex<HashMap<(EndpointId, Hash), Instant>>,
    /// Index generations whose pointer and blobs are durable.
    published: watch::Sender<u64>,
    /// Counts changes to what the mount shows, for a mount that has to tell the system.
    pub changes: watch::Sender<u64>,
    /// How often `publish_loop` announced something.
    #[cfg(test)]
    announced: AtomicUsize,
    /// How often what the pool needs was worked out.
    #[cfg(test)]
    refreshes: AtomicUsize,
    /// Something other than a new or changed file waits to be announced, see `gather`.
    prompt: AtomicBool,
    /// Ends the wait in `gather` at once.
    urgent: Notify,
    /// Files on disk that are not published yet, as of the last scan.
    unindexed: AtomicUsize,
    /// Paths in the work folder that the last scan passed over, for being too long.
    passed: AtomicUsize,
    /// This pool is being left: announce that nothing is held here any more.
    leaving: AtomicBool,
    /// Why this device is not (yet) taking part, in words for the user.
    waiting: RwLock<Option<String>>,
    clock: AtomicU64,
    /// See `Index::slot`.
    slot: AtomicU64,
    copied: list_copy::Copied,
    /// Listing blobs here whose files are gone, to be written again.
    relist: Mutex<HashSet<Hash>>,
    /// Whether this is a copy from a backup that has not heard from another member yet.
    restored: AtomicBool,
    /// Whether the members that could be reached do not know this device.
    unlisted: AtomicBool,
    started: Instant,
}

#[cfg(test)]
thread_local! {
    /// A wrong clock, for what a test runs on its own thread.
    static TEST_NOW: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub fn now_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = TEST_NOW.get() {
        return now;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    // Lets tests run a device whose clock is wrong.
    #[cfg(debug_assertions)]
    if let Some(ahead) = std::env::var("PUDDLE_TEST_CLOCK_AHEAD_MS").ok().and_then(|v| v.parse::<u64>().ok()) {
        return now + ahead;
    }
    now
}

/// The name under which this installation counts its writes: see `Index::slot`. It is kept
/// next to the inode number and creation time of its own file, which a copy or a restored
/// backup does not have in common with the original, so each gets a name of its own.
///
/// A copy also has a member list from back then, and does not know which numbers it gave to
/// member operations since. `RESTORED_FILE` says so until it has heard from another member.
fn write_slot(home: &std::path::Path) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let path = home.join("life.json");
    let mark = |m: std::fs::Metadata| {
        let born = m.created().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        (m.ino(), born.unwrap_or_default().as_nanos() as u64)
    };
    let known = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<(u64, (u64, u64))>(&b).ok());
    if let Some((slot, was)) = known
        && std::fs::metadata(&path).is_ok_and(|m| mark(m) == was)
    {
        return Ok(slot);
    }
    // First, because without the old mark nothing shows any more that this is a copy.
    if path.try_exists()? { write_durable(&home.join(RESTORED_FILE), b"true")?; }
    let slot = rand::random();
    let tmp = home.join("life.tmp");
    // Not overwritten in place: a restored file would keep its creation time.
    std::fs::remove_file(&tmp).ok();
    let mut file = std::fs::File::create_new(&tmp)?;
    let mark = mark(file.metadata()?);
    std::io::Write::write_all(&mut file, &serde_json::to_vec(&(slot, mark))?)?;
    file.sync_all()?;
    std::fs::rename(&tmp, &path)?;
    std::fs::File::open(home)?.sync_all()?;
    Ok(slot)
}

/// What the clocks of other members say about the time, for a device whose own may be
/// wrong. `heard` holds the time in each one's last announcement. It cannot be earlier
/// than what most of them said, but one that is wrong must not decide. Where there is only
/// one, it is believed up to a year ahead, or in full if this clock was clearly never set.
fn at_least(now: u64, mut heard: Vec<u64>) -> u64 {
    const YEAR: u64 = 365 * 24 * 3600 * 1000;
    /// The start of 2025.
    const SET: u64 = 1_735_689_600_000;
    heard.sort_by_key(|t| std::cmp::Reverse(*t));
    let heard = heard.get(1).or(heard.first()).copied().unwrap_or(0);
    now.max(if now < SET { heard } else { heard.min(now.saturating_add(YEAR)) })
}

/// Where to go on from with a clock that is before the time this puddle was built, as on a
/// board without a battery: the newest change made here, and never before `built`. Otherwise
/// what is replaced now could be dated so far back that it expires at once.
fn resume_at(index: &Index, me: EndpointId, now: u64, built: u64) -> Option<u64> {
    let mine = index.records.values().flat_map(|r| &r.heads).filter(|h| h.author == me).map(|h| h.time);
    // Others can write that name into a record, with any time.
    (now < built).then(|| mine.filter(|t| *t < built + 10 * 365 * crate::share::DAY).fold(built, u64::max))
}

/// The time by which old versions expire, or None while nobody can confirm it. `online`
/// holds the time in the announcements of members that are online now.
fn agreed(now: u64, mut online: Vec<u64>, alone: bool) -> Option<u64> {
    online.sort();
    match online.len() {
        0 => alone.then_some(now),
        n => Some(now.min(online[(n - 1) / 2].saturating_add(2 * HEARTBEAT.as_millis() as u64))),
    }
}

fn raw(hash: Hash) -> HashAndFormat {
    HashAndFormat { hash, format: BlobFormat::Raw }
}

fn listing_key(pool_key: &Key) -> Key {
    crypto::derive(pool_key, "listing")
}

/// The store always lists the empty blob and never deletes it. Not kept, it would have
/// each collection commit a change of nothing, and write to the disk of an idle pool.
fn collect_every(interval: Duration) -> GcConfig {
    GcConfig {
        interval,
        add_protected: Some(Arc::new(|live| {
            live.insert(Hash::EMPTY);
            Box::pin(async { ProtectOutcome::Continue })
        })),
    }
}

pub async fn open_store(home: &std::path::Path, collect: bool) -> Result<Store> {
    let dir = home.join("blobs");
    std::fs::create_dir_all(&dir)?;
    let mut opts = Options::new(&dir);
    opts.crash_consistency = CrashConsistency::PowerLoss;
    opts.gc = collect.then(|| collect_every(GC_EVERY));
    let store = FsStore::load_with_opts(dir.join("blobs.db"), opts)
        .await
        .context("opening the blob store (is another puddle using this --home?)")?;
    // The database and data directory, and the blobs directory itself, may be new.
    let store: Store = store.into();
    for path in [dir.as_path(), home] {
        if let Err(e) = std::fs::File::open(path).and_then(|f| f.sync_all()) {
            store.shutdown().await.ok();
            return Err(e.into());
        }
    }
    Ok(store)
}

async fn save_index(store: &Store, home: &std::path::Path, id: KeyId, hash: Hash, older: Option<Hash>) -> Result<()> {
    // Acknowledged imports and tags can still be in an open transaction. Commit
    // them before even exposing the new root, outside the mount and state locks.
    store.sync_db().await.context("committing the blob store")?;
    // Has a file of its own, since an older puddle cannot read more in index.json. It goes
    // first: after a crash in between, both hold versions the other also knows.
    if let Some(older) = older {
        write_durable(&home.join("history.json"), &serde_json::to_vec(&(id, older))?)?;
    }
    write_durable(&home.join("index.json"), &serde_json::to_vec(&(id, hash))?)?;
    if older.is_none() && let Err(e) = std::fs::remove_file(home.join("history.json"))
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(e).context("removing history.json");
    }
    Ok(())
}

async fn save_wanted(store: &Store, home: &std::path::Path, hash: Hash) -> Result<()> {
    store.sync_db().await.context("committing the blob store")?;
    write_durable(&home.join("wanted.json"), &serde_json::to_vec(&hash)?)
}

/// Reload the last published `wanted` listing from the local store, so an editor restarting
/// while some chunk list is unreadable never publishes a smaller wanted list.
async fn load_wanted(store: &Store, home: &std::path::Path) -> Option<(Wanted, HashSet<Hash>)> {
    let raw = match std::fs::read(home.join("wanted.json")) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!("reading wanted.json: {e}");
            return None;
        }
    };
    let read = async {
        let root_hash: Hash = serde_json::from_slice(&raw).context("damaged wanted.json")?;
        let root: Root = wire::read(&store.blobs().get_bytes(root_hash).await?)?;
        ensure!(root.valid(), "malformed saved wanted listing");
        let (mut wanted, mut past) = (HashMap::new(), None);
        let mut blobs = HashSet::new();
        for hash in root.buckets.into_iter().flatten() {
            let bytes = store.blobs().get_bytes(hash).await?;
            let (part, old) = wire::read_wanted(&bytes)?;
            wanted.extend(part);
            if let Some(old) = old {
                past.get_or_insert_with(HashSet::new).extend(old);
            }
            blobs.insert(hash);
        }
        anyhow::Ok((Wanted { blobs: wanted, past, hash: root_hash }, blobs))
    };
    match read.await {
        Ok(loaded) => Some(loaded),
        Err(e) => {
            tracing::warn!("last published wanted list unavailable: {e:#}");
            None
        }
    }
}

/// Keep a departed editor's wanted list on storage for at least 30 days, so remaining
/// editors have time to merge its last index and fetch its chunk lists.
pub(super) const DEPARTED_KEEP_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Serialize, Deserialize)]
struct Departed {
    since: u64,
    damaged: bool,
    wanted: Vec<(Hash, u64)>,
}

/// Persist the wanted blobs of departed editors on a storage device, checksummed with BLAKE3.
pub(super) fn save_departed_wanted(
    home: &std::path::Path,
    map: &HashMap<Hash, u64>,
    since: u64,
    damaged: bool,
) -> Result<()> {
    let path = home.join("departed.bin");
    if map.is_empty() && !damaged {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).context("removing departed.bin"),
        }
        return std::fs::File::open(home)?.sync_all().map_err(Into::into);
    }
    let mut wanted: Vec<(Hash, u64)> = map.iter().map(|(h, s)| (*h, *s)).collect();
    wanted.sort_unstable_by_key(|(h, _)| *h.as_bytes());
    let mut bytes = postcard::to_stdvec(&Departed { since, damaged, wanted })?;
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    write_durable(&path, &bytes)
}

/// Reload persisted wanted blobs of departed editors on startup.
pub(super) fn load_departed_wanted(home: &std::path::Path) -> Result<(HashMap<Hash, u64>, u64, bool)> {
    use std::io::Read;
    let file = match std::fs::File::open(home.join("departed.bin")) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((HashMap::new(), 0, false)),
        Err(e) => return Err(e.into()),
    };
    let max = MAX_LIST.saturating_mul(4).saturating_add(64);
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    ensure!(bytes.len() >= 32 && (bytes.len() as u64) <= max, "bad departed wanted list size");
    let (body, digest) = bytes.split_at(bytes.len() - 32);
    ensure!(blake3::hash(body).as_bytes() == digest, "damaged departed wanted list");
    let (data, rest): (Departed, _) = postcard::take_from_bytes(body)?;
    ensure!(rest.is_empty(), "trailing bytes after departed wanted list");
    Ok((data.wanted.into_iter().collect(), data.since, data.damaged))
}

/// Whether a storage device must keep departed editors' wanted lists: true for at least
/// 30 days after the last departure (a clock jumping backwards keeps it longer, never
/// shorter), while there are no remaining editors, or while any remaining editor has not
/// announced a chunk-aware version with a wanted list.
pub(super) fn keep_departed_wanted(
    view: &View,
    pool: &EndpointId,
    peers: &HashMap<EndpointId, Peer>,
    since: u64,
    now: u64,
) -> bool {
    if now.saturating_sub(since) < DEPARTED_KEEP_MS {
        return true;
    }
    let mut editors = view.members.iter().filter(|(id, m)| **id != *pool && m.role.edits()).peekable();
    if editors.peek().is_none() {
        return true;
    }
    editors.any(|(id, _)| {
        peers.get(id).is_none_or(|p| !p.ann.knows_chunks() || p.ann.wanted.is_none())
    })
}

/// Whether a storage device may now drop what it keeps for departed editors. That covers
/// both the wanted list and the damage flag, which is set when `departed.bin` was unreadable.
fn departed_expired(st: &State, view: &View, pool: &EndpointId, now: u64) -> bool {
    (!st.departed_wanted.is_empty() || st.departed_damaged)
        && !keep_departed_wanted(view, pool, &st.peers, st.departed_since, now)
}

/// Where the last published index is, and the key it is encrypted with.
fn saved_index(home: &std::path::Path) -> Result<Option<(KeyId, Hash)>> {
    saved_root(home, "index.json")
}

fn saved_root(home: &std::path::Path, name: &str) -> Result<Option<(KeyId, Hash)>> {
    // Only a new pool can start without an index. Treating a read or parse
    // failure as an empty list would let the next publication overwrite it.
    match std::fs::read(home.join(name)) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).with_context(|| format!("damaged {name}"))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {name}")),
    }
}

/// Read the index this device published last. Also returns the bucket hashes.
async fn load_index(store: &Store, home: &std::path::Path, ring: &Ring) -> Result<(Index, HashSet<Hash>)> {
    let (mut index, mut seen) = (Index::default(), HashSet::new());
    let Some((key, root)) = saved_index(home)? else { return Ok((index, seen)) };
    let key = listing_key(ring.get(&key).context("the key of the saved file list is missing")?);
    let root: Root = wire::read(&store.blobs().get_bytes(root).await?)?;
    for hash in root.buckets.into_iter().flatten() {
        let bytes = store.blobs().get_bytes(hash).await?;
        for (path, record) in Index::decode_own(&crypto::open_bytes(&key, b"index", &bytes)?, now_ms())? {
            index.merge(&path, &record);
        }
        seen.insert(hash);
    }
    let Some((key, root)) = saved_root(home, "history.json")? else { return Ok((index, seen)) };
    // An older puddle that ran here meanwhile does not know this listing, and drops it.
    let gone = || tracing::warn!("part of the list of older versions is gone; other devices may still have it");
    let Some(key) = ring.get(&key).map(listing_key) else {
        gone();
        return Ok((index, seen));
    };
    if !verify::intact(store, home, root).await? {
        gone();
        return Ok((index, seen));
    }
    let root: Root = wire::read(&store.blobs().get_bytes(root).await?)?;
    for hash in root.buckets.into_iter().flatten() {
        if !verify::intact(store, home, hash).await? {
            gone();
            continue;
        }
        let bytes = store.blobs().get_bytes(hash).await?;
        for (path, past) in Index::decode_older(&crypto::open_bytes(&key, b"history", &bytes)?)? {
            index.merge_past(&path, past);
        }
        seen.insert(hash);
    }
    Ok((index, seen))
}

/// The latest announcement of every device heard from in earlier runs.
/// None if there is no readable list.
fn saved_peers(home: &std::path::Path) -> Option<Vec<Signed>> {
    std::fs::read(home.join("peers.bin")).ok().and_then(|b| postcard::from_bytes(&b).ok())
}

/// Notices vanished peers in seconds rather than half a minute.
fn transport() -> Result<QuicTransportConfigBuilder> {
    Ok(QuicTransportConfig::builder()
        .max_idle_timeout(Some(Duration::from_secs(10).try_into()?))
        .keep_alive_interval(Duration::from_secs(3)))
}

fn endpoint(
    key: &SecretKey, lookup: &MemoryLookup, relay: RelayMode,
    #[cfg_attr(target_os = "ios", allow(unused_variables))] discovery: Discovery,
) -> Result<iroh::endpoint::Builder> {
    #[cfg_attr(target_os = "ios", allow(unused_mut))]
    let mut b = Endpoint::builder(presets::Minimal)
        .secret_key(key.clone())
        .transport_config(transport()?.build())
        .relay_mode(relay)
        .address_lookup(lookup.clone());
    #[cfg(not(target_os = "ios"))]
    if discovery.local_discovery {
        b = b.address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder());
    }
    #[cfg(not(target_os = "ios"))]
    if discovery.dht {
        b = b.address_lookup(iroh_mainline_address_lookup::DhtAddressLookup::builder());
    }
    Ok(b)
}

pub async fn start(cfg: Config, set: Settings, stop: &mut watch::Receiver<bool>) -> Result<Option<Arc<Core>>> {
    if *stop.borrow() || stop.has_changed().is_err() {
        return Ok(None);
    }
    let made = share::load_made(&set.home)?;
    let deletes = if set.transient { deletes::Deletes::load(&set.home) } else { Default::default() };
    let slot = write_slot(&set.home).context("reading the write counter's name")?;
    let restored = set.home.join(RESTORED_FILE).try_exists()?;
    let (key, seal, pool) = (cfg.key(), cfg.seal(), cfg.pool);
    let log = Log::decode(pool, &std::fs::read(set.home.join("members.bin")).context("reading the member list")?)
        .context("the member list is damaged")?;

    let lookup = MemoryLookup::new();
    for p in &cfg.peers {
        lookup.add_endpoint_info(p.clone());
    }
    let join_alpn = alpn(&pool, "join");
    let share_alpn = alpn(&pool, "share");
    let gate = Gate::new(join_alpn.clone(), share_alpn.clone());
    let ep = endpoint(&key, &lookup, set.relay.clone(), set.discovery)?
        .hooks(gate.clone())
        .bind()
        .await
        .map_err(|e| anyhow::anyhow!("binding: {e}"))?;

    let store = match open_store(&set.home, true).await {
        Ok(store) => store,
        Err(e) => {
            ep.close().await;
            return Err(e);
        }
    };
    let (blob_alpn, gossip_alpn) = (alpn(&pool, "blobs"), alpn(&pool, "gossip"));
    let gossip = Gossip::builder().alpn(&gossip_alpn).max_message_size(8192).spawn(ep.clone());
    let (joins, shares) = (join::Joins::default(), share::Shares::default());
    let router = Router::builder(ep.clone())
        .accept(&blob_alpn, stop::ServeBlobs(store.clone(), gate.tasks().clone()))
        .accept(&gossip_alpn, gossip.clone())
        .accept(&join_alpn, joins.clone())
        .accept(&share_alpn, shares.clone())
        .spawn();
    let swarm = Swarm::new(store.clone(), ep.clone(), gate.clone(), blob_alpn);

    let saved = saved_peers(&set.home);
    let peers_known = saved.is_some();
    let known = saved.unwrap_or_default();
    let view = log.view();
    let mut boot: HashSet<EndpointId> = cfg.peers.iter().map(|p| p.id).collect();
    for a in known.iter().filter_map(|s| s.open(&pool).ok()) {
        lookup.add_endpoint_info(a.addr.clone());
        boot.insert(a.addr.id);
    }
    boot.retain(|id| *id != ep.id() && view.role(id).is_some());
    gate.set(view.members.keys().copied().collect());
    let topic = TopicId::from_bytes(blake3::derive_key("puddle 2026 v2 topic", pool.as_bytes()));
    let subscription = gossip.subscribe(topic, boot.into_iter().collect()).await;
    let (sender, mut events) = match subscription {
        Ok(topic) => topic.split(),
        Err(e) => {
            gate.tasks().cancel();
            gate.tasks().drained().await;
            stop::close(&router, &ep, &store).await;
            return Err(e.into());
        }
    };

    let core = Arc::new(Core {
        tasks: gate.tasks().clone(),
        weak: Default::default(),
        router,
        stopped: Default::default(),
        socket: Default::default(),
        last: Default::default(),
        pool,
        name: cfg.name.clone(),
        device: cfg.device.clone(),
        gate,
        lookup,
        swarm: swarm.clone(),
        gossip: sender,
        member_writer: Default::default(),
        #[cfg(feature = "service")]
        order_gate: Default::default(),
        approvals: Default::default(),
        members: RwLock::new(Membership {
            role: view.role(&ep.id()),
            ring: view.unlock(&ep.id(), &seal),
            view,
            log,
        }),
        set,
        key,
        seal,
        ep,
        store,
        state: Default::default(),
        saved_peers: Default::default(),
        latest: Default::default(),
        status_counts: Default::default(),
        room: Default::default(),
        chunk_lists: Mutex::new(storage::ListCache::new()),
        chunk_reads: Default::default(),
        list_skip: Default::default(),
        cache_gate: Default::default(),
        marks: Default::default(),
        tree: Tracked::new(Tree::empty()),
        checkout: Default::default(),
        deletes: Mutex::new(deletes),
        overwrites: Default::default(),
        shares: Mutex::new(made),
        mount_gate: Default::default(),
        imports: tokio::sync::Semaphore::new(4),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        staging: Default::default(),
        worklog: Default::default(),
        pins: Default::default(),
        skip: Default::default(),
        uncounted_since: Default::default(),
        // It may have been told otherwise just before it stopped.
        keeper_until: Mutex::new(Instant::now() + NOT_COUNTED_AFTER),
        tier_since: Mutex::new(Instant::now()),
        pressure: Default::default(),
        stalls: Default::default(),
        inflight: Default::default(),
        dirty: Notify::new(),
        publish: Notify::new(),
        published: Default::default(),
        changes: Default::default(),
        #[cfg(test)]
        announced: AtomicUsize::new(0),
        #[cfg(test)]
        refreshes: AtomicUsize::new(0),
        prompt: AtomicBool::new(false),
        urgent: Notify::new(),
        unindexed: AtomicUsize::new(0),
        passed: AtomicUsize::new(0),
        suspect: Notify::new(),
        mending: Default::default(),
        evicting: Default::default(),
        doubted: Default::default(),
        leaving: AtomicBool::new(false),
        waiting: Default::default(),
        clock: AtomicU64::new(0),
        slot: AtomicU64::new(slot),
        copied: Default::default(),
        relist: Default::default(),
        restored: AtomicBool::new(restored),
        unlisted: AtomicBool::new(false),
        started: Instant::now(),
    });
    core.remember_database();
    core.role_changed();
    let weak = Arc::downgrade(&core);
    let _ = core.weak.set(weak.clone());
    swarm.set_providers(Arc::new(move |h| weak.upgrade().map(|c| c.providers(h)).unwrap_or_default()));
    // No publication or peer save until we have loaded the previous run in full.
    let ready = tokio::select! {
        biased;
        _ = stop.wait_for(|s| *s) => Ok(false),
        result = async {
            core.load_marks()?;
            core.load_storage().await?;
            core.await_lists(&known, peers_known);
            core.load_persisted_wanted().await;
            core.refresh_wanted().await;
            core.rebuild();
            core.recover_staged();
            core.restore_checkout().await;
            if core.set.control {
                core.start_control()?;
            }
            anyhow::Ok(true)
        } => result,
    };
    if !matches!(ready, Ok(true)) {
        core.tasks.cancel();
        core.tasks.drained().await;
        core.close().await;
        return ready.map(|_| None);
    }
    joins.serve(&core);
    shares.serve(&core);
    core.state.write().unwrap().heard_before.clone_from(&known);
    for s in known {
        core.accept(s, false, vec![]);
    }

    let c = core.clone();
    core.tasks.spawn(async move {
        while let Some(ev) = events.next().await {
            match ev {
                Ok(Event::Received(m)) => match postcard::from_bytes(&m.content) {
                    Ok(GossipMsg::Live(s)) => c.accept(s, true, vec![m.delivered_from]),
                    Ok(GossipMsg::Stored(s)) => c.accept(s, false, vec![m.delivered_from]),
                    Err(e) => tracing::debug!("bad gossip message: {e}"),
                },
                Ok(Event::NeighborUp(_)) => {
                    c.copied.met();
                    c.publish.notify_one();
                    let all: Vec<_> =
                        c.state.read().unwrap().peers.values().map(|p| p.signed.clone()).collect();
                    for s in all {
                        c.relay(s).await;
                    }
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("gossip: {e}"),
            }
        }
        if !c.ep.is_closed() && !c.leaving.load(Ordering::Relaxed) {
            tracing::debug!("gossip stopped");
        }
    });
    if let Some(invite) = cfg.joining.clone() {
        if core.role().is_none() {
            *core.waiting.write().unwrap() = Some("waiting for another device of the pool to come online".into());
        }
        spawn_loop(&core, |c| async move { c.join_loop(cfg, invite).await });
    }
    let c = core.clone();
    tokio::spawn(core.tasks.track(c.scan_loop()));
    let c = core.clone();
    tokio::spawn(core.tasks.track(async move { c.publish_loop().await }));
    // Notices that the machine slept. Eviction also looks, right before it relies on peers.
    spawn_loop(&core, |_| async move {
        loop {
            wire::tick();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    spawn_loop(&core, |c| async move { c.tree_loop().await });
    spawn_loop(&core, |c| async move { c.rejoin_loop().await });
    spawn_loop(&core, |c| async move { c.storage_loop().await });
    spawn_loop(&core, |c| async move { c.forward_loop().await });
    spawn_loop(&core, |c| async move { c.evict_loop().await });
    spawn_loop(&core, |c| async move { c.keys_loop().await });
    spawn_loop(&core, |c| async move { c.check_loop().await });
    spawn_loop(&core, |c| async move { c.look_loop().await });
    Ok(Some(core))
}

fn spawn_loop<F: Future<Output = ()> + Send + 'static>(c: &Arc<Core>, f: impl FnOnce(Arc<Core>) -> F) {
    c.tasks.spawn(f(c.clone()));
}

impl Core {
    pub fn role(&self) -> Option<Role> {
        self.members.read().unwrap().role
    }

    /// Whether changes made here reach the pool.
    pub fn edits(&self) -> bool {
        self.role().is_some_and(Role::edits)
    }

    /// How long this pool keeps old versions.
    fn keep_history(&self) -> Keep {
        self.members.read().unwrap().view.keep()
    }

    /// Whether others count on this device to hold copies. A phone never does.
    fn keeps_copies(&self) -> bool {
        !self.set.uncounted()
    }

    /// Whether files stay where they were added. Then no device makes copies by itself.
    pub(crate) fn extends(&self) -> bool {
        self.members.read().unwrap().view.extends()
    }

    fn copies_target(&self) -> u8 {
        self.members.read().unwrap().view.replicas()
    }

    /// The current pool key, if this device has it.
    fn pool_key(&self) -> Option<(KeyId, Key)> {
        let m = self.members.read().unwrap();
        let (_, id) = m.view.epoch()?;
        m.ring.get(&id).map(|k| (id, *k))
    }

    /// Wall clock time that never repeats or goes back.
    fn tick(&self) -> u64 {
        let now = now_ms();
        self.clock.try_update(Ordering::Relaxed, Ordering::Relaxed, |c| Some(now.max(c + 1))).unwrap().max(now - 1) + 1
    }

    /// The time to put on a change made here.
    fn edit_time(&self) -> u64 {
        let heard = self.state.read().unwrap().peers.values().map(|p| p.ann.seq).collect();
        at_least(self.tick(), heard)
    }

    /// The time to judge the age of old versions by. A clock that is ahead would have this
    /// device delete history that the pool still keeps.
    fn expiry_time(&self) -> Option<u64> {
        let alone = {
            let m = self.members.read().unwrap();
            m.view.members.keys().all(|id| *id == self.ep.id() || *id == self.pool)
        };
        let st = self.state.read().unwrap();
        agreed(now_ms(), st.peers.values().filter(|p| p.online()).map(|p| p.ann.seq).collect(), alone)
    }

    /// The time by which old versions can be shown and restored: all that are here while
    /// nobody can confirm the time, since none of them are dropped then either.
    pub(crate) fn history_time(&self) -> u64 {
        self.expiry_time().unwrap_or(0)
    }

    // ---- members ----

    /// Change the member list, then act on the result.
    fn change_members<T>(&self, f: impl FnOnce(&mut Log, &Ring) -> Result<T>) -> Result<T> {
        // Serialize writers, but let the mount read the current role during the sync.
        let writer = self.member_writer.lock().unwrap();
        self.may_sign()?;
        self.change_members_locked(&writer, true, f)
    }

    /// Add what another member knows. Unlike any other change this signs nothing.
    fn merge_members(&self, theirs: &Log) -> Result<()> {
        let writer = self.member_writer.lock().unwrap();
        self.change_members_locked(&writer, true, |log, _| {
            log.merge(theirs.ops());
            Ok(())
        })
    }

    /// Whether this device would sign with a member list that may be out of date because it was
    /// restored from a backup. Two operations with one number are both void, so what it signed
    /// after the backup was made would be undone, for instance a removal. In a pool made in the
    /// console the numbers do not matter.
    fn held_back(&self, view: &View) -> bool {
        self.restored.load(Ordering::Relaxed) && view.governed.is_none()
            && view.members.keys().any(|id| *id != self.ep.id() && *id != self.pool)
    }

    fn may_sign(&self) -> Result<()> {
        ensure!(!self.held_back(&self.members.read().unwrap().view), RESTORED);
        Ok(())
    }

    /// The member list here is up to date again, as far as a member that is online now knows.
    fn caught_up(&self) -> Result<()> {
        if !self.restored.load(Ordering::Relaxed) { return Ok(()) }
        if let Err(e) = std::fs::remove_file(self.set.home.join(RESTORED_FILE))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e).context("removing restored.json");
        }
        self.restored.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn change_members_locked<T>(
        &self,
        _writer: &std::sync::MutexGuard<'_, ()>,
        always_publish: bool,
        f: impl FnOnce(&mut Log, &Ring) -> Result<T>,
    ) -> Result<T> {
        let m = self.members.read().unwrap();
        let mut log = m.log.clone();
        let before = log.ops().len();
        let out = f(&mut log, &m.ring)?;
        drop(m);
        if !always_publish && log.ops().len() == before {
            return Ok(out);
        }
        // On disk first: an operation others have seen must never be forgotten here.
        write_durable(&self.set.home.join("members.bin"), &log.encode())?;
        let mut m = self.members.write().unwrap();
        let keep = m.view.keep();
        m.view = log.view();
        if m.view.keep() != keep {
            // Merged listings may hold versions that were left out under the old setting.
            let mut st = self.state.write().unwrap();
            st.merged.clear();
            st.merged.shrink_to_fit();
        }
        m.log = log;
        m.ring = m.view.unlock(&self.ep.id(), &self.seal);
        m.role = m.view.role(&self.ep.id());
        drop(m);
        self.role_changed();
        Ok(out)
    }

    fn renew_enrollments(&self) -> Result<()> {
        let writer = self.member_writer.lock().unwrap();
        self.change_members_locked(&writer, false, |log, ring| {
            enrollments::renew_enrollments(&self.set.home, log, &self.key, ring, now_ms())
        })?;
        Ok(())
    }

    fn role_changed(&self) {
        let (members, role, removed, dropped, view_copy) = {
            let m = self.members.read().unwrap();
            let members: HashSet<EndpointId> = m.view.members.keys().copied().collect();
            // While it still joins, the list here is empty.
            let dropped = m.role.is_none() && !members.is_empty();
            (members, m.role, m.view.removed.contains(&self.ep.id()), dropped, (m.role == Some(Role::Storage)).then(|| m.view.clone()))
        };
        {
            let m = self.members.read().unwrap();
            let forced = m.view.keeps_copies(&self.ep.id());
            self.set.storage.store(forced, Ordering::Relaxed);
            self.set.governed_client.store(m.view.is_governed() && !forced, Ordering::Relaxed);
            self.set.keeps_all.store(forced && m.view.is_governed(), Ordering::Relaxed);
        }
        let save_departed = {
            let mut st_guard = self.state.write().unwrap();
            let st = &mut *st_guard;
            let mut departed_any = false;
            if view_copy.is_some() {
                // Capture every departing editor's wanted list so blobs survive for at least
                // 30 days and while any remaining editor might not understand chunked files.
                for (id, peer) in &st.peers {
                    if !members.contains(id) && !peer.wanted.is_empty() {
                        departed_any = true;
                        for (&h, &s) in &peer.wanted {
                            st.departed_wanted.insert(h, s);
                        }
                    }
                }
                // Nobody knows what a departed editor needed if its list was never read.
                if st.awaited.keys().any(|id| !members.contains(id)) {
                    departed_any = true;
                    st.departed_damaged = true;
                }
                if departed_any {
                    // Never move the departure time backwards if the local clock stepped back.
                    st.departed_since = st.departed_since.max(now_ms());
                }
            }
            st.peers.retain(|id, _| members.contains(id));
            st.awaited.retain(|id, _| members.contains(id));
            st.unconfirmed.retain(|id, _| members.contains(id));
            departed_any.then(|| (st.departed_wanted.clone(), st.departed_since, st.departed_damaged))
        };
        if let Some((departed, since, damaged)) = save_departed
            && let Err(e) = save_departed_wanted(&self.set.home, &departed, since, damaged)
        {
            tracing::warn!("saving departed wanted list: {e:#}");
        }
        self.gate.set(members);
        if removed {
            *self.waiting.write().unwrap() = Some("this device was removed from the pool".into());
        } else if dropped {
            *self.waiting.write().unwrap() = Some(UNLISTED.into());
        } else if role.is_some() {
            let locked = role.is_some_and(Role::trusted) && self.pool_key().is_none();
            let (undone, withheld) = {
                let view = &self.members.read().unwrap().view;
                (view.undone.contains_key(&self.ep.id()), view.withheld(&self.ep.id(), now_ms()))
            };
            *self.waiting.write().unwrap() = locked.then(|| match (undone, withheld) {
                (true, _) => UNDONE,
                (_, true) => WITHHELD,
                _ => "waiting for a device that can hand over the pool's key",
            }.into());
        }
        self.dirty.notify_one();
        self.publish_now();
        self.changed();
    }

    /// Hand the pool key to members that lack it, and replace it once somebody who had
    /// it is removed. Several devices may do this at once; that is harmless, and the
    /// random delay makes it rare.
    async fn keys_loop(&self) {
        loop {
            let delay = rand::rng().random_range(1000..4000);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            if self.leaving.load(Ordering::Relaxed) || !self.role().is_some_and(Role::trusted) {
                continue;
            }
            let (redo, revoke, rotate, lacking, renew) = {
                let m = self.members.read().unwrap();
                if self.held_back(&m.view) { continue }
                let me = self.ep.id();
                let redo = m.view.must_redo(&me);
                let revoke = !m.view.revocation_targets(me).is_empty();
                let rotate = m.view.needs_rotation() && m.view.may_rotate(&me);
                let lacking = m.view.without_key(now_ms());
                let renew = if !revoke && !rotate && lacking.is_empty() {
                    match enrollments::has_pending_renewal(&self.set.home, &m.log, &m.view, me, &m.ring) {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!("reading enrollment permissions: {e:#}");
                            false
                        }
                    }
                } else {
                    false
                };
                (redo, revoke, rotate, lacking, renew)
            };
            if redo {
                match self.change_members(|log, ring| {
                    let again = log.redo_removals(&self.key, ring, now_ms())?;
                    Ok(again.iter().filter_map(|id| log.view().name(id)).collect::<Vec<_>>())
                }) {
                    Ok(names) => {
                        if !names.is_empty() {
                            tracing::warn!("{:?}: a removal made on this device did not count, because this device used its number twice, as a \
                                copy restored from a backup can. Removed again, with a new pool key: {names:?}", self.name);
                        }
                        continue;
                    }
                    // The others still need their keys. Those devices get none meanwhile.
                    Err(e) => tracing::warn!("making a removal again: {e:#}"),
                }
            }
            let result = if revoke {
                self.change_members(|log, ring| log.finish_revocations(&self.key, ring, now_ms()))
            } else if rotate {
                self.change_members(|log, ring| log.rotate(&self.key, ring, now_ms()).map(drop))
            } else if !lacking.is_empty() && self.pool_key().is_some() && !self.needs_rotation() {
                self.change_members(|log, ring| {
                    lacking.iter().try_for_each(|to| log.grant(&self.key, *to, ring, now_ms()))
                })
            } else if renew {
                self.renew_enrollments()
            } else {
                continue;
            };
            if let Err(e) = result {
                tracing::warn!("sharing the pool key: {e:#}");
            }
        }
    }

    fn needs_rotation(&self) -> bool {
        self.members.read().unwrap().view.needs_rotation()
    }

    // ---- hearing from others ----

    fn providers(&self, hash: &Hash) -> crate::swarm::Providers {
        let st = self.state.read().unwrap();
        let online = || st.peers.iter().filter(|(_, p)| p.online());
        (
            online().filter(|(_, p)| p.complete.contains(hash)).map(|(id, _)| *id).collect(),
            online().filter(|(_, p)| p.partial.contains(hash)).map(|(id, _)| *id).collect(),
        )
    }

    async fn relay(&self, s: Signed) {
        let msg = postcard::to_stdvec(&GossipMsg::Stored(s)).expect("serializes");
        self.gossip.broadcast_neighbors(msg.into()).await.ok();
    }

    /// Handle an announcement heard from the pool or loaded from disk.
    fn accept(self: &Arc<Self>, s: Signed, live: bool, via: Vec<EndpointId>) {
        let a = match s.open(&self.pool) {
            Ok(a) => a,
            Err(e) => return tracing::debug!("announcement rejected: {e:#}"),
        };
        let id = a.addr.id;
        if id == self.ep.id() {
            // One of its own, from a time when the clock was ahead. Others take only
            // newer ones, so go on from there.
            if a.seq > self.clock.fetch_max(a.seq, Ordering::Relaxed) && a.seq > now_ms() {
                self.publish.notify_one();
            }
            if self.copied.recovering() {
                let c = self.clone();
                tokio::spawn(self.tasks.until_stop(async move { c.recover_own(a, via).await }));
            }
            return;
        }
        if self.role().is_none() {
            return;
        }
        // Fetching the listings can take a while, so note the time now.
        let heard = live.then(Instant::now);
        {
            // Heartbeats change timestamps and sequence numbers. The status and
            // publication keys track live holders separately from listing changes.
            let mut guard = self.state.0.write().unwrap();
            let (st, version) = &mut *guard;
            let newest = st.peers.get(&id).map_or(0, |p| p.ann.seq);
            if a.seq == 0 && via == [id]
                && let Some(known) = st.peers.get(&id).map(|p| p.signed.clone())
            {
                drop(guard);
                if !self.copied.may_tell(id) { return }
                // It lost its own list and asks for what it said last.
                let c = self.clone();
                tokio::spawn(self.tasks.track(async move { c.relay(known).await }));
                return;
            }
            // Anyone can repeat an old announcement, so it does not show that its author is
            // online, not even if it came second-hand first. The next heartbeat will.
            if a.seq <= newest.max(st.pending.get(&id).copied().unwrap_or(0)) {
                return;
            }
            if let Some(p) = st.peers.get_mut(&id)
                && (p.ann.log, p.ann.holds, p.ann.index, p.ann.wanted) == (a.log, a.holds, a.index, a.wanted)
            {
                // Its member list was merged when it was loaded.
                if live && let Err(e) = self.caught_up() { tracing::warn!("{e:#}"); }
                let was_online = p.online();
                let changed = p.ann.transient != a.transient || p.ann.stable != a.stable || p.ann.fallback != a.fallback;
                let chunks_changed = p.ann.knows_chunks() != a.knows_chunks();
                p.ann = a.clone();
                p.signed = s;
                if live {
                    p.last_seen = heard;
                    if !was_online || chunks_changed {
                        self.dirty.notify_one();
                    }
                } else if chunks_changed {
                    self.dirty.notify_one();
                }
                let confirmed = st.confirmed(id, a.seq);
                if self.set.uncounted() && (changed || confirmed || live && !was_online) {
                    self.publish.notify_one();
                }
                if changed || confirmed || chunks_changed {
                    *version = version.wrapping_add(1).max(1);
                }
                self.lookup.add_endpoint_info(a.addr);
                return;
            }
            *version = version.wrapping_add(1).max(1);
            // A new holds root may withdraw the very copy a phone relies on.
            // Invalidate before starting I/O, including when all load slots are busy.
            // Ordinary pools keep using the last loaded listing as before.
            if (self.set.uncounted() || a.transient) && self.gate.allows(&id)
                && (st.unconfirmed.contains_key(&id)
                    || st.peers.get(&id).is_none_or(|p| p.ann.holds != a.holds || p.ann.transient != a.transient || p.ann.stable != a.stable))
            {
                let seq = st.unconfirmed.entry(id).or_default();
                *seq = (*seq).max(a.seq);
                if self.set.uncounted() {
                    self.publish.notify_one();
                }
            }
            // Members may pass on what any number of strangers signed, and that must not
            // keep out other members. The next heartbeat gives another chance.
            let loads = st.loads.get(&id).copied().unwrap_or(0);
            let strangers = || st.loads.iter().filter(|(id, _)| !self.gate.allows(id)).map(|(_, n)| n).sum::<usize>();
            if loads >= MAX_LOADS || !self.gate.allows(&id) && strangers() >= MAX_STRANGERS {
                return;
            }
            st.loads.insert(id, loads + 1);
            st.pending.insert(id, a.seq);
        }
        let this = self.clone();
        self.tasks.spawn(async move {
            let seq = a.seq;
            let res = this.load_peer(&a, live, via).await;
            let (mut relay, mut save) = (None, false);
            let mut refresh = true;
            let trusted = this.role().is_some_and(Role::trusted);
            {
                let tree = this.tree.read().unwrap();
                let mut st = this.state.write().unwrap();
                match st.loads.get_mut(&id) {
                    Some(n) if *n > 1 => *n -= 1,
                    _ => drop(st.loads.remove(&id)),
                }
                if st.pending.get(&id) == Some(&seq) {
                    st.pending.remove(&id);
                }
                match res {
                    Ok((holds, wanted)) if this.gate.allows(&id) => {
                        let old = st.peers.remove(&id);
                        if old.as_ref().is_some_and(|p| p.ann.seq >= seq) {
                            st.peers.insert(id, old.unwrap());
                        } else {
                            let seen = old.as_ref().and_then(|p| p.last_seen);
                            if !live {
                                relay = Some(s.clone());
                            }
                            // More holders cannot change an already available, conflict-free tree.
                            // Storage devices still need to merge their peers' wanted lists.
                            if trusted && st.wanted_known && st.wanted_generation == st.generation
                                && tree.unavailable == 0 && tree.conflicts.is_empty()
                                && let Some(p) = &old
                                && p.online() && p.ann.log == a.log && p.ann.index == a.index
                                && p.ann.older == a.older && p.ann.wanted == a.wanted
                                && p.ann.knows_chunks() == a.knows_chunks() && p.complete.is_subset(&holds.0)
                            {
                                refresh = false;
                            }
                            let first = old.is_none();
                            if wanted.is_some() {
                                st.awaited.remove(&id);
                            }
                            let (wanted, past) = wanted.or(old.map(|p| (p.wanted, p.past))).unwrap_or_default();
                            // Saved at once: after a crash this device has to know that it
                            // had this list, or it could drop what only this peer needs.
                            save = first && !wanted.is_empty();
                            let peer = Peer {
                                ann: a,
                                signed: s,
                                complete: holds.0,
                                partial: holds.1,
                                wanted,
                                past,
                                last_seen: heard.or(seen),
                            };
                            st.confirmed(id, seq);
                            st.peers.insert(id, peer);
                            if this.set.uncounted() {
                                this.publish.notify_one();
                            }
                        }
                    }
                    Ok(_) => {}
                    // The next heartbeat carries a newer seq and triggers a retry.
                    Err(e) => tracing::debug!(peer = %id.fmt_short(), "listing unavailable: {e:#}"),
                }
            }
            if save {
                this.save_peers();
            }
            if refresh { this.dirty.notify_one(); }
            if let Some(s) = relay {
                this.relay(s).await;
            }
        });
    }

    /// Fetch what an announcement points at and merge it. Returns what the peer holds
    /// and, on a storage member, what the pool needs.
    #[allow(clippy::type_complexity)]
    async fn load_peer(
        self: &Arc<Self>,
        a: &Announcement,
        live: bool,
        via: Vec<EndpointId>,
    ) -> Result<((HashSet<Hash>, HashSet<Hash>), Option<(HashMap<Hash, u64>, Option<HashSet<Hash>>)>)> {
        let id = a.addr.id;
        let mut keep = HashSet::new();
        let result = self.load_listings(a, live, via, &mut keep).await;
        // Let go of listings this peer has replaced.
        let old = {
            let mut st = self.state.write().unwrap();
            let mut old = st.tried.remove(&id).unwrap_or_default();
            if result.is_ok() {
                old.extend(st.kept.insert(id, keep.clone()).unwrap_or_default());
            } else {
                // Nothing to remember, also of the many devices that are not members.
                if !keep.is_empty() {
                    st.tried.insert(id, keep.clone());
                }
                if let Some(kept) = st.kept.get(&id) {
                    old.retain(|h| !kept.contains(h));
                }
            }
            old
        };
        for h in old.difference(&keep) {
            self.store.tags().delete(format!("peer/{id}/{}", h.to_hex())).await.ok();
        }
        result
    }

    #[allow(clippy::type_complexity)]
    async fn load_listings(
        self: &Arc<Self>,
        a: &Announcement,
        live: bool,
        via: Vec<EndpointId>,
        keep: &mut HashSet<Hash>,
    ) -> Result<((HashSet<Hash>, HashSet<Hash>), Option<(HashMap<Hash, u64>, Option<HashSet<Hash>>)>)> {
        let id = a.addr.id;
        let mut from: Vec<EndpointId> = Vec::new();
        // The author may be a member this device has not heard of yet. Whoever passed
        // the message on can then supply the member list that says so.
        if self.gate.allows(&id) {
            self.lookup.add_endpoint_info(a.addr.clone());
            from.push(id);
        }
        from.extend(via.into_iter().filter(|v| *v != id));

        // A stored announcement can outlive its author. The neighbor that relayed
        // it already fetched the listings, so try it before dialing a lost device.
        if !live && from.first() == Some(&id) && from.len() > 1 {
            from.rotate_left(1);
        }
        // A backup made while puddle ran can hold this list without what it says being merged.
        let have = !self.restored.load(Ordering::Relaxed)
            && self.state.read().unwrap().kept.get(&id).is_some_and(|k| k.contains(&a.log));
        // Kept only once it turns out to be from a member.
        let _guard = self.store.tags().temp_tag(raw(a.log)).await?;
        let bytes = self.swarm.fetch_small(a.log, &from, MAX_BUCKET).await?;
        if !have {
            let theirs = Log::decode(self.pool, &bytes)?;
            let ours = self.members.read().unwrap().log.clone();
            // Only take the write lock and save when there is something new.
            if { ours }.merge(theirs.ops()) {
                self.merge_members(&theirs)?;
            }
        }
        let (author, role) = {
            let m = self.members.read().unwrap();
            (m.view.role(&id).context("not a member")?, m.role.context("this device is not a member")?)
        };
        if live { self.caught_up()?; }
        self.keep_listing(a.log, &id, keep).await?;
        self.lookup.add_endpoint_info(a.addr.clone());
        if !from.contains(&id) {
            if live { from.insert(0, id) } else { from.push(id) }
        }

        let holds: Holds = wire::read(&self.fetch(a.holds, &from, MAX_ROOT, &id, keep).await?)?;
        let mut complete = HashSet::new();
        self.buckets(&holds.complete, &from, &id, keep, MAX_LIST, |_| true, |_, part| {
            complete.extend(wire::read::<Vec<(Hash, ())>>(&part)?.into_iter().map(|(h, ())| h));
            Ok(())
        })
        .await?;

        if let Some((key, root)) = a.index
            && author.edits()
        {
            let root: Root = wire::read(&self.fetch(root, &from, MAX_ROOT, &id, keep).await?)?;
            if role.trusted() {
                let key = self.members.read().unwrap().ring.get(&key).copied();
                let key = listing_key(&key.context("this device does not have the key of that listing yet")?);
                let seen = self.state.read().unwrap().merged.clone();
                self.buckets(&root, &from, &id, keep, MAX_INDEX, |h| !seen.contains(h), |hash, part| {
                    self.merge_index(id, hash, Index::decode(&crypto::open_bytes(&key, b"index", &part)?)?);
                    Ok(())
                })
                .await?;
            } else {
                // Unreadable here, but a new device may need it while its author is away.
                self.buckets(&root, &from, &id, keep, MAX_INDEX, |_| true, |_, _| Ok(())).await?;
            }
            // After the index, which has the files that these are versions of.
            if let Some(older) = a.older {
                let root: Root = wire::read(&self.fetch(older, &from, MAX_ROOT, &id, keep).await?)?;
                if role.trusted() {
                    let key = self.members.read().unwrap().ring.get(&key).copied();
                    let key = listing_key(&key.context("this device does not have the key of that listing yet")?);
                    let seen = self.state.read().unwrap().merged.clone();
                    self.buckets(&root, &from, &id, keep, MAX_INDEX, |h| !seen.contains(h), |hash, part| {
                        self.merge_older(hash, Index::decode_older(&crypto::open_bytes(&key, b"history", &part)?)?);
                        Ok(())
                    })
                    .await?;
                } else {
                    self.buckets(&root, &from, &id, keep, MAX_INDEX, |_| true, |_, _| Ok(())).await?;
                }
            }
        }
        let mut wanted = None;
        if let Some(root) = a.wanted
            && author.edits()
            && role == Role::Storage
        {
            let root: Root = wire::read(&self.fetch(root, &from, MAX_ROOT, &id, keep).await?)?;
            let (mut all, mut past) = (HashMap::new(), None);
            self.buckets(&root, &from, &id, keep, MAX_LIST, |_| true, |_, part| {
                let (blobs, old) = wire::read_wanted(&part)?;
                all.extend(blobs);
                if let Some(old) = old {
                    past.get_or_insert_with(HashSet::new).extend(old);
                }
                Ok(())
            })
            .await?;
            wanted = Some((all, past));
        }
        Ok(((complete, holds.partial.into_iter().collect()), wanted))
    }

    fn merge_index(&self, from: EndpointId, bucket: Hash, mut records: Vec<(String, Record)>) {
        // History this device already let go of must not come back from slower ones.
        let keep = self.keep_history();
        if let Some(now) = self.expiry_time() {
            records.iter_mut().for_each(|(_, r)| r.past.retain(|p| p.kept(keep, now)));
        }
        let judge = self.judge(from);
        self.merged(bucket, records, |st, (path, record)| st.join(&path, &record, &judge));
    }

    fn merge_older(&self, bucket: Hash, mut records: Vec<(String, Vec<Past>)>) {
        if let Some(now) = self.expiry_time() {
            let keep = self.keep_history();
            records.iter_mut().for_each(|(_, past)| past.retain(|p| p.kept(keep, now)));
        }
        self.merged(bucket, records, |st, (path, past)| Ok(st.index.merge_past(&path, past)));
    }

    /// Merge one bucket of a listing. `merge` tells whether an item changed anything. After an
    /// error the bucket is merged again with the next announcement that has it.
    fn merged<T>(&self, bucket: Hash, items: Vec<T>, mut merge: impl FnMut(&mut State, T) -> Result<bool>) {
        /// How long the mount may have to wait for the state.
        const SLICE: Duration = Duration::from_millis(50);
        let (mut items, mut refused) = (items.into_iter(), None);
        let mut st = loop {
            let (mut st, begun, mut changed) = (self.state.write().unwrap(), Instant::now(), false);
            let done = loop {
                let Some(item) = items.next() else { break true };
                match merge(&mut st, item) {
                    Ok(c) => changed |= c,
                    Err(e) => refused = Some(e),
                }
                if begun.elapsed() > SLICE { break false }
            };
            if changed {
                st.generation += 1;
                self.publish.notify_one();
            }
            if done { break st }
            drop(st);
            std::thread::sleep(Duration::from_millis(1));
        };
        if st.merged.len() > 200_000 {
            st.merged.clear();
            st.merged.shrink_to_fit();
        }
        match refused {
            None => { st.merged.insert(bucket); }
            Some(e) => tracing::warn!("some changes of another member were not taken over: {e:#}"),
        }
    }

    /// Fetch a listing blob and keep it for as long as `owner` announces it.
    async fn fetch(
        &self,
        hash: Hash,
        from: &[EndpointId],
        max: u64,
        owner: &EndpointId,
        keep: &mut HashSet<Hash>,
    ) -> Result<Vec<u8>> {
        self.store_listing(hash, from, max, owner, keep).await?;
        Ok(self.store.blobs().get_bytes(hash).await?.to_vec())
    }

    /// The same without reading it. Returns its size.
    async fn store_listing(
        &self, hash: Hash, from: &[EndpointId], max: u64, owner: &EndpointId, keep: &mut HashSet<Hash>,
    ) -> Result<u64> {
        let _guard = self.store.tags().temp_tag(raw(hash)).await?;
        let size = self.swarm.store_small(hash, from, max).await?;
        self.keep_listing(hash, owner, keep).await?;
        Ok(size)
    }

    async fn keep_listing(&self, hash: Hash, owner: &EndpointId, keep: &mut HashSet<Hash>) -> Result<()> {
        self.store.tags().set(format!("peer/{owner}/{}", hash.to_hex()), raw(hash)).await?;
        keep.insert(hash);
        Ok(())
    }

    /// Fetch the buckets of a listing that `want` selects, several at a time, and hand each
    /// to `read` once it is stored. Only one is in memory at a time. Together they may take
    /// up at most `max` bytes.
    #[allow(clippy::too_many_arguments)]
    async fn buckets(
        self: &Arc<Self>,
        root: &Root,
        from: &[EndpointId],
        owner: &EndpointId,
        keep: &mut HashSet<Hash>,
        max: u64,
        want: impl Fn(&Hash) -> bool,
        mut read: impl FnMut(Hash, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        ensure!(root.valid(), "malformed listing");
        let hashes: HashSet<Hash> = root.buckets.iter().flatten().filter(|h| want(h)).copied().collect();
        let (from, owner) = (from.to_vec(), *owner);
        let full = Arc::new(AtomicBool::new(false));
        let mut parts = n0_future::stream::iter(hashes)
            .map(|h| {
                let (this, from, full) = (self.clone(), from.clone(), full.clone());
                async move {
                    ensure!(!full.load(Ordering::Relaxed), "listing too large");
                    let mut keep = HashSet::new();
                    this.store_listing(h, &from, MAX_BUCKET.min(max), &owner, &mut keep).await.map(|size| (h, size))
                }
            })
            .buffered_unordered(16);
        let (mut total, mut result) = (0, Ok(()));
        // Go on after an error: what arrives need not be fetched again next time, and what
        // was kept has to be known, so that it can be let go of.
        while let Some(part) = parts.next().await {
            let done = async {
                let (hash, size) = part?;
                keep.insert(hash);
                total += size;
                if total > max {
                    full.store(true, Ordering::Relaxed);
                    anyhow::bail!("listing too large");
                }
                read(hash, self.store.blobs().get_bytes(hash).await?.to_vec())
            };
            let done = done.await;
            result = result.and(done);
        }
        drop(parts);
        result?;
        // Buckets left out are still part of what this peer announces. One left out because
        // it was merged before, say from our own list, has to be kept for this peer too.
        let left: Vec<(Hash, bool)> = {
            let st = self.state.read().unwrap();
            let had = st.kept.get(&owner);
            root.buckets.iter().flatten().filter(|h| !keep.contains(*h))
                .map(|h| (*h, had.is_some_and(|had| had.contains(h)))).collect()
        };
        for (hash, had) in left {
            if had {
                keep.insert(hash);
            } else if self.store.blobs().has(hash).await? {
                self.keep_listing(hash, &owner, keep).await?;
            }
        }
        Ok(())
    }

    // ---- announcing ----

    async fn load_persisted_wanted(&self) {
        if let Some((wanted, blobs)) = load_wanted(&self.store, &self.set.home).await {
            let mut last = self.last.lock().await;
            last.wanted = Some(wanted);
            last.wanted_blobs = blobs;
        }
    }

    /// Announce a change that only this device knows of and could not find again after a
    /// crash, or that others act on, without waiting for a bulk import. Call it after the change.
    fn publish_soon(&self) {
        self.prompt.store(true, Ordering::Release);
        self.publish.notify_one();
    }

    /// The same for what ends the longer wait at once: a change of the members, and leaving.
    fn publish_now(&self) {
        self.urgent.notify_one();
        self.publish.notify_one();
    }

    /// Whether to go on waiting for more new files before announcing them. A quiet interval
    /// ends a burst, and a continuous import is announced every ten seconds.
    fn batching_import(waited: Duration, unindexed: usize, previous: u64, generation: u64) -> bool {
        waited < GATHER_MAX && unindexed >= 128 && generation != previous
    }

    /// Waits a moment, so that changes made together are announced together, and longer while
    /// many files are being added. Those are still in the work folder after a crash. A rename
    /// or a deletion is nowhere else, so it ends the longer wait.
    async fn gather(&self) {
        const TICK: Duration = Duration::from_millis(500);
        let (begun, mut previous) = (Instant::now(), self.state.read().unwrap().generation);
        // Never shorter than this: a member list just fetched from another device would be
        // stored a second time before the store is done with the first.
        self.tasks.until_stop(tokio::time::sleep(TICK)).await;
        loop {
            let generation = self.state.read().unwrap().generation;
            if self.tasks.stopping() || self.leaving.load(Ordering::Relaxed) || self.prompt.load(Ordering::Acquire)
                || !Self::batching_import(begun.elapsed(), self.unindexed.load(Ordering::Relaxed), previous, generation)
            {
                break;
            }
            previous = generation;
            let tick = TICK.min(GATHER_MAX.saturating_sub(begun.elapsed()));
            tokio::select! {
                _ = self.urgent.notified() => break,
                _ = self.tasks.until_stop(tokio::time::sleep(tick)) => {}
            }
        }
        // Before the list is read. What is set from here on may be in it, or is announced next.
        self.prompt.store(false, Ordering::Release);
    }

    async fn publish_loop(&self) {
        let mut last = self.last.lock().await;
        last.own = self.tagged("own/").await;
        let lost = self.lost_listings().await;
        last.own.retain(|h| !lost.contains(h));
        while !self.tasks.stopping() {
            if (self.role().is_some() || self.leaving.load(Ordering::Relaxed))
                && let Err(e) = self.publish_once(&mut last, None).await
            {
                tracing::warn!("announcing: {e:#}");
            } else if let Err(e) = self.copy_list(false).await {
                tracing::warn!("saving the copy of the file list: {e:#}");
            }
            #[cfg(test)]
            self.announced.fetch_add(1, Ordering::Relaxed);
            tokio::select! {
                _ = self.tasks.cancelled() => break,
                _ = self.publish.notified() => self.gather().await,
                _ = tokio::time::sleep(HEARTBEAT) => {}
            }
        }
    }

    /// Store the parts of a listing, reusing those that did not change.
    async fn store_root(&self, parts: Vec<Option<Vec<u8>>>, own: &mut HashSet<Hash>) -> Result<(Root, Hash)> {
        let mut root = Root { buckets: Vec::with_capacity(parts.len()) };
        for part in parts {
            root.buckets.push(match part {
                Some(bytes) => Some(self.store_own(bytes, own).await?),
                None => None,
            });
        }
        let hash = self.store_own(postcard::to_stdvec(&root)?, own).await?;
        Ok((root, hash))
    }

    async fn store_own(&self, bytes: Vec<u8>, own: &mut HashSet<Hash>) -> Result<Hash> {
        let hash = Hash::new(&bytes);
        if own.insert(hash) {
            self.store.blobs().add_bytes(bytes).with_named_tag(format!("own/{}", hash.to_hex())).await?;
        }
        Ok(hash)
    }

    async fn publish_once(&self, last: &mut Published, deadline: Option<Instant>) -> Result<()> {
        self.refresh_blobs().await?;
        // Before the list is read for this pass, which then has all that was recovered.
        let recovering = self.copied.recovering();
        let lost = std::mem::take(&mut *self.relist.lock().unwrap());
        if !lost.is_empty() {
            // Written again below, with the same contents.
            last.own.retain(|h| !lost.contains(h));
            (last.index, last.holds, last.holds_key) = (None, None, None);
        }
        let mut used = last.own.clone();
        if let Some(w) = last.wanted.as_ref().filter(|_| !lost.is_empty()) {
            let sorted = w.blobs.iter().map(|(h, s)| (*h, *s)).collect();
            self.store_root(wire::split_wanted(&sorted, w.past.as_ref()), &mut used).await?;
        }
        let log = self.members.read().unwrap().log.encode();
        let log = self.store_own(log, &mut used).await?;

        let leaving = self.leaving.load(Ordering::Relaxed);
        // Read before the list of copies, so that a copy evicted under this setting is
        // never in a list that others may count on.
        let uncounted = self.set.uncounted();
        if !uncounted {
            *self.uncounted_since.lock().unwrap() = None;
        }
        let key = self.pool_key();
        self.unlock_spared();
        let (holds, index, spared, held_files) = {
            let tree = uncounted.then(|| self.tree.read().unwrap());
            let st = self.state.read().unwrap();
            let state_ver = TrackedRead::version(&st);
            let list_peers = if uncounted {
                let stopping = deadline.is_some();
                let mut ids: Vec<EndpointId> = st.peers.values()
                    .filter(|p| {
                        p.ann.stable && !p.ann.transient
                            && !st.unconfirmed.contains_key(&p.ann.addr.id)
                            && (p.online() || stopping && p.last_seen.is_some())
                    })
                    .map(|p| p.ann.addr.id)
                    .collect();
                ids.sort_unstable();
                ids
            } else {
                Vec::new()
            };
            let holds_key = HoldsKey { state: state_ver, leaving, uncounted, list_peers };
            let holds = (last.holds.is_none() || last.holds_key.as_ref() != Some(&holds_key)).then(|| {
                let list = |h: &Hash| !leaving && !st.withdrawn.contains_key(h) && (!uncounted || st.list_blob(h, deadline.is_some()));
                let complete: BTreeMap<Hash, ()> =
                    st.blobs.iter().filter(|(h, b)| b.complete && !st.damaged.contains(*h) && list(h)).map(|(h, _)| (*h, ())).collect();
                let mut partial: Vec<Hash> =
                    st.blobs.iter().filter(|(h, b)| (!b.complete || st.damaged.contains(*h)) && list(h)).map(|(h, _)| *h).take(10_000).collect();
                partial.sort_by_key(|h| *h.as_bytes());
                (complete, partial, holds_key, st.withdrawn.keys().copied().collect::<Vec<_>>())
            });
            // The index and what it needs, unless neither it nor the key has changed.
            let index = key.filter(|k| last.index.is_none_or(|(g, id, ..)| (g, id) != (st.generation, k.0))).map(
                |(id, key)| (st.generation, id, listing_key(&key), st.index.parts(), st.index.encode_older()),
            );
            let spared = key.map(|(id, key)| ((st.spared.revision(), id), key)).filter(|(at, _)| last.spared != Some(*at))
                .map(|(at, key)| (at, listing_key(&key), st.spared.encode()));
            let held_files = tree.as_ref().filter(|_| !leaving && key.is_some()).map(|tree| {
                let versions = (TrackedRead::version(tree), state_ver);
                if last.held_files.is_none_or(|(v, _)| v != versions) {
                    let n = tree.nodes.values().filter(|node| match &node.kind {
                        crate::index::Kind::File(f) => st.all_blobs(f, |h| st.holds_blob(h) && !st.withdrawn.contains_key(h)),
                        _ => false,
                    }).count();
                    last.held_files = Some((versions, u32::try_from(n).unwrap_or(u32::MAX)));
                }
                last.held_files.unwrap().1
            });
            (holds, index, spared, held_files)
        };
        if let Some((complete, partial, holds_key, withheld)) = holds {
            last.withheld = withheld;
            if last.holds.as_ref().is_none_or(|(c, p, _)| *c != complete || *p != partial) {
                let (root, _) = self.store_root(wire::split(&complete), &mut used).await?;
                let holds = Holds { complete: root, partial: partial.clone() };
                last.holds_blobs = holds.complete.buckets.iter().flatten().copied().collect();
                let hash = self.store_own(postcard::to_stdvec(&holds)?, &mut used).await?;
                last.holds = Some((complete, partial, hash));
            }
            last.holds_key = Some(holds_key);
        }
        if let Some((at, key, list)) = spared {
            spared::save(&self.set.home, at.1, &key, list.as_deref()).context("saving the versions replaced without a history")?;
            last.spared = Some(at);
            self.spared_saved(at.0);
        }
        if let Some((generation, id, key, parts, older)) = index {
            let seal = |parts: Vec<Option<Vec<u8>>>, label: &[u8]| {
                parts.into_iter().map(|p| p.map(|b| crypto::seal_bytes(&key, label, &b))).collect()
            };
            let (root, hash) = self.store_root(seal(parts, b"index"), &mut used).await?;
            let older = match older {
                Some(parts) => Some(self.store_root(seal(parts, b"history"), &mut used).await?),
                None => None,
            };
            #[cfg(test)]
            if std::env::var_os("PUDDLE_TEST_IMPORT_CRASH").as_deref() == Some(self.set.home.as_os_str())
                && self.set.home.join("crash-before-index").is_file()
            {
                std::process::exit(79);
            }
            save_index(&self.store, &self.set.home, id, hash, older.as_ref().map(|o| o.1)).await?;
            last.older = older.as_ref().map(|o| o.1);
            let older = older.iter().flat_map(|o| &o.0.buckets);
            last.index_blobs = root.buckets.iter().chain(older).flatten().copied().collect();
            last.index = Some((generation, id, hash));
            self.mark_published(generation, &last.index_blobs).await;
        }
        // Snapshots and chunk lists that cannot be read leave gaps. Never publish a smaller
        // wanted list than the last one: union the last published list with everything known
        // now so new files still reach storage, or publish none if the last list is unavailable.
        if self.edits() {
            let recalled = self.recall_wanted(last);
            let wanted = {
                let st = self.state.read().unwrap();
                let state_ver = TrackedRead::version(&st);
                if last.wanted_state == Some(state_ver) {
                    None
                } else if st.wanted_known {
                    let changed = last.wanted.as_ref()
                        .is_none_or(|w| w.blobs != st.wanted || w.past.as_ref() != Some(&st.past));
                    if !changed {
                        last.wanted_state = Some(state_ver);
                    }
                    changed.then(|| (st.wanted.clone(), Some(st.past.clone()), state_ver))
                } else if let Some(prev) = &last.wanted {
                    let has_new = st.wanted.iter().any(|(h, s)| prev.blobs.get(h) != Some(s));
                    // An old version may have been restored.
                    let back = prev.past.iter().flatten().any(|h| st.wanted.contains_key(h) && !st.past.contains(h));
                    if has_new || back || recalled {
                        let mut union = prev.blobs.clone();
                        union.extend(st.wanted.iter().map(|(h, s)| (*h, *s)));
                        // An unread list may name any of them, so do not call any of them old.
                        Some((union, None, state_ver))
                    } else {
                        last.wanted_state = Some(state_ver);
                        None
                    }
                } else {
                    last.wanted_state = Some(state_ver);
                    None
                }
            };
            if let Some((blobs, past, state_ver)) = wanted {
                let sorted = blobs.iter().map(|(h, s)| (*h, *s)).collect();
                let (root, hash) = self.store_root(wire::split_wanted(&sorted, past.as_ref()), &mut used).await?;
                save_wanted(&self.store, &self.set.home, hash).await?;
                last.wanted_blobs = root.buckets.iter().flatten().copied().collect();
                last.wanted = Some(Wanted { blobs, past, hash });
                last.wanted_state = Some(state_ver);
            }
        }

        // Others forget this device's last list when they hear of a new one, and it may have
        // more than the one that was restored here.
        if recovering {
            // Number 0 is older than any, so this only asks for the newest. Older versions ignore
            // it, and send what they know when this device connects.
            self.relay(Signed::new(&Announcement::new(self.addr(), 0, log, log), &self.key, &self.pool)).await;
            return Ok(());
        }
        self.recovered();
        let holds = last.holds.as_ref().expect("just stored").2;
        let mut ann = Announcement::new(self.addr(), self.tick(), log, holds);
        if self.edits() {
            // Only announce an index encrypted with the current key.
            let current = self.pool_key().map(|k| k.0);
            ann.index = last.index.filter(|i| Some(i.1) == current).map(|(_, id, hash)| (id, hash));
            ann.older = last.older.filter(|_| ann.index.is_some());
            ann.wanted = last.wanted.as_ref().map(|w| w.hash);
        }
        ann.transient = uncounted;
        ann.held_files = held_files;
        ann.free = self.free();
        if !uncounted {
            ann.stable = true;
            ann.fallback = Some(self.set.fallback());
            ann.capacity = Some(self.set.cache_limit().min(self.volume().1).max(1));
        }
        ann.cancelled = Some(self.cancelled());
        let msg = GossipMsg::Live(Signed::new(&ann, &self.key, &self.pool));
        let send = self.gossip.broadcast(postcard::to_stdvec(&msg)?.into());
        match deadline {
            Some(end) => {
                if Instant::now() < end {
                    tokio::time::timeout_at(end.into(), send).await??;
                }
                // No need to collect old tags now. The next start loads them.
                return Ok(());
            }
            None => match self.tasks.until_stop(send).await {
                Some(result) => result?,
                None => return Ok(()),
            },
        }

        if uncounted {
            self.uncounted_since.lock().unwrap().get_or_insert_with(Instant::now);
        }
        if !self.state.read().unwrap().withdrawn.is_empty() {
            self.state.write().unwrap().withdrawals_out(&last.withheld, Instant::now());
        }

        // Drop what this announcement no longer refers to, one announcement later, so
        // that peers still fetching the previous one can finish.
        let mut now: HashSet<Hash> = [Some(log), Some(holds), last.index.map(|i| i.2), last.older, last.wanted.as_ref().map(|w| w.hash)]
            .into_iter()
            .flatten()
            .collect();
        now.extend(last.holds_blobs.iter().chain(&last.index_blobs).chain(&last.wanted_blobs));
        for h in used.iter().filter(|h| !now.contains(*h) && !last.current.contains(*h)) {
            self.store.tags().delete(format!("own/{}", h.to_hex())).await.ok();
        }
        used.retain(|h| now.contains(h) || last.current.contains(h));
        last.own = used;
        last.current = now;
        Ok(())
    }

    /// Whether everyone has stopped counting on the copies here, so that this device may
    /// drop one because another member has it. A phone's copies never counted.
    fn may_rely_on_others(&self) -> bool {
        #[cfg(debug_assertions)]
        let after = std::env::var("PUDDLE_TEST_NOT_COUNTED_SECS").ok().and_then(|v| v.parse().ok()).map_or(NOT_COUNTED_AFTER, Duration::from_secs);
        #[cfg(not(debug_assertions))]
        let after = NOT_COUNTED_AFTER;
        self.set.transient || self.uncounted_since.lock().unwrap().is_some_and(|t| t.elapsed() > after)
    }

    /// Change the tier this device is in.
    #[cfg(any(feature = "service", test))]
    fn set_fallback(&self, on: bool) -> Result<()> {
        settings::save(&self.set.home, settings::Saved { fallback: Some(on), ..Default::default() })?;
        self.set.reload();
        *self.tier_since.lock().unwrap() = Instant::now();
        self.publish.notify_one();
        Ok(())
    }

    /// Whether nobody can have taken this computer for a server since well before it withdrew
    /// what it drops now. One that did may have dropped its own copy for the one here, and others
    /// theirs for that one. Half of `WITHDRAWN_FOR` is time for an announcement to arrive, or for
    /// this device to seem offline.
    fn known_as_computer(&self) -> bool {
        self.tier_since.lock().unwrap().elapsed() > withdrawn_for() * 3 / 2
    }

    /// Whether the console told this device to stop keeping everything so recently that others
    /// may not know. They choose what to drop by other rules than this device then would, and
    /// both could drop the last copy.
    fn was_keeper(&self) -> bool {
        if self.members.read().unwrap().view.governed.is_none() { return false }
        let mut until = self.keeper_until.lock().unwrap();
        if self.keeps_copies() { *until = Instant::now() + NOT_COUNTED_AFTER; return false }
        Instant::now() < *until
    }

    pub(crate) fn set_offload(&self, on: bool) -> Result<()> {
        settings::save(&self.set.home, settings::Saved { offload: Some(on), recent: Some(false), ..Default::default() })?;
        self.set.reload();
        self.publish.notify_one();
        Ok(())
    }

    /// Leave the member list and tell online members, or they would count on the copies
    /// here for weeks.
    pub async fn farewell(&self) {
        self.leaving.store(true, Ordering::Relaxed);
        self.publish_now();
        if let Err(e) = self.change_members(|log, ring| log.remove(&self.key, self.ep.id(), ring, now_ms())) {
            tracing::warn!("leaving the member list: {e:#}");
        }
        if self.state.read().unwrap().peers.values().any(Peer::online) {
            // They still have to fetch the new member list from here.
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    pub(crate) fn addr(&self) -> EndpointAddr {
        let a = self.ep.addr();
        EndpointAddr::from_parts(a.id, a.addrs.into_iter().take(24))
    }

    /// Gossip can lose every neighbor (sleep, network change): keep redialing.
    async fn rejoin_loop(&self) {
        loop {
            tokio::time::sleep(HEARTBEAT / 2).await;
            if self.state.read().unwrap().peers.values().any(Peer::online) {
                self.unlisted.store(false, Ordering::Relaxed);
                continue;
            }
            let mut peers: Vec<EndpointId> = {
                let m = self.members.read().unwrap();
                m.view.members.keys().filter(|id| **id != self.ep.id() && **id != self.pool).copied().collect()
            };
            if !peers.is_empty() && self.role().is_some() {
                self.gossip.join_peers(peers.clone()).await.ok();
                peers.sort_by_key(|_| rand::random::<u32>());
                self.check_standing(&peers).await;
            }
        }
    }

    // ---- merged view ----

    /// Change the index because of something the user did here.
    fn edit(&self, f: impl FnOnce(&mut Index, EndpointId, u64)) {
        self.edit_if(|index, me, now| { f(index, me, now); true });
    }

    /// The same for one that may turn out to change nothing, which `f` tells.
    fn edit_if(&self, f: impl FnOnce(&mut Index, EndpointId, u64) -> bool) {
        if self.change(f) { self.publish_soon(); }
    }

    /// The same without announcing it. Returns whether there is something to announce.
    fn change(&self, f: impl FnOnce(&mut Index, EndpointId, u64) -> bool) -> bool {
        let now = self.edit_time();
        let mut st = self.state.write().unwrap();
        st.index.slot = Some(self.slot.load(Ordering::Relaxed));
        if !f(&mut st.index, self.ep.id(), now) { return false }
        st.generation += 1;
        drop(st);
        self.dirty.notify_one();
        true
    }

    async fn tree_loop(&self) {
        let mut online: HashSet<EndpointId> = HashSet::new();
        let mut generation = u64::MAX;
        let mut saved = Instant::now();
        let mut pruned: Option<(Keep, Instant)> = None;
        loop {
            let forced = tokio::select! {
                _ = self.dirty.notified() => true,
                _ = tokio::time::sleep(Duration::from_secs(3)) => false,
            };
            let (now_online, now_generation) = {
                let st = self.state.read().unwrap();
                (st.peers.iter().filter(|(_, p)| p.online()).map(|(id, _)| *id).collect(), st.generation)
            };
            if self.set.uncounted() && now_online != online {
                self.publish.notify_one();
            }
            if now_online != online {
                self.list_skip.lock().unwrap().clear();
            }
            let (incomplete, departed_expired) = {
                let m = self.members.read().unwrap();
                let st = self.state.read().unwrap();
                let expired = m.role == Some(Role::Storage)
                    && departed_expired(&st, &m.view, &self.pool, now_ms());
                (!st.wanted_known, expired)
            };
            if forced || now_online != online || generation != now_generation || incomplete || departed_expired {
                let began = Instant::now();
                let loaded = self.refresh_wanted().await;
                if forced || now_online != online || generation != now_generation || loaded {
                    self.rebuild();
                }
                (online, generation) = (now_online, now_generation);
                tokio::time::sleep((began.elapsed() * 3).clamp(Duration::from_millis(200), Duration::from_secs(3))).await;
            }
            self.release_removed().await;
            // At the start, every hour, and at once when the setting changes.
            let keep = self.keep_history();
            if pruned.is_none_or(|(k, at)| k != keep || at.elapsed() > Duration::from_secs(3600))
                && let Some(now) = self.expiry_time()
            {
                pruned = Some((keep, Instant::now()));
                let mut st = self.state.write().unwrap();
                let pruned = st.index.prune(keep, now);
                if st.spared.prune(keep, now) || pruned {
                    st.generation += 1;
                    self.publish.notify_one();
                }
            }
            if saved.elapsed() > Duration::from_secs(5) {
                saved = Instant::now();
                self.save_changed_peers();
            }
        }
    }

    /// Let go of the listings kept for devices that were removed. Nothing can be read from
    /// them any more: a removed member's list is not merged, as it could have changed it since.
    async fn release_removed(&self) {
        let gone: Vec<(EndpointId, HashSet<Hash>)> = {
            let m = self.members.read().unwrap();
            // Nearly always there is nothing to do, and writing would make every cache stale.
            {
                let st = self.state.read().unwrap();
                if st.kept.keys().chain(st.tried.keys()).all(|id| m.view.members.contains_key(id)) {
                    return;
                }
            }
            let mut st = self.state.write().unwrap();
            let st = &mut *st;
            let removed: HashSet<EndpointId> = st.kept.keys().chain(st.tried.keys())
                // A listing still being loaded would tag more, so it comes next time.
                .filter(|id| !m.view.members.contains_key(*id) && !st.loads.contains_key(*id))
                .copied().collect();
            removed.into_iter().map(|id| {
                let mut hashes = st.kept.remove(&id).unwrap_or_default();
                hashes.extend(st.tried.remove(&id).unwrap_or_default());
                (id, hashes)
            }).collect()
        };
        for (id, hashes) in gone {
            for h in hashes {
                self.store.tags().delete(format!("peer/{id}/{}", h.to_hex())).await.ok();
            }
        }
    }

    /// On a storage device: wait for the lists of all editors it heard from in earlier runs
    /// before it drops anything as unneeded. What only one of them needs is in no other list.
    fn await_lists(&self, saved: &[Signed], readable: bool) {
        let m = self.members.read().unwrap();
        if m.role != Some(Role::Storage) {
            return;
        }
        let editors = m.view.members.iter().filter(|(id, m)| **id != self.pool && m.role.edits()).map(|(id, _)| *id);
        let mut st = self.state.write().unwrap();
        st.awaited = if readable {
            let editors: HashSet<_> = editors.collect();
            saved.iter().filter_map(|s| Some((s.open(&self.pool).ok()?.addr.id, Some(s.clone()))))
                .filter(|(id, _)| editors.contains(id)).collect()
        } else if st.blobs.is_empty() {
            HashMap::new()
        } else {
            tracing::warn!("the list of other devices is unreadable; nothing is removed until every editor was heard from");
            editors.map(|id| (id, None)).collect()
        };
    }

    pub fn save_peers(&self) {
        self.write_peers(true);
    }

    /// Save them only if that would tell the next start something new.
    fn save_changed_peers(&self) {
        self.write_peers(false);
    }

    fn write_peers(&self, always: bool) {
        // Held until the file is written, so that an older list never replaces a newer one.
        let mut saved = self.saved_peers.lock().unwrap();
        let (known, says): (Vec<Signed>, Vec<String>) = {
            let st = self.state.read().unwrap();
            // The next start must know that some lists were never read.
            if st.awaited.values().any(Option::is_none) {
                return;
            }
            let awaited = st.awaited.iter().filter(|(id, _)| !st.peers.contains_key(*id))
                .filter_map(|(id, s)| Some((s.clone()?, id.to_string())));
            // Each heartbeat has a new time, and the free space hardly ever stays the same.
            let says = |p: &Peer| format!("{:?}", Announcement { seq: 0, free: 0, ..p.ann.clone() });
            let unread = st.heard_before.iter().filter_map(|s| {
                let id = s.open(&self.pool).ok()?.addr.id;
                (!st.peers.contains_key(&id) && !st.awaited.contains_key(&id) && self.gate.allows(&id)).then(|| (s.clone(), id.to_string()))
            });
            let mut all: Vec<_> = st.peers.values().map(|p| (p.signed.clone(), says(p))).chain(awaited).chain(unread).collect();
            all.sort_by(|a, b| a.1.cmp(&b.1));
            all.into_iter().unzip()
        };
        if !always && saved.as_ref().is_some_and(|(s, at)| *s == says && at.elapsed() < PEERS_SAVED_AFTER) {
            return;
        }
        let bytes = postcard::to_stdvec(&known).expect("serializes");
        match write_private(&self.set.home.join("peers.bin"), &bytes) {
            Ok(()) => *saved = Some((says, Instant::now())),
            Err(e) => tracing::warn!("saving peers: {e:#}"),
        }
    }

    /// Current files that no online member, nor this device, can supply in full.
    fn missing(st: &State) -> HashSet<Hash> {
        let mut out = HashSet::new();
        for record in st.index.records.values() {
            for head in &record.heads {
                if let Body::File(f) = &head.body && !st.file_available(f) {
                    out.insert(f.hash);
                }
            }
        }
        out
    }

    pub(crate) fn rebuild(&self) {
        #[cfg(test)]
        REBUILDS.with(|n| n.set(n.get() + 1));
        // Hold the tree for the whole rebuild: a change made through the mount patches
        // both the index and the tree, and must not fall in between.
        let mut tree = self.tree.write().unwrap();
        let st = self.state.read().unwrap();
        let missing = Self::missing(&st);
        let records = st.index.records.iter().filter(|(p, _)| !p.starts_with(TAG_PREFIX));
        let next = Tree::build(records, &missing, &tree, now_ms());
        self.marks.write().unwrap().refresh(&next, &st);
        *tree = next;
        drop((st, tree));
        self.changed();
    }

    /// Call after a change to what the mount shows, holding none of the locks above.
    pub(crate) fn changed(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Files written here that no lasting device is known to hold in full.
    pub(crate) fn only_here(&self) -> HashSet<Hash> {
        let (me, st) = (self.ep.id(), self.state.read().unwrap());
        st.index.records.values().flat_map(|r| &r.heads)
            .filter(|h| h.author == me)
            .filter_map(|h| match &h.body {
                Body::File(f) if !st.file_backed_up(f) => Some(f.hash),
                _ => None,
            })
            .collect()
    }

    pub fn with_tree<T>(&self, f: impl FnOnce(&Tree) -> T) -> T {
        f(&self.tree.read().unwrap())
    }

    /// Whether there is anything this device could show in a folder.
    pub fn readable(&self) -> bool {
        self.role().is_some_and(Role::trusted) && self.pool_key().is_some()
    }

    // ---- status ----

    pub fn waiting(&self) -> Option<String> {
        self.waiting.read().unwrap().clone()
    }

    /// What the user should know while this device takes part all the same.
    fn notice(&self, view: &View) -> Option<&'static str> {
        view.role(&self.ep.id())?;
        if self.unlisted.load(Ordering::Relaxed) { return Some(UNLISTED) }
        self.held_back(view).then_some(RESTORED)
    }

    pub fn status(&self) -> Status {
        self.status_with(false)
    }

    /// Recomputes all counts without using the status cache. Used before leaving,
    /// where a stale count could lose somebody's only copy.
    pub fn fresh_status(&self) -> Status {
        self.status_with(true)
    }

    fn status_with(&self, fresh: bool) -> Status {
        if fresh {
            wire::tick();
        }
        let down = self.swarm.downloaded();
        let now = now_ms();
        let waiting = self.waiting();
        let deletes_paused = self.deletes.lock().unwrap().paused();
        let overwrites_paused = self.overwrites.lock().unwrap().paused();
        let m = self.members.read().unwrap();
        let tree = self.tree.read().unwrap();
        let st = self.state.read().unwrap();
        let here = !self.set.uncounted();
        let boxes: Vec<(EndpointId, u64)> = m.view.members.keys().filter_map(|&id| {
            if m.view.is_governed() && !m.view.keeps_copies(&id) { return None }
            if id == self.ep.id() && here {
                return Some((id, self.set.cache_limit().min(self.volume().1).max(1)))
            }
            let peer = st.peers.get(&id)?;
            (peer.online() && peer.ann.stable && !peer.ann.transient).then_some((id, peer.ann.capacity?))
        }).collect();
        let compute_copies = || (m.role != Some(Role::Storage) || st.wanted_known).then(|| {
            let (target, extends) = (m.view.replicas(), m.view.extends());
            let total_capacity = boxes.iter().fold(0u64, |sum, (_, c)| sum.saturating_add(*c));
            let usable_capacity = usable_capacity(boxes.iter().map(|(_, c)| *c).collect(), target as usize);
            let mut counts = HashMap::with_capacity(st.wanted.len());
            let mut short_bytes = 0u64;
            let mut short_blobs = 0usize;
            let mut least = usize::MAX;
            for (hash, &size) in &st.wanted {
                let mut n = usize::from(here
                    && st.blobs.get(hash).is_some_and(|b| b.complete) && !st.damaged.contains(hash) && !st.withdrawn.contains_key(hash));
                for (id, _) in &boxes {
                    if *id != self.ep.id() && let Some(p) = st.peers.get(id)
                        && p.complete.contains(hash) && !st.unconfirmed.contains_key(id) && !st.pending.contains_key(id) {
                        n += 1;
                    }
                }
                least = least.min(n);
                let missing = if extends { 0 } else { (target as usize).saturating_sub(n) };
                if missing > 0 { short_blobs += 1 }
                short_bytes = short_bytes.saturating_add(size.saturating_mul(missing as u64));
                counts.insert(*hash, n);
            }
            let short_items = if m.role == Some(Role::Storage) { short_blobs } else {
                tree.nodes.values().filter(|n| match &n.kind {
                    crate::index::Kind::File(f) => !extends && !st.all_blobs(f, |h| counts.get(h).copied().unwrap_or(0) >= target as usize),
                    _ => false,
                }).count()
            };
            CopiesStatus { target, short_bytes, short_items, total_capacity, usable_capacity,
                loss_tolerance: if least == usize::MAX { 0 } else { least.saturating_sub(1) } }
        });
        let local = wire::Puddle::local();
        let newest = m.view.members.keys()
            .filter_map(|id| st.peers.get(id)?.ann.puddle.as_ref().map(|k| k.build))
            .fold(local.build, u64::max);
        // Leave uses these same counts. On a phone only a live holder is
        // evidence of backup. Desktops keep their usual 30-day window.
        let transient = self.set.transient;
        let uncounted = self.set.uncounted();
        // With enough servers a computer drops copies, perhaps since it was last heard.
        let few = {
            let computer = self.set.fallback();
            let keepers = m.view.members.keys().copied().filter(|&id| id != self.pool && !(computer && id == self.ep.id())
                && (!m.view.is_governed() || m.view.keeps_copies(&id))).collect();
            // Seen from the other computer, this device is a server too unless it says otherwise.
            st.few_servers(self.pool, &keepers, m.view.replicas() as usize)
        };
        let others: Vec<_> = st.peers.values()
            .filter(|p| {
                p.ann.stable && !p.ann.transient
                    && !st.unconfirmed.contains_key(&p.ann.addr.id)
                    && if transient || !few && p.ann.fallback == Some(true) { p.online() } else { p.remembered(now) }
            })
            .collect();
        let mut counted: Vec<EndpointId> = others.iter().map(|p| p.ann.addr.id).collect();
        counted.sort_unstable();
        let mut online: Vec<_> = st.peers.iter().filter_map(|(&id, p)| {
            (p.online() && p.ann.stable && !p.ann.transient && !st.pending.contains_key(&id)
                && !st.unconfirmed.contains_key(&id)).then_some(id)
        }).collect();
        online.sort_unstable();
        let key = StatusKey {
            state: TrackedRead::version(&st),
            tree: TrackedRead::version(&tree),
            role: m.role,
            online,
            target: m.view.replicas() as usize,
            extends: m.view.extends(),
            readable: m.role.is_some_and(Role::trusted) && m.view.epoch().is_some_and(|(_, id)| m.ring.contains_key(&id)),
            transient,
            uncounted,
            counted,
            boxes: boxes.clone(),
        };
        let counts = {
            let mut cache = self.status_counts.lock().unwrap();
            match cache.as_ref() {
                Some(c) if !fresh && c.key == key && c.at.elapsed() < STATUS_MAX_AGE => c.counts.clone(),
                _ => {
                    let storage = m.role == Some(Role::Storage);
                    let elsewhere = |h: &Hash| others.iter().any(|p| p.complete.contains(h));
                    let alone = |h: &Hash| {
                        st.blobs.get(h).is_some_and(|b| b.complete)
                            && (st.wanted.contains_key(h) || uncounted && st.mine.contains(h))
                            && !elsewhere(h)
                    };
                    let (shared, only_here, only_here_bytes, last_copies, peer_files) = if storage {
                        // A storage device cannot read chunk lists, so it counts blobs.
                        let last_copies = st.blobs.keys().filter(|h| !st.mine.contains(*h) && alone(h)).count();
                        let peer_files = st.peers.iter().map(|(id, p)| (*id, p.complete.len())).collect();
                        (0, 0, 0, last_copies, peer_files)
                    } else {
                        let me = self.ep.id();
                        let mut shared = 0usize;
                        let mut only_here = 0usize;
                        let mut seen_mine = HashSet::new();
                        let mut covered_mine = HashSet::new();
                        let mut only_here_blobs = HashSet::new();
                        for h in st.index.records.values().flat_map(|r| &r.heads).filter(|h| h.author == me) {
                            let Body::File(f) = &h.body else { continue };
                            if !seen_mine.insert(f.hash) { continue }
                            shared += 1;
                            let mut file_alone = false;
                            st.for_file_blobs(f, |bh, _| {
                                covered_mine.insert(bh);
                                if alone(&bh) {
                                    file_alone = true;
                                    only_here_blobs.insert(bh);
                                }
                            });
                            if file_alone {
                                only_here += 1;
                            }
                        }
                        // Blobs in `mine` without an index record (e.g. direct unit tests).
                        for h in &st.mine {
                            if !covered_mine.contains(h) {
                                shared += 1;
                                if alone(h) {
                                    only_here += 1;
                                    only_here_blobs.insert(*h);
                                }
                            }
                        }
                        let only_here_bytes = only_here_blobs.iter()
                            .map(|h| st.wanted.get(h).copied().unwrap_or_else(|| st.blobs[h].bytes))
                            .sum();

                        // Count last copies per file across other members' heads, history and snapshots.
                        let mut last_copies = 0usize;
                        let mut seen_other = HashSet::new();
                        let mut covered_other = HashSet::new();
                        let mut check_other = |f: &FileBody| {
                            if seen_mine.contains(&f.hash) || !seen_other.insert(f.hash) { return }
                            let mut file_last = false;
                            st.for_file_blobs(f, |bh, _| {
                                covered_other.insert(bh);
                                if !st.mine.contains(&bh) && alone(&bh) {
                                    file_last = true;
                                }
                            });
                            if file_last {
                                last_copies += 1;
                            }
                        };
                        for rec in st.index.records.values() {
                            for h in &rec.heads {
                                if h.author != me && let Body::File(f) = &h.body {
                                    check_other(f);
                                }
                            }
                            for p in &rec.past {
                                check_other(&p.body);
                            }
                        }
                        st.spared.files().for_each(&mut check_other);
                        for snap in st.snapshots.values() {
                            for f in &snap.chunked {
                                check_other(f);
                            }
                        }
                        for h in st.blobs.keys() {
                            if !st.mine.contains(h) && !covered_mine.contains(h) && !covered_other.contains(h) && alone(h) {
                                last_copies += 1;
                            }
                        }

                        // Count complete files per peer across live and historical index files.
                        let mut distinct = HashMap::<Hash, &FileBody>::new();
                        for (path, rec) in &st.index.records {
                            if path.starts_with(TAG_PREFIX) { continue }
                            for f in rec.heads.iter().filter_map(|h| match &h.body { Body::File(f) => Some(f), _ => None })
                                .chain(rec.past.iter().map(|p| &p.body))
                            {
                                distinct.entry(f.hash).or_insert(f);
                            }
                        }
                        for f in st.spared.files() {
                            distinct.entry(f.hash).or_insert(f);
                        }
                        let mut peer_files = HashMap::with_capacity(st.peers.len());
                        for (&id, peer) in &st.peers {
                            let n = distinct.values()
                                .filter(|f| st.all_blobs(f, |h| peer.complete.contains(h)))
                                .count();
                            peer_files.insert(id, n);
                        }
                        (shared, only_here, only_here_bytes, last_copies, peer_files)
                    };
                    // Until what the pool needs is worked out, and again after a change to the
                    // index, a blob that is left out above may still be needed. Eviction waits
                    // for the same, and so does leaving.
                    let empty = st.wanted_empty && st.peers.values().all(|p| p.wanted.is_empty());
                    let unsure = if (st.wanted_known || empty) && st.wanted_generation == st.generation { 0 } else {
                        st.blobs.iter().filter(|(h, b)| b.complete && !elsewhere(h)).count()
                    };
                    let files = if storage { st.wanted.len() } else { tree.file_count() };
                    let used_bytes = st.blobs.values().fold(0u64, |n, b| n.saturating_add(b.bytes));
                    let at_target = |h: &Hash| {
                        let local = usize::from(!uncounted && st.holds_blob(h) && !st.withdrawn.contains_key(h));
                        key.online.iter().filter(|id| st.peers[*id].complete.contains(h))
                            .take(key.target - local).count() + local == key.target
                    };
                    let live: Vec<_> = tree.nodes.values().filter_map(|n| match &n.kind {
                        crate::index::Kind::File(f) => Some(f),
                        _ => None,
                    }).collect();
                    let inventory = if storage {
                        st.wanted_known.then(|| Inventory {
                            held: st.wanted.keys().filter(|h| st.holds_blob(h)).count(),
                            needs_backup: st.wanted.keys().filter(|h| !at_target(h)).count(),
                        })
                    } else {
                        key.readable.then(|| Inventory {
                            held: live.iter().filter(|f| st.all_blobs(f, |h| st.holds_blob(h))).count(),
                            needs_backup: live.iter().filter(|f| !st.all_blobs(f, at_target)).count(),
                        })
                    };
                    // Compare ordinary peers' blob listings to the current tree, without
                    // treating history, list blobs or individual chunks as extra files.
                    // Transient peers give their own count, since their lists can omit caches.
                    let peer_inventory = if key.readable {
                        st.peers.iter().filter(|(_, p)| !p.ann.transient).filter_map(|(&id, p)| {
                            let mut held = 0;
                            for f in &live {
                                if p.complete.contains(&f.hash) && f.is_chunked() && !st.chunks.contains_key(&f.hash) {
                                    return None;
                                }
                                held += usize::from(st.all_blobs(f, |h| p.complete.contains(h)));
                            }
                            Some((id, held))
                        }).collect()
                    } else { HashMap::new() };
                    #[cfg(feature = "service")]
                    let (pool_size, stored_size, holds_bytes, complete) = {
                        let holds_bytes = st.blobs.iter().filter(|(h, _)| st.holds_blob(h))
                            .fold(0u64, |n, (_, b)| n.saturating_add(b.bytes));
                        let stored = || st.current(storage).fold(0u64, |n, (_, s)| n.saturating_add(s));
                        if storage {
                            let complete = st.wanted_known && st.current(storage).all(|(h, _)| st.holds_blob(h));
                            (stored(), None, holds_bytes, complete)
                        } else if key.readable {
                            let size = live.iter().fold(0u64, |n, f| n.saturating_add(f.len()));
                            (size, st.wanted_known.then(stored), holds_bytes, inventory.as_ref().is_some_and(|i| i.held == live.len()))
                        } else {
                            (0, None, holds_bytes, false)
                        }
                    };
                    let copies = compute_copies();
                    let counts = Arc::new(StatusCounts {
                        files,
                        shared,
                        only_here,
                        only_here_bytes,
                        last_copies,
                        unsure,
                        damaged: st.damaged.iter().filter(|h| st.blobs.contains_key(*h)).count(),
                        cached: st.cache_used(),
                        peer_files,
                        inventory,
                        peer_inventory,
                        #[cfg(feature = "service")]
                        pool_size,
                        #[cfg(feature = "service")]
                        stored_size,
                        #[cfg(feature = "service")]
                        copy_progress: copies.as_ref().map(|c| (c.target, c.short_bytes)),
                        copies,
                        #[cfg(feature = "service")]
                        holds_bytes,
                        used_bytes,
                        #[cfg(feature = "service")]
                        complete,
                    });
                    *cache = Some(CachedCounts { key, counts: counts.clone(), at: Instant::now() });
                    counts
                }
            }
        };
        let mut peers: Vec<_> = m
            .view
            .members
            .iter()
            .filter(|(id, _)| **id != self.ep.id() && **id != self.pool)
            .map(|(id, member)| PeerStatus {
                id: id.fmt_short().to_string(),
                name: member.device.name.clone(),
                role: member.role.to_string(),
                puddle: st.peers.get(id).map(|p| PuddleStatus::new(p.ann.puddle.as_ref(), newest)),
                online: st.peers.get(id).is_some_and(Peer::online),
                connection: self.gate.connection(id),
                removable: m.view.may_remove(&self.ep.id(), id),
                withheld: m.view.withheld(id, now),
                removal_undone: m.view.undone.get(id).map(|by| by.iter()
                    .map(|id| m.view.name(id).unwrap_or_else(|| id.fmt_short().to_string())).collect::<Vec<_>>().join(", ")),
                files: counts.peer_files.get(id).copied().unwrap_or(0),
                downloaded: down.get(id).copied().unwrap_or(0),
                keeper: m.view.keeps_copies(id),
                fallback: st.peers.get(id).is_some_and(|p| p.ann.fallback == Some(true)),
                transient: st.peers.get(id).map(|p| p.ann.transient),
                stable: st.peers.get(id).map(|p| p.ann.stable && !p.ann.transient),
                held_files: st.peers.get(id).and_then(|p| {
                    if p.ann.transient { p.ann.held_files.map(|n| n as usize) }
                    else { counts.peer_inventory.get(id).copied() }
                }),
            })
            .collect();
        peers.sort_by(|a, b| (!a.online, &a.name, &a.id).cmp(&(!b.online, &b.name, &b.id)));
        Status {
            puddle: Some(PuddleStatus::new(Some(&local), newest)),
            pid: std::process::id(),
            updated: now,
            transfer: Some(crate::swarm::TransferSample {
                pid: std::process::id(),
                sample: self.started.elapsed().as_millis() as u64,
                downloaded: self.swarm.downloaded_total(),
                downloads: self.swarm.download_progress(),
            }),
            uptime: self.started.elapsed().as_secs(),
            governed: m.view.governed.is_some(),
            pool: self.name.clone(),
            id: self.ep.id().fmt_short().to_string(),
            device: self.device.clone(),
            role: m.role.map(|r| r.to_string()),
            waiting,
            notice: self.notice(&m.view).map(Into::into),
            mount: None,
            mount_on: None,
            mount_error: None,
            files: counts.files,
            conflicts: tree.conflicts.len(),
            shared: counts.shared,
            only_here: counts.only_here,
            only_here_bytes: counts.only_here_bytes,
            last_copies: counts.last_copies,
            unsure: counts.unsure,
            unindexed: self.unindexed.load(Ordering::Relaxed),
            unmerged: 0,
            unavailable: tree.unavailable,
            damaged: counts.damaged,
            cached: counts.cached,
            inventory: counts.inventory.clone(),
            used_bytes: Some(counts.used_bytes),
            room_bytes: self.status_room(counts.cached),
            // Without a limit, the size of the disk is one that every reader of this can hold.
            cache_limit: if self.set.whole_disk() { self.volume().1 } else { self.set.cache_limit() },
            cache_limited: self.set.cache_limited(),
            replicas: m.view.replicas() as usize,
            mode: if m.view.extends() { "extend" } else { "replicate" }.into(),
            availability: if uncounted { "unstable" } else { "stable" }.into(),
            copies: counts.copies.clone(),
            no_room: self.room.lock().unwrap().blobs,
            offload: self.set.offload(),
            recent: self.set.recent(),
            cache_days: self.set.cache_days(),
            fallback: !uncounted && self.set.fallback(),
            settings_damaged: self.set.bad.load(Ordering::Relaxed),
            history_days: m.view.keep().days(),
            deletes_paused,
            overwrites_paused,
            peers,
        }
    }

    pub(crate) fn console_settings(&self) -> Option<crate::orders::DeviceSettings> {
        self.members.read().unwrap().view.governed.as_ref()?.settings.get(&self.ep.id()).cloned()
    }

    #[cfg(any(test, feature = "phone-service"))]
    pub(crate) fn console_pool_id(&self) -> String {
        crate::service::service_pool_id(&self.pool)
    }

    #[cfg(any(test, feature = "phone-service"))]
    pub(crate) fn phone_snapshot(&self, machine_id: &str) -> crate::service::phone::Snapshot {
        use crate::service::{CONSOLE, key_proof_message, service_pool_id};
        let pool = self.service_snapshot();
        let message = key_proof_message("device", CONSOLE, machine_id, &service_pool_id(&pool.pool));
        let proof = data_encoding::HEXLOWER.encode(&self.key.sign(&message).to_bytes());
        crate::service::phone::Snapshot { home: self.set.home.clone(), pool, proof }
    }

    /// Cached summary of this pool for the optional service reporter. Reuses `status_counts`
    /// so gathering a report does not rescan files or blobs.
    #[cfg(feature = "service")]
    pub fn service_snapshot(&self) -> crate::service::PoolSnapshot {
        let counts = {
            let cached = self.status_counts.lock().unwrap().as_ref().map(|c| c.counts.clone());
            match cached {
                Some(c) => c,
                None => {
                    let _ = self.status();
                    self.status_counts.lock().unwrap().as_ref().expect("status populated counts").counts.clone()
                }
            }
        };
        let role = self.role();
        let person = self.members.read().unwrap().view.enrolled.get(&self.ep.id()).map(|&(person, _)| person);
        // Read before the lock below is held: taking it twice can deadlock with a writer.
        let (target, keep, choice) = (self.copies_target(), self.keep_history(), self.members.read().unwrap().view.copy_choice());
        let backup = role == Some(Role::Storage);
        let reported = self.members.read().unwrap().view.governed.as_ref().and_then(|g| {
            let mut settings = g.settings.get(&self.ep.id())?.clone();
            settings.limit = self.set.cache_set();
            settings.mount = self.set.mount();
            // A phone does not keep everything, even if told to.
            if self.set.transient || settings.keep != crate::orders::KeepMode::All {
                settings.keep = if self.set.recent() { crate::orders::KeepMode::Recent } else { crate::orders::KeepMode::Used };
            }
            // A backup server takes no order but one for its own limit, and has no such settings.
            if backup {
                return Some(crate::service::ReportedSettings { settings, can_set_copies: false, history_days: None, short_bytes: None,
                    cache_days: None, offline: None, fallback: None })
            }
            Some(crate::service::ReportedSettings { settings, can_set_copies: true,
                history_days: Some(keep.days().unwrap_or(0)),
                short_bytes: counts.copy_progress.filter(|c| c.0 == target).map(|c| c.1),
                cache_days: (!self.set.transient).then(|| self.set.cache_days()),
                offline: (!self.set.transient).then(|| self.whole_pool_marked()),
                fallback: (!self.set.transient).then(|| self.set.fallback()) })
        });
        let removals = {
            let m = self.members.read().unwrap();
            m.view.governed.is_some().then(|| m.log.removal_orders(&m.view))
        };
        crate::service::PoolSnapshot {
            settings: reported,
            removals,
            pool: self.pool,
            device: self.ep.id(),
            person,
            name: self.name.clone(),
            role,
            size: counts.pool_size,
            stored: counts.stored_size,
            holds: counts.holds_bytes,
            used: counts.used_bytes,
            limit: if self.set.cache_limited() { self.set.cache_limit() } else { 0 },
            offload: self.set.offload(),
            transient: self.set.transient,
            complete: counts.complete && self.unindexed.load(Ordering::Relaxed) == 0,
            capacity: self.keeps_copies().then(|| self.room_for_pool(counts.holds_bytes)),
            copies: Some(choice),
            recovery_unsaved: self.set.home.join("recovery.key").exists(),
        }
    }

    #[cfg(all(test, feature = "service"))]
    pub(crate) fn insert_test_file_for_service(&self, path: &str, body: FileBody, local_complete: bool) {
        let now = now_ms();
        {
            let mut st = self.state.write().unwrap();
            let sealed = body.sealed();
            let hash = body.hash;
            st.index.write(path, self.ep.id(), Body::File(body), now, now);
            if local_complete {
                st.blobs.insert(hash, storage::Item { bytes: sealed, complete: true, used: Instant::now() });
            }
        }
        self.rebuild();
        let _ = self.status();
    }

    #[cfg(all(test, feature = "service"))]
    pub(crate) fn set_storage_wanted_for_service(&self, wanted: &[(Hash, u64)], held: &[Hash], known: bool) {
        {
            let mut st = self.state.write().unwrap();
            st.wanted = wanted.iter().copied().collect();
            st.past.clear();
            st.wanted_known = known;
            st.blobs = Default::default();
            for &h in held {
                let bytes = st.wanted.get(&h).copied().unwrap_or(0);
                st.blobs.insert(h, storage::Item { bytes, complete: true, used: Instant::now() });
            }
        }
        let _ = self.status();
    }
}

#[derive(PartialEq, Eq)]
struct HoldsKey {
    state: u64,
    leaving: bool,
    uncounted: bool,
    list_peers: Vec<EndpointId>,
}

/// A `wanted` listing: the blobs, those only old versions need if that is known, and its root.
struct Wanted {
    blobs: HashMap<Hash, u64>,
    past: Option<HashSet<Hash>>,
    hash: Hash,
}

/// What the last announcement was made of.
#[derive(Default)]
#[allow(clippy::type_complexity)]
struct Published {
    index: Option<(u64, KeyId, Hash)>,
    /// The revision of the saved list of spared versions, and its key.
    spared: Option<(u64, KeyId)>,
    /// Lists the versions that `index` leaves out, if there are any.
    older: Option<Hash>,
    index_blobs: HashSet<Hash>,
    holds: Option<(BTreeMap<Hash, ()>, Vec<Hash>, Hash)>,
    holds_key: Option<HoldsKey>,
    /// What the listing leaves out on purpose.
    withheld: Vec<Hash>,
    holds_blobs: HashSet<Hash>,
    held_files: Option<((u64, u64), u32)>,
    wanted: Option<Wanted>,
    wanted_state: Option<u64>,
    wanted_blobs: HashSet<Hash>,
    /// Every listing blob stored for announcements, and those in the latest one.
    own: HashSet<Hash>,
    current: HashSet<Hash>,
}

/// No status until we hear from a device. A missing version inside it means
/// we heard an announcement from before puddle reported its build.
#[derive(Serialize, Deserialize)]
pub struct PuddleStatus {
    pub version: Option<String>,
    pub build: u64,
    pub older: bool,
}

impl PuddleStatus {
    fn new(puddle: Option<&wire::Puddle>, newest: u64) -> Self {
        let build = puddle.map_or(0, |k| k.build);
        Self {
            version: puddle.map(|k| k.version.clone()),
            build,
            older: puddle.is_none() || (build != 0 && build < newest),
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Status {
    #[serde(default)]
    pub puddle: Option<PuddleStatus>,
    pub pid: u32,
    pub updated: u64,
    #[serde(default)]
    pub transfer: Option<crate::swarm::TransferSample>,
    /// Seconds since the pool started. The first few say little about other members.
    pub uptime: u64,
    pub pool: String,
    /// This device, as other members see it.
    pub id: String,
    pub device: String,
    /// None until this device has been let into the pool.
    pub role: Option<String>,
    /// Why this device is not taking part (yet).
    pub waiting: Option<String>,
    /// Something to know about this device, which takes part all the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// Made in the console, where its devices and their settings are managed.
    #[serde(default)]
    pub governed: bool,
    /// Where the pool is mounted, if it is.
    pub mount: Option<PathBuf>,
    /// Whether `puddle set --mount` has it mounted. It can differ from `mount` for a while, as a
    /// pool in use stays until its files are closed. None if `puddle start` decides, or if this
    /// device cannot read the pool.
    #[serde(default)]
    pub mount_on: Option<bool>,
    /// Why the folder could not be mounted. The pool runs without it, and it is tried again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_error: Option<String>,
    pub files: usize,
    /// Unresolved conflict copies in the mounted tree.
    #[serde(default)]
    pub conflicts: usize,
    pub shared: usize,
    /// Local uploads without another counted copy. Phones require live evidence.
    pub only_here: usize,
    pub only_here_bytes: u64,
    /// Other members' files without another counted copy.
    pub last_copies: usize,
    /// Blobs here that no other device is counted as holding, while it is not yet known which of
    /// them the pool needs. `only_here` and `last_copies` may then miss some. Absent on older daemons.
    #[serde(default)]
    pub unsure: usize,
    /// Files on disk not yet published, or changed since they were published.
    pub unindexed: usize,
    /// Files with a change here that no other member with the key has. Only counted when a
    /// running pool is asked for its status; absent on older daemons.
    #[serde(default)]
    pub unmerged: usize,
    /// Files in the folder that no online member can serve right now.
    pub unavailable: usize,
    /// Copies here that are damaged and wait for a good one from another device.
    #[serde(default)]
    pub damaged: usize,
    pub cached: u64,
    /// All bytes in the blob store for this pool, including own uploads.
    #[serde(default)]
    pub used_bytes: Option<u64>,
    /// Estimated room for more pool data under the cache limit and disk budget.
    #[serde(default)]
    pub room_bytes: Option<u64>,
    #[serde(default)]
    pub inventory: Option<Inventory>,
    pub cache_limit: u64,
    pub replicas: usize,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub availability: String,
    /// Pool-wide storage copy target and progress. Absent on older daemons or while storage lacks a complete wanted list.
    #[serde(default)]
    pub copies: Option<CopiesStatus>,
    /// On a storage device: blobs of current files that do not fit here.
    #[serde(default)]
    pub no_room: usize,
    /// Copies leave this device once a storage device has them.
    #[serde(default)]
    pub offload: bool,
    /// Offload keeps recently used files: the least recently used leave when space is needed.
    #[serde(default)]
    pub recent: bool,
    #[serde(default)]
    pub cache_days: u32,
    /// This device holds copies for the pool only when servers cannot. False while its copies
    /// do not count.
    #[serde(default)]
    pub fallback: bool,
    /// Whether `cache_limit` applies. In recent mode without a limit it does not.
    #[serde(default)]
    pub cache_limited: bool,
    /// `settings.json` cannot be read. The pool goes on with the settings it had, or with the
    /// defaults if it was damaged already when it started.
    #[serde(default)]
    pub settings_damaged: bool,
    /// Days the pool keeps old versions. None means forever.
    pub history_days: Option<u32>,
    /// How many files were deleted here before puddle stopped to ask. None if it did not.
    pub deletes_paused: Option<usize>,
    /// How many files were changed here before puddle stopped to ask. None if it did not.
    #[serde(default)]
    pub overwrites_paused: Option<usize>,
    pub peers: Vec<PeerStatus>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Inventory {
    /// Complete current files, or wanted blobs on a storage device.
    pub held: usize,
    /// Items with at least one blob below the pool target on online stable devices.
    pub needs_backup: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CopiesStatus {
    pub target: u8,
    pub short_bytes: u64,
    /// Files on a readable device, blobs on a storage device.
    pub short_items: usize,
    pub total_capacity: u64,
    pub usable_capacity: u64,
    /// Based on complete copies currently reported by online storage devices.
    pub loss_tolerance: usize,
}

/// Largest amount of distinct data that can have N copies. A box can hold at
/// most one copy of a blob, so total capacity divided by N alone is too high.
fn usable_capacity(mut capacities: Vec<u64>, target: usize) -> u64 {
    if target == 0 || capacities.len() < target { return 0 }
    capacities.sort_unstable_by(|a, b| b.cmp(a));
    let mut left: u128 = capacities.iter().map(|&c| c as u128).sum();
    let mut bound = u128::MAX;
    for removed in 0..target {
        bound = bound.min(left / (target - removed) as u128);
        left -= capacities[removed] as u128;
    }
    bound.min(u64::MAX as u128) as u64
}

#[derive(Serialize, Deserialize)]
pub struct PeerStatus {
    #[serde(default)]
    pub puddle: Option<PuddleStatus>,
    pub id: String,
    pub name: String,
    pub role: String,
    pub online: bool,
    /// Paths selected locally, independent of the last announcement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// Whether this device may remove it.
    pub removable: bool,
    /// Let in against the limits of its invite, so nobody hands it the key.
    #[serde(default)]
    pub withheld: bool,
    /// Who removed it, if that removal does not count and has to be made again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal_undone: Option<String>,
    pub files: usize,
    pub downloaded: u64,
    #[serde(default)]
    pub keeper: bool,
    /// As last announced: it holds copies only when servers cannot.
    #[serde(default)]
    pub fallback: bool,
    #[serde(default)]
    pub transient: Option<bool>,
    #[serde(default)]
    pub stable: Option<bool>,
    #[serde(default)]
    pub held_files: Option<usize>,
}

impl PeerStatus {
    /// What to tell about a device that was removed in vain.
    pub fn warning(&self) -> Option<String> {
        let by = self.removal_undone.as_ref()?;
        let how = if self.removable { "" } else { "--recovery " };
        Some(format!("{} ({}) was removed but is STILL A MEMBER. The removal (signed by: {by}) does not count, because its signer gave the same \
            number to another change, for instance with the recovery code on two devices that were out of contact, or on a copy restored from a \
            backup. It gets no new key from this device, but it can read what is added until the removal is made again: puddle remove {how}{}",
            self.name, self.id, self.id))
    }
}

#[cfg(test)]
fn holder(hash: Hash, transient: bool) -> Peer {
    let key = SecretKey::generate();
    let mut ann = Announcement::new(EndpointAddr::new(key.public()), now_ms(), Hash::new("log"), Hash::new("holds"));
    ann.transient = transient;
    ann.stable = !transient;
    Peer {
        signed: Signed::new(&ann, &key, &key.public()),
        ann, complete: HashSet::from([hash]), partial: HashSet::new(),
        wanted: HashMap::new(), past: None, last_seen: Some(Instant::now()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The console compares this with what the editors say, also while they are all asleep.
    #[cfg(feature = "service")]
    #[test]
    fn a_storage_device_reports_the_size_of_the_current_files_while_every_editor_is_away() {
        let [new, old, disputed] = ["new", "old", "disputed"].map(Hash::new);
        let editor = |past: &[Hash]| Peer {
            wanted: HashMap::from([(new, 10), (old, 200), (disputed, 3000)]), past: Some(past.iter().copied().collect()),
            ..holder(new, false)
        };
        let mut st = State { wanted: HashMap::from([(new, 10), (old, 200), (disputed, 3000), (Hash::new("departed"), 40000)]), ..Default::default() };
        let size = |st: &State, storage| st.current(storage).map(|(_, s)| s).sum::<u64>();
        for past in [&[old, disputed][..], &[old]] {
            st.peers.insert(testing::stranger(), editor(past));
        }
        st.peers.insert(testing::stranger(), holder(new, false));
        st.past = HashSet::from([old, disputed]);
        assert_eq!(size(&st, true), 40010, "while one is online, what was worked out from it counts");
        st.past.clear();
        assert_eq!(size(&st, true), 43210);
        for p in st.peers.values_mut() { p.last_seen = None; }
        assert_eq!(size(&st, true), 43010, "what one of them still needs is not old");
        assert_eq!(size(&st, false), 43210, "another device works it out from the files");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_new_files_wait_during_a_bulk_import() {
        let solo = testing::Solo::new("gather").await;
        let core = solo.core.clone();
        let until = async |what: &str, secs, done: &dyn Fn() -> bool| {
            let end = Instant::now() + Duration::from_secs(secs);
            while !done() {
                assert!(Instant::now() < end, "{what}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        // As while many files are being shared: others wait, and the list goes on changing. Said
        // again and again, because each scan of the work folder finds that there are none. In a
        // thread of its own, which goes on when the machine is busy.
        let (c, (done, ended)) = (core.clone(), std::sync::mpsc::channel::<()>());
        let adding = std::thread::spawn(move || {
            while ended.recv_timeout(Duration::from_millis(5)) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                c.unindexed.store(1000, Ordering::Relaxed);
                c.change(|index, me, now| { index.write("new", me, Body::Dir, now, now); true });
                c.publish.notify_one();
            }
        });
        let (now, published) = (|| core.state.read().unwrap().generation, || core.state.read().unwrap().published);
        let announced = || core.announced.load(Ordering::Relaxed);
        // The next wait begins right after an announcement. On a busy machine the list may not
        // change for a moment, which ends one early.
        let begin = async || {
            for _ in 0..5 {
                let before = announced();
                until("a long import is announced too", 30, &|| announced() != before).await;
                let at = announced();
                tokio::time::sleep(Duration::from_secs(2)).await;
                if announced() == at { return }
            }
            panic!("new files do not wait");
        };
        // Otherwise it would take another eight seconds.
        begin().await;
        core.edit(|index, me, now| index.write("gone", me, Body::Deleted, now, now));
        let deleted = now();
        until("a deletion does not wait", 5, &|| published() >= deleted).await;
        begin().await;
        let log = core.members.read().unwrap().log.clone();
        core.merge_members(&log).unwrap();
        let changed = now();
        until("a change of the members does not wait", 5, &|| published() >= changed).await;
        begin().await;
        let before = announced();
        core.farewell().await;
        until("leaving does not wait", 5, &|| announced() != before).await;
        drop(done);
        adding.join().unwrap();
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn more_holders_alone_do_not_make_this_device_work_everything_out_again() {
        let solo = testing::Solo::new("holders").await;
        let core = solo.core.clone();
        solo.share("f", b"contents").await;
        let bob = Config::new(core.pool, "test".into(), "bob".into());
        core.change_members(|log, _| log.add(&core.key, bob.as_device(), Role::Storage, now_ms())).unwrap();
        let id = bob.key().public();
        // His listings are in the store already, so nothing has to be fetched.
        let log = core.members.read().unwrap().log.encode();
        let hear = async |names: &[&str]| {
            let mut own = HashSet::new();
            let complete: BTreeMap<Hash, ()> = names.iter().map(|n| (Hash::new(n), ())).collect();
            let root = core.store_root(wire::split(&complete), &mut own).await.unwrap().0;
            let holds = core.store_own(postcard::to_stdvec(&Holds { complete: root, partial: vec![] }).unwrap(), &mut own).await.unwrap();
            let log = core.store_own(log.clone(), &mut own).await.unwrap();
            let mut ann = Announcement::new(EndpointAddr::new(id), core.tick(), log, holds);
            (ann.stable, ann.capacity, ann.cancelled) = (true, Some(1 << 30), Some(vec![]));
            let seq = ann.seq;
            core.accept(Signed::new(&ann, &bob.key(), &core.pool), true, vec![]);
            let end = Instant::now() + Duration::from_secs(20);
            while core.state.read().unwrap().peers.get(&id).is_none_or(|p| p.ann.seq != seq || p.complete.len() != names.len()) {
                assert!(Instant::now() < end, "the listing was not loaded");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let refreshes = || core.refreshes.load(Ordering::Relaxed);
        hear(&["a"]).await;
        solo.quiet().await;
        let before = refreshes();
        hear(&["a", "b"]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(refreshes(), before);
        // A copy that went away can make a file unavailable.
        hear(&["b"]).await;
        let end = Instant::now() + Duration::from_secs(20);
        while refreshes() == before {
            assert!(Instant::now() < end, "a lost copy was not noticed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        solo.end().await;
    }

    #[test]
    fn bulk_publications_are_bounded_and_flush_the_last_generation() {
        let mut published = Vec::new();
        let (mut waited, mut previous) = (Duration::ZERO, 0);
        for generation in (1..=43).chain([43]) {
            waited += Duration::from_millis(500);
            if !Core::batching_import(waited, 1000, previous, generation) {
                published.push(generation);
                waited = Duration::ZERO;
            }
            previous = generation;
        }
        assert_eq!(published, [20, 40, 43]);
        let short = Duration::from_millis(500);
        assert!(Core::batching_import(short, 1000, 0, 1));
        assert!(!Core::batching_import(short, 1, 0, 1));
        // On a busy machine one interval can take much longer than it should.
        assert!(!Core::batching_import(GATHER_MAX, 1000, 0, 1));
    }

    #[test]
    fn unequal_boxes_cannot_hold_two_copies_of_one_blob() {
        assert_eq!(usable_capacity(vec![10, 1, 1], 2), 2);
        assert_eq!(usable_capacity(vec![3, 3, 3], 2), 4);
        assert_eq!(usable_capacity(vec![5, 5], 2), 5);
        assert_eq!(usable_capacity(vec![100], 2), 0);
        assert_eq!(usable_capacity(vec![9, 2, 1], 1), 12);
    }

    #[test]
    fn transient_copies() {
        let h = Hash::new("photo");
        for (phones, macs, expected) in [(0, 0, 0), (1, 0, 0), (1, 1, 1), (2, 0, 0), (2, 1, 1), (0, 2, 2)] {
            let mut st = State::default();
            for i in 0..phones + macs {
                let p = holder(h, i < phones);
                st.peers.insert(p.ann.addr.id, p);
            }
            assert_eq!(st.copies(st.peers.values(), &h).count(), expected, "{phones} phones, {macs} Macs");
            assert_eq!(st.list_blob(&h, false), macs == 0);
        }
    }

    #[test]
    fn transient_lists_again_when_holder_goes_away() {
        let h = Hash::new("photo");
        let mut st = State::default();
        let p = holder(h, false);
        let id = p.ann.addr.id;
        st.peers.insert(id, p);
        assert!(!st.list_blob(&h, false));
        st.unconfirmed.insert(id, 3);
        st.confirmed(id, 2);
        assert!(st.list_blob(&h, false) && st.list_blob(&h, true));
        assert!(!st.backed_up(&h));
        st.confirmed(id, 3);
        assert!(!st.list_blob(&h, false));
        st.peers.get_mut(&id).unwrap().last_seen = Some(Instant::now() - wire::OFFLINE_AFTER);
        assert!(st.list_blob(&h, false));
        assert!(!st.backed_up(&h));
        assert!(!st.list_blob(&h, true), "final announcement");
        st.peers.get_mut(&id).unwrap().last_seen = None;
        assert!(st.list_blob(&h, true), "only heard about it second hand");
        let p = st.peers.get_mut(&id).unwrap();
        p.last_seen = Some(Instant::now());
        p.partial.insert(h);
        p.complete.clear();
        assert!(st.list_blob(&h, false), "a partial copy cannot take over");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_repeated_announcement_does_not_bring_a_device_back() {
        let solo = testing::Solo::new("replay").await;
        let core = &solo.core;
        let (key, photo) = (SecretKey::generate(), Hash::new("photo"));
        let id = key.public();
        // Last heard from a month ago, then lost.
        let mut ann = Announcement::new(EndpointAddr::new(id), now_ms() - 30 * 86_400_000, Hash::new("log"), Hash::new("holds"));
        (ann.stable, ann.capacity, ann.cancelled) = (true, Some(1 << 30), Some(vec![]));
        let old = Signed::new(&ann, &key, &core.pool);
        core.state.write().unwrap().peers
            .insert(id, Peer { ann: ann.clone(), signed: old.clone(), last_seen: None, ..holder(photo, false) });
        let counts = || {
            let st = core.state.read().unwrap();
            (st.peers[&id].online(), st.backed_up_by_n(&photo, &HashSet::from([id]), 1))
        };
        // Any other member sends the same signed bytes again, marked as live.
        core.accept(old, true, vec![]);
        assert_eq!(counts(), (false, false), "(online, counts as a copy)");
        ann.seq += 1;
        core.accept(Signed::new(&ann, &key, &core.pool), false, vec![]);
        assert_eq!(counts(), (false, false), "second-hand");
        core.accept(Signed::new(&ann, &key, &core.pool), true, vec![]);
        assert_eq!(counts(), (false, false), "the same one again");
        ann.seq += 1;
        core.accept(Signed::new(&ann, &key, &core.pool), true, vec![]);
        assert_eq!(counts(), (true, true));
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn announcements_of_strangers_leave_nothing_behind() {
        let solo = testing::Solo::new("strangers").await;
        for _ in 0..20 {
            let key = SecretKey::generate();
            let ann = Announcement::new(EndpointAddr::new(key.public()), now_ms(), Hash::new("log"), Hash::new("holds"));
            assert!(solo.core.load_peer(&ann, false, vec![]).await.is_err());
        }
        let st = solo.core.state.read().unwrap();
        assert!(st.tried.is_empty() && st.peers.is_empty() && st.kept.is_empty());
        drop(st);
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_list_over_the_limits_does_not_stop_the_pool_or_leaving() {
        let solo = testing::Solo::new("heads").await;
        solo.share("good", b"good").await;
        let head = |k| crate::index::Head {
            vv: crate::index::Vv::from([(k, 1)]), mtime: 1, time: 1, author: testing::stranger(), body: Body::Deleted,
        };
        let many = |from: u64| Record { heads: (from..from + 1024).map(head).collect(), past: vec![] };
        solo.receive("p", many(1));
        solo.receive("p", many(5000));
        assert_eq!(solo.core.state.read().unwrap().index.records["p"].heads.len(), 1024, "refused");
        // An earlier version took it over.
        {
            let mut st = solo.core.state.write().unwrap();
            st.index.records.get_mut("p").unwrap().heads.extend(many(5000).heads);
            st.generation += 1;
        }
        solo.core.publish.notify_one();
        solo.published().await;
        let solo = solo.restart().await.unwrap();
        assert!(solo.core.state.read().unwrap().index.records["p"].heads.len() <= 1024);
        solo.published().await;
        let home = solo.stop().await;
        let dest = home.join("exported");
        std::fs::create_dir(&dest).unwrap();
        export(&home, &dest, &Config::load_with(&home, None).unwrap()).await.unwrap();
        assert_eq!(std::fs::read(dest.join("good")).unwrap(), b"good");
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn compare_known_builds_even_when_the_version_is_the_same() {
        let mut puddle = wire::Puddle::local();
        puddle.build = 123;
        assert!(PuddleStatus::new(Some(&puddle), 124).older);
        assert!(!PuddleStatus::new(Some(&puddle), 123).older);
        puddle.build = 0;
        assert!(!PuddleStatus::new(Some(&puddle), 124).older);
        assert!(PuddleStatus::new(None, 0).older);
    }

    #[test]
    fn one_wrong_clock_decides_nothing() {
        let (now, year) = (1_790_000_000_000, 365 * 24 * 3600 * 1000);
        // Edits: a clock that is behind follows the others, unless only one is ahead.
        assert_eq!(at_least(5_000, vec![now, now - 1]), now - 1);
        assert_eq!(at_least(now, vec![now + year, now - 1, now - 2]), now);
        assert_eq!(at_least(5_000, vec![now]), now);
        assert_eq!(at_least(now, vec![]), now);
        // The only other member may be wrong too.
        assert_eq!(at_least(now, vec![now + 5]), now + 5);
        assert_eq!(at_least(now, vec![u64::MAX]), now + year);
        assert_eq!(agreed(now, vec![u64::MAX], false), Some(now));
        // Expiry: only when others agree that it is this late.
        assert!(agreed(now + year, vec![now, now - 1], false).unwrap() < now + year);
        assert!(agreed(now, vec![now + year, now], false).unwrap() <= now);
        assert_eq!(agreed(now, vec![], false), None);
        assert_eq!(agreed(now, vec![], true), Some(now));
    }

    #[test]
    fn a_clock_far_behind_goes_on_from_the_last_change() {
        let (me, other) = (SecretKey::generate().public(), SecretKey::generate().public());
        let (day, built) = (crate::share::DAY, 1_790_000_000_000);
        let mut index = Index::default();
        index.write("a", me, Body::Dir, 1, built + 30 * day);
        index.write("b", other, Body::Dir, 1, built + 40 * day);
        index.write("c", me, Body::Dir, 1, u64::MAX - 5);
        assert_eq!(resume_at(&index, me, 5_000, built), Some(built + 30 * day));
        assert_eq!(resume_at(&Index::default(), me, 5_000, built), Some(built));
        assert_eq!(resume_at(&index, me, built + day, built), None, "it may be right");
    }

    #[tokio::test]
    async fn loading_sets_a_clock_far_behind() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-test-clock-{:016x}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("board".into()), None)?;
        let open = async || {
            let set = Settings::new(home.clone(), crate::layout::work(&home)?, RelayMode::Disabled, Discovery::default(), Default::default());
            let (_tx, mut stop) = watch::channel(false);
            start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")
        };
        let core = open().await?;
        let last = now_ms() + 30 * crate::share::DAY;
        core.clock.store(last, Ordering::Relaxed);
        core.edit(|index, me, now| index.write("d", me, Body::Dir, now, now));
        core.stop(Instant::now() + Duration::from_secs(10)).await;
        drop(core);

        TEST_NOW.set(Some(5_000));
        let core = open().await?;
        assert!(core.state.read().unwrap().index.records.contains_key("d"));
        assert!(core.edit_time() > last, "changes would be dated to 1970");
        core.stop(Instant::now() + Duration::from_secs(10)).await;
        TEST_NOW.set(None);
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn history_is_shown_in_full_until_the_time_is_confirmed() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-test-history-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&home)?;
        let root = SecretKey::generate();
        let [alice, bob] = ["alice", "bob"].map(|n| Config::new(root.public(), "test".into(), n.into()));
        let now = now_ms();
        let (mut log, _) = Log::create(&root, alice.as_device(), now)?;
        log.add(&root, bob.as_device(), Role::Editor, now + 1)?;
        alice.init(&home, &log)?;
        let set = Settings::new(home.clone(), crate::layout::work(&home)?, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")?;
        let long_ago = now - 200 * crate::share::DAY;
        core.edit(|index, me, _| {
            for text in ["old", "new"] {
                let body = FileBody::new(Hash::new(text), 3, [5; 32], *blake3::hash(text.as_bytes()).as_bytes(), false);
                index.write("f", me, Body::File(body), long_ago, long_ago);
            }
        });
        let versions = async || match core.history("f", 0, 10).await.unwrap() {
            control::History::File { versions, .. } => versions.len(),
            _ => 0,
        };
        assert_eq!((core.history_time(), versions().await), (0, 2), "nobody can confirm the time");

        let id = bob.key().public();
        let ann = Announcement::new(EndpointAddr::new(id), now_ms(), Hash::new("l"), Hash::new("h"));
        core.state.write().unwrap().peers.insert(id, Peer {
            signed: Signed::new(&ann, &bob.key(), &root.public()),
            ann,
            complete: HashSet::new(),
            partial: HashSet::new(),
            wanted: HashMap::new(),
            past: None,
            last_seen: Some(Instant::now()),
        });
        assert!(core.history_time() >= now);
        assert_eq!(versions().await, 1, "the other one has expired");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    #[test]
    fn a_restored_copy_counts_its_writes_under_a_new_name() {
        let dir = std::env::temp_dir().join(format!("puddle-test-life-{:016x}", rand::random::<u64>()));
        let (home, backup) = (dir.join("home"), dir.join("backup"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir(&backup).unwrap();
        let slot = write_slot(&home).unwrap();
        assert_eq!(write_slot(&home).unwrap(), slot);
        assert!(!home.join(RESTORED_FILE).exists(), "neither a new home nor a restart is a copy");
        // `cp -p` keeps the times, as Time Machine and rsync do.
        let copy = |from: &std::path::Path, to: &std::path::Path| {
            std::fs::remove_file(to.join("life.json")).ok();
            let done = std::process::Command::new("cp").arg("-p").arg(from.join("life.json")).arg(to).status().unwrap();
            assert!(done.success());
        };
        copy(&home, &backup);
        copy(&backup, &home);
        let new = write_slot(&home).unwrap();
        assert_ne!(new, slot);
        assert!(home.join(RESTORED_FILE).exists());
        assert_eq!(write_slot(&home).unwrap(), new);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn offload_modes_decide_what_recent_and_limits_mean() {
        let home = std::env::temp_dir().join(format!("puddle-test-modes-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&home).unwrap();
        // (offload, recent, cache limited, uncounted) for a computer and a phone.
        let mode = |saved: settings::Saved, transient: bool| {
            let mut set = Settings::new(home.clone(), home.clone(), RelayMode::Disabled, Discovery::default(), saved);
            set.transient = transient;
            (set.offload(), set.recent(), set.cache_limited(), set.uncounted())
        };
        let recent = settings::Offload::Recent.saved();
        assert_eq!(mode(Default::default(), false), (false, false, true, false));
        assert_eq!(mode(settings::Offload::On.saved(), false), (true, false, true, true));
        assert_eq!(mode(recent, false), (true, true, false, true));
        assert_eq!(mode(settings::Saved { cache: Some(1 << 20), ..recent }, false), (true, true, true, true));
        assert_eq!(mode(settings::Saved { recent: Some(true), ..Default::default() }, false), (false, false, true, false), "recent alone means off");
        assert_eq!(mode(settings::Saved { cache: Some(settings::DEFAULT_CACHE), ..recent }, true), (true, true, true, true));
        let timed = settings::Saved { cache_days: Some(7), ..Default::default() };
        assert_eq!(mode(timed, false), (false, false, true, true));
        assert_eq!(mode(settings::Saved { cache_days: Some(3), ..timed }, false), (false, false, true, false));
        let mut storage = Settings::new(home.clone(), home.clone(), RelayMode::Disabled, Discovery::default(),
            settings::Saved { cache_days: Some(7), ..recent });
        storage.transient = true;
        assert_eq!(storage.cache_days(), 0);
        storage.transient = false;
        assert_eq!(storage.cache_days(), 7);
        storage.storage.store(true, Ordering::Relaxed);
        assert_eq!(storage.cache_days(), 0);
        assert!(!storage.uncounted());
        assert_eq!((storage.offload(), storage.recent()), (false, false), "a storage device ignores offload");
        assert_eq!((storage.cache_limit(), storage.cache_limited()), (settings::DEFAULT_CACHE, true));
        storage.keeps_all.store(true, Ordering::Relaxed);
        assert_eq!((storage.cache_limit(), storage.cache_limited()), (u64::MAX, false), "no limit was set in the console");
        storage.saved.write().unwrap().cache = Some(1 << 20);
        assert_eq!((storage.cache_limit(), storage.cache_limited()), (1 << 20, true));
        std::fs::remove_dir_all(&home).ok();
    }

    #[tokio::test]
    async fn ordinary_moves_match_rebuilding_without_a_pass_per_move() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-moves-{:016x}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let set = Settings::new(home.clone(), crate::layout::work(&home)?, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        let h = Hash::new("file");
        core.state.write().unwrap().blobs.insert(h, storage::Item { bytes: 1, complete: true, used: Instant::now() });
        core.put_link("f0", FileBody::new(h, 1, [1; 32], [2; 32], false));
        let generation = core.state.read().unwrap().generation;
        for i in 0..100 { core.delete(&format!("temp{i}")); }
        assert_eq!(core.state.read().unwrap().generation, generation);
        let before = REBUILDS.with(|n| n.get());
        for i in 0..64 {
            core.rename(&format!("f{i}"), &format!("f{}", i + 1));
            let tree = core.tree.read().unwrap();
            let st = core.state.read().unwrap();
            let full = Tree::build(&st.index.records, &Core::missing(&st), &tree, now_ms());
            assert_eq!(tree.nodes, full.nodes);
            assert_eq!(tree.unavailable, full.unavailable);
            assert_eq!(tree.conflicts, full.conflicts);
        }
        assert_eq!(REBUILDS.with(|n| n.get()), before);
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    #[tokio::test]
    async fn status_counts_update_on_state_write_and_peer_timeout() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-status-cache-{:016x}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("phone".into()), None)?;
        let work = crate::layout::work(&home)?;
        let mut set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        set.transient = true;
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();

        let h1 = Hash::new("first");
        let h2 = Hash::new("second");
        let signer = SecretKey::generate();
        let peer_id = {
            let mut st = core.state.write().unwrap();
            st.blobs.insert(h1, storage::Item { bytes: 100, complete: true, used: Instant::now() });
            st.wanted.insert(h1, 100);
            st.mine.insert(h1);
            let mut p = holder(h1, false);
            p.ann.addr.id = signer.public();
            p.ann.cancelled = Some(vec![]);
            p.ann.capacity = Some(1 << 30);
            p.signed = Signed::new(&p.ann, &signer, &core.pool);
            // Still online now, but crosses OFFLINE_AFTER soon without any write to State.
            p.last_seen = Some(Instant::now() - wire::OFFLINE_AFTER + Duration::from_secs(2));
            let id = p.ann.addr.id;
            st.peers.insert(id, p);
            id
        };

        // Peer is online and holds h1, so nothing is only_here; second call hits the cache.
        let s1 = core.status();
        assert_eq!((s1.only_here, s1.only_here_bytes, s1.cached), (0, 0, 100));
        let version = || TrackedRead::version(&core.state.read().unwrap());
        let (before, cached_at) = (version(), core.status_counts.lock().unwrap().as_ref().unwrap().at);
        let cached = core.status_counts.lock().unwrap().as_ref().unwrap().counts.clone();
        let echo = core.state.read().unwrap().peers[&peer_id].signed.clone();
        core.accept(echo, false, vec![peer_id]);
        let mut heartbeat = core.state.read().unwrap().peers[&peer_id].ann.clone();
        heartbeat.seq += 1;
        core.accept(Signed::new(&heartbeat, &signer, &core.pool), false, vec![peer_id]);
        assert_eq!(core.state.read().unwrap().peers[&peer_id].ann.seq, heartbeat.seq);
        assert_eq!(version(), before);
        let s2 = core.status();
        assert!(Arc::ptr_eq(&cached, &core.status_counts.lock().unwrap().as_ref().unwrap().counts) || version() != before);
        assert_eq!(s2.copies, cached.copies);
        assert_eq!(s2.only_here, 0);
        let still_at = core.status_counts.lock().unwrap().as_ref().unwrap().at;
        // The pool's own loops run too, and may have written in between.
        assert!(still_at == cached_at || version() != before, "counted again with nothing changed");

        // Fresh status bypasses the cache.
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(core.fresh_status().copies, s2.copies);
        assert!(core.status_counts.lock().unwrap().as_ref().unwrap().at > cached_at);

        // Any write to State invalidates immediately.
        {
            let mut st = core.state.write().unwrap();
            st.blobs.insert(h2, storage::Item { bytes: 250, complete: true, used: Instant::now() });
            st.wanted.insert(h2, 250);
            st.mine.insert(h2);
            st.damaged.insert(h2);
        }
        let s3 = core.status();
        assert_eq!((s3.only_here, s3.only_here_bytes, s3.damaged, s3.cached), (1, 250, 1, 350));

        // The peer goes offline as time passes, without a write to State.
        let deadline = Instant::now() + Duration::from_secs(10);
        while core.state.read().unwrap().peers[&peer_id].online() {
            assert!(Instant::now() < deadline, "peer never went offline");
            std::thread::sleep(Duration::from_millis(20));
        }
        let s4 = core.status();
        assert_eq!((s4.only_here, s4.only_here_bytes), (2, 350));

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    /// A storage device cannot read chunk lists, so its counts are of blobs, as they always were.
    /// The Mac app reads these numbers, so their meaning must not change silently.
    #[tokio::test(flavor = "multi_thread")]
    async fn storage_status_counts_blobs() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-status-storage-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let root = SecretKey::generate();
        let alice_cfg = Config::new(root.public(), "test".into(), "alice".into());
        let box_cfg = Config::new(root.public(), "test".into(), "box".into());
        let now = now_ms();
        let (mut log, _) = Log::create(&root, alice_cfg.as_device(), now)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 1)?;
        box_cfg.init(&dir, &log)?;

        let work = crate::layout::work(&dir)?;
        let set = Settings::new(dir.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&dir, None)?, set, &mut stop).await?.context("stopped")?;

        // A movie of 12 MiB (a list and two chunks) and a note of 5 bytes, all made by alice.
        let (list_h, c1, c2, note_h) = (Hash::new("movie-list"), Hash::new("movie-1"), Hash::new("movie-2"), Hash::new("note"));
        let list_key = crypto::chunk_list_key(&[4; 32], &[8; 32], 256, &[7; 32], 12 << 20);
        let movie = FileBody::new(list_h, 256, list_key, [7; 32], false);
        let note = FileBody::new(note_h, 5, [5; 32], [9; 32], false);
        let alice = alice_cfg.key().public();
        {
            let mut st = core.state.write().unwrap();
            st.index.write("movie.bin", alice, Body::File(movie), now, now);
            st.index.write("note.txt", alice, Body::File(note), now, now);
            st.chunks.insert(list_h, vec![(c1, 6 << 20), (c2, 6 << 20)]);
            for (h, bytes) in [(list_h, 256), (c1, 6 << 20), (c2, 6 << 20), (note_h, 5)] {
                st.blobs.insert(h, storage::Item { bytes, complete: true, used: Instant::now() });
            }
            // Alice wants all of it, and has the whole movie and not the note.
            let mut ann = Announcement::new(EndpointAddr::new(alice), now_ms(), Hash::new("l"), Hash::new("h"));
            ann.free = 0;
            ann.stable = true;
            ann.capacity = Some(1 << 30);
            let wanted = HashMap::from([(list_h, 256), (c1, 6 << 20), (c2, 6 << 20), (note_h, 5)]);
            let alice_key = alice_cfg.key();
            st.peers.insert(alice, Peer {
                signed: Signed::new(&ann, &alice_key, &root.public()),
                ann,
                complete: HashSet::from([list_h, c1, c2]),
                partial: HashSet::new(),
                wanted,
                past: None,
                last_seen: Some(Instant::now()),
            });
        }
        core.refresh_wanted().await;

        let s = core.fresh_status();
        assert_eq!(s.files, 4, "every blob wanted here: the list, two chunks and the note");
        assert_eq!(s.last_copies, 1, "only the note has no other copy");
        let alice_status = s.peers.iter().find(|p| p.name == "alice").unwrap();
        assert_eq!(alice_status.files, 3, "alice holds three blobs");

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test]
    async fn collecting_nothing_writes_nothing() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-collect-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let db = dir.join("blobs.db");
        let mut opts = Options::new(&dir);
        opts.gc = Some(collect_every(Duration::from_millis(50)));
        let store: Store = FsStore::load_with_opts(db.clone(), opts).await?.into();
        let kept = store.blobs().add_bytes("kept").with_named_tag("kept").await?.hash;
        let garbage = store.blobs().add_bytes("garbage").temp_tag().await?;
        let hash = garbage.hash();
        assert!(store.blobs().has(hash).await?);
        drop(garbage);
        tokio::time::timeout(Duration::from_secs(20), async {
            while store.blobs().has(hash).await? { tokio::time::sleep(Duration::from_millis(20)).await }
            anyhow::Ok(())
        }).await??;
        // The write that removed it stays open for up to half a second.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let written = || std::fs::metadata(&db).unwrap().modified().unwrap();
        let before = written();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(written(), before, "wrote to the database with nothing to collect");
        assert!(store.blobs().has(kept).await? && store.blobs().has(Hash::EMPTY).await?);
        store.shutdown().await?;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test]
    async fn heartbeats_do_not_rewrite_the_list_of_peers() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let home = std::env::temp_dir().join(format!("puddle-peers-{}", rand::random::<u64>()));
        let work = crate::layout::work(&home)?;
        crate::create_pool(&home, None, "test", Some("one".into()), None)?;
        let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")?;
        let key = SecretKey::generate();
        let hear = |seq: u64, free: u64, holds: &str| {
            let mut ann = Announcement::new(EndpointAddr::new(key.public()), seq, Hash::new("log"), Hash::new(holds));
            ann.free = free;
            let signed = Signed::new(&ann, &key, &core.pool);
            core.state.write().unwrap().peers.insert(key.public(), Peer { ann, signed, ..holder(Hash::new("x"), false) });
        };
        let file = || std::fs::metadata(home.join("peers.bin")).unwrap().ino();
        let saved = || saved_peers(&home).unwrap()[0].open(&core.pool).unwrap();
        hear(1, 10, "a");
        core.save_changed_peers();
        let first = file();
        hear(2, 20, "a");
        core.save_changed_peers();
        assert!(file() == first && saved().seq == 1, "rewritten for a heartbeat");
        hear(3, 20, "b");
        core.save_changed_peers();
        assert_eq!((saved().seq, saved().holds), (3, Hash::new("b")));
        // Its times must not get too old, and stopping always saves the latest.
        hear(4, 20, "b");
        core.saved_peers.lock().unwrap().as_mut().unwrap().1 -= PEERS_SAVED_AFTER;
        core.save_changed_peers();
        assert_eq!(saved().seq, 4);
        hear(5, 20, "b");
        core.save_peers();
        assert_eq!(saved().seq, 5);
        core.state.write().unwrap().peers.clear();
        core.save_changed_peers();
        assert!(saved_peers(&home).unwrap().is_empty(), "a removed device stays in the list");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn status_reports_damaged_settings() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-bad-settings-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&home)?;
        let root = SecretKey::generate();
        let alice = Config::new(root.public(), "test".into(), "alice".into());
        alice.init(&home, &Log::create(&root, alice.as_device(), now_ms())?.0)?;
        // As a power cut can leave it.
        std::fs::write(home.join("settings.json"), b"")?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")?;
        assert!(core.fresh_status().settings_damaged);
        std::fs::remove_file(home.join("settings.json"))?;
        core.set.reload();
        assert!(!core.fresh_status().settings_damaged);
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn a_list_is_kept_and_read_bucket_by_bucket() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-buckets-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&home)?;
        let root = SecretKey::generate();
        let [alice, bob] = ["alice", "bob"].map(|n| Config::new(root.public(), "test".into(), n.into()));
        let (mut log, _) = Log::create(&root, alice.as_device(), now_ms())?;
        log.add(&root, bob.as_device(), Role::Editor, now_ms())?;
        alice.init(&home, &log)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")?;

        // Bob lists what alice has. One part of it is the same as a part merged before, and
        // another is gone.
        for name in ["one", "two", "three", "four", "five", "six"] {
            core.edit(|index, me, now| index.write(name, me, Body::Dir, now, now));
        }
        let (pool_key_id, pool_key) = core.pool_key().context("no key")?;
        let key = listing_key(&pool_key);
        let parts = core.state.read().unwrap().index.encode(16);
        let mut root_of = Root { buckets: Vec::new() };
        for part in parts {
            root_of.buckets.push(match part {
                Some(part) => Some(core.store.blobs().add_bytes(crypto::seal_bytes(&key, b"index", &part))
                    .with_named_tag("test/bucket").await.map(|t| t.hash)?),
                None => None,
            });
        }
        let merged = root_of.buckets.iter().flatten().next().copied().context("empty")?;
        let mut keep = HashSet::new();
        let owner = bob.key().public();
        core.buckets(&root_of, &[], &owner, &mut keep, MAX_INDEX, |h| *h != merged, |_, _| Ok(())).await?;
        assert!(core.tagged(&format!("peer/{owner}/")).await.contains(&merged), "a part merged before is not kept");

        let lost = crate::index::bucket("one", 16);
        let in_lost = ["one", "two", "three", "four", "five", "six"].iter()
            .filter(|n| crate::index::bucket(n, 16) == lost).count();
        root_of.buckets[lost] = Some(Hash::new("gone"));
        let list = core.store.blobs().add_bytes(postcard::to_stdvec(&root_of)?).with_named_tag("test/root").await?.hash;
        let mut ann = Announcement::new(EndpointAddr::new(owner), now_ms(), Hash::new("log"), Hash::new("holds"));
        ann.index = Some((pool_key_id, list));
        core.state.write().unwrap().peers.insert(owner, Peer {
            signed: Signed::new(&ann, &bob.key(), &root.public()), ann, complete: HashSet::new(),
            partial: HashSet::new(), wanted: HashMap::new(), past: None, last_seen: Some(Instant::now()),
        });
        assert_eq!(core.unmerged().await, in_lost);
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn a_recovery_that_cannot_be_saved_adds_no_admin() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-recover-{}", rand::random::<u64>()));
        let (home, taken, fresh) = (dir.join("alice"), dir.join("taken"), dir.join("fresh"));
        std::fs::create_dir_all(&home)?;
        let root = SecretKey::generate();
        let alice = Config::new(root.public(), "test".into(), "alice".into());
        alice.init(&home, &Log::create(&root, alice.as_device(), now_ms())?.0)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")?;
        Config::new(SecretKey::generate().public(), "other".into(), "x".into()).save(&{
            std::fs::create_dir_all(&taken)?;
            taken.clone()
        })?;
        let recover = async |into: &std::path::Path| {
            let mut cfg = Config::new(root.public(), "test".into(), "new".into());
            cfg.peers = crate::config::Ticket::decode(&core.ticket(None).encode())?.peers;
            join::recover(&cfg, into, &root, RelayMode::Disabled, Discovery::default()).await
        };
        let members = || core.members.read().unwrap().view.members.len();
        let before = members();
        let refused = recover(&taken).await.unwrap_err().to_string();
        assert!(refused.contains("already have a pool"), "{refused}");
        assert_eq!(members(), before, "the others heard of an admin that was never saved");
        // One that gets no answer leaves nothing behind.
        let nobody = dir.join("none/home");
        let cfg = Config::new(root.public(), "test".into(), "new".into());
        assert!(join::recover(&cfg, &nobody, &root, RelayMode::Disabled, Discovery::default()).await.is_err());
        assert!(!dir.join("none").exists());
        recover(&fresh).await?;
        assert_eq!(members(), before + 1);
        // With nobody removed, looking for removed members changes nothing.
        let version = || TrackedRead::version(&core.state.read().unwrap());
        let before_release = version();
        core.release_removed().await;
        assert_eq!(version(), before_release);
        // A removed member's listings are let go of.
        let gone = SecretKey::generate().public();
        let listing = Hash::new("a listing");
        core.keep_listing(listing, &gone, &mut HashSet::new()).await?;
        core.state.write().unwrap().kept.insert(gone, HashSet::from([listing]));
        core.release_removed().await;
        assert!(core.tagged(&format!("peer/{gone}/")).await.is_empty());
        // It was never heard from, so whether it changed anything is not known.
        let code = crypto::recovery_encode(&root.to_bytes());
        let (_, unseen) = core.remove_member("new", Some(code.to_string()))?;
        assert!(unseen);
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test]
    async fn a_device_whose_lists_are_gone_is_still_known_after_restarts() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-heard-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let open = async || {
            let set = Settings::new(home.clone(), crate::layout::work(&home)?, RelayMode::Disabled, Discovery::default(), Default::default());
            let (_tx, mut stop) = watch::channel(false);
            start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")
        };
        let core = open().await?;
        let bob = Config::new(core.pool, "test".into(), "bob".into());
        core.change_members(|log, _| log.add(&core.key, bob.as_device(), Role::Editor, now_ms()))?;
        let pool = core.pool;
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        let ann = Announcement::new(EndpointAddr::new(bob.key().public()), now_ms(), Hash::new("log"), Hash::new("holds"));
        std::fs::write(home.join("peers.bin"), postcard::to_stdvec(&vec![Signed::new(&ann, &bob.key(), &pool)])?)?;
        for _ in 0..2 {
            let core = open().await?;
            core.stop(Instant::now() + Duration::from_secs(2)).await;
            assert_eq!(saved_peers(&home).unwrap().len(), 1, "its address is lost");
        }
        let core = open().await?;
        core.change_members(|log, ring| log.remove(&core.key, bob.key().public(), ring, now_ms()))?;
        core.save_peers();
        assert!(saved_peers(&home).unwrap().is_empty(), "a removed device stays in the list");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn storage_waits_for_every_known_list_after_a_restart() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-awaited-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&home)?;
        let root = SecretKey::generate();
        let [alice, bob, box_cfg] = ["alice", "bob", "box"].map(|n| Config::new(root.public(), "test".into(), n.into()));
        let now = now_ms();
        let (mut log, key) = Log::create(&root, alice.as_device(), now)?;
        let ring = Ring::from([(crate::members::key_id(&key), key)]);
        log.add(&root, bob.as_device(), Role::Editor, now + 1)?;
        log.grant(&root, bob.key().public(), &ring, now + 2)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 3)?;
        box_cfg.init(&home, &log)?;
        let open_box = async || {
            let work = crate::layout::work(&home)?;
            let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
            let (_tx, mut stop) = watch::channel(false);
            start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")
        };
        let peer = |cfg: &Config, wanted: Hash| {
            let k = cfg.key();
            let mut ann = Announcement::new(EndpointAddr::new(k.public()), now_ms(), Hash::new("log"), Hash::new("holds"));
            ann.wanted = Some(Hash::new("root"));
            ann.stable = true;
            Peer {
                signed: Signed::new(&ann, &k, &root.public()), ann, complete: HashSet::new(), partial: HashSet::new(),
                wanted: HashMap::from([(wanted, 100)]), past: None, last_seen: Some(Instant::now()),
            }
        };
        let (a, b) = (Hash::new("alice's"), Hash::new("bob's"));
        let fill = async |core: &Core| {
            for h in [a, b] {
                core.store.blobs().add_bytes(if h == a { "alice's" } else { "bob's" }).with_named_tag(storage::blob_tag(&h)).await?;
                core.state.write().unwrap().blobs.insert(h, storage::Item {
                    bytes: 100, complete: true, used: Instant::now() - Duration::from_secs(600),
                });
            }
            anyhow::Ok(())
        };
        let has_bobs = |core: &Core| core.state.read().unwrap().blobs.contains_key(&b);
        let may_leave = |core: &Core| crate::leave::risks(&core.fresh_status()).is_none();

        let core = open_box().await?;
        assert!(core.state.read().unwrap().awaited.is_empty(), "a new storage device waits for nobody");
        fill(&core).await?;
        // Lists that ask for nothing leave the blobs here as leftovers, once every editor's is here.
        for (cfg, missing) in [(&alice, true), (&bob, false)] {
            let mut empty = peer(cfg, a);
            empty.wanted.clear();
            core.state.write().unwrap().peers.insert(cfg.key().public(), empty);
            core.refresh_wanted().await;
            assert_eq!(may_leave(&core), !missing, "with bob's list missing: {missing}");
            assert!(!core.state.read().unwrap().wanted_known);
        }
        for (cfg, h) in [(&alice, a), (&bob, b)] {
            core.state.write().unwrap().peers.insert(cfg.key().public(), peer(cfg, h));
        }
        core.save_peers();
        core.stop(Instant::now() + Duration::from_secs(2)).await;

        // Bob's list cannot be loaded, now or after another start. The test's lists do not exist.
        for _ in 0..2 {
            let core = open_box().await?;
            fill(&core).await?;
            {
                let mut st = core.state.write().unwrap();
                st.peers.insert(alice.key().public(), peer(&alice, a));
            }
            // Alice holds her own blob, so only bob's, which no loaded list names, is at stake.
            core.state.write().unwrap().peers.get_mut(&alice.key().public()).unwrap().complete.insert(a);
            assert!(!may_leave(&core), "left a box that was just started");
            core.refresh_wanted().await;
            core.evict().await?;
            assert!(has_bobs(&core), "dropped a blob that only a list not loaded yet names");
            assert!(!may_leave(&core), "left although a list is missing");
            // Nothing is at stake once every blob here is on another device.
            core.state.write().unwrap().peers.get_mut(&alice.key().public()).unwrap().complete.insert(b);
            assert!(may_leave(&core));
            core.state.write().unwrap().peers.get_mut(&alice.key().public()).unwrap().complete.remove(&b);
            core.save_peers();
            core.stop(Instant::now() + Duration::from_secs(2)).await;
        }

        // With no readable list of peers, any editor may be missing, until each was heard from.
        std::fs::write(home.join("peers.bin"), b"\xff\xff")?;
        let core = open_box().await?;
        fill(&core).await?;
        core.state.write().unwrap().peers.insert(alice.key().public(), peer(&alice, a));
        core.refresh_wanted().await;
        core.evict().await?;
        assert!(has_bobs(&core));
        assert!(!may_leave(&core), "left although no list is known");
        core.save_peers();
        assert_eq!(std::fs::read(home.join("peers.bin"))?, b"\xff\xff", "the next start must wait for bob too");
        // Removing bob does not make his list known. It waits for the others as for any departed editor.
        core.change_members(|log, _| log.remove(&root, bob.key().public(), &join::root_ring(&log.view(), &root), now_ms()))?;
        core.refresh_wanted().await;
        core.evict().await?;
        assert!(has_bobs(&core) && core.state.read().unwrap().departed_damaged);
        // Then what nobody wants can go.
        core.state.write().unwrap().departed_damaged = false;
        core.refresh_wanted().await;
        // A count that is older than the newest change says nothing either.
        core.state.write().unwrap().peers.get_mut(&alice.key().public()).unwrap().complete.insert(a);
        assert!(may_leave(&core));
        core.state.write().unwrap().generation += 1;
        assert!(!may_leave(&core), "left although the newest change is not counted");
        core.refresh_wanted().await;
        core.evict().await?;
        assert!(!has_bobs(&core));
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[tokio::test]
    async fn storage_keeps_departed_editor_wanted_while_older_editor_remains() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-4b-storage-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&home)?;
        let root = SecretKey::generate();
        let alice = Config::new(root.public(), "test".into(), "alice".into());
        let bob = Config::new(root.public(), "test".into(), "bob".into());
        let box_cfg = Config::new(root.public(), "test".into(), "box".into());
        let now = now_ms();
        let (mut log, key) = Log::create(&root, alice.as_device(), now)?;
        let ring = Ring::from([(crate::members::key_id(&key), key)]);
        log.add(&root, bob.as_device(), Role::Editor, now + 1)?;
        log.grant(&root, bob.key().public(), &ring, now + 2)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 3)?;
        box_cfg.init(&home, &log)?;

        let open_box = |home: &PathBuf| {
            let home = home.clone();
            async move {
                let work = crate::layout::work(&home)?;
                let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
                let (_tx, mut stop) = watch::channel(false);
                start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")
            }
        };

        let make_peer = |cfg: &Config, version: u8, wanted_root: Option<Hash>, wanted: HashMap<Hash, u64>| {
            let k = cfg.key();
            let mut ann = Announcement::new(EndpointAddr::new(k.public()), now_ms(), Hash::new("log"), Hash::new("holds"));
            ann.version = version;
            ann.wanted = wanted_root;
            Peer {
                signed: Signed::new(&ann, &k, &root.public()),
                ann,
                complete: HashSet::new(),
                partial: HashSet::new(),
                wanted,
                past: None,
                last_seen: Some(Instant::now()),
            }
        };

        let (list_h, chunk1, chunk2) = (Hash::new("list"), Hash::new("chunk1"), Hash::new("chunk2"));
        let alice_wanted = HashMap::from([(list_h, 200), (chunk1, 1 << 20), (chunk2, 1 << 20)]);
        let bob_old_wanted = HashMap::from([(list_h, 200)]);

        let core = open_box(&home).await?;
        assert_eq!(core.role(), Some(Role::Storage));
        for h in [list_h, chunk1, chunk2] {
            core.store.tags().set(storage::blob_tag(&h), raw(h)).await?;
            core.state.write().unwrap().blobs.insert(h, storage::Item {
                bytes: alice_wanted[&h], complete: true, used: Instant::now() - Duration::from_secs(600),
            });
        }
        {
            let mut st = core.state.write().unwrap();
            st.peers.insert(alice.key().public(), make_peer(&alice, wire::CHUNKS_VERSION, Some(Hash::new("aw")), alice_wanted.clone()));
            st.peers.insert(bob.key().public(), make_peer(&bob, 2, Some(Hash::new("bw2")), bob_old_wanted.clone()));
        }
        core.refresh_wanted().await;
        assert_eq!(core.state.read().unwrap().wanted, alice_wanted);

        // Alice leaves/is removed while Bob (older v2 puddle) remains.
        core.change_members(|log, _| {
            let root_ring = join::root_ring(&log.view(), &root);
            log.remove(&root, alice.key().public(), &root_ring, now_ms())
        })?;
        assert!(home.join("departed.bin").is_file());
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert!(!st.peers.contains_key(&alice.key().public()));
            assert_eq!(st.departed_wanted, alice_wanted);
            assert!(st.departed_since > 0);
            assert!(st.wanted.contains_key(&chunk1) && st.wanted.contains_key(&chunk2));
        }
        core.evict().await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&chunk1));
        assert!(core.state.read().unwrap().blobs.contains_key(&chunk2));

        // Restart storage: departed.bin keeps Alice's chunks alive while Bob is still on v2.
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        let core = open_box(&home).await?;
        {
            let mut st = core.state.write().unwrap();
            assert_eq!(st.departed_wanted, alice_wanted);
            assert!(st.departed_since > 0);
            st.peers.insert(bob.key().public(), make_peer(&bob, 2, Some(Hash::new("bw2")), bob_old_wanted.clone()));
            for b in st.blobs.values_mut() {
                b.used = Instant::now() - Duration::from_secs(600);
            }
        }
        core.refresh_wanted().await;
        assert!(core.state.read().unwrap().wanted.contains_key(&chunk2));
        core.evict().await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&chunk2), "must keep departed wanted across restart");

        // Bob upgrades to v3 and publishes a wanted list lacking chunk2 while the departed
        // list is fresh (< 30 days): storage MUST still keep Alice's chunks!
        let bob_new_wanted = HashMap::from([(list_h, 200), (chunk1, 1 << 20)]);
        core.state.write().unwrap().peers.insert(
            bob.key().public(),
            make_peer(&bob, wire::CHUNKS_VERSION, Some(Hash::new("bw3")), bob_new_wanted.clone()),
        );
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert_eq!(st.departed_wanted, alice_wanted, "fresh departed list must stay even with v3 editor");
            assert!(st.wanted.contains_key(&chunk2));
        }
        core.evict().await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&chunk2), "fresh departed chunk must not be evicted");

        // A clock that jumps backwards (departed_since in the future) keeps it longer, never shorter.
        {
            let mut st = core.state.write().unwrap();
            st.departed_since = now_ms() + DEPARTED_KEEP_MS;
        }
        core.refresh_wanted().await;
        assert!(!core.state.read().unwrap().departed_wanted.is_empty(), "backwards clock must keep departed list");
        core.evict().await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&chunk2));

        // After 30 days, if Bob is still on v2 (or v3 without wanted), storage STILL keeps it.
        {
            let mut st = core.state.write().unwrap();
            st.departed_since = now_ms().saturating_sub(DEPARTED_KEEP_MS);
            st.peers.insert(bob.key().public(), make_peer(&bob, 2, Some(Hash::new("bw2")), bob_old_wanted.clone()));
        }
        core.refresh_wanted().await;
        assert!(!core.state.read().unwrap().departed_wanted.is_empty(), "must keep past 30d while v2 editor remains");
        core.state.write().unwrap().peers.insert(
            bob.key().public(),
            make_peer(&bob, wire::CHUNKS_VERSION, None, bob_old_wanted.clone()),
        );
        core.refresh_wanted().await;
        assert!(!core.state.read().unwrap().departed_wanted.is_empty(), "must keep past 30d while v3 editor lacks wanted");

        // After 30 days, once all remaining editors announce v3 with wanted, storage drops it.
        core.state.write().unwrap().peers.insert(
            bob.key().public(),
            make_peer(&bob, wire::CHUNKS_VERSION, Some(Hash::new("bw3")), bob_new_wanted.clone()),
        );
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert!(st.departed_wanted.is_empty(), "departed wanted should drop after 30d once all editors know chunks");
            assert!(!home.join("departed.bin").exists());
            assert_eq!(st.wanted, bob_new_wanted);
        }
        core.evict().await?;
        {
            let st = core.state.read().unwrap();
            assert!(st.blobs.contains_key(&chunk1));
            assert!(!st.blobs.contains_key(&chunk2), "dropped departed chunk can now be evicted");
        }

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn storage_keeps_damaged_departed_file_until_cleared() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-4b-damaged-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&home)?;
        let root = SecretKey::generate();
        let alice = Config::new(root.public(), "test".into(), "alice".into());
        let bob = Config::new(root.public(), "test".into(), "bob".into());
        let box_cfg = Config::new(root.public(), "test".into(), "box".into());
        let now = now_ms();
        let (mut log, key) = Log::create(&root, alice.as_device(), now)?;
        let ring = Ring::from([(crate::members::key_id(&key), key)]);
        log.add(&root, bob.as_device(), Role::Editor, now + 1)?;
        log.grant(&root, bob.key().public(), &ring, now + 2)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 3)?;
        box_cfg.init(&home, &log)?;
        // Corrupt departed.bin before startup.
        std::fs::write(home.join("departed.bin"), b"corrupted-departed-data-not-valid-at-all")?;

        let open_box = |home: &PathBuf| {
            let home = home.clone();
            async move {
                let work = crate::layout::work(&home)?;
                let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(),
                    settings::Saved { cache: Some(1), ..Default::default() });
                let (_tx, mut stop) = watch::channel(false);
                start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")
            }
        };

        let make_peer = |cfg: &Config, wanted: HashMap<Hash, u64>| {
            let k = cfg.key();
            let mut ann = Announcement::new(EndpointAddr::new(k.public()), now_ms(), Hash::new("log"), Hash::new("holds"));
            ann.version = wire::CHUNKS_VERSION;
            ann.wanted = Some(Hash::new("w"));
            Peer {
                signed: Signed::new(&ann, &k, &root.public()),
                ann,
                complete: HashSet::new(),
                partial: HashSet::new(),
                wanted,
                past: None,
                last_seen: Some(Instant::now()),
            }
        };

        let orphan = Hash::new("from-damaged-departed");
        let alice_blob = Hash::new("from-alice-departure");
        let bob_blob = Hash::new("from-bob-live");

        let core = open_box(&home).await?;
        assert!(core.state.read().unwrap().departed_damaged);
        // The time the damage was found is saved, so the 30 days can be counted from it.
        let found = core.state.read().unwrap().departed_since;
        assert!(found > 0 && found <= now_ms(), "the damage time must be recorded");
        let (_, saved_since, saved_damaged) = load_departed_wanted(&home)?;
        assert!(saved_damaged);
        assert_eq!(saved_since, found);
        for h in [orphan, alice_blob, bob_blob] {
            core.store.tags().set(storage::blob_tag(&h), raw(h)).await?;
            core.state.write().unwrap().blobs.insert(h, storage::Item {
                bytes: 500, complete: true, used: Instant::now() - Duration::from_secs(600),
            });
        }
        {
            let mut st = core.state.write().unwrap();
            let mut alice_peer = make_peer(&alice, HashMap::from([(alice_blob, 500)]));
            let mut bob_peer = make_peer(&bob, HashMap::from([(bob_blob, 500)]));
            // Even with two other holders (so `spare` is true) and cache limit 1 byte,
            // damaged departed.bin blocks eviction completely.
            alice_peer.complete.insert(orphan);
            bob_peer.complete.insert(orphan);
            bob_peer.complete.insert(bob_blob);
            st.peers.insert(alice.key().public(), alice_peer);
            st.peers.insert(bob.key().public(), bob_peer);
        }
        core.refresh_wanted().await;
        assert!(!core.state.read().unwrap().wanted_known);
        core.evict().await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&orphan), "must not evict while departed_damaged");

        // Now Alice departs: departed.bin is rewritten and must keep BOTH damaged=true AND Alice's list!
        core.change_members(|log, _| {
            let root_ring = join::root_ring(&log.view(), &root);
            log.remove(&root, alice.key().public(), &root_ring, now_ms())
        })?;
        assert!(core.state.read().unwrap().departed_damaged);
        assert!(core.state.read().unwrap().departed_wanted.contains_key(&alice_blob));

        // Restart storage and verify both the damaged flag and Alice's list survived, and that
        // the restart did not start the 30 days again.
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        let core = open_box(&home).await?;
        {
            let mut st = core.state.write().unwrap();
            assert!(st.departed_damaged, "damaged flag must survive rewrite and restart");
            assert!(st.departed_wanted.contains_key(&alice_blob), "new departed list must survive restart");
            assert!(st.departed_since > 0 && st.departed_since < now_ms(), "restart keeps the departure time");
            st.peers.insert(bob.key().public(), make_peer(&bob, HashMap::from([(bob_blob, 500)])));
            for b in st.blobs.values_mut() {
                b.used = Instant::now() - Duration::from_secs(600);
            }
        }
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert!(st.departed_damaged);
            assert!(!st.wanted_known);
            assert!(st.departed_wanted.contains_key(&alice_blob));
        }
        core.evict().await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&orphan), "must still not evict after restart");
        assert!(core.state.read().unwrap().blobs.contains_key(&alice_blob));

        // 30 days later, but Bob still has an older version that does not know chunks: keep.
        {
            let mut st = core.state.write().unwrap();
            st.departed_since = now_ms().saturating_sub(DEPARTED_KEEP_MS);
            st.peers.get_mut(&bob.key().public()).unwrap().ann.version = wire::CHUNKS_VERSION - 1;
        }
        core.refresh_wanted().await;
        assert!(core.state.read().unwrap().departed_damaged, "an editor without chunk support keeps the flag");
        assert!(core.state.read().unwrap().departed_wanted.contains_key(&alice_blob));

        // Within 30 days, even with every editor on chunks: keep. This fails if the 30 days are not checked.
        {
            let mut st = core.state.write().unwrap();
            st.departed_since = now_ms();
            st.peers.get_mut(&bob.key().public()).unwrap().ann.version = wire::CHUNKS_VERSION;
        }
        core.refresh_wanted().await;
        assert!(core.state.read().unwrap().departed_damaged, "the flag must stay for 30 days");
        assert!(home.join("departed.bin").is_file());

        // 30 days later, every editor on chunks: the flag and the list are cleared, the file is removed,
        // and eviction may now drop what nobody wants.
        {
            let mut st = core.state.write().unwrap();
            st.departed_since = now_ms().saturating_sub(DEPARTED_KEEP_MS);
            st.peers.insert(alice.key().public(), make_peer(&alice, HashMap::new()));
            st.peers.get_mut(&alice.key().public()).unwrap().complete.insert(orphan);
            st.peers.get_mut(&bob.key().public()).unwrap().complete.insert(orphan);
        }
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert!(!st.departed_damaged, "cleared after 30 days");
            assert!(st.departed_wanted.is_empty());
            assert!(st.wanted_known);
        }
        assert!(!home.join("departed.bin").exists(), "departed.bin is removed once cleared");
        core.evict().await?;
        assert!(!core.state.read().unwrap().blobs.contains_key(&orphan), "an unwanted copy may go once the flag is cleared");

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }
}
