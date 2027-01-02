// SPDX-License-Identifier: MPL-2.0
//! Blobs and files on this device. File contents are stored encrypted. A file being
//! written or edited lives in the `work` folder in readable form until it has settled
//! and its encrypted copy has been published.
use std::{ops::Range, path::Path};

use iroh_blobs::api::blobs::{AddPathOptions, BlobStatus, ImportMode};
use tokio::task::JoinSet;

use super::*;
use crate::{
    chunks::{self, ChunkList},
    index::FileBody,
    swarm::{self, PIECE, WrongSize},
};

/// Memory budget for cached decoded chunk lists used by reads.
const LIST_CACHE_BYTES: usize = 32 << 20;
/// Chunk spans or missing chunks fetched in parallel during reads and staging.
const CHUNK_PARALLEL: usize = 8;
/// Plaintext bytes decrypted per slice when streaming chunks to disk, keeping extra RAM small.
const DECRYPT_SLICE: u64 = 16 * crypto::SEGMENT;

/// Bounded-by-memory LRU cache of decoded chunk lists for random and sequential reads.
pub(super) struct ListCache {
    entries: HashMap<Hash, (Arc<ChunkList>, usize, u64)>,
    order: BTreeMap<u64, Hash>,
    bytes: usize,
    tick: u64,
    limit: usize,
}

impl ListCache {
    pub(super) fn new() -> Self {
        Self::with_limit(LIST_CACHE_BYTES)
    }

    pub(super) fn with_limit(limit: usize) -> Self {
        Self { entries: HashMap::new(), order: BTreeMap::new(), bytes: 0, tick: 0, limit }
    }

    fn get(&mut self, hash: &Hash) -> Option<Arc<ChunkList>> {
        let entry = self.entries.get_mut(hash)?;
        self.order.remove(&entry.2);
        self.tick = self.tick.wrapping_add(1);
        entry.2 = self.tick;
        self.order.insert(self.tick, *hash);
        Some(entry.0.clone())
    }

    fn insert(&mut self, hash: Hash, list: Arc<ChunkList>) {
        let size = list.memory_bytes();
        if size > self.limit {
            return;
        }
        if let Some((_, old_size, old_tick)) = self.entries.remove(&hash) {
            self.order.remove(&old_tick);
            self.bytes = self.bytes.saturating_sub(old_size);
        }
        while self.bytes + size > self.limit {
            let Some((_, oldest)) = self.order.pop_first() else { break };
            if let Some((_, old_size, _)) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(old_size);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.entries.insert(hash, (list, size, self.tick));
        self.order.insert(self.tick, hash);
        self.bytes += size;
    }
}

/// Keeps sealed blobs protected from garbage collection until the index names the file.
/// The tags are never read; they only need to live as long as this guard.
pub(crate) struct SealGuard(#[allow(dead_code)] Vec<iroh_blobs::api::TempTag>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SealKind {
    File,
    Link,
    Manifest,
}

/// Larger sizes in a listing can only be nonsense.
pub(super) const MAX_FILE: u64 = 1 << 50;
/// Release excess table memory after a burst (such as a large import) drains a map.
fn shrink_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    if map.capacity() > 64 && map.len() * 4 < map.capacity() {
        map.shrink_to_fit();
    }
}

/// What a storage device lacks room for. Only current files count.
#[derive(Default)]
pub struct Room {
    pub blobs: usize,
    /// Bytes to free before they fit.
    short: u64,
    warned: Option<Instant>,
}

/// Blobs used this recently are never evicted.
const RECENT: Duration = Duration::from_secs(60);
/// How long an unchanged file stays in the work folder, to spare editors that save
/// often from encrypting and decrypting each time.
const SETTLE: Duration = Duration::from_secs(60);
/// A file that never stops changing is shared as it is after this long.
const BUSY: Duration = Duration::from_secs(5 * 60);
/// Large ones less often, so that sending them again takes at most this much per second.
const BUSY_RATE: u64 = 256 << 10;
/// Changes through the mount can wait while a file up to this size is copied.
const QUICK: u64 = 64 << 20;
/// How long a file that could not be shared waits for the next try, and at most.
const RETRY: Duration = Duration::from_secs(10);
const RETRY_MAX: Duration = Duration::from_secs(10 * 60);

/// Files that could not be shared: as what they were found, when to try again, and the wait
/// that led there.
type Failed = HashMap<String, (Meta, Instant, Duration)>;
/// Copies in flight share this many units, one unit per piece (see `units`).
const BUDGET: u64 = 32;
/// Candidates looked up in one pass over the wanted list.
const BATCH: usize = 1024;
/// And their bytes in all: what waits behind hours of copying is out of date when its turn comes.
const BATCH_BYTES: u64 = 1 << 30;
/// Moves caused by a changed placement are paced by the two-second storage loop.
const PLACEMENT_BATCH: usize = 8;
const STORAGE_OFFLINE_WAIT: Duration = Duration::from_secs(15 * 60);
/// A device that completes nothing for this long while copies are owed is passed over.
const STALLED_AFTER: Duration = Duration::from_secs(15 * 60);
/// One blob owed for this long is copied by the next device, even if the others keep busy with
/// different ones. Long, because a device may be working through a large backlog.
const OVERDUE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// Blobs about which other devices are asked at once before they are dropped here.
const PROVE_AT_ONCE: usize = 32;
/// How long a device that could not show a copy is not asked for it again.
const DOUBT_FOR: Duration = Duration::from_secs(5 * 60);
/// Copies that one pass of a computer asks about before it stops listing them.
const WITHDRAW_AT_ONCE: usize = 8 * PROVE_AT_ONCE;
/// Which devices showed that they have a blob.
pub(super) type Proven = HashMap<Hash, HashSet<EndpointId>>;

fn offline_wait() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(secs) = std::env::var("PUDDLE_TEST_STORAGE_WAIT_SECS").ok().and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_secs(secs.min(15 * 60));
    }
    STORAGE_OFFLINE_WAIT
}

/// What a storage device does with a blob that it does not hold.
#[derive(Debug, PartialEq, Eq)]
enum Place {
    Take,
    Leave,
    /// Another device comes first and has not made its copy yet.
    Owed,
}

/// Storage devices that hold nothing new while the pool is short of copies. Free space is only
/// a claim, so a device that never uses it must not keep the others from making the copy.
#[derive(Default)]
pub struct Stalls {
    /// Since when each device holds the same number of blobs.
    peers: HashMap<EndpointId, (Instant, usize)>,
    /// Since when each blob is owed.
    blobs: HashMap<Hash, Instant>,
}

impl Stalls {
    /// `held` is each online storage device with the number of blobs it holds in full.
    fn stalled(&mut self, now: Instant, held: &HashMap<EndpointId, usize>) -> HashSet<EndpointId> {
        self.peers.retain(|id, _| held.contains_key(id));
        self.peers.iter_mut().filter_map(|(id, (since, had))| {
            if held[id] != *had { (*since, *had) = (now, held[id]) }
            (now.duration_since(*since) >= STALLED_AFTER).then_some(*id)
        }).collect()
    }

    fn overdue(&self, now: Instant, hash: &Hash) -> bool {
        self.blobs.get(hash).is_some_and(|since| now.duration_since(*since) >= OVERDUE_AFTER)
    }

    /// After a pass that found these blobs owed: start timing them and the devices. A pass that
    /// saw every blob (`whole`) also stops the clocks of what is no longer owed.
    fn passed(&mut self, now: Instant, held: &HashMap<EndpointId, usize>, owed: HashSet<Hash>, whole: bool) {
        if whole {
            self.blobs.retain(|h, _| owed.contains(h));
            if owed.is_empty() { self.peers.clear() }
        }
        if !owed.is_empty() {
            for (&id, &n) in held { self.peers.entry(id).or_insert((now, n)); }
        }
        for h in owed { self.blobs.entry(h).or_insert(now); }
    }
}

/// Whether a storage device with this much free may take over a blob that has its copies.
/// Room for one more stays free, in case another blob comes to need a copy here.
fn room_to_move(free: u64, size: u64) -> bool {
    free >= size.saturating_mul(2)
}

/// A smaller exponential-race score ranks first. The capacity is stable between
/// limit changes; free space is used only to skip a device that cannot take a blob.
fn placement_score(hash: &Hash, id: &EndpointId, capacity: u64) -> f64 {
    let digest = blake3::hash(&[hash.as_bytes().as_slice(), id.as_bytes()].concat());
    let bits = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap()) >> 11;
    let u = (bits as f64 + 0.5) / (1u64 << 53) as f64;
    -u.ln() / capacity.max(1) as f64
}

fn ahead(hash: &Hash, a: (EndpointId, u64), b: (EndpointId, u64)) -> bool {
    placement_score(hash, &a.0, a.1).total_cmp(&placement_score(hash, &b.0, b.1))
        .then_with(|| a.0.cmp(&b.0)).is_lt()
}

/// This fixed order is an extra deletion guard. Capacity announcements can be
/// stale, so two devices can disagree about the weighted order. They cannot
/// disagree about this order, and a chain of deletions ends at N holders.
fn fixed_ahead(hash: &Hash, a: EndpointId, b: EndpointId) -> bool {
    let score = |id: EndpointId| blake3::hash(&[hash.as_bytes().as_slice(), id.as_bytes()].concat());
    score(a).as_bytes().cmp(score(b).as_bytes()).then_with(|| a.cmp(&b)).is_lt()
}

/// Whether a member only holds copies when servers cannot. One that does not say is a server.
fn is_fallback(p: &Peer) -> bool {
    p.ann.fallback == Some(true)
}

#[derive(Clone)]
pub struct Item {
    pub bytes: u64,
    pub complete: bool,
    pub used: Instant,
}

/// Count shared chunks once when rebuilding wanted, including chunks that
/// occur repeatedly in the same list. List contents are immutable after insertion.
#[derive(Default)]
pub(super) struct ChunkRefs {
    lists: HashMap<Hash, Vec<(Hash, u64)>>,
    /// How many chunks the lists name in all.
    entries: usize,
    /// The size of each chunk and how many entries name it. Empty if `walk` is set.
    refs: HashMap<Hash, (u64, usize)>,
    /// Read the lists themselves: they disagree about a size, or are too long to count twice.
    walk: bool,
}

/// Entries up to which `ChunkRefs` also counts each chunk, at up to 100 bytes of memory.
const REFS_MAX: usize = 4 << 20;

impl std::ops::Deref for ChunkRefs {
    type Target = HashMap<Hash, Vec<(Hash, u64)>>;
    fn deref(&self) -> &Self::Target { &self.lists }
}

impl ChunkRefs {
    fn count(&mut self, chunks: &[(Hash, u64)]) {
        self.walk |= self.entries > REFS_MAX;
        for &(hash, size) in chunks {
            if self.walk { break }
            let (known, n) = self.refs.entry(hash).or_insert((size, 0));
            self.walk = *known != size;
            *n += 1;
        }
        if self.walk { self.refs = HashMap::new(); }
    }

    fn uncount(&mut self, chunks: &[(Hash, u64)]) {
        self.entries -= chunks.len();
        if self.walk { return }
        for (hash, _) in chunks {
            let count = &mut self.refs.get_mut(hash).expect("counted chunk").1;
            *count -= 1;
            if *count == 0 { self.refs.remove(hash); }
        }
    }

    /// Without regard to the limit: see `State::add_chunks`.
    pub(super) fn insert(&mut self, list: Hash, chunks: Vec<(Hash, u64)>) {
        self.remove(&list);
        self.entries += chunks.len();
        self.count(&chunks);
        self.lists.insert(list, chunks);
    }

    fn remove(&mut self, list: &Hash) {
        if let Some(old) = self.lists.remove(list) { self.uncount(&old); }
    }

    fn keep_lists(&mut self, live: &HashSet<Hash>) {
        let gone: Vec<Hash> = self.lists.keys().filter(|h| !live.contains(*h)).copied().collect();
        gone.iter().for_each(|h| self.remove(h));
        shrink_map(&mut self.lists);
        if self.walk && !gone.is_empty() && self.entries <= REFS_MAX / 2 {
            // The lists that differed may be gone.
            self.walk = false;
            let lists = std::mem::take(&mut self.lists);
            lists.values().for_each(|chunks| self.count(chunks));
            self.lists = lists;
        }
        shrink_map(&mut self.refs);
    }

    /// Adds the chunks to those the pool needs, as `need` does with every entry. Returns how
    /// many it looked at.
    fn add_wanted(&self, wanted: &mut HashMap<Hash, u64>) -> usize {
        if self.walk {
            need(wanted, self.lists.values().flatten().copied());
            return self.entries;
        }
        need(wanted, self.refs.iter().map(|(&h, &(size, _))| (h, size)));
        self.refs.len()
    }
}

/// Keep the accounting beside the map. Only timestamps may change in place.
#[derive(Default)]
pub(super) struct Blobs {
    items: HashMap<Hash, Item>,
    incomplete: HashSet<Hash>,
    pub(super) bytes: u128,
}

impl std::ops::Deref for Blobs {
    type Target = HashMap<Hash, Item>;
    fn deref(&self) -> &Self::Target { &self.items }
}

impl Blobs {
    pub(super) fn insert(&mut self, hash: Hash, item: Item) {
        if item.complete { self.incomplete.remove(&hash); } else { self.incomplete.insert(hash); }
        self.bytes += u128::from(item.bytes);
        if let Some(old) = self.items.insert(hash, item) { self.bytes -= u128::from(old.bytes); }
    }

    pub(super) fn remove(&mut self, hash: &Hash) -> Option<Item> {
        let old = self.items.remove(hash)?;
        self.incomplete.remove(hash);
        self.bytes -= u128::from(old.bytes);
        Some(old)
    }

    pub(super) fn touch(&mut self, hash: &Hash, now: Instant) -> bool {
        let Some(item) = self.items.get_mut(hash) else { return false };
        item.used = now;
        true
    }

    #[cfg(test)]
    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut Item> { self.items.values_mut() }
}

// Copy tools can restore mtime after rewriting a file. Include inode and change
// time so those writes, replacements and chmod do not look clean. Old work.json
// entries lack this fingerprint and must be checked again before eviction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Meta(u64, u128, #[serde(default)] Option<(u64, i64, i64, u32)>);

/// A readable file in the work folder.
#[derive(Clone, Serialize, Deserialize)]
pub struct Staged {
    /// The version it started from: changes replace that one and no other.
    pub base: Option<Key>,
    /// Metadata when it was equal to `base`.
    clean: Option<Meta>,
    #[serde(skip, default = "Instant::now")]
    since: Instant,
    /// Until index.json commits, a restart may need to replay this edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Pending>,
    /// A version published while the file was still being written. The next one replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interim: Option<Key>,
    /// The index generation that includes it.
    #[serde(skip)]
    generation: u64,
    /// The file list has had the version that the file was last equal to. If it is not there
    /// any more, the pool has replaced it. Says nothing of a list that came from its copy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) known: bool,
    /// What `clean` was before a restored list turned out not to have the version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lost: Option<Meta>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    previous: Option<Key>,
    /// The versions imported after `previous` and before this one, the oldest first. A
    /// publication under way may have saved any of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    between: Vec<Key>,
    exec: bool,
}

/// More imports of one file than this during a single publication are not remembered.
const BETWEEN_MAX: usize = 64;

impl Staged {
    /// Whether the file was equal to `base` when it was last looked at.
    pub(super) fn is_clean(&self) -> bool {
        self.clean.is_some()
    }

    /// Have the file count as changed, so that it is shared again.
    pub(super) fn forget_clean(&mut self) {
        self.lost = self.clean.take();
        self.known = false;
    }

    /// The list has the version after all: another device had it.
    pub(super) fn found(&mut self) {
        self.clean = self.lost.take();
        self.known = true;
    }

    /// As before the list with the last import was saved.
    #[cfg(test)]
    pub(super) fn unpublish(&mut self, previous: Option<Key>) {
        self.pending = Some(Pending { previous, between: vec![], exec: false });
    }

    fn recover(&mut self, record: Option<&Record>) {
        let Some(pending) = self.pending.take() else { return };
        // What the list has of the versions that this one replaced in turn.
        let current = |p: &&Key| record.is_some_and(|r| r.files().any(|f| f.plain == **p));
        let started = pending.between.iter().rev().chain(&pending.previous).find(current).copied();
        // A crash may have occurred on either side of the index rename.
        let committed = record.is_some_and(|r| {
            let is = |f: &FileBody| Some(f.plain) == self.base && f.exec == pending.exec;
            // Others may have replaced it since. If what it replaced is still current, it is an
            // older version with the same contents that is in the history.
            let replaced = pending.previous.is_some() && started.is_none();
            r.files().any(is) || replaced && r.past.iter().any(|p| is(&p.body))
        });
        if !committed {
            self.base = started.or(pending.previous);
            self.clean = None;
            self.known = false;
        }
    }
}

pub(super) fn blob_tag(h: &Hash) -> String {
    format!("blob/{}", h.to_hex())
}

/// What a copy of `size` bytes takes from `BUDGET`: one unit per piece, at least
/// two so small files can run in parallel, at most all of it.
fn units(size: u64) -> u64 {
    size.div_ceil(PIECE).clamp(2, BUDGET)
}

/// Whether a path stays on this device: it is, or is in, something that a system makes for
/// its own use on one computer. A trash is one, so that moving a file there deletes it.
pub fn hidden(path: &str) -> bool {
    path.split('/').any(|name| {
        [
            ".DS_Store", ".localized", ".apdisk", ".Trash", ".Trashes", ".Spotlight-V100", ".fseventsd",
            ".TemporaryItems", ".DocumentRevisions-V100", ".directory",
        ].contains(&name)
            || ["._", ".Trash-", ".fuse_hidden", ".nfs"].iter().any(|p| name.starts_with(p))
    })
}

/// How long a file of this size may keep changing before it is shared as it is.
fn patience(size: u64) -> Duration {
    // Lets tests see it happen.
    #[cfg(debug_assertions)]
    if let Some(secs) = std::env::var("PUDDLE_TEST_BUSY_SECS").ok().and_then(|v| v.parse().ok()) {
        return Duration::from_secs(secs);
    }
    BUSY.max(Duration::from_secs(size / BUSY_RATE))
}

fn stat(m: &std::fs::Metadata) -> Meta {
    use std::os::unix::fs::MetadataExt;
    let t = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    Meta(m.len(), t.unwrap_or_default().as_nanos(), Some((m.ino(), m.ctime(), m.ctime_nsec(), m.mode())))
}

/// Folders that no record mentions. A puddle that did not share dot names left them only here,
/// and git does not know a repository without its empty folders.
fn unknown_folders(root: &Path, known: impl Fn(&str) -> bool) -> Vec<String> {
    let (mut out, mut todo) = (vec![], vec![String::new()]);
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(root.join(&dir)).into_iter().flatten().flatten() {
            let Ok(name) = entry.file_name().into_string() else { continue };
            let path = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if !entry.file_type().is_ok_and(|t| t.is_dir()) || hidden(&path) || !crate::index::path_ok(&path) {
                continue;
            }
            if !known(&path) {
                out.push(path.clone());
            }
            todo.push(path);
        }
    }
    out
}

/// A path in the work folder that its disk does not take, for being too long. It is said
/// once: every scan comes by again. Returns 1 if a pool could hold the path, and so what is
/// there counts as not shared. Longer ones are never shared, from any disk.
fn unreachable(root: &Path, path: &Path) -> usize {
    if !path.strip_prefix(root).ok().and_then(Path::to_str).is_some_and(crate::index::path_ok) {
        return 0;
    }
    static SAID: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
    let mut said = SAID.lock().unwrap();
    let said = said.get_or_insert_default();
    if said.len() < 64 && said.insert(path.to_path_buf()) {
        tracing::warn!("{} has a longer path than this disk takes, so it cannot be shared from here", path.display());
    }
    1
}

/// List regular files. Private names and symlinks are skipped, so a link inside the
/// folder can never expose something outside it. So is what the disk has no path for: one
/// such file must not keep all the others from being shared. How many paths that were is
/// returned too, since nothing below them is known to be shared.
fn scan(root: &Path) -> Result<(HashMap<String, Meta>, usize)> {
    let too_long = |e: &std::io::Error| e.kind() == std::io::ErrorKind::InvalidFilename;
    let mut passed = 0;
    let mut out = HashMap::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        let list = match std::fs::read_dir(&dir) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir != root => continue,
            Err(e) if too_long(&e) && dir != root => {
                passed += unreachable(root, &dir);
                continue;
            }
            Err(e) => return Err(e).with_context(|| dir.display().to_string()),
        };
        for entry in list {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(hidden) {
                continue;
            }
            let meta = match std::fs::symlink_metadata(entry.path()) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) if too_long(&e) => {
                    passed += unreachable(root, &entry.path());
                    continue;
                }
                Err(e) => return Err(e).with_context(|| entry.path().display().to_string()),
            };
            if meta.is_dir() {
                todo.push(entry.path());
            } else if meta.is_file()
                && let Some(p) = entry.path().strip_prefix(root)?.to_str()
                && crate::index::path_ok(p)
            {
                out.insert(p.to_string(), stat(&meta));
            }
        }
    }
    Ok((out, passed))
}

/// Whether the pool has a version for good, so that a readable copy of it may go: its
/// encrypted copy is whole here or on a device that stays. `None` if the file list does not
/// know the version among these records. The readable copy may then be all there is of it.
pub(super) fn kept<'a>(st: &State, records: impl IntoIterator<Item = &'a Record>, plain: Key) -> Option<bool> {
    let mut known = None;
    for record in records {
        let heads = record.heads.iter().filter_map(|h| match &h.body {
            Body::File(f) => Some(f),
            _ => None,
        });
        for f in heads.chain(record.past.iter().map(|p| &p.body)).filter(|f| f.plain == plain) {
            if st.has_file(f) || st.file_backed_up(f) {
                return Some(true);
            }
            known = Some(false);
        }
    }
    known
}

/// Marks a blob as being copied. The mark goes away however the copy ends,
/// including a panic or cancellation.
struct Flight(Arc<Core>, Hash);

#[derive(Clone, Copy)]
struct Candidate {
    hash: Hash,
    size: u64,
    marked: bool,
    /// Taken over to spread the copies, although there are enough.
    moving: bool,
    /// Makes no file safer from loss, so it only takes space that leaves as much again.
    spare: bool,
}

/// The copies to make next. Worked out again when what the pool needs may have changed, and
/// only then, because that looks at every blob.
#[derive(Default)]
struct Queue {
    items: std::collections::VecDeque<Candidate>,
    /// The index generation, the wanted blobs and the marks that it was worked out for, and
    /// when. A storage device has no index, and learns what is wanted from the editors.
    made_for: (u64, u64, Option<Instant>),
    filled: Option<Instant>,
}

/// How often a queue that is not empty is worked out again at most.
const REFILL: Duration = Duration::from_secs(2);

impl Flight {
    fn new(core: Arc<Core>, hash: Hash, size: u64) -> Self {
        core.inflight.lock().unwrap().insert(hash, size);
        Self(core, hash)
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.0.inflight.lock().unwrap().remove(&self.1);
    }
}

/// Adds blobs to those the pool needs. Of several sizes for one, the smallest counts, as in
/// `Index::wanted`.
fn need(wanted: &mut HashMap<Hash, u64>, blobs: impl IntoIterator<Item = (Hash, u64)>) {
    for (hash, size) in blobs {
        wanted.entry(hash).and_modify(|n| *n = (*n).min(size)).or_insert(size);
    }
}

pub(super) fn remaining(st: &State, hash: &Hash, size: u64) -> u64 {
    size.saturating_sub(st.blobs.get(hash).map_or(0, |b| b.bytes))
}

fn owed(st: &State, flight: &HashMap<Hash, u64>) -> u64 {
    flight.iter().map(|(h, &size)| remaining(st, h, size)).sum()
}

/// Below this many free bytes a volume of `total` bytes is low.
fn low_disk(total: u64) -> u64 {
    (total / 20).clamp(LOW_DISK_MIN, LOW_DISK_MAX)
}

/// How many more bytes of copies fit, given what they use now. Without a limit, the disk is
/// left the free space below which it counts as low.
fn copy_room(limit: Option<u64>, used: u64, available: u64, total: u64) -> u64 {
    let disk = disk_budget(available);
    match limit {
        Some(limit) => limit.saturating_sub(used).min(disk),
        None => disk.min(available.saturating_sub(low_disk(total))),
    }
}

pub(super) fn disk_budget(available: u64) -> u64 {
    let room = available.saturating_sub(256 << 20);
    room - room / 100
}

/// Blobs used this recently are never evicted. Tests shorten it.
fn quiet_for() -> Duration {
    // Lets tests see the copies go in seconds.
    #[cfg(debug_assertions)]
    if let Some(secs) = std::env::var("PUDDLE_TEST_RECENT_SECS").ok().and_then(|v| v.parse().ok()) {
        return Duration::from_secs(secs);
    }
    RECENT
}

/// The order in which copies are given up. Recent mode gives up copies of old versions
/// first, then the least recently used copy. Other modes are least recently used first.
fn leave_order(recent: bool, current: bool, used: Instant) -> (bool, Instant) {
    (recent && current, used)
}

#[cfg(test)]
thread_local! { static SORTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

// With no shortfall every eligible eviction is independent of its position.
fn order_for_space<T, K: Ord>(items: &mut [T], need: u64, key: impl FnMut(&T) -> K) {
    if need == 0 { return }
    #[cfg(test)]
    SORTS.with(|n| n.set(n.get() + 1));
    items.sort_by_key(key);
}

const LOW_DISK_MIN: u64 = 2 << 30;
const LOW_DISK_MAX: u64 = 20 << 30;
/// Copies removed are not counted as free until the blob store collects them.
const SETTLE_FOR: Duration = Duration::from_secs(90);
/// When space did not come back after a round, the next one waits this long, and twice as
/// long each time it happens again, up to a day. macOS keeps snapshots for about a day.
const GIVE_UP_FOR: Duration = Duration::from_secs(60 * 60);
const GIVE_UP_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// How recent mode frees space when the disk runs low. Removing copies does not always
/// give the space back: the blob store collects garbage only every 30 seconds, and
/// snapshots or clones can keep it for good. So after a round that dropped something, no
/// further round runs for 90 seconds. Then, if the disk did not recover at least half of
/// what was dropped, rounds wait an hour, then two, and so on. A device must never empty
/// itself for space that does not come back.
#[derive(Default)]
pub struct Pressure {
    /// The last round that dropped something: when it ran, the free bytes before it, and
    /// the bytes it dropped.
    round: Option<(Instant, u64, u64)>,
    /// No round before this time.
    hold: Option<Instant>,
    /// Rounds in a row that brought no space back.
    failed: u32,
}

impl Pressure {
    /// Bytes to free now, given the free and total bytes of the volume. Zero when the disk
    /// is not low or a round is not due. A volume that cannot report its size gets none.
    pub fn need(&mut self, now: Instant, available: u64, total: u64) -> u64 {
        if total == 0 {
            return 0;
        }
        if let Some((at, before, dropped)) = self.round {
            if now < at + SETTLE_FOR {
                return 0;
            }
            self.round = None;
            // Only space that came back shows that dropping copies helped.
            if available.saturating_sub(before) < dropped / 2 {
                self.hold = Some(now + GIVE_UP_MAX.min(GIVE_UP_FOR * (1 << self.failed.min(5))));
                self.failed += 1;
            } else {
                self.failed = 0;
            }
        }
        if self.hold.is_some_and(|t| now < t) {
            return 0;
        }
        self.hold = None;
        low_disk(total).saturating_sub(available)
    }

    /// Count a copy dropped in the round that started with `before` free bytes.
    pub fn dropped(&mut self, now: Instant, before: u64, bytes: u64) {
        if bytes > 0 {
            let so_far = self.round.map_or(0, |(_, _, dropped)| dropped);
            self.round = Some((now, before, so_far.saturating_add(bytes)));
        }
    }
}

/// Chunks that the lists in memory may name in all, at 40 bytes each. They are enough for
/// 32 TB in the smallest chunks.
const CHUNK_ENTRIES: usize = 32 << 20;

impl State {
    /// Whether a readable copy may go, as far as the work list says. `seen` is what the list
    /// said when the copy was chosen: its version, generation and time.
    fn may_settle(&self, path: &str, meta: Meta, seen: (Option<Key>, u64, Instant), shown: Option<Key>, stopping: bool) -> bool {
        self.staged.get(path).is_some_and(|s| {
            s.clean == Some(meta) && (s.base, s.generation, s.since) == seen
                && s.generation <= self.published && s.pending.is_none()
                && (stopping || s.since.elapsed() > SETTLE || shown != s.base)
        })
    }

    /// Notes the chunks of several files. Those of `current` ones come first, and take the place
    /// of others if there is no room. Returns the files without room, and why.
    fn add_all_chunks(&mut self, mut lists: Vec<(Hash, Vec<(Hash, u64)>)>, current: &HashSet<Hash>) -> Vec<(Hash, anyhow::Error)> {
        lists.sort_by_key(|(list, _)| !current.contains(list));
        let mut refused = Vec::new();
        for (list, chunks) in lists {
            let over = self.chunks.entries + chunks.len() > CHUNK_ENTRIES;
            if over && current.contains(&list) && !self.chunks.contains_key(&list) {
                let mut others: Vec<_> = self.chunks.iter().filter(|(h, _)| !current.contains(*h)).map(|(h, c)| (c.len(), *h)).collect();
                others.sort_unstable();
                while self.chunks.entries + chunks.len() > CHUNK_ENTRIES && let Some((_, h)) = others.pop() {
                    self.chunks.remove(&h);
                }
            }
            if let Err(e) = self.add_chunks(list, || chunks) { refused.push((list, e)) }
        }
        refused
    }

    /// Notes the chunks of a file, if there is room for that many.
    fn add_chunks(&mut self, list: Hash, chunks: impl FnOnce() -> Vec<(Hash, u64)>) -> Result<()> {
        if self.chunks.contains_key(&list) { return Ok(()) }
        let chunks = chunks();
        let total = self.chunks.entries + chunks.len();
        ensure!(total <= CHUNK_ENTRIES, "the files of this pool have too many chunks to keep track of all");
        self.chunks.insert(list, chunks);
        Ok(())
    }

    /// The devices whose copy counts now.
    fn holders<'a>(&'a self, hash: &'a Hash, storage: &'a HashSet<EndpointId>) -> impl Iterator<Item = &'a Peer> {
        self.copies(self.peers.values().filter(|p| p.online()
            && storage.contains(&p.ann.addr.id) && p.ann.stable && p.ann.capacity.is_some()
            && !self.pending.contains_key(&p.ann.addr.id)), hash)
    }

    /// The copies that count for this device's placement. A server counts only those on servers,
    /// so that files move to it from computers. A computer counts all.
    fn storage_holders(&self, hash: &Hash, storage: &HashSet<EndpointId>, fallback: bool) -> usize {
        self.holders(hash, storage).filter(|p| fallback || !is_fallback(p)).count()
    }

    /// Whether the pool has too few servers for the copies it wants, so that computers hold some
    /// for good. `keepers` are all members that hold copies. One not heard from is a server.
    pub(super) fn few_servers(&self, me: EndpointId, keepers: &HashSet<EndpointId>, target: usize) -> bool {
        keepers.iter().filter(|&&id| id != me && !self.peers.get(&id).is_some_and(is_fallback)).take(target).count() < target
    }

    /// Whether a deletion here may go by this holder's copy. A server goes by servers ahead of it
    /// in the fixed order, as older builds do for every holder, so that no two devices can rely
    /// on each other. A computer, which nobody relies on by the time it drops, see
    /// `WITHDRAWN_FOR`, goes by any server. With too few servers it also goes by computers ahead
    /// of it: in any order, two could stop listing a copy for each other, and neither would drop.
    fn relies_on(hash: &Hash, holder: &Peer, me: EndpointId, fallback: bool, few: bool) -> bool {
        let ahead = || fixed_ahead(hash, holder.ann.addr.id, me);
        if is_fallback(holder) { fallback && few && ahead() } else { fallback || ahead() }
    }

    fn safe_storage_surplus(&self, hash: &Hash, me: EndpointId, fallback: bool, few: bool, storage: &HashSet<EndpointId>, target: usize) -> bool {
        self.holders(hash, storage).filter(|p| Self::relies_on(hash, p, me, fallback, few)).take(target).count() >= target
    }

    /// Whether the copy here, which this device stopped listing, may go.
    fn withdrawn_long_enough(&self, hash: &Hash) -> bool {
        self.withdrawn.get(hash).copied().flatten().is_some_and(|out| out.elapsed() > withdrawn_for())
    }

    /// Notes that an announcement without these has gone out.
    pub(super) fn withdrawals_out(&mut self, hashes: &[Hash], now: Instant) {
        for hash in hashes {
            if let Some(out) = self.withdrawn.get_mut(hash) { out.get_or_insert(now); }
        }
    }

    /// On a storage device: whether a blob here must keep the pool's number of copies. Until the
    /// wanted list is known, that is every full copy: this one may be wanted.
    fn counts_as_copy(&self, hash: &Hash) -> bool {
        self.blobs[hash].complete && (!self.wanted_known || self.wanted.contains_key(hash) || self.mine.contains(hash))
    }

    /// Servers come first: a server ignores computers, and a computer lets every server that
    /// holds the blob or has room for it go before itself.
    fn storage_place(&self, hash: &Hash, size: u64, me: EndpointId, fallback: bool, capacity: u64,
                     storage: &HashSet<EndpointId>, stalled: &HashSet<EndpointId>, target: usize, started: Instant, allow_move: bool) -> Place {
        if !self.peers.values().any(|p| p.online() && p.complete.contains(hash) && !self.unconfirmed.contains_key(&p.ann.addr.id)) {
            return Place::Leave;
        }
        let live = self.storage_holders(hash, storage, fallback);
        if live >= target {
            // A computer drops nothing for a copy on another computer unless servers are few.
            return if allow_move && live == target && (!fallback || self.few_servers(me, storage, target)) {
                self.move_place(hash, size, me, fallback, storage, stalled, target == 1)
            } else { Place::Leave };
        }
        // Enough copies with those on computers: a server then takes its own only with room to spare.
        let takeover = self.holders(hash, storage).count() >= target;
        // Wait for an offline box only while another online box holds the blob.
        // A restart starts its own monotonic grace period for previously known peers.
        if self.holders(hash, storage).next().is_some() {
            let waiting = self.copies(self.peers.values().filter(|p| {
                let id = p.ann.addr.id;
                storage.contains(&id) && p.ann.stable && p.ann.capacity.is_some() && !p.online() && (fallback || !is_fallback(p))
                    && !self.pending.contains_key(&id)
                    && p.last_seen.map_or(started.elapsed() < offline_wait(), |t| t.elapsed() < offline_wait())
            }), hash).count();
            if live + waiting >= target { return Place::Leave }
        }
        let mine = (me, capacity);
        let ahead = self.peers.values().filter(|p| {
            let id = p.ann.addr.id;
            p.online() && !p.ann.transient && storage.contains(&id) && p.ann.stable && p.ann.capacity.is_some()
                && !self.unconfirmed.contains_key(&id) && !self.pending.contains_key(&id)
                && (p.complete.contains(hash) || !stalled.contains(&id) && if takeover { room_to_move(p.ann.free, size) } else { p.ann.free >= size })
                && if is_fallback(p) == fallback { ahead(hash, (id, p.ann.capacity.unwrap()), mine) } else { fallback }
        }).count();
        if ahead < target { Place::Take } else if live < target { Place::Owed } else { Place::Leave }
    }

    /// Spread uploads in Extend even if the writer has plenty of space. Otherwise only
    /// move to relieve a nearly full device. Only the last holder in the
    /// fixed order may drop one, so any other move would use up space here for nothing. Moves
    /// only go to an earlier device in that order, so they come to an end. Servers move blobs
    /// between servers and computers between computers.
    fn move_place(&self, hash: &Hash, size: u64, me: EndpointId, fallback: bool, storage: &HashSet<EndpointId>, stalled: &HashSet<EndpointId>, extend: bool) -> Place {
        let boxes = || self.peers.values().filter(|p| {
            let id = p.ann.addr.id;
            p.online() && !p.ann.transient && is_fallback(p) == fallback && storage.contains(&id) && p.ann.stable && p.ann.capacity.is_some()
                && !self.pending.contains_key(&id)
        });
        let last = self.copies(boxes(), hash).reduce(|a, b| {
            if fixed_ahead(hash, a.ann.addr.id, b.ann.addr.id) { b } else { a }
        });
        if !last.is_some_and(|p| fixed_ahead(hash, me, p.ann.addr.id) && (extend || p.crowded(size))) { return Place::Leave }
        // One device takes it, the first that has the room. The others wait for it only so long.
        let first = boxes().any(|p| !p.complete.contains(hash) && !stalled.contains(&p.ann.addr.id)
            && room_to_move(p.ann.free, size) && fixed_ahead(hash, p.ann.addr.id, me));
        if first { Place::Owed } else { Place::Take }
    }

    /// A stable holder may rely only on some, see `relies_on`. An
    /// unstable one never counts, so its handoff need not break a tie.
    fn can_release(&self, hash: &Hash, me: EndpointId, fallback: bool, few: bool, stable: bool, storage: &HashSet<EndpointId>, target: usize) -> bool {
        if !self.counts_as_copy(hash) { return true }
        if stable {
            self.safe_storage_surplus(hash, me, fallback, few, storage, target)
        } else {
            self.backed_up_by_n(hash, storage, target)
        }
    }

    pub(super) fn backed_up_by_n(&self, hash: &Hash, keepers: &HashSet<EndpointId>, target: usize) -> bool {
        self.holders(hash, keepers).take(target).count() >= target
    }
}

impl Core {
    pub(crate) fn disk_available(&self) -> u64 {
        rustix::fs::statvfs(&self.set.home).map_or(0, |v| v.f_bavail.saturating_mul(v.f_frsize))
    }

    /// Fails if a file to open cannot fit on the disk. It may use the space that copies leave free.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn can_store(&self, bytes: u64) -> Result<()> {
        ensure!(bytes <= self.disk_available(), "not enough disk space");
        Ok(())
    }

    /// Free and total bytes of the volume holding the pool. Zeros if it cannot say. Tests
    /// of the end-to-end suite may give their own as `PUDDLE_TEST_VOLUME=total,free`.
    pub(super) fn volume(&self) -> (u64, u64) {
        #[cfg(debug_assertions)]
        if let Some((total, free)) = std::env::var("PUDDLE_TEST_VOLUME").ok().and_then(|v| {
            let (total, free) = v.split_once(',')?;
            Some((total.parse::<u64>().ok()?, free.parse::<u64>().ok()?))
        }) {
            return (free, total);
        }
        rustix::fs::statvfs(&self.set.home)
            .map_or((0, 0), |v| (v.f_bavail.saturating_mul(v.f_frsize), v.f_blocks.saturating_mul(v.f_frsize)))
    }

    /// The members that are there to hold copies, from the member log. Read before the state
    /// lock, since members come first.
    fn storage_ids(&self) -> HashSet<EndpointId> {
        let m = self.members.read().unwrap();
        m.view.members.keys().copied().filter(|id| !m.view.is_governed() || m.view.keeps_copies(id)).collect()
    }

    pub(super) async fn tagged(&self, prefix: &str) -> HashSet<Hash> {
        let mut out = HashSet::new();
        if let Ok(tags) = self.store.tags().list_prefix(prefix).await {
            tokio::pin!(tags);
            while let Some(Ok(t)) = tags.next().await {
                out.insert(t.hash);
            }
        }
        out
    }

    /// Restore what this device already stores.
    pub(super) async fn load_storage(&self) -> Result<()> {
        let mut blobs = Blobs::default();
        for hash in self.tagged("blob/").await {
            // What the database says. Opening each blob instead would fail on the first whose
            // file is gone, and one lost file must not keep the pool from starting.
            let (bytes, complete) = match self.store.blobs().status(hash).await? {
                BlobStatus::Complete { size } => (size, true),
                _ => (self.store.blobs().observe(hash).await.map_or(0, |b| b.total_bytes()), false),
            };
            blobs.insert(hash, Item { bytes, complete, used: Instant::now() });
        }
        // Others count on what is listed as complete, so look before the first announcement.
        let lost = self.without_file(blobs.iter().filter(|(_, b)| b.complete).map(|(h, b)| (*h, b.bytes)).collect(), true).await;
        if !lost.is_empty() {
            tracing::warn!(copies = lost.len(), "the files of some copies here are gone; fetching them again from other devices");
            self.suspect.notify_one();
        }
        let mut kept: HashMap<EndpointId, HashSet<Hash>> = HashMap::new();
        {
            let tags = self.store.tags().list_prefix("peer/").await?;
            tokio::pin!(tags);
            while let Some(t) = tags.next().await {
                let t = t?;
                let name = String::from_utf8_lossy(&t.name.0).into_owned();
                if let Some(Ok(id)) = name.split('/').nth(1).map(str::parse::<EndpointId>) {
                    kept.entry(id).or_default().insert(t.hash);
                }
            }
        }
        // Also with a key that a removal took from this device: it opened this list before.
        let ring = self.members.read().unwrap().log.every_key(&self.ep.id(), &self.seal);
        // Without it this device would forget its own latest changes, so do not go on.
        let list_copy::Loaded { index, merged, restored } =
            list_copy::load_list(&self.store, &self.set.home, &ring).await.context("reading the file list")?;
        if let Some(time) = resume_at(&index, self.ep.id(), now_ms(), wire::Puddle::local().build * 1000) {
            self.clock.fetch_max(time, Ordering::Relaxed);
        }
        if restored {
            self.slot.store(list_copy::mark_restored(&self.set.home)?, Ordering::Relaxed);
        }
        if list_copy::unfinished(&self.set.home) {
            self.copied.recover();
        }
        let keep_unknown = list_copy::keep_unknown(&self.set.home, now_ms(), wire::Puddle::local().build * 1000);
        let mut staged = self.load_staged();
        let spared = spared::Spared::load(&self.set.home, &ring)?;
        for (path, file) in &mut staged {
            file.recover(index.records.get(path));
        }
        let (departed_wanted, mut departed_since, departed_damaged) = match load_departed_wanted(&self.set.home) {
            Ok(loaded) => loaded,
            Err(e) => {
                tracing::warn!("damaged departed wanted list; keeping all copies: {e:#}");
                (HashMap::new(), 0, true)
            }
        };
        if departed_damaged && departed_since == 0 {
            // The damage was found now. The 30 days start here, and the time is saved so that
            // a restart does not start them again.
            departed_since = now_ms();
            if let Err(e) = save_departed_wanted(&self.set.home, &departed_wanted, departed_since, true) {
                tracing::warn!("saving damaged departed wanted list: {e:#}");
            }
        }
        if departed_damaged {
            tracing::warn!("damaged departed wanted list; keeping all copies until it is cleared");
        }
        {
            let mut st = self.state.write().unwrap();
            st.blobs = blobs;
            st.damaged.extend(lost);
            st.kept = kept;
            st.index = index;
            st.spared = spared;
            st.keep_unknown = keep_unknown;
            st.merged = merged;
            st.staged = staged;
            st.departed_wanted = departed_wanted;
            st.departed_since = departed_since;
            st.departed_damaged = departed_damaged;
        }
        let count = match self.scan_work().await? {
            Ok(found) => self.count_unindexed(&found),
            // The scan loop retries and reports it. Until then nothing is known to be safe.
            Err(_) => 1,
        };
        self.unindexed.store(count, Ordering::Relaxed);
        Ok(())
    }

    pub(super) async fn mark_published(&self, generation: u64, buckets: &HashSet<Hash>) {
        let _gate = self.mount_gate.write().await;
        let mut st = self.state.write().unwrap();
        st.published = generation;
        self.published.send_replace(generation);
        st.merged.extend(buckets);
        let mut changed = false;
        for file in st.staged.values_mut() {
            if file.generation <= generation && file.pending.take().is_some() {
                changed = true;
            }
        }
        drop(st);
        if changed {
            self.save_staged();
        }
    }

    /// Fetch one chunk list blob (if not complete locally), decode it, and return its compact entries.
    async fn fetch_chunk_list(&self, f: &FileBody) -> Result<Vec<(Hash, u64)>> {
        ensure!(f.is_chunked() && f.blob_size() <= chunks::LIST_MAX, "invalid chunked file");
        let complete = self.state.read().unwrap().blobs.get(&f.hash).is_some_and(|b| b.complete);
        if !complete {
            let space = || disk_budget(self.disk_available()) > 0;
            ensure!(disk_budget(self.disk_available()) > f.sealed(), "not enough disk space");
            self.keep(f.hash).await?;
            let fetch = self.swarm.fetch_all(f.hash, f.sealed(), space);
            self.tasks.until_stop(fetch).await.context("stopping")??;
            let bytes = self.swarm.have(f.hash).await?.total_bytes();
            let mut st = self.state.write().unwrap();
            st.blobs.insert(f.hash, Item { bytes, complete: true, used: Instant::now() });
            st.damaged.remove(&f.hash);
            self.publish.notify_one();
        }
        let list = self.chunk_list(f).await?;
        Ok(list.compact())
    }

    /// Work out which blobs the pool needs, and which of them came from here.
    /// Returns true if any snapshot manifest or chunk list was newly loaded.
    pub(super) async fn refresh_wanted(&self) -> bool {
        #[cfg(test)]
        self.refreshes.fetch_add(1, Ordering::Relaxed);
        /// Chunk lists fetched from peers in one pass, so `rebuild` is never starved.
        const LIST_BATCH: usize = 32;
        const LIST_PATIENCE: Duration = Duration::from_secs(5);
        const LIST_BACKOFF: Duration = Duration::from_secs(15);

        let storage = self.role() == Some(Role::Storage);
        let mut known = true;
        let mut loaded_any = false;
        let mut live_manifests = HashSet::new();
        let mut newly_loaded: Vec<(Hash, Vec<(Hash, u64)>)> = Vec::new();

        if !storage {
            // Snapshots name further blobs (including chunked files). Read manifests not seen yet.
            let shown = self.checkout.read().unwrap().as_ref().map(|c| c.body.clone());
            let manifests: Vec<FileBody> = {
                let st = self.state.read().unwrap();
                st.index
                    .records
                    .range(TAG_PREFIX.to_string()..)
                    .take_while(|(p, _)| p.starts_with(TAG_PREFIX))
                    .flat_map(|(_, r)| &r.heads)
                    .filter_map(|h| match &h.body {
                        Body::File(f) => Some(f.clone()),
                        _ => None,
                    })
                    .chain(st.spared.tags().map(|(_, f)| f.clone()))
                    // Its files must stay even if the snapshot is deleted meanwhile.
                    .chain(shown)
                    .collect()
            };
            live_manifests = manifests.iter().map(|f| f.hash).collect();
            for f in &manifests {
                if self.state.read().unwrap().snapshots.contains_key(&f.hash) {
                    continue;
                }
                match tokio::time::timeout(Duration::from_secs(10), self.manifest(f)).await {
                    Ok(Ok(files)) => {
                        let blobs = files.iter().map(|(_, b, _)| (b.hash, b.sealed())).collect();
                        let chunked = files.into_iter().filter_map(|(_, b, _)| b.is_chunked().then_some(b)).collect();
                        self.state.write().unwrap().snapshots.insert(f.hash, Snapshot { blobs, chunked });
                        loaded_any = true;
                    }
                    _ => known = false,
                }
            }

            // Collect every chunked file across current heads, history and snapshots, then
            // decode local lists immediately and fetch missing ones with bounded concurrency.
            let (local, remote) = {
                let st = self.state.read().unwrap();
                let mut skip = self.list_skip.lock().unwrap();
                skip.retain(|_, t| t.elapsed() < LIST_BACKOFF);
                let mut seen = HashSet::new();
                let mut local = Vec::new();
                let mut remote = Vec::new();
                let mut consider = |f: &FileBody| {
                    if !f.is_chunked() || !seen.insert(f.hash) {
                        return;
                    }
                    let have_blob = st.blobs.get(&f.hash).is_some_and(|b| b.complete);
                    if st.chunks.contains_key(&f.hash) && have_blob {
                        return;
                    }
                    if have_blob {
                        if skip.contains_key(&f.hash) {
                            known = false;
                        } else {
                            local.push(f.clone());
                        }
                    } else {
                        let online = st.peers.values().any(|p| {
                            p.online() && (p.complete.contains(&f.hash) || p.partial.contains(&f.hash))
                        });
                        if !online || skip.contains_key(&f.hash) || remote.len() >= LIST_BATCH {
                            known = false;
                        } else {
                            remote.push(f.clone());
                        }
                    }
                };
                // Current files first, so that old versions do not hold them up.
                let files = || st.index.records.iter().filter(|(path, _)| !path.starts_with(TAG_PREFIX)).map(|(_, rec)| rec);
                files().flat_map(Record::files).for_each(&mut consider);
                for (_, snap) in st.snapshots.iter().filter(|(h, _)| live_manifests.contains(*h)) {
                    snap.chunked.iter().for_each(&mut consider);
                }
                files().flat_map(|rec| &rec.past).for_each(|p| consider(&p.body));
                st.spared.files().for_each(&mut consider);
                (local, remote)
            };

            for f in local {
                match self.fetch_chunk_list(&f).await {
                    Ok(compact) => {
                        newly_loaded.push((f.hash, compact));
                        loaded_any = true;
                    }
                    Err(e) => {
                        tracing::debug!(hash = %f.hash.fmt_short(), "reading local chunk list: {e:#}");
                        self.list_skip.lock().unwrap().insert(f.hash, Instant::now());
                        known = false;
                    }
                }
            }

            if !remote.is_empty() {
                let mut fetches = n0_future::stream::iter(remote)
                    .map(|f| async move {
                        let res = tokio::time::timeout(LIST_PATIENCE, self.fetch_chunk_list(&f)).await;
                        (f.hash, res)
                    })
                    .buffered_unordered(CHUNK_PARALLEL);
                while let Some((hash, res)) = fetches.next().await {
                    match res {
                        Ok(Ok(compact)) => {
                            self.list_skip.lock().unwrap().remove(&hash);
                            newly_loaded.push((hash, compact));
                            loaded_any = true;
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(hash = %hash.fmt_short(), "fetching chunk list: {e:#}");
                            self.list_skip.lock().unwrap().insert(hash, Instant::now());
                            known = false;
                        }
                        Err(_) => {
                            tracing::debug!(hash = %hash.fmt_short(), "fetching chunk list timed out");
                            self.list_skip.lock().unwrap().insert(hash, Instant::now());
                            known = false;
                        }
                    }
                }
            }
        }

        // Lock order: members, then state.
        let m = self.members.read().unwrap();
        let storage = m.role == Some(Role::Storage);
        let mut st = self.state.write().unwrap();
        if !newly_loaded.is_empty() {
            let current = st.index.records.values().flat_map(Record::files).filter(|f| f.is_chunked()).map(|f| f.hash).collect();
            for (h, e) in st.add_all_chunks(newly_loaded, &current) {
                tracing::warn!("{e:#}");
                self.list_skip.lock().unwrap().insert(h, Instant::now());
                known = false;
            }
        }
        let mut clear_departed = false;
        let mut wanted: HashMap<Hash, u64> = HashMap::new();
        if storage {
            if departed_expired(&st, &m.view, &self.pool, now_ms()) {
                st.departed_wanted.clear();
                st.departed_wanted.shrink_to_fit();
                st.departed_since = 0;
                st.departed_damaged = false;
                clear_departed = true;
            }
            // Every editor lists what the pool needs. Keep what any active or departed editor asks for.
            need(&mut wanted, st.peers.values().flat_map(|p| p.wanted.iter().map(|(h, s)| (*h, *s))));
            need(&mut wanted, st.departed_wanted.iter().map(|(h, s)| (*h, *s)));
            let State { awaited, peers, .. } = &mut *st;
            awaited.retain(|id, _| peers.get(id).is_none_or(|p| p.ann.wanted.is_none()));
            // A list missing since the last start may name blobs that no other list does.
            known = !wanted.is_empty() && !st.departed_damaged && st.awaited.is_empty();
            // Empty and not just unread: every editor is here with its list, and asks for nothing.
            let mut editors = m.view.members.iter().filter(|(id, m)| **id != self.pool && m.role.edits()).peekable();
            st.wanted_empty = wanted.is_empty() && !st.departed_damaged && st.awaited.is_empty()
                && editors.peek().is_some()
                && editors.all(|(id, _)| !st.pending.contains_key(id)
                    && st.peers.get(id).is_some_and(|p| p.ann.wanted.is_some()));
        } else {
            need(&mut wanted, st.index.wanted());
            need(&mut wanted, st.spared.files().chain(st.spared.tags().map(|(_, f)| f)).map(|f| (f.hash, f.sealed())));
            st.snapshots.retain(|h, _| live_manifests.contains(h));
            shrink_map(&mut st.snapshots);
            need(&mut wanted, st.snapshots.values().flat_map(|s| s.blobs.iter().copied()));
            // Compute the live list set under the write lock after pruning deleted snapshots.
            let mut live_lists = HashSet::new();
            for (path, rec) in &st.index.records {
                if path.starts_with(TAG_PREFIX) {
                    continue;
                }
                for f in rec.heads.iter().filter_map(|h| match &h.body { Body::File(f) => Some(f), _ => None })
                    .chain(rec.past.iter().map(|p| &p.body))
                {
                    if f.is_chunked() {
                        live_lists.insert(f.hash);
                    }
                }
            }
            live_lists.extend(st.spared.files().filter(|f| f.is_chunked()).map(|f| f.hash));
            for snap in st.snapshots.values() {
                for f in &snap.chunked {
                    live_lists.insert(f.hash);
                }
            }
            st.chunks.keep_lists(&live_lists);
            if live_lists.iter().any(|h| !st.chunks.contains_key(h)) {
                known = false;
            }
            st.chunks.add_wanted(&mut wanted);
        }
        // A copy that is here in full settles the size.
        for (hash, size) in &mut wanted {
            if let Some(b) = st.blobs.get(hash).filter(|b| b.complete) { *size = b.bytes }
        }
        wanted.retain(|_, size| *size <= MAX_FILE);
        let past: HashSet<Hash> = if storage {
            // Editors that are away may not have heard of a change. Nothing is lost by going
            // without them, since the last copy of an old version stays.
            let online: Vec<&Peer> = st.peers.values().filter(|p| p.online()).collect();
            let old = |p: &Peer, h: &Hash| p.past.as_ref().is_some_and(|past| past.contains(h));
            online.iter().flat_map(|p| p.past.iter().flatten())
                .filter(|h| online.iter().all(|p| old(p, h) || !p.wanted.contains_key(*h)))
                .copied().collect()
        } else {
            // Snapshots were made to be kept, so they count as current.
            let mut current: HashSet<Hash> = st.snapshots.iter().flat_map(|(h, s)| s.blobs.iter().map(|b| b.0).chain([*h])).collect();
            let named = st.snapshots.values().flat_map(|s| &s.chunked);
            let heads = st.index.records.values().flat_map(|r| &r.heads)
                .filter_map(|h| match &h.body { Body::File(f) => Some(f), _ => None });
            for f in heads.chain(named) {
                st.for_file_blobs(f, |h, _| { current.insert(h); });
            }
            wanted.keys().filter(|h| !current.contains(*h)).copied().collect()
        };
        if st.past != past || st.wanted != wanted {
            st.wanted_revision += 1;
        }
        st.past = past;
        let me = self.ep.id();
        let mut mine = HashSet::new();
        for h in st.index.records.values().flat_map(|r| &r.heads).filter(|h| h.author == me) {
            if let Body::File(f) = &h.body {
                st.for_file_blobs(f, |hash, _| { mine.insert(hash); });
            }
        }
        st.mine = mine;
        st.wanted_generation = st.generation;
        st.wanted = wanted;
        st.wanted_known = known;
        drop((st, m));
        if clear_departed
            && let Err(e) = save_departed_wanted(&self.set.home, &HashMap::new(), 0, false)
        {
            tracing::warn!("removing departed wanted list: {e:#}");
        }
        loaded_any
    }

    // ---- reading ----

    /// Register a blob before its first byte arrives, so garbage collection leaves it
    /// alone and others learn we have parts of it.
    pub(super) async fn keep(&self, hash: Hash) -> Result<()> {
        if self.state.write().unwrap().blobs.touch(&hash, Instant::now()) {
            return Ok(());
        }
        let _gate = self.cache_gate.lock().await;
        self.store.tags().set(blob_tag(&hash), raw(hash)).await?;
        let item = Item { bytes: 0, complete: false, used: Instant::now() };
        {
            let mut st = self.state.write().unwrap();
            if !st.blobs.contains_key(&hash) { st.blobs.insert(hash, item); }
        }
        self.publish.notify_one();
        Ok(())
    }

    /// Decode and cache the chunk list for a chunked file, fetching the list blob if needed.
    pub(super) async fn chunk_list(&self, f: &FileBody) -> Result<Arc<ChunkList>> {
        ensure!(f.is_chunked() && f.blob_size() <= chunks::LIST_MAX, "invalid chunked file");
        if let Some(list) = self.chunk_lists.lock().unwrap().get(&f.hash)
            && list.len() == f.len()
        {
            return Ok(list);
        }
        self.keep(f.hash).await?;
        let sealed = self.swarm.read(f.hash, f.sealed(), 0..f.sealed()).await;
        let plain = sealed.and_then(|data| crypto::open_range(&f.key, f.blob_size(), 0..f.blob_size(), &data));
        let plain = match plain {
            Ok(p) => p,
            Err(e) => {
                self.suspect(f.hash);
                return Err(e);
            }
        };
        let list = Arc::new(chunks::decode(&plain, f.len())?);
        self.chunk_lists.lock().unwrap().insert(f.hash, list.clone());
        // Without room for it the file can still be read.
        self.state.write().unwrap().add_chunks(f.hash, || list.compact()).ok();
        Ok(list)
    }

    /// Prefetch chunks past `range` when reads advance sequentially, so streaming a chunked
    /// file keeps the network busy across chunk boundaries.
    fn read_ahead_chunks(&self, list_hash: Hash, list: &Arc<ChunkList>, range: &Range<u64>) {
        let ahead_bytes = {
            let mut reads = self.chunk_reads.lock().unwrap();
            if reads.len() > 4096 {
                reads.clear();
            }
            let (next, window) = reads.entry(list_hash).or_default();
            // Same sequential heuristic as Swarm::read_ahead: allow kernel reordering.
            let near = range.start <= *next + 4 * PIECE && range.end + 4 * PIECE >= *next;
            *window = if near { (*window * 2).clamp(2 * PIECE, 32 * PIECE) } else { 0 };
            *next = if near { (*next).max(range.end) } else { range.end };
            *window
        };
        let ahead = range.end..range.end.saturating_add(ahead_bytes).min(list.len());
        if ahead.is_empty() {
            return;
        }
        let Ok(spans) = chunks::locate(list, ahead) else { return };
        let todo: Vec<(Hash, u64, Range<u64>)> = {
            let st = self.state.read().unwrap();
            let mut seen = HashSet::new();
            spans.into_iter().filter_map(|span| {
                let c = &list.chunks()[span.index];
                if !seen.insert(c.hash) || st.blobs.get(&c.hash).is_some_and(|b| b.complete) {
                    return None;
                }
                // Avoid creating empty blob tags when nobody online can supply the chunk.
                let online = st.peers.values().any(|p| p.online() && (p.complete.contains(&c.hash) || p.partial.contains(&c.hash)));
                online.then(|| (c.hash, crypto::sealed_size(c.size), crypto::sealed_range(span.range, c.size)))
            }).collect()
        };
        if todo.is_empty() {
            return;
        }
        let Some(core) = self.weak.get().and_then(std::sync::Weak::upgrade) else { return };
        self.tasks.spawn(async move {
            for (hash, sealed_size, sealed_range) in todo {
                if core.keep(hash).await.is_ok() {
                    core.swarm.start(hash, sealed_size, sealed_range).await.ok();
                }
            }
        });
    }

    /// Read and decrypt part of a file, fetching what is not here.
    pub async fn read(&self, f: &FileBody, range: Range<u64>) -> Result<Vec<u8>> {
        if !f.is_chunked() {
            self.keep(f.hash).await?;
            let sealed = crypto::sealed_range(range.clone(), f.blob_size());
            let data = self.swarm.read(f.hash, f.sealed(), sealed).await;
            let result = data.and_then(|data| crypto::open_range(&f.key, f.blob_size(), range, &data));
            if result.is_err() {
                self.suspect(f.hash);
            }
            return result;
        }
        ensure!(range.start <= range.end && range.end <= f.len(), "range is outside the file");
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let list = self.chunk_list(f).await?;
        let spans = chunks::locate(&list, range.clone())?;
        self.read_ahead_chunks(f.hash, &list, &range);
        let count = spans.len();
        let mut parts = n0_future::stream::iter(spans.into_iter().enumerate())
            .map(|(pos, span)| {
                let list = list.clone();
                async move {
                    let c = &list.chunks()[span.index];
                    let sealed_size = crypto::sealed_size(c.size);
                    self.keep(c.hash).await?;
                    let sealed = crypto::sealed_range(span.range.clone(), c.size);
                    let data = self.swarm.read(c.hash, sealed_size, sealed).await;
                    let result = data.and_then(|d| crypto::open_range(&c.key, c.size, span.range, &d));
                    if result.is_err() {
                        self.suspect(c.hash);
                    }
                    result.map(|bytes| (pos, bytes))
                }
            })
            .buffered_unordered(CHUNK_PARALLEL);
        let mut ordered = vec![Vec::new(); count];
        while let Some(part) = parts.next().await {
            let (pos, bytes) = part?;
            ordered[pos] = bytes;
        }
        let mut out = Vec::with_capacity((range.end - range.start) as usize);
        for bytes in ordered {
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    /// The decrypted contents of a snapshot manifest.
    pub(super) async fn manifest(&self, f: &FileBody) -> Result<Vec<(String, FileBody, u64)>> {
        ensure!(!f.is_chunked(), "chunked snapshot manifest");
        ensure!(f.blob_size() <= MAX_BUCKET, "snapshot too large");
        let files: Vec<(String, FileBody, u64)> = wire::read(&self.read(f, 0..f.blob_size()).await?)?;
        ensure!(files.iter().all(|(p, b, _)| crate::index::path_ok(p) && b.blob_size() <= MAX_FILE && b.len() <= MAX_FILE), "invalid snapshot");
        Ok(files)
    }

    // ---- editing ----

    /// Put a readable copy of a file into the work folder so that it can be changed.
    /// With `empty`, its contents are about to be replaced and are not fetched. With `apart`,
    /// it is the version that a program still has open while the path shows another: what
    /// the program writes is then an edit of the one it opened.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub async fn stage(self: &Arc<Self>, path: &str, f: FileBody, mtime: u64, empty: bool, apart: bool) -> Result<()> {
        // In a task of its own: the caller may stop waiting and ask again later.
        let (this, path) = (self.clone(), path.to_string());
        ensure!(!self.tasks.stopping(), "stopping");
        tokio::spawn(self.tasks.track(async move { this.stage_now(&path, f, mtime, empty, apart).await })).await?
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    async fn stage_now(&self, path: &str, f: FileBody, mtime: u64, empty: bool, apart: bool) -> Result<()> {
        let lock = self.staging.lock().unwrap().entry(path.to_string()).or_default().clone();
        let _one = lock.lock().await;
        ensure!(!self.tasks.stopping(), "stopping");
        let target = self.set.work.join(path);
        let tmp = self.temp("edit");
        let result = async {
            // Not one that the disk takes for the same name: that is another file.
            if self.in_work(path)? {
                return Ok(());
            }
            if !empty {
                self.fetch_file(&f, &tmp).await?;
            } else {
                std::fs::File::create_new(&tmp)?;
            }
            let file = std::fs::File::options().write(true).open(&tmp)?;
            if f.exec {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
            }
            if !empty {
                file.set_modified(UNIX_EPOCH + Duration::from_millis(mtime))?;
            }

            // Fetching can outlive the request. Recheck before creating even the
            // parent folders, so a concurrent rename or deletion stays in effect.
            let mut tries = 0;
            let _gate = loop {
                let gate = self.mount_gate.write().await;
                match self.make_room(path, None, false) {
                    Ok(()) => break gate,
                    // Being shared under another spelling. The caller waits less long than this.
                    Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy && tries < 25 => tries += 1,
                    Err(e) => return Err(e).with_context(|| format!("{path:?} is in the work folder under another spelling")),
                }
                drop(gate);
                tokio::time::sleep(Duration::from_millis(250)).await;
            };
            let base = Some(f.plain);
            if target.try_exists()? || !self.edits() || self.checkout().is_some()
                || (!hidden(path) && !apart && self.shown(path).1 != base)
            {
                return Ok(());
            }
            std::fs::create_dir_all(target.parent().context("no parent folder")?)?;
            // Persist the base before exposing the file. A crash here leaves it dirty.
            if let Err(e) = self.note_staged(path, base) {
                self.unstage(path);
                return Err(e);
            }
            if let Err(e) = std::fs::hard_link(&tmp, &target) {
                self.unstage(path);
                return Err(e.into());
            }
            // Both link and unlink change ctime. Sample only after the last unlink.
            std::fs::remove_file(&tmp)?;
            if !empty {
                let clean = stat(&file.metadata()?);
                if let Some(s) = self.state.write().unwrap().staged.get_mut(path) {
                    s.clean = Some(clean);
                    s.known = true;
                }
                self.save_one(path);
            }
            Ok(())
        }
        .await;
        std::fs::remove_file(&tmp).ok();
        let mut staging = self.staging.lock().unwrap();
        if Arc::strong_count(&lock) == 2 {
            staging.remove(path);
            shrink_map(&mut staging);
        }
        result
    }

    /// A private file name next to the blobs. Leftovers are cleared at each start.
    pub(crate) fn temp(&self, kind: &str) -> PathBuf {
        self.set.home.join("tmp").join(format!("{kind}-{:016x}", rand::random::<u64>()))
    }

    /// Fetch a whole file and write it out decrypted.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    async fn fetch_file(&self, f: &FileBody, dst: &Path) -> Result<()> {
        if !f.is_chunked() {
            self.can_store(remaining(&self.state.read().unwrap(), &f.hash, f.sealed()))?;
            self.keep(f.hash).await?;
            let fetch = self.swarm.fetch_all(f.hash, f.sealed(), || self.can_store(PIECE).is_ok());
            self.tasks.until_stop(fetch).await.context("stopping")??;
            let sealed = self.temp("sealed");
            let result = async {
                let export = self.store.blobs().export(f.hash, &sealed);
                self.tasks.until_stop(export.finish()).await.context("stopping")??;
                let (f, sealed, dst, tasks) = (f.clone(), sealed.clone(), dst.to_owned(), self.tasks.clone());
                self.tasks.blocking(move || crypto::open_file(&f.key, f.blob_size(), &sealed, &dst, || tasks.stopping())).await?
            }
            .await;
            std::fs::remove_file(&sealed).ok();
            return result;
        }
        self.fetch_chunked_file(f, dst).await
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    async fn fetch_chunked_file(&self, f: &FileBody, dst: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        use tokio::io::AsyncWriteExt;

        let list = self.tasks.until_stop(self.chunk_list(f)).await.context("stopping")??;
        let mut seen = HashSet::new();
        let mut tags = Vec::new();
        let mut missing = Vec::new();
        for c in list.chunks() {
            if !seen.insert(c.hash) {
                continue;
            }
            // Hold a temp tag per unique chunk so eviction cannot drop early chunks while
            // later ones are still downloading.
            tags.push(self.store.tags().temp_tag(raw(c.hash)).await?);
            if !self.store.blobs().has(c.hash).await? {
                missing.push((c.hash, crypto::sealed_size(c.size)));
            }
        }
        if !missing.is_empty() {
            self.can_store(missing.iter().fold(0, |n, (_, size)| n.saturating_add(*size)))?;
            let mut fetches = n0_future::stream::iter(missing)
                .map(|(hash, sealed_size)| async move {
                    self.keep(hash).await?;
                    let fetch = self.swarm.fetch_all(hash, sealed_size, || self.can_store(PIECE).is_ok());
                    self.tasks.until_stop(fetch).await.context("stopping")??;
                    anyhow::Ok(())
                })
                .buffered_unordered(CHUNK_PARALLEL);
            while let Some(res) = fetches.next().await {
                res?;
            }
            self.refresh_blobs().await.ok();
            self.publish.notify_one();
        }
        // Stream chunk by chunk directly into `dst` so extra disk space stays near zero.
        let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dst)
            .with_context(|| format!("create {}", dst.display()))?;
        let mut out = tokio::fs::File::from_std(file);
        let result = async {
            let mut hasher = blake3::Hasher::new();
            for c in list.chunks() {
                let mut off = 0u64;
                while off < c.size {
                    ensure!(!self.tasks.stopping(), "stopping");
                    let end = (off + DECRYPT_SLICE).min(c.size);
                    let sr = crypto::sealed_range(off..end, c.size);
                    let raw = self.swarm.stored(c.hash, sr).await;
                    let plain = raw.and_then(|d| crypto::open_range(&c.key, c.size, off..end, &d));
                    let plain = match plain {
                        Ok(p) => p,
                        Err(e) => {
                            self.suspect(c.hash);
                            return Err(e);
                        }
                    };
                    hasher.update(&plain);
                    out.write_all(&plain).await?;
                    off = end;
                }
            }
            out.flush().await?;
            ensure!(hasher.finalize().as_bytes() == &f.plain, "file contents did not match expected hash");
            anyhow::Ok(())
        }
        .await;
        drop(out);
        drop(tags);
        if result.is_err() {
            std::fs::remove_file(dst).ok();
        }
        result
    }

    /// Note that a new file in the work folder replaces what is shown at that path.
    pub fn staged_new(&self, path: &str, base: Option<Key>) {
        if let Err(e) = self.note_staged(path, base) {
            tracing::warn!("saving the list of files being edited: {e:#}");
        }
    }

    /// The same, and tell whether it was saved. A file that a crash leaves without this note
    /// counts as new, and what it replaced is kept beside it as a conflict.
    fn note_staged(&self, path: &str, base: Option<Key>) -> Result<()> {
        let staged = Staged { base, clean: None, pending: None, interim: None, since: Instant::now(), generation: 0, known: false, lost: None };
        let was = self.state.write().unwrap().staged.insert(path.to_string(), staged);
        // A file that is not listed counts as new too.
        if base.is_none() && was.is_none() {
            return Ok(());
        }
        self.persist_one(path)
    }

    /// Forget a file that left the work folder by deletion or renaming.
    pub fn unstage(&self, path: &str) {
        let mut st = self.state.write().unwrap();
        let was = st.staged.remove(path).is_some();
        shrink_map(&mut st.staged);
        drop(st);
        if was {
            self.save_one(path);
        }
    }

    /// Files being edited moved along with their folder.
    pub fn restage(&self, from: &str, to: &str) {
        let prefix = format!("{from}/");
        let mut st = self.state.write().unwrap();
        let moved: Vec<String> = st.staged.keys().filter(|p| p.starts_with(&prefix)).cloned().collect();
        for path in moved {
            let Some(mut s) = st.staged.remove(&path) else { continue };
            let new = format!("{to}/{}", &path[prefix.len()..]);
            let heads = st.index.records.get(&new).map_or(&[][..], |r| &r.heads);
            if !heads.iter().any(|h| matches!(&h.body, Body::File(f) if Some(f.plain) == s.base)) {
                // The pool had no such version to move along, for example because another
                // device deleted it just before. So this one is new there.
                (s.base, s.clean, s.pending) = (None, None, None);
            }
            st.staged.insert(new, s);
        }
        drop(st);
        self.save_staged();
    }

    /// A folder that was private got a name that is shared. The scan finds its files;
    /// its folders are added here.
    pub fn adopt(&self, path: &str) -> Result<()> {
        let mut todo = vec![path.to_string()];
        while let Some(dir) = todo.pop() {
            for entry in std::fs::read_dir(self.set.work.join(&dir))? {
                let entry = entry?;
                if let Ok(name) = entry.file_name().into_string()
                    && entry.file_type()?.is_dir()
                    && !hidden(&name)
                {
                    todo.push(format!("{dir}/{name}"));
                }
            }
            self.make_dir(&dir);
        }
        Ok(())
    }

    pub(super) fn put_dirs(index: &mut Index, path: &str, me: EndpointId, now: u64) -> bool {
        let mut changed = false;
        for (i, _) in path.match_indices('/') {
            let dir = &path[..i];
            let known = index
                .records
                .get(dir)
                .is_some_and(|r| r.heads.iter().any(|h| matches!(h.body, Body::Dir)));
            if !known {
                changed |= index.write_over(dir, None, me, Body::Dir, now, now);
            }
        }
        changed
    }

    pub fn make_dir(&self, path: &str) {
        self.edit(|index, me, now| {
            Self::put_dirs(index, path, me, now);
            index.write_over(path, None, me, Body::Dir, now, now);
        });
        self.tree.write().unwrap().put_dir(path, now_ms());
        self.changed();
    }

    /// Add a symbolic link that is encrypted already. It never is in the work folder, where
    /// a program could follow it.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn put_link(&self, path: &str, body: FileBody) {
        let mut time = 0;
        self.edit(|index, me, now| {
            time = now;
            Self::put_dirs(index, path, me, now);
            index.write_over(path, None, me, Body::File(body.clone()), now, now);
        });
        self.state.write().unwrap().mine.insert(body.hash);
        self.tree.write().unwrap().put_file(path, body, time, now_ms());
        self.changed();
    }

    /// Whether a blob is here, or somebody is online who may have it.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn reachable(&self, hash: &Hash) -> bool {
        let st = self.state.read().unwrap();
        st.blobs.get(hash).is_some_and(|b| b.complete) || st.peers.values().any(|p| p.online())
    }

    /// Delete the version the user saw at `path`. Other versions of the file stay.
    pub fn delete(&self, path: &str) {
        let (record, plain) = self.seen(path);
        self.unstage(path);
        self.record_delete(&record, plain);
        self.tree.write().unwrap().remove(path, now_ms());
        // Another version may have replaced the one deleted here. Only a rebuild shows it.
        let left = self.state.read().unwrap().index.records.get(&record)
            .is_some_and(|r| r.heads.iter().any(|h| h.body != Body::Deleted));
        if left { self.dirty.notify_one(); }
        self.changed();
    }

    fn record_delete(&self, record: &str, plain: Option<Key>) {
        self.edit_if(|index, me, now| {
            // The folder stays when its last file goes.
            let dirs = Self::put_dirs(index, record, me, now);
            index.write_over(record, plain, me, Body::Deleted, now, now) || dirs
        });
    }

    pub(crate) fn has_version(&self, record: &str, base: Key) -> bool {
        self.state.read().unwrap().index.records.get(record).is_some_and(|r| {
            r.heads.iter().any(|h| matches!(&h.body, Body::File(f) if f.plain == base))
        })
    }

    pub(crate) fn delete_version(&self, record: &str, base: Key) {
        self.record_delete(record, Some(base));
        self.rebuild();
    }

    /// The record behind a path, and the version the user sees there: for a file being
    /// edited that is the one it started from, even if a newer one has arrived since.
    pub fn seen(&self, path: &str) -> (String, Option<Key>) {
        let (record, plain) = self.shown(path);
        match self.state.read().unwrap().staged.get(path) {
            Some(s) => (record, s.base),
            None => (record, plain),
        }
    }

    /// Rename a published file or folder. No contents move.
    pub fn rename(&self, from: &str, to: &str) {
        let files: Vec<(String, FileBody, u64)> = {
            let tree = self.tree.read().unwrap();
            tree.files_under(from).into_iter().map(|(p, f, m)| (p, f.clone(), m)).collect()
        };
        let dirs = self.tree.read().unwrap().dirs_under(from);
        let sources: Vec<_> = files.iter().map(|(p, ..)| self.shown(p)).collect();
        let targets: Vec<_> = files.iter().map(|(p, ..)| self.seen(&format!("{to}{}", &p[from.len()..]))).collect();
        self.edit(|index, me, now| {
            Self::put_dirs(index, from, me, now);
            Self::put_dirs(index, to, me, now);
            for d in &dirs {
                index.write_over(&format!("{to}{}", &d[from.len()..]), None, me, Body::Dir, now, now);
                index.write_over(d, None, me, Body::Deleted, now, now);
            }
            for (record, plain) in &sources {
                index.write_over(record, *plain, me, Body::Deleted, now, now);
            }
            for ((p, f, mtime), (record, over)) in files.iter().zip(&targets) {
                let to = format!("{to}{}", &p[from.len()..]);
                // Renaming over a conflict copy leaves the other versions alone.
                let over = if *record == to { *over } else { None };
                index.write_over(&to, over, me, Body::File(f.clone()), *mtime, now);
            }
        });
        // The usual move of a single, available file to a free name cannot
        // rearrange conflict names. Use the committed head (including its mtime).
        if let [(path, _, _)] = files.as_slice() && path == from && dirs.is_empty()
            && sources[0].0 == from && targets[0] == (to.to_owned(), None)
        {
            let mut tree = self.tree.write().unwrap();
            let st = self.state.read().unwrap();
            let heads = |p: &str| st.index.records.get(p).map(|r| r.heads.as_slice());
            if tree.conflicts.is_empty() && tree.unavailable == 0
                && tree.find(to).is_none()
                && tree.find(from).is_some_and(|n| matches!(n.kind, crate::index::Kind::File(_)))
                && matches!(heads(from), Some([h]) if matches!(h.body, Body::Deleted))
                && let Some([head]) = heads(to)
                && let Body::File(f) = &head.body
                && st.file_available(f)
            {
                let now = now_ms();
                tree.remove(from, now);
                tree.put_file(to, f.clone(), head.mtime, now);
                drop((st, tree));
                self.changed();
                return;
            }
        }
        self.rebuild();
    }

    /// The record behind a shown path, and which version of it is shown.
    pub fn shown(&self, path: &str) -> (String, Option<Key>) {
        let tree = self.tree.read().unwrap();
        if let Some((record, plain)) = tree.conflicts.get(path) {
            return (record.clone(), Some(*plain));
        }
        let plain = tree.find(path).and_then(|n| match &n.kind {
            crate::index::Kind::File(f) => Some(f.plain),
            _ => None,
        });
        (path.to_string(), plain)
    }

    /// Take a file out of the work folder so that another version can be shown. The
    /// caller holds the mount gate.
    pub(crate) fn drop_staged(&self, path: &str) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let full = self.set.work.join(path);
        let meta = match std::fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            // Also where a file of another spelling has the place of its folder on this disk.
            Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        // Restoring history must not discard the only durable copy of a pending edit.
        let shared = {
            let st = self.state.read().unwrap();
            st.staged.get(path).is_some_and(|s| s.clean == Some(stat(&meta)) && s.generation <= st.published)
        };
        ensure!(shared && !self.pins.lock().unwrap().contains_key(&meta.ino()), "{path:?} is being edited; try again in a moment");
        // Nor the only copy of a version that the pool does not have, or not in full. What is
        // listed as complete may have lost its file.
        self.look_for_files(path);
        ensure!(self.copy_kept(path, &mut None) == Some(true), "the pool does not have {path:?} in full yet; try again in a moment");
        std::fs::remove_file(&full)?;
        self.unstage(path);
        self.prune_work(&full);
        self.changed();
        Ok(())
    }

    /// Remove folders in the work folder that became empty. The index remembers them.
    pub fn prune_work(&self, file: &Path) {
        let mut dir = file.parent();
        while let Some(d) = dir.filter(|d| {
            *d != self.set.work
                && d.strip_prefix(&self.set.work).ok().and_then(Path::to_str).is_some_and(|p| !hidden(p))
                && std::fs::remove_dir(d).is_ok()
        }) {
            dir = d.parent();
        }
    }

    /// The files that are not shared as they are, with the paths that the last scan passed
    /// over: whatever is below those is not shared either. One without an encrypted copy
    /// counts too, or this device could leave the pool with all there is of it.
    fn count_unindexed(&self, found: &HashMap<String, Meta>) -> usize {
        let gone = self.unencrypted(found).len();
        let st = self.state.read().unwrap();
        gone + found.iter().filter(|(p, meta)| st.staged.get(*p).is_none_or(|s| s.clean != Some(**meta))).count()
            + self.passed.load(Ordering::Relaxed)
    }

    /// List the files in the work folder. The outer error says that this device is stopping.
    async fn scan_work(&self) -> Result<Result<HashMap<String, Meta>>> {
        let work = self.set.work.clone();
        Ok(self.tasks.blocking(move || scan(&work)).await?.map(|(found, passed)| {
            self.passed.store(passed, Ordering::Relaxed);
            found
        }))
    }

    /// The encrypted copies here of the versions that the copies at `paths` hold, with their
    /// sizes: what `copy_kept` goes by.
    fn encrypted<'a>(&self, paths: impl IntoIterator<Item = &'a String>) -> HashMap<Hash, u64> {
        let records: Vec<(String, &String)> = paths.into_iter().map(|p| (self.shown(p).0, p)).collect();
        let st = self.state.read().unwrap();
        let mut copies = HashMap::new();
        let mut add = |f: &FileBody| {
            st.all_blobs(f, |h| {
                copies.extend(st.blobs.get(h).filter(|b| b.complete).map(|b| (*h, b.bytes)));
                true
            });
        };
        let mut elsewhere = HashSet::new();
        for (record, path) in records {
            let Some(base) = st.staged.get(path).and_then(|s| s.base) else { continue };
            match st.index.records.get(&record) {
                Some(r) => r.files().chain(st.replaced(&record, r).into_iter().map(|p| &p.body)).filter(|f| f.plain == base).for_each(&mut add),
                None => drop(elsewhere.insert(base)),
            }
        }
        if !elsewhere.is_empty() {
            let all = st.index.records.values().flat_map(|r| r.files().chain(r.past.iter().map(|p| &p.body)));
            all.chain(st.spared.files()).filter(|f| elsewhere.contains(&f.plain)).for_each(&mut add);
        }
        copies
    }

    /// Notice encrypted copies of the version at `path` whose files are gone from the store.
    fn look_for_files(&self, path: &str) {
        let copies: Vec<(Hash, u64)> = self.encrypted([&path.to_string()]).into_iter().collect();
        // In parts, because for many at once the whole folder would be read.
        for part in copies.chunks(255) {
            match super::verify::without_file(&self.set.home.join("blobs/data"), part.to_vec(), true) {
                Ok(lost) => lost.into_iter().for_each(|hash| self.suspect(hash)),
                Err(e) => tracing::warn!("looking for the files of the copies here: {e}"),
            }
        }
    }

    /// Whether the version that the copy at `path` holds is in the pool for good: see `kept`.
    /// `elsewhere` is filled when needed, for the copies after this one.
    pub(super) fn copy_kept(&self, path: &str, elsewhere: &mut Option<HashMap<Key, bool>>) -> Option<bool> {
        let record = self.shown(path).0;
        let st = self.state.read().unwrap();
        // Nothing says what it was equal to, so it stays.
        let Some((base, known)) = st.staged.get(path).and_then(|s| Some((s.base?, s.known))) else { return Some(false) };
        // One that was in the list went the way of all old versions: others changed the file
        // often, or the history has ended. Shared again, it would come back for everybody.
        let replaced = known.then_some(true);
        let whole = |f: &FileBody| st.has_file(f) || st.file_backed_up(f);
        if let Some(r) = st.index.records.get(&record) {
            // A version that a change dropped without a trace is an old version all the same.
            return kept(&st, [r], base).or_else(|| st.replaced(&record, r).into_iter()
                .filter(|p| p.body.plain == base).map(|p| whole(&p.body)).reduce(|a, b| a || b)).or(replaced);
        }
        // Nothing is shared under this name: a crash undid the renaming of its folder, or it
        // was a conflict name. The version may be in the pool under another name.
        let held = elsewhere.get_or_insert_with(|| {
            let mut held: HashMap<Key, bool> = HashMap::new();
            for record in st.index.records.values() {
                let heads = record.heads.iter().filter_map(|h| match &h.body {
                    Body::File(f) => Some(f),
                    _ => None,
                });
                for f in heads.chain(record.past.iter().map(|p| &p.body)) {
                    *held.entry(f.plain).or_default() |= whole(f);
                }
            }
            for f in st.spared.files() {
                *held.entry(f.plain).or_default() |= whole(f);
            }
            held
        });
        held.get(&base).copied().or(replaced)
    }

    /// Files on disk whose latest contents are not what the pool shows, with their sizes.
    pub(super) async fn unsaved(&self) -> Result<HashMap<String, u64>> {
        let found = self.scan_work().await??;
        let tree = self.tree.read().unwrap();
        let st = self.state.read().unwrap();
        let saved = |p: &str, meta: &Meta| {
            // Just after a save the tree may still show the version before it.
            let shown = tree.find(p).and_then(|n| match &n.kind {
                crate::index::Kind::File(f) => Some(f.plain),
                _ => None,
            });
            st.staged.get(p).is_some_and(|s| s.clean == Some(*meta) && s.base == shown)
        };
        Ok(found.iter().filter(|(p, meta)| !saved(p, meta)).map(|(p, meta)| (p.clone(), meta.0)).collect())
    }

    /// Files on disk that are not shared yet, as of right now.
    pub(crate) async fn unshared(&self) -> Result<usize> {
        let found = self.scan_work().await??;
        Ok(self.count_unindexed(&found))
    }

    pub(super) async fn scan_loop(self: Arc<Self>) {
        let mut previous = HashMap::new();
        let mut adopted = false;
        // Since when files have been changing without a pause long enough to share them.
        let mut busy: HashMap<String, Instant> = HashMap::new();
        let (mut failed, mut again) = (Failed::new(), Failed::new());
        while !self.tasks.stopping() {
            // Only editors publish. A storage member has no key, and a reader's files
            // would be ignored by everyone.
            if self.edits() && self.pool_key().is_some() {
                if !std::mem::replace(&mut adopted, true) {
                    self.adopt_folders().await;
                }
                match self.scan_work().await {
                    Ok(Ok(found)) => {
                        self.import(&found, &previous, &mut failed).await;
                        self.import_busy(&found, &mut busy).await;
                        self.encrypt_again(&found, &mut again).await;
                        self.unindexed.store(self.count_unindexed(&found), Ordering::Relaxed);
                        self.settle(&found, false).await;
                        previous = found;
                    }
                    Ok(Err(e)) => tracing::warn!("cannot read the work folder: {e:#}"),
                    Err(e) => tracing::warn!("scan: {e}"),
                }
            }
            self.tasks.until_stop(tokio::time::sleep(Duration::from_secs(2))).await;
        }
    }

    async fn adopt_folders(&self) {
        let _gate = self.mount_gate.write().await;
        let found = {
            let st = self.state.read().unwrap();
            unknown_folders(&self.set.work, |path| st.index.records.contains_key(path))
        };
        for dir in found {
            self.make_dir(&dir);
        }
    }

    /// Lets the cache pass run as if `hash` was not used for a while.
    #[cfg(test)]
    pub(super) async fn evict_unused(&self, hash: &Hash) {
        self.state.write().unwrap().blobs.touch(hash, Instant::now() - RECENT - Duration::from_secs(10));
        self.evict_with(&HashSet::new, (500 << 30, 1000 << 30)).await.unwrap();
    }

    #[cfg(test)]
    pub(super) async fn import_now(self: &Arc<Self>) {
        let found = scan(&self.set.work).unwrap().0;
        self.import(&found, &found, &mut Failed::new()).await;
    }

    /// As when another device's version of a file arrives, replacing `over`.
    #[cfg(test)]
    pub(crate) async fn arrive(&self, path: &str, over: Option<Key>, contents: &[u8]) -> Key {
        let tmp = self.temp("arrive");
        std::fs::write(&tmp, contents).unwrap();
        let (f, _keep) = self.seal(&tmp).await.unwrap();
        std::fs::remove_file(&tmp).unwrap();
        let author = SecretKey::generate().public();
        self.edit_if(|index, _, now| index.write_over(path, over, author, Body::File(f.clone()), now, now));
        self.rebuild();
        f.plain
    }

    /// Share the files that are new or changed. Returns how many were tried.
    async fn import(self: &Arc<Self>, found: &HashMap<String, Meta>, previous: &HashMap<String, Meta>, failed: &mut Failed) -> usize {
        self.review_lost();
        // Report newly discovered edits before hashing or encrypting any of them.
        self.unindexed.store(self.count_unindexed(found), Ordering::Relaxed);
        // One that changed since is tried afresh.
        failed.retain(|p, (meta, ..)| found.get(p) == Some(meta));
        shrink_map(failed);
        let now = Instant::now();
        let ready: Vec<(String, Meta)> = {
            let st = self.state.read().unwrap();
            found
                .iter()
                .filter(|(p, meta)| st.staged.get(*p).is_none_or(|s| s.clean != Some(**meta) && s.lost != Some(**meta)))
                // Wait until a file is unchanged for one full scan: it may still be in
                // the middle of being copied.
                .filter(|(p, meta)| previous.get(*p) == Some(meta))
                .filter(|(p, _)| failed.get(*p).is_none_or(|(_, next, _)| *next <= now))
                .map(|(p, m)| (p.clone(), *m))
                .collect()
        };
        if ready.is_empty() {
            return 0;
        }
        let tried = ready.len();
        // Reading and encrypting a file again every two seconds helps nobody, for example
        // while the disk is full. Each failure doubles the wait.
        let mut note = |done: Option<Result<(String, Meta, bool), tokio::task::JoinError>>| match done {
            Some(Ok((path, _, true))) => drop(failed.remove(&path)),
            Some(Ok((path, meta, false))) => {
                let wait = failed.get(&path).map_or(RETRY, |(.., wait)| (*wait * 2).min(RETRY_MAX));
                failed.insert(path, (meta, Instant::now() + wait, wait));
            }
            _ => {}
        };
        let mut running = JoinSet::new();
        for (path, meta) in ready {
            while running.len() >= 8 {
                note(running.join_next().await);
            }
            if self.tasks.stopping() {
                break;
            }
            let this = self.clone();
            running.spawn(self.tasks.track(async move {
                let result = this.import_scanned(&path, meta).await;
                if let Err(e) = &result
                    && !this.tasks.stopping()
                {
                    tracing::warn!(path, "cannot share file: {e:#}");
                }
                (path, meta, result.is_ok())
            }));
        }
        while let Some(done) = running.join_next().await {
            note(Some(done));
        }
        let _gate = self.mount_gate.write().await;
        self.save_staged();
        tried
    }

    /// Encrypt a work file seen in two successive scans.
    async fn import_scanned(&self, path: &str, meta: Meta) -> Result<()> {
        let full = self.set.work.join(path);
        // Only to save work. Both are checked again under the gate.
        if self.already_imported(path, meta) {
            return Ok(());
        }
        let (f, _guard) = self.seal(&full).await?;
        let _gate = self.mount_gate.write().await;
        let Ok(now) = std::fs::symlink_metadata(&full) else { return Ok(()) };
        if stat(&now) == meta && f.len() == meta.0 && !self.already_imported(path, meta)
            && !self.unchanged_and_replaced(path, meta, f.plain)
        {
            self.import_one(path, &now, f, false);
        }
        Ok(())
    }

    /// Whether only the metadata of the copy at `path` changed, while others replaced or deleted
    /// the version it holds. It then gives way like any other copy: written as an edit, it would
    /// bring that version back for everybody.
    fn unchanged_and_replaced(&self, path: &str, meta: Meta, plain: Key) -> bool {
        let record = self.shown(path).0;
        let mut st = self.state.write().unwrap();
        let Some(file) = st.staged.get(path).filter(|s| s.base == Some(plain) && s.lost.is_none()) else { return false };
        let exec = |m: &Meta| m.2.map(|(.., mode)| mode & 0o100 != 0);
        let Some(r) = st.index.records.get(&record) else { return false };
        if r.files().any(|f| f.plain == plain) { return false }
        let old = st.replaced(&record, r).into_iter().find(|p| p.body.plain == plain).map(|p| p.body.exec);
        // The history may have ended.
        let was = old.or_else(|| file.clean.as_ref().filter(|_| file.known).and_then(exec));
        if was.is_none() || was != exec(&meta) { return false }
        let file = st.staged.get_mut(path).expect("just seen");
        file.clean = Some(meta);
        file.interim = None;
        file.known = true;
        true
    }

    /// The clean copies in the work folder of which no encrypted copy is known, here or on a
    /// device that is online: the store was lost, or files were deleted from it. Only
    /// current versions count. Each comes with the version as the list has it.
    fn unencrypted(&self, found: &HashMap<String, Meta>) -> Vec<(String, Meta, FileBody)> {
        let shown: Vec<String> = found.keys().map(|p| self.shown(p).0).collect();
        let st = self.state.read().unwrap();
        found.iter().zip(shown).filter_map(|((path, meta), record)| {
            let base = st.staged.get(path).filter(|s| s.clean == Some(*meta))?.base?;
            let f = st.index.records.get(&record)?.files().find(|f| f.plain == base && !f.is_link())?;
            let there = |h: &Hash| st.holds_blob(h) || st.backed_up(h);
            // Until its list of chunks is read, nothing is known of them.
            let unread = f.is_chunked() && !st.chunks.contains_key(&f.hash);
            let gone = if unread { !there(&f.hash) } else { !st.has_file(f) && !st.file_backed_up(f) };
            gone.then(|| (path.clone(), *meta, f.clone()))
        }).collect()
    }

    /// Encrypt again what only the work folder still has.
    async fn encrypt_again(&self, found: &HashMap<String, Meta>, failed: &mut Failed) {
        failed.retain(|p, (meta, ..)| found.get(p) == Some(meta));
        for (path, meta, listed) in self.unencrypted(found) {
            if self.tasks.stopping() { return }
            let wait = match failed.get(&path) {
                Some((_, next, _)) if *next > Instant::now() => continue,
                Some((.., wait)) => (*wait * 2).min(RETRY_MAX),
                None => RETRY,
            };
            if let Err(e) = self.encrypt_one_again(&path, &listed).await {
                if !self.tasks.stopping() { tracing::warn!(path, "cannot encrypt a file again: {e:#}") }
                failed.insert(path, (meta, Instant::now() + wait, wait));
            } else {
                failed.remove(&path);
            }
        }
    }

    /// The list names the encrypted copy made with the pool key of that time, so each key is
    /// tried, the current one first. Nothing changes in the list.
    async fn encrypt_one_again(&self, path: &str, listed: &FileBody) -> Result<()> {
        let keys: Vec<Key> = {
            let current = self.pool_key();
            let members = self.members.read().unwrap();
            let older = members.ring.iter().filter(|(id, _)| current.is_none_or(|c| c.0 != **id)).map(|(_, k)| *k);
            current.iter().map(|c| c.1).chain(older).collect()
        };
        let full = self.set.work.join(path);
        for key in keys {
            let (f, _guard) = self.seal_with(&full, SealKind::File, &key).await?;
            if f.hash == listed.hash {
                tracing::info!(path, "encrypted a file again, since its encrypted copy was gone");
                self.publish_soon();
                return Ok(());
            }
            ensure!(f.plain == listed.plain, "it is changing");
        }
        anyhow::bail!("no key of this pool makes the encrypted copy that the list names")
    }

    /// Share files that have been changing for long. Otherwise a recording or a log would be
    /// on this device only for as long as something writes to it.
    async fn import_busy(&self, found: &HashMap<String, Meta>, busy: &mut HashMap<String, Instant>) {
        let due: Vec<String> = {
            let st = self.state.read().unwrap();
            let dirty = |p: &String| found.get(p).filter(|m| st.staged.get(p).is_none_or(|s| s.clean != Some(**m)));
            busy.retain(|p, _| dirty(p).is_some());
            shrink_map(busy);
            for path in found.keys().filter(|p| dirty(p).is_some()) {
                busy.entry(path.clone()).or_insert_with(Instant::now);
            }
            busy.iter().filter(|(p, since)| since.elapsed() > patience(found[*p].0)).map(|(p, _)| p.clone()).collect()
        };
        for path in due {
            if self.tasks.stopping() {
                return;
            }
            // Also after a failure, so as not to try every two seconds.
            busy.insert(path.clone(), Instant::now());
            if let Err(e) = self.import_interim(&path).await
                && !self.tasks.stopping()
            {
                tracing::warn!(path, "cannot share a file that is still being written: {e:#}");
            }
        }
    }

    /// Publish what a file holds at this moment, while it goes on changing. It stays in
    /// the work folder as changed, so the finished file is published in the usual way.
    async fn import_interim(&self, path: &str) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let full = self.set.work.join(path);
        let size = std::fs::symlink_metadata(&full)?.len();
        ensure!(size < disk_budget(self.disk_available()) / 3, "not enough disk space");
        // The two passes of `seal` need contents that stand still.
        let still = crate::files::Temp(self.temp("busy"));
        let (meta, base) = {
            // Without writes in between, unless that would hold them up for long. On file
            // systems that share blocks the copy takes no time.
            let _gate = if size <= QUICK || cfg!(target_vendor = "apple") { Some(self.mount_gate.write().await) } else { None };
            let meta = std::fs::symlink_metadata(&full)?;
            ensure!(meta.is_file(), "not a file any more");
            let (from, to) = (full.clone(), still.0.clone());
            self.tasks.blocking(move || std::fs::copy(from, to)).await??;
            (meta, self.state.read().unwrap().staged.get(path).and_then(|s| s.base))
        };
        let (f, _guard) = self.seal(&still.0).await?;
        let _gate = self.mount_gate.write().await;
        let same = std::fs::symlink_metadata(&full).is_ok_and(|now| now.ino() == meta.ino());
        let based = self.state.read().unwrap().staged.get(path).and_then(|s| s.base) == base;
        // A copy kept because of a conflict becomes a file of its own when it is finished.
        if !same || !based || !self.edits() || self.shown(path).0 != path || base == Some(f.plain) {
            return Ok(());
        }
        // Contents that already are a version of the file are not to be taken for a part.
        let interim = (!self.has_version(path, f.plain)).then_some(f.plain);
        self.import_one(path, &meta, f, false);
        {
            let mut st = self.state.write().unwrap();
            let staged = st.staged.get_mut(path).context("no longer in the work folder")?;
            staged.clean = None;
            staged.interim = interim;
        }
        self.save_staged();
        Ok(())
    }

    fn already_imported(&self, path: &str, meta: Meta) -> bool {
        self.state.read().unwrap().staged.get(path).is_some_and(|s| s.clean == Some(meta))
    }

    /// Place a complete private copy in the work tree. The caller holds the mount
    /// gate through the journal, hard link and index edit.
    pub(crate) fn admit_import(&self, path: &str, tmp: &Path, base: Option<Key>, body: FileBody) -> Result<u64> {
        let full = self.set.work.join(path);
        self.staged_new(path, base);
        if let Err(e) = self.persist_staged(true).and_then(|()| Ok(std::fs::hard_link(tmp, &full)?)) {
            self.unstage(path);
            return Err(e);
        }
        // The source inode was synced before the link. Sync the name and any new
        // parent folders before making the index edit visible to publication.
        for dir in full.ancestors().skip(1).take_while(|p| p.starts_with(&self.set.work)) {
            std::fs::File::open(dir)?.sync_all()?;
        }
        // Unlink before sampling ctime, just as when staging an edit.
        std::fs::remove_file(tmp)?;
        let meta = std::fs::symlink_metadata(&full)?;
        Ok(self.import_one(path, &meta, body, true))
    }

    /// The generation of an unpublished import of these contents here, so that asking
    /// again after a slow publication does not add them a second time.
    pub(crate) fn waiting_import(&self, path: &str, version: Key) -> Option<u64> {
        let meta = stat(&std::fs::symlink_metadata(self.set.work.join(path)).ok()?);
        let st = self.state.read().unwrap();
        let file = st.staged.get(path)?;
        (file.pending.is_some() && file.base == Some(version) && file.clean == Some(meta)).then_some(file.generation)
    }

    pub(crate) async fn wait_for_import(&self, generation: u64) -> bool {
        tokio::time::timeout(Duration::from_secs(30), self.published.subscribe().wait_for(|g| *g >= generation))
            .await.is_ok_and(|result| result.is_ok())
    }

    pub(crate) async fn saved(&self) -> bool {
        let generation = self.state.read().unwrap().generation;
        self.wait_for_import(generation).await
    }

    /// Commit an already sealed file under the mount gate. Scan candidates are
    /// checked again under the same gate before they can reach here.
    fn import_one(&self, path: &str, now: &std::fs::Metadata, f: FileBody, rebuild: bool) -> u64 {
        let meta = stat(now);
        use std::os::unix::fs::PermissionsExt;
        let mut f = f;
        f.exec = now.permissions().mode() & 0o100 != 0;
        let mtime = (meta.1 / 1_000_000) as u64;
        let (record, _) = self.shown(path);
        let (base, interim) = self.state.read().unwrap().staged.get(path).map_or((None, None), |s| (s.base, s.interim));
        self.change(|index, me, now| {
            Self::put_dirs(index, path, me, now);
            if record == path && let Some(over) = base.filter(|_| base == interim) {
                index.write_over_interim(path, over, me, Body::File(f.clone()), mtime, now);
            } else if record == path {
                index.write_over(path, base, me, Body::File(f.clone()), mtime, now);
            } else {
                // An edited conflict copy becomes a file of its own.
                index.write_over(&record, base, me, Body::Deleted, now, now);
                index.write_over(path, None, me, Body::File(f.clone()), mtime, now);
            }
            true
        });
        // A crash leaves the file where it is, and it is shared again. What became of the
        // conflict copy is only in the list.
        if record == path { self.publish.notify_one() } else { self.publish_soon() }
        let mut st = self.state.write().unwrap();
        let generation = st.generation;
        let mut blobs = Vec::new();
        st.for_file_blobs(&f, |h, _| blobs.push(h));
        st.mine.extend(blobs);
        // Several imports can finish while the same publication is failing.
        // Replay against the last published base, not an intermediate edit.
        let (previous, between) = match st.staged.get(path).and_then(|s| s.pending.as_ref()) {
            Some(p) => {
                let mut between = p.between.clone();
                between.extend(base.filter(|b| between.last() != Some(b) && *b != f.plain));
                if between.len() > BETWEEN_MAX { between.remove(0); }
                (p.previous, between)
            }
            None => (base, vec![]),
        };
        let staged = Staged {
            base: Some(f.plain),
            clean: Some(meta),
            pending: Some(Pending { previous, between, exec: f.exec }),
            // Finished with the same contents, it is still a version that only stood in.
            interim: None,
            since: Instant::now(),
            generation,
            known: true,
            lost: None,
        };
        st.staged.insert(path.to_string(), staged);
        drop(st);
        if rebuild {
            self.rebuild();
        } else {
            self.tree.write().unwrap().put_file(path, f, mtime, now_ms());
            self.changed();
        }
        generation
    }

    /// Encrypt a file into the blob store.
    pub(crate) async fn seal(&self, src: &Path) -> Result<(FileBody, SealGuard)> {
        self.seal_as(src, SealKind::File).await
    }

    /// Encrypt a symbolic link, whose target is in `src`.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) async fn seal_link(&self, src: &Path) -> Result<(FileBody, SealGuard)> {
        self.seal_as(src, SealKind::Link).await
    }

    /// Encrypt a snapshot manifest as a single blob, never chunked.
    pub(crate) async fn seal_manifest(&self, src: &Path) -> Result<(FileBody, SealGuard)> {
        self.seal_as(src, SealKind::Manifest).await
    }

    async fn seal_as(&self, src: &Path, kind: SealKind) -> Result<(FileBody, SealGuard)> {
        let (_, key) = self.pool_key().context("this device does not have the pool's key")?;
        self.seal_with(src, kind, &key).await
    }

    pub(super) async fn seal_with(&self, src: &Path, kind: SealKind, key: &Key) -> Result<(FileBody, SealGuard)> {
        let secret = crypto::derive(key, "files");
        if kind == SealKind::File {
            let len = std::fs::metadata(src).with_context(|| format!("stat {}", src.display()))?.len();
            if chunks::average(len).is_some() {
                return self.seal_chunked_file(src, &secret).await;
            }
        }
        let tmp = self.temp("import");
        // Until the index is edited, the original is still dirty in work. A stop
        // leaves it for the next scan instead of waiting for a large file.
        let (src, dst, tasks) = (src.to_owned(), tmp.clone(), self.tasks.clone());
        // The import may also be cancelled while the pool keeps running.
        // Hand ownership of the temporary file back with the result so a
        // dropped future cleans it up even if the worker is still writing.
        let (cancel, _alive) = tokio::sync::oneshot::channel::<()>();
        let link = kind == SealKind::Link;
        let (sealed, _cleanup) = self.tasks.blocking(move || {
            let stop = || tasks.stopping() || cancel.is_closed();
            let sealed = if link { crypto::seal_link(&src, &dst, &secret, stop) } else { crypto::seal_file(&src, &dst, &secret, stop) }?;
            anyhow::Ok((sealed, crate::files::Temp(dst)))
        }).await??;
        let tag = swarm::again(|| async {
            let opts = AddPathOptions { path: tmp.clone(), format: BlobFormat::Raw, mode: ImportMode::Copy };
            Ok(self.store.blobs().add_path_with_opts(opts).temp_tag().await?)
        });
        let tag = self.tasks.until_stop(tag).await.context("stopping")??;
        let hash = tag.hash();
        // A repeated import may be using the tag of a copy that is being evicted.
        let _gate = self.cache_gate.lock().await;
        self.store.tags().set(blob_tag(&hash), raw(hash)).await?;
        let bytes = crypto::sealed_size(sealed.size);
        let item = Item { bytes, complete: true, used: Instant::now() };
        {
            let mut st = self.state.write().unwrap();
            st.blobs.insert(hash, item);
            // The store put the new file in the place of the old one.
            st.damaged.remove(&hash);
        }
        anyhow::Ok((FileBody::new(hash, sealed.size, sealed.key, sealed.plain, false), SealGuard(vec![tag])))
    }

    async fn seal_chunked_file(&self, src: &Path, secret: &Key) -> Result<(FileBody, SealGuard)> {
        enum ChunkMsg {
            Check { hash: Hash, size: u64, reply: std::sync::mpsc::SyncSender<bool> },
            Store { hash: Hash, bytes: Vec<u8> },
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ChunkMsg>(1);
        let (cancel, _alive) = tokio::sync::oneshot::channel::<()>();
        let (src, secret, tasks) = (src.to_owned(), *secret, self.tasks.clone());
        let mut worker = self.tasks.blocking(move || {
            let stop = || tasks.stopping() || cancel.is_closed();
            let mut seen = HashSet::new();
            chunks::seal_chunked(&src, &secret, stop, |entry, bytes| {
                if !seen.insert(entry.hash) {
                    return Ok(());
                }
                let size = bytes.len() as u64;
                let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                if tx.blocking_send(ChunkMsg::Check { hash: entry.hash, size, reply: reply_tx }).is_err() {
                    anyhow::bail!("stopping");
                }
                match reply_rx.recv() {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    Err(_) => anyhow::bail!("stopping"),
                }
                tx.blocking_send(ChunkMsg::Store { hash: entry.hash, bytes: bytes.to_vec() })
                    .map_err(|_| anyhow::anyhow!("stopping"))
            })
        });

        // Each chunk is protected from GC by a TempTag from its first byte, and only gets a
        // persistent `blob/` tag once sealing finishes cleanly. A failure or stop drops `tags`
        // so any newly written chunks become collectable instead of lingering for ever.
        let mut tags = Vec::new();
        let mut chunks_meta: Vec<(Hash, u64)> = Vec::new();
        while let Some(msg) = self.tasks.until_stop(rx.recv()).await.context("stopping")? {
            match msg {
                ChunkMsg::Check { hash, size, reply } => {
                    let known = {
                        let st = self.state.read().unwrap();
                        st.blobs.get(&hash).is_some_and(|b| b.complete) && !st.damaged.contains(&hash)
                    };
                    let have = if known {
                        let tag = self.store.tags().temp_tag(raw(hash)).await?;
                        if self.store.blobs().has(hash).await? {
                            tags.push(tag);
                            chunks_meta.push((hash, size));
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    let _ = reply.send(have);
                }
                ChunkMsg::Store { hash, bytes } => {
                    let size = bytes.len() as u64;
                    let data = bytes::Bytes::from(bytes);
                    let tag = swarm::again(|| {
                        let data = data.clone();
                        async move { Ok(self.store.blobs().add_bytes(data).temp_tag().await?) }
                    });
                    let tag = self.tasks.until_stop(tag).await.context("stopping")??;
                    ensure!(tag.hash() == hash, "chunk hash mismatch");
                    tags.push(tag);
                    chunks_meta.push((hash, size));
                }
            }
        }
        let sealed = (&mut worker).await??;
        let body = sealed.body(false);
        let list_bytes = bytes::Bytes::from(sealed.list);
        let list_size = list_bytes.len() as u64;
        let list_tag = swarm::again(|| {
            let list_bytes = list_bytes.clone();
            async move { Ok(self.store.blobs().add_bytes(list_bytes).temp_tag().await?) }
        });
        let list_tag = self.tasks.until_stop(list_tag).await.context("stopping")??;
        ensure!(list_tag.hash() == body.hash, "chunk list hash mismatch");
        tags.push(list_tag);

        // Protect every chunk and the list blob with persistent `blob/` tags under `cache_gate`
        // before the index can name this file.
        let _gate = self.cache_gate.lock().await;
        let existing: HashSet<Hash> = {
            let st = self.state.read().unwrap();
            chunks_meta.iter().map(|(h, _)| *h).chain([body.hash]).filter(|h| st.blobs.contains_key(h)).collect()
        };
        let mut added_tags = Vec::new();
        for (h, _) in chunks_meta.iter().copied().chain([(body.hash, list_size)]) {
            if let Err(e) = self.store.tags().set(blob_tag(&h), raw(h)).await {
                for done in added_tags {
                    self.store.tags().delete(blob_tag(&done)).await.ok();
                }
                return Err(e.into());
            }
            if !existing.contains(&h) {
                added_tags.push(h);
            }
        }
        {
            let now = Instant::now();
            let mut st = self.state.write().unwrap();
            for &(h, bytes) in &chunks_meta {
                st.blobs.insert(h, Item { bytes, complete: true, used: now });
                st.damaged.remove(&h);
            }
            st.blobs.insert(body.hash, Item { bytes: list_size, complete: true, used: now });
            st.damaged.remove(&body.hash);
            chunks_meta.shrink_to_fit();
            st.chunks.insert(body.hash, chunks_meta);
        }
        Ok((body, SealGuard(tags)))
    }

    pub(super) async fn settle_on_stop(&self) {
        if !self.state.read().unwrap().staged.is_empty() {
            // Use a fresh scan, never paths taken straight from work.json.
            match scan(&self.set.work) {
                Ok((found, _)) => self.settle(&found, true).await,
                Err(e) => tracing::warn!("checking readable copies: {e:#}"),
            }
        }
        self.close_staged();
    }

    fn yield_settle_gate(processed: usize) -> bool {
        processed != 0 && processed % 100 == 0
    }

    /// Remove readable copies that are published and no longer in use.
    async fn settle(&self, found: &HashMap<String, Meta>, stopping: bool) {
        // Files where another version is shown to everybody else: one from another device,
        // or the other side of a conflict. Those give way at once.
        let shown: Vec<Option<Key>> = found.keys().map(|p| self.shown(p).1).collect();
        let done: Vec<_> = {
            let st = self.state.read().unwrap();
            found
                .iter()
                .zip(shown)
                .filter(|((p, meta), shown)| {
                    st.staged.get(*p).is_some_and(|s| {
                        s.clean == Some(**meta)
                            && s.generation <= st.published
                            && s.pending.is_none()
                            && (stopping || s.since.elapsed() > SETTLE || *shown != s.base)
                    })
                })
                .map(|((p, m), _)| {
                    let s = &st.staged[p];
                    (p.clone(), *m, s.base, s.generation, s.since)
                })
                .collect()
        };
        if done.is_empty() {
            return;
        }
        // What is listed as complete may have lost its file, and this is the only other copy.
        let copies = self.encrypted(done.iter().map(|(path, ..)| path));
        for hash in self.without_file(copies.into_iter().collect(), true).await {
            self.suspect(hash);
        }
        // No change can be made through the mount while this is held.
        let mut gate = self.mount_gate.write().await;
        let mut removed = false;
        // Which versions the pool has in full, under any name. Rarely needed.
        let mut elsewhere = None;
        for (i, (path, meta, base, generation, since)) in done.into_iter().enumerate() {
            if Self::yield_settle_gate(i) {
                drop(gate);
                tokio::task::yield_now().await;
                gate = self.mount_gate.write().await;
                // Changes may have been made meanwhile.
                elsewhere = None;
            }
            use std::os::unix::fs::MetadataExt;
            let full = self.set.work.join(&path);
            let Ok(now) = std::fs::symlink_metadata(&full) else { continue };
            if stat(&now) != meta || self.pins.lock().unwrap().contains_key(&now.ino()) {
                continue;
            }
            // The encrypted copy must be complete before the readable one goes.
            let shown = self.shown(&path).1;
            if !self.state.read().unwrap().may_settle(&path, meta, (base, generation, since), shown, stopping) {
                continue;
            }
            match self.copy_kept(&path, &mut elsewhere) {
                Some(true) => {}
                Some(false) => continue,
                // The file list never had this version, as far as is known: it came from an older
                // copy of itself. This is then all there is of the version, and it is shared
                // again like a file that changed.
                None => {
                    if let Some(file) = self.state.write().unwrap().staged.get_mut(&path) {
                        file.clean = None;
                    }
                    continue;
                }
            }
            if std::fs::remove_file(&full).is_ok() {
                self.state.write().unwrap().staged.remove(&path);
                self.prune_work(&full);
                // What the pool holds is shown now, which may be another version.
                self.changed();
                removed = true;
            }
        }
        if removed {
            let mut st = self.state.write().unwrap();
            shrink_map(&mut st.staged);
        }
        self.save_staged();
    }

    // ---- space ----

    /// Refresh how much of each incomplete blob has arrived.
    pub(super) async fn refresh_blobs(&self) -> Result<()> {
        let open: Vec<Hash> = self.state.read().unwrap().blobs.incomplete.iter().copied().collect();
        for h in open {
            let b = self.store.blobs().observe(h).await?;
            // The look was taken before the await. A copy that finished meanwhile stays complete.
            let mut st = self.state.write().unwrap();
            if let Some(mut c) = st.blobs.get(&h).filter(|c| !c.complete).cloned() {
                c.bytes = b.total_bytes();
                c.complete = b.is_complete();
                st.blobs.insert(h, c.clone());
                if c.complete {
                    self.dirty.notify_one();
                }
            }
        }
        Ok(())
    }

    /// A device that may evict its own uploads budgets for them too, even while they stay.
    pub(super) fn cache_used(&self, st: &TrackedRead<'_, State>) -> u64 {
        st.cache_used()
    }

    // Leave room for the database, filesystem overhead and other applications.
    // If the volume cannot report its free space, pause background copies.
    pub(super) fn disk_room(&self, st: &State, flight: &HashMap<Hash, u64>) -> u64 {
        disk_budget(self.disk_available()).saturating_sub(owed(st, flight))
    }

    pub(super) fn free(&self) -> u64 {
        if self.set.uncounted() || self.leaving.load(Ordering::Relaxed) {
            return 0;
        }
        let st = self.state.read().unwrap();
        let flight = self.inflight.lock().unwrap();
        self.copy_room(&st).saturating_sub(owed(&st, &flight))
    }

    /// Room for more copies of what others added, before what is on its way here.
    fn copy_room(&self, st: &TrackedRead<'_, State>) -> u64 {
        let limit = (!self.set.whole_disk()).then(|| self.set.cache_limit());
        copy_room(limit, self.cache_used(st), self.disk_available(), self.volume().1)
    }

    pub(super) fn status_room(&self, cached: u64) -> Option<u64> {
        let (available, total) = self.volume();
        (total > 0).then(|| {
            let limit = self.set.cache_limited().then(|| self.set.cache_limit());
            copy_room(limit, cached, available, total)
        })
    }

    /// How much of the pool this device could hold in all, now that it holds `holds`. Free
    /// space moves all the time, so the room is rounded down to 100 MB unless a limit sets it.
    #[cfg(feature = "service")]
    pub(super) fn room_for_pool(&self, holds: u64) -> u64 {
        const STEP: u64 = 100_000_000;
        let st = self.state.read().unwrap();
        let used = self.cache_used(&st);
        let room = self.copy_room(&st);
        if !self.set.whole_disk() && room == self.set.cache_limit().saturating_sub(used) {
            return holds.saturating_add(room);
        }
        (holds.saturating_add(room) / STEP * STEP).max(holds)
    }

    /// Keep up to `BUDGET` units of copies running. A finished copy frees its units
    /// at once; the wait only happens when nothing is wanted.
    pub(super) async fn storage_loop(self: Arc<Self>) {
        let mut running = JoinSet::new();
        let mut queue = Queue::default();
        loop {
            self.refill(&mut queue, Instant::now());
            while let Some(c) = self.next_copy(&mut queue) {
                let flight = Flight::new(self.clone(), c.hash, c.size);
                let this = self.clone();
                running.spawn(self.tasks.until_stop(async move {
                    let _flight = flight;
                    this.copy(c).await;
                }));
            }
            tokio::select! {
                _ = running.join_next(), if !running.is_empty() => {}
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }

    /// Work out the copies to make if none are left, or if the files or marks changed.
    fn refill(&self, queue: &mut Queue, now: Instant) {
        let made_for = {
            let st = self.state.read().unwrap();
            (st.generation, st.wanted_revision, self.marks.read().unwrap().refreshed)
        };
        if queue.items.is_empty()
            || queue.made_for != made_for && queue.filled.is_none_or(|t| now.saturating_duration_since(t) >= REFILL)
        {
            *queue = Queue { items: self.next_replicas(now).into(), made_for, filled: Some(now) };
        }
    }

    /// The next copy to make, if there is a free place for it. Space, demand and the number of
    /// copies can change while one waits for its turn, so those no longer needed are dropped.
    fn next_copy(&self, queue: &mut Queue) -> Option<Candidate> {
        loop {
            let c = *queue.items.front()?;
            let in_use: u64 = self.inflight.lock().unwrap().values().map(|&s| units(s)).sum();
            if in_use + units(c.size) > BUDGET { return None }
            queue.items.pop_front();
            if self.still_needed(c) { return Some(c) }
        }
    }

    fn still_needed(&self, Candidate { hash, size, marked, moving, spare }: Candidate) -> bool {
        if !marked && !self.keeps_copies() { return false }
        let (storage, target) = (self.storage_ids(), self.copies_target() as usize);
        let st = self.state.read().unwrap();
        if st.wanted.get(&hash) != Some(&size) || st.blobs.get(&hash).is_some_and(|b| b.complete) { return false }
        if marked {
            let marks = self.marks.read().unwrap();
            if !marks.known(st.generation) || !marks.blobs.contains(&hash) { return false }
        } else if st.storage_holders(&hash, &storage, self.set.fallback()) >= target + usize::from(moving) {
            return false;
        }
        let flight = self.inflight.lock().unwrap();
        let need = remaining(&st, &hash, size);
        if flight.contains_key(&hash) || need > self.disk_room(&st, &flight) { return false }
        if marked { return true }
        let free = self.copy_room(&st).saturating_sub(owed(&st, &flight));
        if spare { room_to_move(free, need) } else { need <= free }
    }

    /// Copy one wanted blob and announce it.
    async fn copy(self: &Arc<Self>, c: Candidate) {
        let Candidate { hash, size, .. } = c;
        let res = async {
            self.keep(hash).await?;
            let space = || disk_budget(self.disk_available()) > 0;
            let first = self.swarm.fetch_all(hash, size, space).await;
            let Some(&WrongSize(real)) = first.as_ref().err().and_then(|e| e.downcast_ref()) else { return first };
            self.reserve(c, real)?;
            self.swarm.fetch_all(hash, real, space).await
        };
        match res.await {
            Ok(()) => {
                self.skip.lock().unwrap().remove(&hash);
                tracing::info!(hash = %hash.fmt_short(), size, "replicated");
            }
            Err(e) => {
                let mut skip = self.skip.lock().unwrap();
                // Copies tend to fail together, so only the first is worth a warning.
                if !skip.values().any(|s| skipped(s, Instant::now())) {
                    tracing::warn!(hash = %hash.fmt_short(), "could not copy a file, will try again: {e:#}");
                } else {
                    tracing::debug!(hash = %hash.fmt_short(), "replication: {e:#}");
                }
                let failed = skip.get(&hash).map_or(0, |(_, n)| *n);
                skip.insert(hash, (Instant::now(), failed + 1));
            }
        }
        // Record the bytes now, so the next batch does not count this space as free.
        self.refresh_blobs().await.ok();
        self.publish.notify_one();
    }

    /// Corrects the space set aside for a copy that is being made, if there is room.
    fn reserve(&self, c: Candidate, real: u64) -> Result<()> {
        let st = self.state.read().unwrap();
        let mut flight = self.inflight.lock().unwrap();
        let before = flight.insert(c.hash, real);
        let disk = disk_budget(self.disk_available());
        let room = if c.marked { disk } else { disk.min(self.copy_room(&st)) };
        if real > MAX_FILE || owed(&st, &flight) > room {
            if let Some(size) = before { flight.insert(c.hash, size); }
            anyhow::bail!("its size is {real} bytes, for which there is no room");
        }
        Ok(())
    }

    pub(super) async fn evict_loop(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if let Err(e) = self.evict().await {
                tracing::warn!("evicting: {e:#}");
            }
        }
    }

    /// Remove obsolete blobs and release spare copies under pressure. In Extend,
    /// release idle duplicates after redistribution. An upload stays until the
    /// stable group has enough copies, even on a phone with no cache budget.
    pub(super) async fn evict(&self) -> Result<()> {
        self.evict_proven(&|| self.storage_ids(), self.volume(), Instant::now(), true).await
    }

    /// `storage` lists the storage devices. It is asked again before each deletion, since the
    /// members may change while a pass runs. `volume` is the free and total bytes of the disk.
    /// Tests pass their own.
    #[cfg(test)]
    async fn evict_with(&self, storage: &(dyn Fn() -> HashSet<EndpointId> + Sync), volume: (u64, u64)) -> Result<()> {
        self.evict_at(storage, volume, Instant::now()).await
    }

    /// Without asking the holders, which do not exist in tests of the rules.
    #[cfg(test)]
    async fn evict_at(&self, storage: &(dyn Fn() -> HashSet<EndpointId> + Sync), volume: (u64, u64), now: Instant) -> Result<()> {
        self.evict_proven(storage, volume, now, false).await
    }

    async fn evict_proven(&self, storage: &(dyn Fn() -> HashSet<EndpointId> + Sync), volume: (u64, u64), now: Instant, ask: bool) -> Result<()> {
        let _one = self.evicting.lock().await;
        self.refresh_blobs().await?;
        wire::tick();
        let limit = self.set.cache_limit();
        let limited = self.set.cache_limited();
        let me = self.ep.id();
        let uncounted = self.set.uncounted();
        let offload = self.set.offload();
        let recent = self.set.recent();
        let days = self.set.cache_days();
        let copies_target = self.copies_target();
        let storage_member = self.keeps_copies();
        let storage_set = storage();
        // Others may still be counting on the copies here, and dropping theirs.
        let was_keeper = self.was_keeper();
        let relied_on = was_keeper || uncounted && !self.may_rely_on_others();
        // Read once for this pass, and again before each deletion.
        let fallback = self.set.fallback();
        // A copy that counts is first left out of the listing, and dropped in a later pass.
        let computer = storage_member && fallback;
        let mut withheld = HashSet::new();
        let mut asked: Vec<Hash> = Vec::new();
        let trusted = self.role().is_some_and(Role::trusted);
        let quiet = quiet_for();
        let generation;
        // The free bytes at the start, when the disk was low and this pass needs room for it.
        let mut low_disk = None;
        let drop: Vec<(Hash, Instant)> = {
            let st = self.state.read().unwrap();
            if st.departed_damaged { return Ok(()) }
            let marks = self.marks.read().unwrap();
            if !marks.current(st.generation) { return Ok(()) }
            let flight = self.inflight.lock().unwrap();
            generation = st.generation;
            let used = self.cache_used(&st);
            // An upload must be published and its readable work copy settled
            // before its encrypted copy can leave this device.
            let mut staged = HashSet::new();
            if uncounted || !st.mine.is_empty() {
                if st.generation != st.wanted_generation || st.generation != st.published { return Ok(()) }
                for path in st.staged.keys() {
                    if let Some(record) = st.index.records.get(path) {
                        for head in &record.heads {
                            if let Body::File(f) = &head.body {
                                st.for_file_blobs(f, |h, _| { staged.insert(h); });
                            }
                        }
                    }
                }
            }
            // Trusted devices always hold the list blobs of current, historical and snapshot
            // chunked files so they can compute wanted lists and seek without fetching lists.
            // Telling which files are chunked costs a hash for each, so look only once
            // something is about to go. Most passes drop nothing.
            let trusted_lists = std::cell::LazyCell::new(|| if trusted {
                let mut out: HashSet<Hash> = st.chunks.keys().copied().collect();
                for rec in st.index.records.values() {
                    for f in rec.heads.iter().filter_map(|h| match &h.body { Body::File(f) => Some(f), _ => None })
                        .chain(rec.past.iter().map(|p| &p.body))
                    {
                        if f.is_chunked() {
                            out.insert(f.hash);
                        }
                    }
                }
                out.extend(st.spared.files().filter(|f| f.is_chunked()).map(|f| f.hash));
                for snap in st.snapshots.values() {
                    for f in &snap.chunked {
                        out.insert(f.hash);
                    }
                }
                out
            } else {
                HashSet::new()
            });
            // Bytes to free: all of them in plain offload, otherwise the excess over the limit
            // and what the disk is short of. Nothing while others may rely on the copies.
            let need = if relied_on {
                0
            } else if offload && !recent {
                u64::MAX
            } else {
                let over = if limited { used.saturating_sub(limit) } else { 0 };
                let short = if recent {
                    let (available, total) = volume;
                    let short = self.pressure.lock().unwrap().need(Instant::now(), available, total);
                    if short > 0 { low_disk = Some(available) }
                    short
                } else {
                    0
                };
                let short = if storage_member {
                    short.max(self.room.lock().unwrap().short)
                } else { short };
                over.max(short)
            };
            // Recent mode: the heads of every record. Blobs that are not among them are old.
            // Without a need for space the order does not matter, so spare the walk.
            let heads: HashSet<Hash> = if recent && need > 0 {
                let mut out = HashSet::new();
                for h in st.index.records.values().flat_map(|r| &r.heads) {
                    if let Body::File(f) = &h.body {
                        st.for_file_blobs(f, |bh, _| { out.insert(bh); });
                    }
                }
                out
            } else {
                HashSet::new()
            };
            let mut idle: Vec<_> = st
                .blobs
                .iter()
                .filter(|(h, b)| {
                    !staged.contains(*h) && !marks.blobs.contains(*h)
                        && !flight.contains_key(*h) && b.used.elapsed() > quiet
                })
                .collect();
            // What is being withdrawn goes first, or another pass would pick others and list it again.
            order_for_space(&mut idle, need, |(h, b)| (!st.withdrawn.contains_key(*h), leave_order(recent, heads.contains(*h), b.used)));
            let keep_unknown = st.keep_unknown.is_some_and(|until| now_ms() < until);
            let mut freed = 0u64;
            let mut room = self.room.lock().unwrap();
            let few = st.few_servers(me, &storage_set, copies_target as usize);
            let told = self.known_as_computer();
            let doubted = self.doubted.lock().unwrap();
            // A computer keeps listing a copy if one that it would go by could not show its own.
            let believed = |h: &Hash| !ask || st.holders(h, &storage_set)
                .filter(|p| State::relies_on(h, p, me, fallback, few))
                .filter(|p| doubted.get(&(p.ann.addr.id, *h)).is_none_or(|at| at.elapsed() >= DOUBT_FOR))
                .take(copies_target as usize).count() >= copies_target as usize;
            let drop = idle.into_iter()
                .filter(|(h, b)| {
                    let expired = days != 0 && uncounted && !relied_on
                        && now.saturating_duration_since(b.used) >= Duration::from_secs(u64::from(days) * 86400);
                    let unknown = !st.wanted.contains_key(*h);
                    if unknown && keep_unknown { return false }
                    let obsolete = st.wanted_known && !st.wanted.contains_key(*h) && !st.mine.contains(*h);
                    // Extend converges to one durable copy even without disk pressure.
                    let redistribute = storage_member && copies_target == 1 && b.complete && !relied_on;
                    let go = (obsolete || freed < need || expired || redistribute)
                        && st.can_release(h, me, fallback, few, storage_member, &storage_set, copies_target as usize)
                        && !trusted_lists.contains(*h);
                    if !go { return false }
                    let withdraws = computer && st.counts_as_copy(h);
                    if withdraws && !believed(h) { return false }
                    freed = freed.saturating_add(b.bytes);
                    if withdraws {
                        if !st.withdrawn.contains_key(*h) { asked.push(**h) }
                        withheld.insert(**h);
                        return told && st.withdrawn_long_enough(h);
                    }
                    true
                })
                .map(|(h, b)| (*h, b.used))
                .collect();
            if freed < room.short && room.warned.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                room.warned = Some(Instant::now());
                tracing::warn!(blobs = room.blobs, "no room for new files here; raise --cache, free some disk space or keep a shorter history");
            }
            drop
        };
        // While a copy is not listed nobody can fetch it here, so the others show theirs first.
        // Whatever this pass would not drop is listed again before that, as asking can take a while.
        if ask && !asked.is_empty() {
            for h in &asked { withheld.remove(h); }
            self.withhold(withheld.clone());
            asked.truncate(WITHDRAW_AT_ONCE);
            for batch in asked.chunks(PROVE_AT_ONCE) {
                let shown = self.prove(batch, storage_member, fallback, &storage_set, copies_target as usize).await;
                withheld.extend(shown.into_iter().filter(|(_, by)| by.len() >= copies_target as usize).map(|(h, _)| h));
            }
        }
        self.withhold(withheld);
        let mut proven = Proven::default();
        for (i, &(h, used)) in drop.iter().enumerate() {
            // A listing is a claim. Files can be deleted or go bad on a device that does not
            // know it yet, so whoever this device relies on shows a piece of the copy first.
            if ask && i % PROVE_AT_ONCE == 0 {
                let batch: Vec<Hash> = drop[i..].iter().take(PROVE_AT_ONCE).map(|(h, _)| *h).collect();
                proven = self.prove(&batch, storage_member, fallback, &storage(), copies_target as usize).await;
            }
            // Not held while asking, since reading anything new waits for it.
            let _gate = self.cache_gate.lock().await;
            // Membership, placement and availability can all change between deletions.
            wire::tick();
            let latest_target = self.copies_target();
            let mut latest_storage = storage();
            // How many servers there are goes by all of them, not only those that showed a copy.
            let keepers = latest_storage.clone();
            if ask && self.state.read().unwrap().blobs.get(&h).is_some_and(|b| b.complete) {
                let shown = proven.get(&h);
                latest_storage.retain(|id| shown.is_some_and(|s| s.contains(id)));
            }
            if self.keeps_copies() != storage_member || self.set.fallback() != fallback { break }
            {
                // A copy may have started since the list was made.
                let mut st = self.state.write().unwrap();
                // A new version or rename can bring a candidate under a mark.
                if st.generation != generation || !self.marks.read().unwrap().current(generation) { break }
                if self.marks.read().unwrap().blobs.contains(&h) { continue }
                if st.blobs.get(&h).is_none_or(|b| b.used != used) { continue }
                if self.inflight.lock().unwrap().contains_key(&h) {
                    continue;
                }
                // Turning the setting off lets others count on the copies here again.
                if self.set.uncounted() != uncounted || self.set.offload() != offload || self.set.recent() != recent { break }
                if latest_target != copies_target || self.set.cache_days() != days { break }
                // Other candidates may have taken time to delete. The backup must still
                // be there, even if the holder just changed its list.
                let few = st.few_servers(me, &keepers, latest_target as usize);
                if st.blobs[&h].used.elapsed() <= quiet
                    || computer && st.counts_as_copy(&h) && !(self.known_as_computer() && st.withdrawn_long_enough(&h))
                    || !st.can_release(&h, me, fallback, few, storage_member, &latest_storage, latest_target as usize)
                    { continue }
                let bytes = st.blobs.remove(&h).map_or(0, |b| b.bytes);
                // Before the deletion, which can fail: a pass cut short must count as a round too,
                // or the next one would drop more at once.
                if let Some(before) = low_disk {
                    self.pressure.lock().unwrap().dropped(Instant::now(), before, bytes);
                }
                st.damaged.remove(&h);
                st.withdrawn.remove(&h);
            }
            self.store.tags().delete(blob_tag(&h)).await?;
            self.publish_soon();
            self.dirty.notify_one();
        }
        Ok(())
    }

    /// Leaves these out of what this device says it holds, and lists all others again.
    fn withhold(&self, hashes: HashSet<Hash>) {
        {
            let st = self.state.read().unwrap();
            if st.withdrawn.len() == hashes.len() && hashes.iter().all(|h| st.withdrawn.contains_key(h)) { return }
        }
        {
            let mut st = self.state.write().unwrap();
            st.withdrawn.retain(|h, _| hashes.contains(h));
            for h in hashes { st.withdrawn.entry(h).or_default(); }
        }
        self.publish_soon();
    }

    /// Ask the devices that would let this one drop its copies for a random piece of each. The
    /// piece is checked against the blob's hash, so only a device that has it can answer. Any
    /// version can: it is an ordinary download. Returns who answered for which blob.
    pub(super) async fn prove(&self, blobs: &[Hash], stable: bool, fallback: bool, storage: &HashSet<EndpointId>, target: usize) -> Proven {
        let asked: Vec<(EndpointId, Hash, u64)> = {
            let st = self.state.read().unwrap();
            let mut doubted = self.doubted.lock().unwrap();
            doubted.retain(|_, at| at.elapsed() < DOUBT_FOR);
            let mut asked = Vec::new();
            let few = st.few_servers(self.ep.id(), storage, target);
            for h in blobs {
                let Some(b) = st.blobs.get(h).filter(|_| st.counts_as_copy(h)) else { continue };
                let mut holders: Vec<_> = st.holders(h, storage)
                    .filter(|p| !stable || State::relies_on(h, p, self.ep.id(), fallback, few))
                    .map(|p| p.ann.addr.id)
                    .filter(|id| !doubted.contains_key(&(*id, *h)))
                    .collect();
                holders.sort_by(|a, b| if fixed_ahead(h, *a, *b) { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater });
                // One more than needed, so that one bad holder does not hold things up.
                asked.extend(holders.into_iter().take(target + 1).map(|id| (id, *h, b.bytes)));
            }
            asked
        };
        let mut proven = Proven::default();
        let mut answers = n0_future::stream::iter(asked)
            .map(|(id, h, size)| async move { (id, h, self.swarm.prove(id, h, size).await) })
            .buffered_unordered(PROVE_AT_ONCE);
        while let Some((id, h, answer)) = answers.next().await {
            match answer {
                Ok(()) => { proven.entry(h).or_default().insert(id); }
                Err(e) => {
                    tracing::warn!(device = %id.fmt_short(), hash = %h.fmt_short(), "kept a copy here, since a device that lists one did not show it: {e:#}");
                    self.doubted.lock().unwrap().insert((id, h), Instant::now());
                }
            }
        }
        proven
    }

    /// Pick blobs with too few copies that this device should hold, up to `BATCH` and `BATCH_BYTES`.
    /// Rendezvous hashing makes peers agree on who takes which one without talking.
    /// The space each pick needs is reserved, so the batch as a whole fits.
    fn next_replicas(&self, now: Instant) -> Vec<Candidate> {
        // Let the listings settle first, or everything looks short of copies. Read the
        // setting once: it can change while this runs.
        let Some(role) = self.role() else { return vec![] };
        let keeper = self.keeps_copies();
        let target = self.copies_target() as usize;
        let storage = if keeper { self.storage_ids() } else { HashSet::new() };
        let capacity = self.set.cache_limit().min(self.volume().1).max(1);
        let automatic = keeper && now.duration_since(self.started) >= Duration::from_secs(8);
        let me = self.ep.id();
        let fallback = self.set.fallback();
        let skip = {
            let mut skip = self.skip.lock().unwrap();
            // Kept for longer than it counts, to know how often it failed in a row.
            skip.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(5 * 60));
            shrink_map(&mut skip);
            skip.iter().filter(|(_, s)| skipped(s, now)).map(|(h, _)| *h).collect::<HashSet<_>>()
        };
        let st = self.state.read().unwrap();
        let marks = self.marks.read().unwrap();
        let flight = self.inflight.lock().unwrap();
        let empty = HashSet::new();
        let marked = if role.trusted() && marks.known(st.generation) { &marks.blobs } else { &empty };
        if !automatic && marked.is_empty() { return vec![] }
        let mut disk = self.disk_room(&st, &flight);
        let mut free = self.copy_room(&st).saturating_sub(owed(&st, &flight));
        let online: Vec<_> = st.peers.values().filter(|p| p.online()).collect();
        let held: HashMap<EndpointId, usize> = online.iter()
            .filter(|p| !p.ann.transient && storage.contains(&p.ann.addr.id) && p.ann.stable && p.ann.capacity.is_some())
            .map(|p| (p.ann.addr.id, p.complete.len())).collect();
        let mut stalls = self.stalls.lock().unwrap();
        let stalled = stalls.stalled(now, &held);
        let everyone: HashSet<EndpointId> = held.keys().copied().collect();
        let mut owed_blobs = HashSet::new();
        let (mut batch, mut taken) = (Vec::new(), 0u64);
        // Explicit requests go first, even when automatic replication is off.
        for hash in marked {
            let Some(&size) = st.wanted.get(hash) else { continue };
            let needed = remaining(&st, hash, size);
            if needed > disk || flight.contains_key(hash) || skip.contains(hash)
                || st.blobs.get(hash).is_some_and(|b| b.complete)
                || !online.iter().any(|p| p.complete.contains(hash))
            {
                continue;
            }
            disk -= needed;
            free = free.saturating_sub(needed);
            batch.push(Candidate { hash: *hash, size, marked: true, moving: false, spare: false });
            taken = taken.saturating_add(needed);
            if batch.len() == BATCH || taken >= BATCH_BYTES { return batch }
        }
        if !automatic { return batch }
        free = free.min(disk);
        let limit = self.set.cache_limit();
        let (mut blocked, mut bytes) = (0, 0u64);
        let mut moves = Vec::new();
        // Old versions only get the space that current files leave.
        let wanted = (!online.is_empty()).then_some(&st.wanted);
        let current = wanted.into_iter().flatten().filter(|(h, _)| !st.past.contains(*h)).map(|e| (false, e));
        let past = wanted.into_iter().flatten().filter(|(h, _)| st.past.contains(*h)).map(|e| (true, e));
        for (old, (hash, &size)) in current.chain(past) {
            if batch.len() >= BATCH || old && blocked > 0 {
                break;
            }
            if marked.contains(hash) || st.blobs.get(hash).is_some_and(|b| b.complete)
                || flight.contains_key(hash)
                || size > free && (old || size > limit)
                || skip.contains(hash)
            {
                continue;
            }
            let passed_over = if stalls.overdue(now, hash) { &everyone } else { &stalled };
            let place = st.storage_place(hash, size, me, fallback, capacity, &storage, passed_over, target, self.started,
                room_to_move(free, size));
            if place == Place::Owed { owed_blobs.insert(*hash); }
            // Enough copies already, so this is a move, or a server's takeover from a computer.
            if place == Place::Take && st.holders(hash, &storage).count() >= target {
                let moving = st.storage_holders(hash, &storage, fallback) >= target;
                if moves.len() < PLACEMENT_BATCH { moves.push((*hash, size, moving)) }
                continue;
            }
            let chosen = place == Place::Take;
            if chosen && size > free {
                (blocked, bytes) = (blocked + 1, bytes.saturating_add(size));
            } else if chosen {
                free -= size;
                batch.push(Candidate { hash: *hash, size, marked: false, moving: false, spare: false });
                taken = taken.saturating_add(size);
                if batch.len() >= BATCH || taken >= BATCH_BYTES { break }
            }
        }
        stalls.passed(now, &held, owed_blobs, batch.is_empty());
        drop(stalls);
        // Only once nothing here repairs a shortage: these must not take the space for one.
        if batch.is_empty() {
            for (hash, size, moving) in moves {
                // A takeover frees nothing, so it waits for a repair that has no room yet.
                if room_to_move(free, size) && (moving || blocked == 0) {
                    free -= size;
                    batch.push(Candidate { hash, size, marked: false, moving, spare: true });
                }
            }
        }
        if keeper {
            let mut room = self.room.lock().unwrap();
            (room.blobs, room.short) = (blocked, bytes.saturating_sub(free));
        }
        batch
    }
}

/// Whether a copy that failed is left alone for now: for ten seconds at first, since a device
/// that went away is often back soon or another has the file, and up to a minute if it goes on.
fn skipped(&(at, failures): &(Instant, u32), now: Instant) -> bool {
    now.saturating_duration_since(at) < Duration::from_secs((5 << failures.min(4)).min(60))
}

/// What `export` did.
#[derive(Default)]
pub struct Exported {
    /// How many files got another name because the disk takes theirs for the name of a
    /// different file, as macOS does when names differ only in capitals.
    pub renamed: usize,
    /// Files that nobody can read from what is stored here, and why.
    pub damaged: Vec<(String, String)>,
    /// Files and folders that could not be saved for another reason, as when the disk is full.
    pub failed: Vec<(String, anyhow::Error)>,
}

/// Decrypt every file stored in full on this device into `dest`, except those already
/// there. For a pool that is not running. Goes on after a file that cannot be saved.
pub async fn export(home: &Path, dest: &Path, cfg: &Config) -> Result<Exported> {
    let log = Log::decode(cfg.pool, &std::fs::read(home.join("members.bin"))?)?;
    let ring = log.every_key(&cfg.key().public(), &cfg.seal());
    let store = open_store(home, true).await?;
    let result = async {
        let index = list_copy::load_list(&store, home, &ring).await?.index;
        let records = index.records.iter().filter(|(p, _)| !p.starts_with(TAG_PREFIX));
        let tree = Tree::build(records, &HashSet::new(), &Tree::empty(), now_ms());
        let mut out = Exported::default();
        for dir in tree.dirs_under("") {
            if let Err(e) = real_folder(dest, &dir) {
                out.failed.push((dir, e));
            }
        }
        std::fs::create_dir_all(home.join("tmp"))?;
        // A file appears under its own name only once it is complete: trying again after an
        // interruption takes what is there for finished, and then deletes the pool's copy.
        let id = blake3::hash(home.as_os_str().as_encoded_bytes()).to_hex();
        let part = dest.join(format!(".puddle-unfinished-{}", &id[..16]));
        for (path, f, mtime) in tree.files_under("") {
            match export_one(&store, home, dest, &part, &path, f, mtime).await {
                Ok(renamed) => out.renamed += usize::from(renamed),
                Err(e) => {
                    let full = e.chain().any(|e| e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::StorageFull));
                    if !full && unreadable(&store, home, f).await.unwrap_or(false) {
                        out.damaged.push((path, format!("{e:#}")));
                    } else {
                        out.failed.push((path, e));
                    }
                }
            }
        }
        std::fs::remove_file(&part).ok();
        anyhow::Ok(out)
    }
    .await;
    store.shutdown().await.ok();
    result.context("saving your files")
}

/// Save one file, by way of `part`. Does nothing if it is not stored in full, or saved already.
/// Returns whether it got another name.
async fn export_one(store: &Store, home: &Path, dest: &Path, part: &Path, path: &str, f: &FileBody, mtime: u64) -> Result<bool> {
    if !store.blobs().has(f.hash).await? {
        return Ok(false);
    }
    // For a chunked file, decode its list and ensure every chunk is present locally.
    let chunk_list = if f.is_chunked() {
        let raw = store.blobs().export_ranges(f.hash, 0..f.sealed()).concatenate().await?;
        ensure!(raw.len() as u64 == f.sealed(), "chunk list size mismatch");
        let plain = crypto::open_range(&f.key, f.blob_size(), 0..f.blob_size(), &raw)?;
        let list = chunks::decode(&plain, f.len())?;
        let mut seen = HashSet::new();
        for c in list.chunks() {
            if seen.insert(c.hash) && !store.blobs().has(c.hash).await? {
                return Ok(false);
            }
        }
        Some(list)
    } else {
        None
    };
    let Some(target) = free_place(dest, path, f)? else { return Ok(false) };
    let sealed = home.join("tmp").join(format!("export-{:016x}", rand::random::<u64>()));
    std::fs::remove_file(part).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })?;
    let written = async {
        if let Some(list) = chunk_list {
            export_chunked(store, f, &list, part, mtime).await?;
        } else {
            store.blobs().export(f.hash, &sealed).finish().await?;
            let (dest, target, f, sealed, to) = (dest.to_owned(), target.clone(), f.clone(), sealed.clone(), part.to_owned());
            tokio::task::spawn_blocking(move || {
                crypto::open_file(&f.key, f.blob_size(), &sealed, &to, || false)?;
                // One that leads out of the pool is saved as a file that says where to.
                if f.is_link()
                    && let Ok(goal) = String::from_utf8(std::fs::read(&to)?)
                    && saved_link_stays(&dest, &target, &goal)
                {
                    std::fs::remove_file(&to)?;
                    return Ok(std::os::unix::fs::symlink(goal, &to)?);
                }
                finish_exported(&to, f.exec, mtime)
            })
            .await??;
        }
        std::fs::rename(part, &target)?;
        std::fs::File::open(target.parent().context("no parent folder")?)?.sync_all()?;
        anyhow::Ok(())
    }
    .await;
    std::fs::remove_file(&sealed).ok();
    if written.is_err() {
        std::fs::remove_file(part).ok();
    }
    written?;
    Ok(target != dest.join(path))
}

/// Whether the copy of `f` here is certainly of no use: a blob is damaged or gone, or does not
/// decrypt to the file. Writes nothing. An error says nothing about the copy.
async fn unreadable(store: &Store, home: &Path, f: &FileBody) -> Result<bool> {
    let fits = async |hash: Hash, size: u64| {
        let whole = matches!(store.blobs().status(hash).await?, BlobStatus::Complete { size: real } if real == crypto::sealed_size(size));
        anyhow::Ok(whole && verify::intact(store, home, hash).await?)
    };
    let mut parts = vec![(f.hash, f.key, f.blob_size())];
    if !fits(f.hash, f.blob_size()).await? { return Ok(true) }
    if f.is_chunked() {
        let raw = store.blobs().export_ranges(f.hash, 0..f.sealed()).concatenate().await?;
        let list = crypto::open_range(&f.key, f.blob_size(), 0..f.blob_size(), &raw).and_then(|plain| chunks::decode(&plain, f.len()));
        let Ok(list) = list else { return Ok(true) };
        parts = list.chunks().iter().map(|c| (c.hash, c.key, c.size)).collect();
    }
    let mut hasher = blake3::Hasher::new();
    for (hash, key, size) in parts {
        if f.is_chunked() && !fits(hash, size).await? { return Ok(true) }
        let mut off = 0;
        while off < size {
            let end = (off + DECRYPT_SLICE).min(size);
            let range = crypto::sealed_range(off..end, size);
            let raw = store.blobs().export_ranges(hash, range.clone()).concatenate().await?;
            ensure!(raw.len() as u64 == range.end - range.start, "short read");
            let Ok(plain) = crypto::open_range(&key, size, off..end, &raw) else { return Ok(true) };
            hasher.update(&plain);
            off = end;
        }
    }
    Ok(f.is_chunked() && hasher.finalize().as_bytes() != &f.plain)
}

/// Whether a link saved as `target` leads to something in `dest`. A file whose name is taken can
/// end up in a folder further up than its path in the pool.
fn saved_link_stays(dest: &Path, target: &Path, goal: &str) -> bool {
    target.strip_prefix(dest).ok().and_then(Path::to_str).is_some_and(|path| crate::index::link_stays(path, goal))
}

/// Set permissions, mtime and flush a decrypted file before renaming it into place.
fn finish_exported(to: &Path, exec: bool, mtime: u64) -> Result<()> {
    let file = std::fs::File::options().write(true).open(to)?;
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }))?;
    // Another member may have set a time that this disk cannot store.
    file.set_modified(UNIX_EPOCH + Duration::from_millis(mtime)).ok();
    rustix::fs::fsync(&file)?;
    Ok(())
}

/// Decrypt a chunked file straight from the local store slice by slice, verifying its
/// whole-file BLAKE3 hash before finishing.
async fn export_chunked(store: &Store, f: &FileBody, list: &ChunkList, to: &Path, mtime: u64) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use tokio::io::AsyncWriteExt;

    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(to)
        .with_context(|| format!("create {}", to.display()))?;
    let mut out = tokio::fs::File::from_std(file);
    let mut hasher = blake3::Hasher::new();
    for c in list.chunks() {
        let mut off = 0u64;
        while off < c.size {
            let end = (off + DECRYPT_SLICE).min(c.size);
            let sr = crypto::sealed_range(off..end, c.size);
            let raw = store.blobs().export_ranges(c.hash, sr.clone()).concatenate().await?;
            ensure!(raw.len() as u64 == sr.end - sr.start, "short read while exporting chunk");
            let plain = crypto::open_range(&c.key, c.size, off..end, &raw)?;
            hasher.update(&plain);
            out.write_all(&plain).await?;
            off = end;
        }
    }
    out.flush().await?;
    drop(out);
    ensure!(hasher.finalize().as_bytes() == &f.plain, "exported file contents did not match expected hash");
    let to = to.to_owned();
    let exec = f.exec;
    tokio::task::spawn_blocking(move || finish_exported(&to, exec, mtime)).await?
}

/// Whether `path`, which exists below `dest`, goes by exactly that name there.
fn same_name(dest: &Path, path: &Path) -> Result<bool> {
    Ok(dest.join(path).canonicalize()? == dest.canonicalize()?.join(path))
}

/// Create the folder `path` below `dest`. Where a file has the name of one of the folders
/// on the way, that folder gets " (folder)" added to its name.
fn real_folder(dest: &Path, path: &str) -> Result<PathBuf> {
    let mut at = dest.to_owned();
    for name in path.split('/').filter(|n| !n.is_empty()) {
        let mut next = at.join(name);
        for n in 1.. {
            match std::fs::create_dir(&next) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if next.symlink_metadata()?.is_dir() {
                        break;
                    }
                    let short = &name[..name.floor_char_boundary(230)];
                    next = at.join(if n == 1 { format!("{short} (folder)") } else { format!("{short} (folder {n})") });
                }
                done => {
                    done.with_context(|| format!("creating {}", next.display()))?;
                    break;
                }
            }
        }
        at = next;
    }
    Ok(at)
}

/// Where to save the file `path`, or None if it is there already.
fn free_place(dest: &Path, path: &str, f: &FileBody) -> Result<Option<PathBuf>> {
    for attempt in 0..1000 {
        let name = if attempt == 0 { path.to_owned() } else { crate::index::conflict_name(path, &f.plain, attempt - 1) };
        let (dir, file) = name.rsplit_once('/').unwrap_or(("", &name));
        let target = real_folder(dest, dir)?.join(file);
        let Ok(found) = target.symlink_metadata() else { return Ok(Some(target)) };
        // The same name in full: saved by an earlier attempt, or being edited, and then
        // it is newer than what is stored.
        let done = if found.is_symlink() {
            f.is_link() && blake3::hash(std::fs::read_link(&target)?.as_os_str().as_encoded_bytes()) == f.plain
        } else {
            found.is_file()
            && (target == dest.join(&name) && same_name(dest, Path::new(&name))?
                || found.len() == f.len() && crypto::hash_file(&target)?.0 == f.plain)
        };
        if done {
            return Ok(None);
        }
    }
    anyhow::bail!("no free name for {path}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{index::Head, node::testing::{Solo, stranger}};

    /// A head from another member that covers nothing here.
    fn foreign(body: Body) -> Record {
        Record { heads: vec![Head { vv: crate::index::Vv::from([(7, 1)]), mtime: u64::MAX, time: 1, author: stranger(), body }], past: vec![] }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn leaving_saves_every_other_file_and_deletes_nothing_if_one_is_bad() {
        let solo = Solo::new("export").await;
        for i in 0..20 {
            std::fs::write(solo.core.set.work.join(format!("{i}-good")), format!("good {i}")).unwrap();
        }
        let good = solo.share("3-good", b"good 3").await;
        let mut big = vec![0; 900_000];
        blake3::Hasher::new().finalize_xof().fill(&mut big);
        let damaged = solo.share("m-damaged", &big).await;
        solo.receive("m-wrong-key", foreign(Body::File(FileBody::new(good.hash, good.blob_size(), [3; 32], [4; 32], false))));
        solo.receive("m-odd-time", foreign(Body::File(good)));
        solo.published().await;
        let home = solo.stop().await;
        let blob = home.join("blobs/data").join(format!("{}.data", damaged.hash.to_hex()));
        let mut raw = std::fs::read(&blob).unwrap();
        raw[5000] ^= 1;
        std::fs::write(&blob, raw).unwrap();

        let user = home.with_extension("user");
        std::fs::create_dir(&user).unwrap();
        let (saved, cfg) = (user.join("test (left puddle)"), home.join("config.json"));
        let leave = |lose| crate::leave(&home, &home, &user, true, lose, None, None);
        for _ in 0..2 {
            let e = format!("{:#}", leave(false).unwrap_err());
            assert!(e.contains("m-damaged") && e.contains("m-wrong-key") && e.contains("--lose-unsaved") && !e.contains("-good"), "{e}");
            assert!(cfg.exists() && blob.exists());
        }
        for i in 0..20 {
            assert_eq!(std::fs::read(saved.join(format!("{i}-good"))).unwrap(), format!("good {i}").as_bytes());
        }
        assert_eq!(std::fs::read(saved.join("m-odd-time")).unwrap(), b"good 3");
        let done = leave(true).unwrap();
        assert!(done.contains("Deleted without saving: ") && done.contains("\"m-damaged\" ("), "{done}");
        assert!(!cfg.exists() && !blob.exists() && !saved.join("m-damaged").exists() && saved.join("0-good").exists());
        for dir in [home, user] { std::fs::remove_dir_all(dir).ok(); }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_damaged_files_can_be_given_up_when_leaving() {
        use std::os::unix::fs::PermissionsExt;
        let solo = Solo::new("export-full").await;
        let good = solo.share("good", b"good").await;
        solo.published().await;
        let home = solo.stop().await;
        let user = home.with_extension("user");
        std::fs::create_dir(&user).unwrap();
        // Any way to keep this from writing will do.
        let writable = |yes| std::fs::set_permissions(home.join("tmp"), std::fs::Permissions::from_mode(if yes { 0o700 } else { 0o500 })).unwrap();
        std::fs::remove_dir_all(home.join("work")).unwrap();
        std::fs::create_dir_all(home.join("tmp")).unwrap();
        let leave = || crate::leave(&home, &home, &user, true, true, None, None);
        writable(false);
        if std::fs::write(home.join("tmp/probe"), b"").is_err() {
            let e = format!("{:#}", leave().unwrap_err());
            assert!(e.contains("\"good\" (") && e.contains("nothing was deleted") && !e.contains("--lose-unsaved"), "{e}");
            assert!(home.join("config.json").exists() && home.join("blobs").exists());
        }
        writable(true);
        let store = open_store(&home, true).await.unwrap();
        assert!(!unreadable(&store, &home, &good).await.unwrap());
        let other = FileBody::new(good.hash, good.blob_size(), [3; 32], good.plain, false);
        let sized = FileBody::new(good.hash, good.blob_size() + 1, good.key, good.plain, false);
        let gone = FileBody::new(Hash::new("gone"), 4, good.key, good.plain, false);
        for f in [other, sized, gone] { assert!(unreadable(&store, &home, &f).await.unwrap()) }
        store.shutdown().await.unwrap();
        leave().unwrap();
        assert_eq!(std::fs::read(user.join("test (left puddle)/good")).unwrap(), b"good");
        for dir in [home, user] { std::fs::remove_dir_all(dir).ok(); }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn leaving_names_what_was_deleted_also_if_nothing_was_saved() {
        let solo = Solo::new("export-none").await;
        let f = solo.share("photo", b"photo").await;
        solo.core.drop_staged("photo").unwrap();
        solo.receive("photo", foreign(Body::File(FileBody::new(f.hash, f.blob_size(), [3; 32], [4; 32], false))));
        solo.core.edit(|i, me, now| i.records.get_mut("photo").unwrap().heads.retain(|h| h.author != me || h.time > now));
        solo.published().await;
        let home = solo.stop().await;
        let user = home.with_extension("user");
        std::fs::create_dir(&user).unwrap();
        let done = crate::leave(&home, &home, &user, true, true, None, None).unwrap();
        assert!(done.contains("Deleted without saving: \"photo\" (") && !done.contains("No files"), "{done}");
        for dir in [home, user] { std::fs::remove_dir_all(dir).ok(); }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_size_of_a_needed_blob_comes_from_the_copy_here_or_else_the_smallest_claim() {
        let solo = Solo::new("sizes").await;
        let f = solo.share("photo", &[1; 5000]).await;
        // Other members list the same blobs with wrong sizes.
        let claim = |f: &FileBody, size| foreign(Body::File(FileBody::new(f.hash, size, f.key, f.plain, false)));
        let away = FileBody::new(Hash::new("away"), 700, [1; 32], [2; 32], false);
        for (path, rec) in [("a", claim(&f, 3)), ("b", claim(&away, 700)), ("z", claim(&f, 1 << 49)), ("y", claim(&away, 1 << 49))] {
            solo.receive(path, rec);
        }
        solo.core.refresh_wanted().await;
        {
            let st = solo.core.state.read().unwrap();
            assert_eq!((st.wanted[&f.hash], st.wanted[&away.hash]), (f.sealed(), away.sealed()));
        }
        // A copy that turns out larger than claimed is made only if there is room.
        let c = Candidate { hash: away.hash, size: 700, marked: true, moving: false, spare: false };
        let _flight = Flight::new(solo.core.clone(), c.hash, c.size);
        assert!(solo.core.reserve(c, 1 << 49).is_err());
        assert_eq!(solo.core.inflight.lock().unwrap()[&c.hash], 700);
        solo.core.reserve(c, 800).unwrap();
        assert_eq!(solo.core.inflight.lock().unwrap()[&c.hash], 800);
        drop(_flight);
        solo.end().await;
    }

    #[test]
    fn the_chunks_kept_track_of_have_a_limit() {
        let mut st = State { chunks: ChunkRefs { entries: CHUNK_ENTRIES - 1, ..Default::default() }, ..Default::default() };
        let chunk = |s: &str| (Hash::new(s), 1);
        assert!(st.add_chunks(Hash::new("long"), || vec![chunk("a"), chunk("b")]).is_err());
        st.add_chunks(Hash::new("short"), || vec![chunk("a")]).unwrap();
        st.add_chunks(Hash::new("short"), || unreachable!()).unwrap();
        assert!(st.add_chunks(Hash::new("next"), || vec![chunk("c")]).is_err());
        assert_eq!(st.chunks.len(), 1);
    }

    #[test]
    fn old_versions_leave_room_for_the_chunks_of_current_files() {
        let [old, older, new, next] = ["old", "older", "new", "next"].map(Hash::new);
        let chunks = |h: Hash, n| (h, vec![(h, 1); n]);
        let (current, rest) = (HashSet::from([new, next]), CHUNK_ENTRIES - 4);
        let mut st = State { chunks: ChunkRefs { entries: rest, ..Default::default() }, ..Default::default() };
        // Loaded with the old versions first.
        assert!(st.add_all_chunks(vec![chunks(older, 1), chunks(old, 3)], &current).is_empty());
        assert!(st.add_all_chunks(vec![chunks(new, 2)], &current).is_empty());
        assert!(!st.chunks.contains_key(&old) && st.chunks.contains_key(&older) && st.chunks.contains_key(&new));
        let refused = st.add_all_chunks(vec![chunks(old, 2), chunks(next, 2)], &current);
        assert_eq!(refused.iter().map(|r| r.0).collect::<Vec<_>>(), [old]);
        assert_eq!(st.chunks.keys().copied().collect::<HashSet<_>>(), current);
        assert_eq!(st.chunks.entries, CHUNK_ENTRIES);
    }

    #[test]
    fn a_link_saved_further_up_does_not_lead_out_of_the_folder() {
        let (dest, dir) = (Path::new("/home/a/test (left puddle)"), vec!["d".repeat(250); 4].join("/"));
        let (path, goal) = (format!("{dir}/link"), "../../../../notes");
        assert!(crate::index::link_stays(&path, goal) && saved_link_stays(dest, &dest.join(&path), goal));
        let moved = crate::index::conflict_name(&path, &[1; 32], 0);
        assert!(!moved.contains('/'), "{moved}");
        assert!(!saved_link_stays(dest, &dest.join(&moved), goal));
        assert!(saved_link_stays(dest, &dest.join(&moved), "notes"));
    }

    #[test]
    fn weighted_placement_balances_and_moves_only_new_owners() {
        let ids: Vec<_> = (0..4).map(|_| SecretKey::generate().public()).collect();
        let pick = |hash: &Hash, weights: &[u64]| {
            (0..weights.len()).min_by(|&a, &b| {
                placement_score(hash, &ids[a], weights[a]).total_cmp(&placement_score(hash, &ids[b], weights[b]))
            }).unwrap()
        };
        let mut equal = [0usize; 3];
        let mut unequal = [0usize; 3];
        let mut moved = 0;
        for n in 0u64..10000 {
            let h = Hash::new(&n.to_le_bytes());
            equal[pick(&h, &[1, 1, 1])] += 1;
            unequal[pick(&h, &[1, 2, 3])] += 1;
            let old = pick(&h, &[1, 1, 1]);
            let new = pick(&h, &[1, 1, 1, 1]);
            if old != new { moved += 1; assert_eq!(new, 3) }
        }
        assert!(equal.iter().all(|n| (3000..3700).contains(n)), "{equal:?}");
        assert!(unequal[0] < unequal[1] && unequal[1] < unequal[2], "{unequal:?}");
        assert!((1800..3200).contains(&moved), "{moved}");
    }

    #[test]
    fn stale_views_cannot_make_storage_drop_below_target() {
        let ids: Vec<_> = (0..8).map(|_| SecretKey::generate().public()).collect();
        let storage: HashSet<_> = ids.iter().copied().collect();
        for seed in 0u64..200 {
            let h = Hash::new(&seed.to_le_bytes());
            let target = 1 + (seed as usize % 4);
            let mut actual: HashSet<_> = storage.clone();
            for round in 0..32 {
                let me = ids[(seed as usize + round) % ids.len()];
                if !actual.contains(&me) { continue }
                let mut st = State::default();
                for (i, &id) in ids.iter().enumerate() {
                    if id == me || (seed + round as u64 + i as u64) % 5 == 0 { continue }
                    let mut p = holder(h, false);
                    p.ann.addr.id = id;
                    p.ann.capacity = Some(1 + ((seed + round as u64 + i as u64) % 50));
                    st.peers.insert(id, p);
                }
                if st.safe_storage_surplus(&h, me, false, false, &storage, target) {
                    actual.remove(&me);
                }
                assert!(actual.len() >= target, "seed {seed}, round {round}");
            }
        }
    }

    #[test]
    fn offline_storage_waits_but_a_missing_online_copy_does_not() {
        let me = SecretKey::generate().public();
        let live = SecretKey::generate().public();
        let offline = SecretKey::generate().public();
        let storage = HashSet::from([me, live, offline]);
        let h = (0u64..100).map(|n| Hash::new(&n.to_le_bytes()))
            .find(|h| ahead(h, (me, 1), (live, 1))).unwrap();
        let mut st = State::default();
        let mut live_peer = holder(h, false);
        live_peer.ann.addr.id = live;
        live_peer.ann.capacity = Some(1);
        st.peers.insert(live, live_peer);
        let mut offline_peer = holder(h, false);
        offline_peer.ann.addr.id = offline;
        offline_peer.ann.capacity = Some(1);
        offline_peer.last_seen = Some(Instant::now() - wire::OFFLINE_AFTER - Duration::from_secs(1));
        st.peers.insert(offline, offline_peer);
        assert_eq!(st.storage_place(&h, 10, me, false, 1, &storage, &HashSet::new(), 2, Instant::now(), true), Place::Leave);
        st.peers.get_mut(&offline).unwrap().last_seen = Some(Instant::now() - offline_wait() - Duration::from_secs(1));
        assert_eq!(st.storage_place(&h, 10, me, false, 1, &storage, &HashSet::new(), 2, Instant::now(), true), Place::Take);
        st.peers.get_mut(&live).unwrap().last_seen = None;
        assert_eq!(st.storage_place(&h, 10, me, false, 1, &storage, &HashSet::new(), 2, Instant::now(), true), Place::Leave, "no online source");
        let mut computer = holder(h, false);
        computer.ann.capacity = None;
        st.peers.insert(computer.ann.addr.id, computer);
        assert_eq!(st.storage_place(&h, 10, me, false, 1, &storage, &HashSet::new(), 2, Instant::now(), true), Place::Take, "an online computer can supply the only surviving copy");
    }

    /// A member as last heard. `fallback` is None for an older build.
    fn member(h: Hash, id: EndpointId, fallback: Option<bool>, has: bool, free: u64) -> Peer {
        let mut p = holder(h, false);
        p.ann.addr.id = id;
        p.ann.capacity = Some(1000);
        p.ann.free = free;
        p.ann.fallback = fallback;
        if !has { p.complete = Default::default() }
        p
    }

    const SERVER: Option<bool> = Some(false);
    const COMPUTER: Option<bool> = Some(true);

    /// Where `me` puts a blob of 10 bytes, given what it heard from the others.
    fn placed(h: Hash, me: (EndpointId, bool), target: usize, others: &[(EndpointId, Option<bool>, bool, u64)]) -> Place {
        let mut st = State::default();
        for &(id, tier, has, free) in others { st.peers.insert(id, member(h, id, tier, has, free)); }
        let storage = others.iter().map(|o| o.0).chain([me.0]).collect();
        st.storage_place(&h, 10, me.0, me.1, 1000, &storage, &HashSet::new(), target, Instant::now(), false)
    }

    #[test]
    fn servers_take_copies_before_computers() {
        let [source, server, other, me] = std::array::from_fn(|_| SecretKey::generate().public());
        for n in 0..50u64 {
            let h = Hash::new(n.to_le_bytes());
            let writer = (source, COMPUTER, true, 100);
            // Two servers with room come first, however the fixed order goes.
            assert_eq!(placed(h, (me, true), 2, &[writer, (server, SERVER, false, 100), (other, SERVER, false, 100)]), Place::Owed);
            assert_eq!(placed(h, (me, false), 2, &[writer, (other, COMPUTER, false, 100)]), Place::Take);
            assert_eq!(placed(h, (me, false), 1, &[writer]), Place::Take);
        }
    }

    #[test]
    fn a_computer_fills_in_when_servers_are_too_few_or_full() {
        let [source, server, me] = std::array::from_fn(|_| SecretKey::generate().public());
        let h = Hash::new("blob");
        let writer = (source, SERVER, true, 100);
        assert_eq!(placed(h, (me, true), 2, &[writer]), Place::Take, "one server for two copies");
        assert_eq!(placed(h, (me, true), 2, &[writer, (server, SERVER, false, 5)]), Place::Take, "the other is full");
        assert_eq!(placed(h, (me, true), 2, &[writer, (server, SERVER, false, 100)]), Place::Owed, "the other has room");
        assert_eq!(placed(h, (me, true), 2, &[writer, (server, SERVER, true, 5)]), Place::Leave, "both hold it");
    }

    #[test]
    fn a_server_makes_its_own_copy_of_what_computers_hold() {
        let [a, b, me] = std::array::from_fn(|_| SecretKey::generate().public());
        let h = Hash::new("blob");
        let computers = [(a, COMPUTER, true, 100), (b, COMPUTER, true, 100)];
        assert_eq!(placed(h, (me, false), 2, &computers), Place::Take);
        assert_eq!(placed(h, (me, true), 2, &computers), Place::Leave, "a computer counts them");
        // An older build says no tier, and counts as a server for both.
        let old = [(a, None, true, 100), (b, None, true, 100)];
        assert_eq!(placed(h, (me, false), 2, &old), Place::Leave);
        for n in 0..50u64 {
            let h = Hash::new(n.to_le_bytes());
            assert_ne!(placed(h, (me, true), 2, &[(a, SERVER, true, 100), (b, None, false, 100)]), Place::Take, "it goes first");
        }
    }

    #[test]
    fn a_briefly_offline_server_is_waited_for() {
        let [writer, away, me] = std::array::from_fn(|_| SecretKey::generate().public());
        let h = Hash::new("blob");
        let storage = HashSet::from([writer, away, me]);
        for (tier, fallback) in [(COMPUTER, false), (SERVER, false), (COMPUTER, true)] {
            let mut st = State::default();
            st.peers.insert(writer, member(h, writer, tier, true, 100));
            st.peers.insert(away, member(h, away, SERVER, true, 100));
            st.peers.get_mut(&away).unwrap().last_seen = Some(Instant::now() - wire::OFFLINE_AFTER - Duration::from_secs(1));
            let place = |st: &State| st.storage_place(&h, 10, me, fallback, 1000, &storage, &HashSet::new(), if tier == COMPUTER && !fallback { 1 } else { 2 }, Instant::now(), false);
            assert_eq!(place(&st), Place::Leave, "{tier:?} {fallback}");
            st.peers.get_mut(&away).unwrap().last_seen = Some(Instant::now() - offline_wait() - Duration::from_secs(1));
            assert_eq!(place(&st), Place::Take, "{tier:?} {fallback}");
        }
    }

    #[test]
    fn a_computer_never_takes_a_blob_off_a_server() {
        let ids: [EndpointId; 3] = std::array::from_fn(|_| SecretKey::generate().public());
        let storage: HashSet<_> = ids.into_iter().collect();
        for n in 0..50u64 {
            let h = Hash::new(n.to_le_bytes());
            let mut st = State::default();
            // Two full servers hold both copies.
            for &id in &ids[..2] { st.peers.insert(id, member(h, id, SERVER, true, 0)); }
            assert_eq!(st.storage_place(&h, 10, ids[2], true, 1000, &storage, &HashSet::new(), 2, Instant::now(), true), Place::Leave);
        }
    }

    #[test]
    fn a_computer_releases_only_once_enough_servers_have_the_blob() {
        let ids: [EndpointId; 4] = std::array::from_fn(|_| SecretKey::generate().public());
        let storage: HashSet<_> = ids.into_iter().collect();
        let me = ids[3];
        let h = Hash::new("blob");
        let mut st = State::default();
        st.blobs.insert(h, Item { bytes: 10, complete: true, used: Instant::now() });
        for (&id, has) in ids[..3].iter().zip([true, false, false]) { st.peers.insert(id, member(h, id, SERVER, has, 100)); }
        let releases = |st: &State, computer| st.can_release(&h, me, computer, st.few_servers(me, &storage, 2), true, &storage, 2);
        assert!(!releases(&st, true), "one server of two");
        st.peers.get_mut(&ids[1]).unwrap().complete.insert(h);
        assert!(releases(&st, true), "two servers, wherever they are in the fixed order");
        let ahead = ids[..2].iter().all(|&id| fixed_ahead(&h, id, me));
        assert_eq!(releases(&st, false), ahead, "a server also goes by the fixed order");
        // One that says nothing about a tier is a server.
        st.peers.get_mut(&ids[0]).unwrap().ann.fallback = None;
        assert!(releases(&st, true) && releases(&st, false) == ahead);
        // Nobody counts on computers.
        st.peers.get_mut(&ids[0]).unwrap().ann.fallback = COMPUTER;
        assert!(!releases(&st, true) && !releases(&st, false));
    }

    #[test]
    fn with_too_few_servers_a_computer_goes_by_computers_ahead_of_it() {
        let ids: Vec<_> = (0..4).map(|_| SecretKey::generate().public()).collect();
        let h = Hash::new("blob");
        let (first, second) = if fixed_ahead(&h, ids[0], ids[1]) { (ids[0], ids[1]) } else { (ids[1], ids[0]) };
        let server = ids[2];
        let storage = HashSet::from([first, second, server]);
        let releases = |me, other, storage: &HashSet<EndpointId>| {
            let mut st = State::default();
            st.blobs.insert(h, Item { bytes: 10, complete: true, used: Instant::now() });
            st.peers.insert(other, member(h, other, COMPUTER, true, 100));
            st.peers.insert(server, member(h, server, SERVER, true, 100));
            st.can_release(&h, me, true, st.few_servers(me, storage, 2), true, storage, 2)
        };
        assert!(releases(second, first, &storage), "one server and one computer ahead");
        assert!(!releases(first, second, &storage), "never for one behind");
        // A second server, not heard from: then servers only.
        let more: HashSet<_> = storage.iter().copied().chain([ids[3]]).collect();
        assert!(!releases(second, first, &more));
    }

    /// Servers and computers with little or ample room, each copying and freeing as the others
    /// did last. It must come to rest, with no device taking what is then dropped again.
    #[test]
    fn placement_with_computers_comes_to_rest() {
        const SIZE: u64 = 10;
        let (mut on_computers, mut moved, mut alone) = (0, 0, 0);
        for seed in 0u64..400 {
            let mut random = (0u64..).map(|n| u64::from_le_bytes(blake3::hash(&[seed, n].map(u64::to_le_bytes).concat()).as_bytes()[..8].try_into().unwrap()));
            let mut below = move |n: u64| random.next().unwrap() % n;
            let (servers, computers) = (below(4) as usize, 1 + below(3) as usize);
            let n = servers + computers;
            let ids: Vec<_> = (0..n).map(|i| SecretKey::from_bytes(blake3::hash(&[seed, i as u64].map(u64::to_le_bytes).concat()).as_bytes()).public()).collect();
            let storage: HashSet<_> = ids.iter().copied().collect();
            let computer: Vec<bool> = (0..n).map(|i| i >= servers).collect();
            let ample = below(3) == 0;
            let capacity: Vec<u64> = (0..n).map(|_| if ample { 1000 } else { SIZE * (1 + below(8)) }).collect();
            let target = 1 + below(2) as usize;
            let blobs: Vec<_> = (0..6u64).map(|b| Hash::new([seed, b].map(u64::to_le_bytes).concat())).collect();
            let mut has: Vec<HashSet<Hash>> = vec![HashSet::new(); n];
            // The files arrive at a computer.
            has[n - 1] = blobs.iter().copied().collect();
            let mut capacity = capacity;
            capacity[n - 1] = 1000;
            let mut rounds = 0;
            loop {
                let mut changed = false;
                for i in 0..n {
                    let mut st = State::default();
                    for j in (0..n).filter(|&j| j != i) {
                        let mut p = member(blobs[0], ids[j], Some(computer[j]), false, capacity[j].saturating_sub(SIZE * has[j].len() as u64));
                        p.ann.capacity = Some(capacity[j]);
                        p.complete = has[j].clone();
                        st.peers.insert(ids[j], p);
                    }
                    for &h in &has[i] { st.blobs.insert(h, Item { bytes: SIZE, complete: true, used: Instant::now() }); }
                    let mut free = capacity[i].saturating_sub(SIZE * has[i].len() as u64);
                    for &h in &blobs {
                        if has[i].contains(&h) {
                            // Extend lets go of spare copies at once, Replicate when it needs the room.
                            if (target == 1 || free < SIZE) && st.can_release(&h, ids[i], computer[i], st.few_servers(ids[i], &storage, target), true, &storage, target) {
                                has[i].remove(&h);
                                st.blobs.remove(&h);
                                free += SIZE;
                                changed = true;
                            }
                        } else if free >= SIZE && st.storage_place(&h, SIZE, ids[i], computer[i], capacity[i], &storage, &HashSet::new(), target,
                            Instant::now(), room_to_move(free, SIZE)) == Place::Take
                            // As `next_replicas` holds back a move or a takeover.
                            && (st.holders(&h, &storage).count() < target || room_to_move(free, SIZE)) {
                            moved += usize::from(st.storage_holders(&h, &storage, computer[i]) >= target);
                            has[i].insert(h);
                            st.blobs.insert(h, Item { bytes: SIZE, complete: true, used: Instant::now() });
                            free -= SIZE;
                            changed = true;
                        }
                    }
                }
                if !changed { break }
                rounds += 1;
                assert!(rounds < 50, "seed {seed}: it never comes to rest");
            }
            for h in &blobs {
                assert!(has.iter().any(|b| b.contains(h)), "seed {seed}: lost");
                let on_servers = has[..servers].iter().filter(|b| b.contains(h)).count();
                if ample && servers >= target {
                    assert!(on_servers >= target, "seed {seed}: left on computers");
                    if target == 1 { assert!(has[servers..].iter().all(|b| !b.contains(h)), "seed {seed}: Extend frees computers") }
                }
                if ample && servers == 0 && target == 1 {
                    let first = (0..n).filter(|&i| ids.iter().all(|&o| o == ids[i] || fixed_ahead(h, ids[i], o))).collect::<Vec<_>>();
                    assert_eq!((0..n).filter(|&i| has[i].contains(h)).collect::<Vec<_>>(), first, "seed {seed}: the upload moves on and the writer lets go");
                    alone += usize::from(first != [n - 1]);
                }
                on_computers += has[servers..].iter().filter(|b| b.contains(h)).count();
            }
        }
        assert!(on_computers > 0 && moved > 0 && alone > 0, "the cases were not met");
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Rule {
        Real,
        /// A computer drops as soon as it has announced that it no longer lists a copy.
        NoWait,
        /// The wait is shorter than the time a member stays online without being heard.
        ShortWait,
        /// Servers count any computer, whatever the fixed order. Computers are not bound by that
        /// order, and one that has just become a server relies on it at once. Counting only
        /// those ahead in it, as older builds do, is covered by the wait.
        ServersRelyOnComputers,
        /// Computers count each other whatever the fixed order.
        AnyOrder,
        /// Computers count copies that other computers have stopped listing.
        CountsWithdrawn,
    }

    /// Random pools of new and older builds, each deciding by what it last heard. Announcements
    /// take up to the offline time and arrive in any order, and a proof succeeds until the blob
    /// store has collected the copy. Tiers change, builds are upgraded and downgraded, phones
    /// become keepers and back, members join late or are unknown to some, devices restart. A
    /// drop must never leave fewer than the pool's number of copies. Returns how many pools it
    /// did in, and how many copies computers and others dropped.
    fn deletion_model(rule: Rule, seeds: std::ops::Range<u64>) -> (usize, usize, usize) {
        // The times of `wire::OFFLINE_AFTER`, `GC_EVERY`, `HEARTBEAT` and `WITHDRAWN_FOR`.
        const OFFLINE: u64 = 7;
        const GC: u64 = 6;
        const WAIT: u64 = 2 * (OFFLINE + GC + 2);
        const PAUSE: u64 = 2 * OFFLINE + 2;
        struct Device {
            id: EndpointId,
            old: bool,
            /// The saved setting, which an older build ignores.
            computer: bool,
            portable: bool,
            /// Until when others may still count on the copies of one that became a phone.
            pause: u64,
            has: HashSet<usize>,
            /// Dropped copies that the blob store has not collected yet, with until when.
            ghosts: HashMap<usize, u64>,
            /// Copies left out of the listing, with when that was first sent.
            withdrawn: HashMap<usize, Option<u64>>,
            /// What it last heard from each of the others, and when and in which order.
            view: State,
            heard: HashMap<EndpointId, (u64, u64)>,
            /// Which devices are in its member list.
            knows: Vec<bool>,
        }
        struct Message { arrives: u64, from: usize, to: usize, sent: u64, tier: Option<bool>, portable: bool, complete: HashSet<Hash>, has: HashSet<Hash> }
        let keys: Vec<SecretKey> = (0..6u8).map(|i| SecretKey::from_bytes(&[i + 1; 32])).collect();
        let template = member(Hash::new("template"), keys[0].public(), None, false, 1000);
        let base = Instant::now();
        let (mut lost, mut by_computers, mut by_others) = (0, 0, 0);
        for seed in seeds {
            let mut random = (0u64..).map(|n| u64::from_le_bytes(blake3::hash(&[seed, n].map(u64::to_le_bytes).concat()).as_bytes()[..8].try_into().unwrap()));
            let mut below = move |n: u64| random.next().unwrap() % n;
            let n = 3 + below(3) as usize;
            let target = 1 + below(3) as usize;
            let blobs: Vec<Hash> = (0..3u64).map(|b| Hash::new([seed, b].map(u64::to_le_bytes).concat())).collect();
            // How often things change. Quiet pools let computers see their waits through.
            let churn = [20, 100, 1000][below(3) as usize];
            let mixed = below(2) == 0;
            let late = (below(2) == 0).then(|| 10 + below(100));
            // Some have only computers, which go by each other.
            let only_computers = below(4) == 0;
            let mut devices: Vec<Device> = (0..n).map(|i| Device {
                id: keys[i].public(), old: !only_computers && mixed && below(3) == 0, computer: only_computers || below(2) == 0, portable: below(6) == 0, pause: 0,
                has: (0..blobs.len()).filter(|_| below(4) != 0).collect(), ghosts: HashMap::new(), withdrawn: HashMap::new(),
                view: State::default(), heard: HashMap::new(), knows: (0..n).map(|j| late.is_none() || j != n - 1 || i == n - 1).collect(),
            }).collect();
            // Links that are down, until when.
            let mut down: HashMap<(usize, usize), u64> = HashMap::new();
            let mut messages: Vec<Message> = vec![];
            let mut bad = false;
            for tick in 0..250u64 {
                let joined = |i: usize| i != n - 1 || late.is_none_or(|at| tick >= at);
                if late.is_some_and(|at| tick >= at) && below(8) == 0 { devices[below(n as u64) as usize].knows[n - 1] = true }
                if below(churn) == 0 {
                    let d = &mut devices[below(n as u64) as usize];
                    match below(4) {
                        0 => d.computer = only_computers || !d.computer,
                        1 => {
                            d.portable = !d.portable;
                            if d.portable { d.pause = tick + PAUSE }
                        }
                        // Upgraded, downgraded or restarted: the new run has heard nothing yet.
                        what => {
                            if what == 2 && !only_computers { d.old = !d.old }
                            d.withdrawn.clear();
                            d.view = State::default();
                            // It still drops nothing on what it heard before.
                            d.heard.values_mut().for_each(|h| h.0 = 0);
                        }
                    }
                }
                if below(4) == 0 {
                    let (a, b) = (below(n as u64) as usize, below(n as u64) as usize);
                    let until = tick + 1 + below(4 * OFFLINE);
                    down.insert((a, b), until);
                    down.insert((b, a), until);
                }
                // Everyone says what it lists and is.
                for (from, d) in devices.iter_mut().enumerate().filter(|(i, _)| joined(*i)) {
                    let tier = (!d.old).then_some(d.computer && !d.portable);
                    let complete: HashSet<Hash> = d.has.iter().filter(|b| !d.withdrawn.contains_key(b)).map(|&b| blobs[b]).collect();
                    d.withdrawn.values_mut().for_each(|out| { out.get_or_insert(tick); });
                    for to in (0..n).filter(|&to| to != from && joined(to)) {
                        if down.get(&(from, to)).is_some_and(|&until| tick < until) { continue }
                        let delay = if below(3) == 0 { OFFLINE - below(2) } else { below(2) };
                        let has = d.has.iter().map(|&b| blobs[b]).collect();
                        messages.push(Message { arrives: tick + delay, from, to, sent: tick + 1, tier, portable: d.portable, complete: complete.clone(), has });
                    }
                }
                let (now, later): (Vec<_>, Vec<_>) = messages.into_iter().partition(|m| m.arrives <= tick);
                messages = later;
                for m in now {
                    let id = devices[m.from].id;
                    let d = &mut devices[m.to];
                    if !d.knows[m.from] || d.heard.get(&id).is_some_and(|&(_, sent)| sent >= m.sent) && d.view.peers.contains_key(&id) { continue }
                    let p = d.view.peers.entry(id).or_insert_with(|| Peer {
                        ann: template.ann.clone(), signed: template.signed.clone(), complete: HashSet::new(),
                        partial: HashSet::new(), wanted: HashMap::new(), past: None, last_seen: None,
                    });
                    let listed = if rule == Rule::CountsWithdrawn && d.computer && m.tier == Some(true) { m.has } else { m.complete };
                    (p.ann.addr.id, p.ann.fallback, p.ann.transient, p.ann.stable, p.complete) = (id, m.tier, m.portable, !m.portable, listed);
                    d.heard.insert(id, (tick, m.sent));
                }
                // Keepers, and those that others may still take for one.
                let counted: Vec<bool> = devices.iter().enumerate().map(|(i, d)| joined(i) && (!d.portable || tick < d.pause)).collect();
                let count = |devices: &[Device], b: usize| devices.iter().zip(&counted).filter(|(d, c)| **c && d.has.contains(&b)).count();
                let before: Vec<usize> = (0..blobs.len()).map(|b| count(&devices, b)).collect();
                // Who has each copy, or can still show it.
                let shows: Vec<HashSet<EndpointId>> = (0..blobs.len()).map(|b| devices.iter()
                    .filter(|d| d.has.contains(&b) || d.ghosts.get(&b).is_some_and(|&until| tick < until))
                    .map(|d| d.id).collect()).collect();
                // Some drop copies, all going by what was there before any of the others did.
                let mut drops = Vec::new();
                for (i, d) in devices.iter_mut().enumerate() {
                    if !joined(i) || below(2) == 0 { continue }
                    let mine: HashSet<_> = (0..n).filter(|&j| d.knows[j]).map(|j| keys[j].public()).collect();
                    for (id, p) in d.view.peers.iter_mut() {
                        p.last_seen = d.heard.get(id).filter(|&&(heard, _)| heard > 0 && tick - heard < OFFLINE).map(|_| Instant::now());
                    }
                    let computer = !d.old && !d.portable && d.computer;
                    // Now and then nothing needs the space.
                    let pressed = below(40) != 0;
                    let mut withheld = HashSet::new();
                    for b in d.has.clone() {
                        if !pressed || d.portable && tick < d.pause { continue }
                        let h = blobs[b];
                        d.view.blobs.insert(h, Item { bytes: 10, complete: true, used: base });
                        let releases = |storage: &HashSet<EndpointId>| {
                            if d.portable {
                                d.view.backed_up_by_n(&h, storage, target)
                            } else if d.old {
                                d.view.holders(&h, storage).filter(|p| fixed_ahead(&h, p.ann.addr.id, d.id)).count() >= target
                            } else if rule == Rule::ServersRelyOnComputers && !computer {
                                d.view.holders(&h, storage).filter(|p| is_fallback(p) || fixed_ahead(&h, p.ann.addr.id, d.id)).count() >= target
                            } else {
                                // How many servers there are goes by all members, not those that show a copy.
                                let few = d.view.few_servers(d.id, &mine, target);
                                if rule == Rule::AnyOrder && computer {
                                    d.view.holders(&h, storage).filter(|p| few || !is_fallback(p)).count() >= target
                                } else {
                                    d.view.can_release(&h, d.id, computer, few, true, storage, target)
                                }
                            }
                        };
                        if !releases(&mine) { continue }
                        if computer {
                            withheld.insert(b);
                            let wait = match rule { Rule::NoWait => 0, Rule::ShortWait => OFFLINE / 3, _ => WAIT };
                            if !d.withdrawn.get(&b).copied().flatten().is_some_and(|out| tick > out + wait) { continue }
                        }
                        // Whoever it relies on has to show the copy first.
                        let shown = mine.iter().copied().filter(|id| shows[b].contains(id)
                            && keys.iter().position(|k| k.public() == *id).is_some_and(|j| down.get(&(i, j)).is_none_or(|&until| tick >= until))).collect();
                        if releases(&shown) { drops.push((i, b)) }
                    }
                    d.withdrawn.retain(|b, _| withheld.contains(b));
                    for b in withheld { d.withdrawn.entry(b).or_default(); }
                }
                for &(i, b) in &drops {
                    let d = &mut devices[i];
                    d.has.remove(&b);
                    d.withdrawn.remove(&b);
                    d.ghosts.insert(b, tick + GC);
                    if !d.old && !d.portable && d.computer { by_computers += 1 } else { by_others += 1 }
                }
                for (b, &had) in before.iter().enumerate() {
                    bad |= drops.iter().any(|&(_, dropped)| dropped == b) && count(&devices, b) < had.min(target);
                }
                // Copies get made again, so that there is something to drop.
                for _ in 0..2 {
                    let (i, b) = (below(n as u64) as usize, below(blobs.len() as u64) as usize);
                    if below(3) == 0 && joined(i) && devices.iter().any(|d| d.has.contains(&b)) { devices[i].has.insert(b); }
                }
            }
            lost += usize::from(bad);
        }
        (lost, by_computers, by_others)
    }

    #[test]
    fn computers_dropping_copies_never_leaves_fewer_than_the_target() {
        let (lost, by_computers, by_others) = deletion_model(Rule::Real, 0..400);
        assert_eq!(lost, 0, "pools that lost a copy");
        assert!(by_computers > 500 && by_others > 3000, "only {by_computers} and {by_others} copies were ever dropped");
        // The wait keeps computers safe from each other without the order, which lets one of two drop.
        assert_eq!(deletion_model(Rule::AnyOrder, 0..400).0, 0);
        // The model finds what each part of the rule prevents.
        for rule in [Rule::NoWait, Rule::ShortWait, Rule::ServersRelyOnComputers, Rule::CountsWithdrawn] {
            assert!((0..30).any(|n| deletion_model(rule, n * 100..(n + 1) * 100).0 > 0), "{rule:?} lost nothing");
        }
    }

    /// A computer C, an older build O just promoted from a phone, and a server S, in that fixed
    /// order, with one copy wanted. S may drop for O, which has not heard of S's tier and drops
    /// for C. C has not heard of either, so it would drop for S if it did so at once.
    #[test]
    fn a_computer_does_not_drop_in_the_round_that_others_drop_for_it() {
        let ids: Vec<_> = (0..3).map(|_| SecretKey::generate().public()).collect();
        let h = (0u64..).map(|n| Hash::new(n.to_le_bytes()))
            .find(|h| fixed_ahead(h, ids[0], ids[1]) && fixed_ahead(h, ids[1], ids[2])).unwrap();
        let (c, o, s) = (ids[0], ids[1], ids[2]);
        let storage: HashSet<_> = ids.iter().copied().collect();
        let view = |others: &[(EndpointId, Option<bool>)]| {
            let mut st = State::default();
            st.blobs.insert(h, Item { bytes: 10, complete: true, used: Instant::now() });
            for &(id, tier) in others { st.peers.insert(id, member(h, id, tier, true, 100)); }
            st
        };
        let server = view(&[(c, COMPUTER), (o, None)]);
        assert!(server.can_release(&h, s, false, false, true, &storage, 1), "S drops for O");
        let older = view(&[(c, COMPUTER), (s, SERVER)]);
        assert_eq!(older.holders(&h, &storage).filter(|p| fixed_ahead(&h, p.ann.addr.id, o)).count(), 1, "O drops for C");
        let mut computer = view(&[(s, SERVER)]);
        assert!(computer.can_release(&h, c, true, false, true, &storage, 1), "C still lists S");
        computer.withdrawn.insert(h, None);
        assert!(!computer.withdrawn_long_enough(&h), "nothing has gone out yet");
        computer.withdrawals_out(&[h], Instant::now());
        assert!(!computer.withdrawn_long_enough(&h));
        // By the time it may drop, it has heard that S holds nothing.
        computer.peers.get_mut(&s).unwrap().complete.clear();
        assert!(!computer.can_release(&h, c, true, false, true, &storage, 1));
    }

    #[test]
    fn a_device_that_never_uses_the_space_it_claims_is_passed_over() {
        let ids: Vec<_> = (0..3).map(|_| SecretKey::generate().public()).collect();
        let (holds, idle, me) = (ids[0], ids[1], ids[2]);
        let storage: HashSet<_> = ids.iter().copied().collect();
        let h = (0u64..1000).map(|n| Hash::new(&n.to_le_bytes()))
            .find(|h| ahead(h, (holds, 1), (me, 1)) && ahead(h, (idle, 1), (me, 1))).unwrap();
        let mut st = State::default();
        for (id, has) in [(holds, true), (idle, false)] {
            let mut p = holder(h, false);
            p.ann.addr.id = id;
            p.ann.capacity = Some(1);
            p.ann.free = 100;
            if !has { p.complete = Default::default() }
            st.peers.insert(id, p);
        }
        let place = |stalled: &HashSet<_>| st.storage_place(&h, 10, me, false, 1, &storage, stalled, 2, Instant::now(), false);
        let begun = Instant::now();
        let mut stalls = Stalls::default();
        let mut held = HashMap::from([(holds, 1), (idle, 0)]);
        assert_eq!(place(&stalls.stalled(begun, &held)), Place::Owed);
        stalls.passed(begun, &held, HashSet::from([h]), true);
        // The holder made progress just before the wait was over, the other one did not.
        held.insert(holds, 2);
        let nearly = begun + STALLED_AFTER - Duration::from_secs(1);
        assert!(stalls.stalled(nearly, &held).is_empty());
        let stalled = stalls.stalled(begun + STALLED_AFTER, &held);
        assert_eq!(stalled, HashSet::from([idle]));
        assert_eq!(place(&stalled), Place::Take);
        // Its first copy counts again, and so does its free space.
        held.insert(idle, 1);
        assert!(stalls.stalled(begun + STALLED_AFTER, &held).is_empty());
        // It keeps busy with other blobs and never makes this copy: the next device does it.
        assert!(!stalls.overdue(begun + OVERDUE_AFTER - Duration::from_secs(1), &h));
        assert!(stalls.overdue(begun + OVERDUE_AFTER, &h));
        assert_eq!(place(&HashSet::from([holds, idle])), Place::Take);
        stalls.passed(begun, &held, HashSet::new(), false);
        assert!(!stalls.blobs.is_empty(), "a partial pass proves nothing");
        stalls.passed(begun, &held, HashSet::new(), true);
        assert!(stalls.peers.is_empty() && stalls.blobs.is_empty(), "nothing is owed, so nobody is timed");
    }

    #[tokio::test]
    async fn storage_keeps_its_share_after_a_restart_without_a_wanted_list() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-share-{:016x}", rand::random::<u64>()));
        let root = SecretKey::generate();
        let admin = Config::new(root.public(), "Archive".into(), "mac".into());
        let me = Config::new(root.public(), "Archive".into(), "tank".into());
        let (mut log, _) = Log::create(&root, admin.as_device(), now_ms())?;
        log.add(&root, me.as_device(), Role::Storage, now_ms())?;
        log.set_copies(&root, Some(2), now_ms())?;
        me.init(&home, &log)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        assert_eq!(core.copies_target(), 2);
        let id = core.ep.id();
        let h = Hash::new("its only other copy is here");
        core.store.tags().set(blob_tag(&h), raw(h)).await?;
        // The one other holder ranks after us in the old rule for two, which let us delete ours.
        let other = std::iter::repeat_with(|| holder(h, false)).find(|p| p.ann.addr.id > id).map(|mut p| {
            p.ann.capacity = Some(1 << 30);
            p
        }).unwrap();
        let storage = HashSet::from([id, other.ann.addr.id]);
        {
            let mut st = core.state.write().unwrap();
            st.blobs.insert(h, Item { bytes: 100, complete: true, used: Instant::now() - RECENT - Duration::from_secs(10) });
            st.peers.insert(other.ann.addr.id, other);
        }
        core.rebuild();
        settings::save(&home, settings::Saved { cache: Some(1), ..Default::default() })?;
        core.set.reload();
        assert!(!core.state.read().unwrap().wanted_known);
        assert!(core.status().copies.is_none());
        core.evict_with(&|| storage.clone(), HEALTHY_DISK).await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&h), "deleted one of the two copies");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_shows_the_version_that_replaced_the_deleted_one() {
        use std::os::unix::fs::MetadataExt;
        let solo = Solo::new("delete-over").await;
        let (core, work) = (solo.core.clone(), solo.core.set.work.join("f"));
        let old = solo.share("f", b"one").await.plain;
        // Open in a program, so that it still shows the version it started from.
        let ino = std::fs::metadata(&work).unwrap().ino();
        core.pins.lock().unwrap().insert(ino, 1);
        let new = core.arrive("f", Some(old), b"two").await;
        solo.quiet().await;
        assert_eq!((core.seen("f").1, core.shown("f").1), (Some(old), Some(new)));
        let generation = core.state.read().unwrap().generation;
        std::fs::remove_file(&work).unwrap();
        core.delete("f");
        assert_eq!(core.state.read().unwrap().generation, generation, "there is nothing left to delete");
        let end = Instant::now() + Duration::from_secs(20);
        while core.shown("f").1 != Some(new) {
            assert!(Instant::now() < end, "the newer version stays hidden");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn settling_lets_changes_in_and_looks_again_after_them() {
        let solo = Solo::new("settle-gate").await;
        let core = solo.core.clone();
        for i in 0..150 { std::fs::write(core.set.work.join(format!("f{i}")), format!("{i}")).unwrap(); }
        core.import_now().await;
        solo.published().await;
        let found = scan(&core.set.work).unwrap().0;
        assert_eq!(core.state.read().unwrap().staged.len(), 150);
        // The gate goes to whoever asked first. So settling asks while it is held here, then the
        // change, like one through the mount, which gets it in between.
        let held = core.mount_gate.read().await;
        let c = core.clone();
        let settling = tokio::spawn(async move { c.settle(&found, true).await });
        let end = Instant::now() + Duration::from_secs(20);
        // Nobody else gets to read once a writer waits.
        while core.mount_gate.try_read().is_ok() {
            assert!(Instant::now() < end, "settling never asked for the gate");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let change = core.mount_gate.write();
        tokio::pin!(change);
        let waits = std::future::poll_fn(|cx| std::task::Poll::Ready(change.as_mut().poll(cx).is_pending()));
        assert!(waits.await);
        drop(held);
        let gate = change.await;
        let left: Vec<String> = core.state.read().unwrap().staged.keys().cloned().collect();
        assert_eq!(left.len(), 50, "the gate was let go of after a hundred files");
        {
            let base = core.state.read().unwrap().staged[&left[0]].base;
            // About to be written to; shared again, but not announced; and another version.
            core.staged_new(&left[0], base);
            let mut st = core.state.write().unwrap();
            let published = st.published;
            st.staged.get_mut(&left[1]).unwrap().generation = published + 100;
            st.staged.get_mut(&left[2]).unwrap().base = Some([9; 32]);
        }
        drop(gate);
        settling.await.unwrap();
        for (i, path) in left.iter().enumerate() {
            assert_eq!(core.set.work.join(path).exists(), i < 3, "{i}");
        }
        solo.end().await;
    }

    #[tokio::test]
    async fn eviction_sorts_only_when_space_is_short() {
        let solo = Solo::new("evict-sort").await;
        let core = &solo.core;
        solo.share("f", b"contents").await;
        core.refresh_wanted().await;
        core.rebuild();
        let sorts = || SORTS.with(|n| n.get());
        let before = sorts();
        core.evict_with(&HashSet::new, HEALTHY_DISK).await.unwrap();
        assert_eq!(sorts(), before);
        settings::save(&solo.home, settings::Saved { cache: Some(1), ..Default::default() }).unwrap();
        core.set.reload();
        core.evict_with(&HashSet::new, HEALTHY_DISK).await.unwrap();
        assert!(sorts() > before, "over the limit, the order matters");
        solo.end().await;
    }

    #[test]
    fn settling_yields_between_complete_batches() {
        let files: Vec<_> = (0..10_001).collect();
        let mut batches = vec![Vec::new()];
        for &i in &files {
            if Core::yield_settle_gate(i) { batches.push(Vec::new()); }
            batches.last_mut().unwrap().push(i);
        }
        assert_eq!(batches.len(), 101);
        assert_eq!(batches.concat(), files);
    }

    #[test]
    fn historical_lists_visit_shared_chunks_once() {
        let mut lists = ChunkRefs::default();
        let shared = Hash::new("shared");
        let mut live = HashSet::new();
        for i in 0..100u64 {
            let h = Hash::new(i.to_le_bytes());
            lists.insert(h, vec![(shared, 10); 100]);
            if i % 2 == 0 { live.insert(h); }
        }
        let check = |lists: &ChunkRefs| {
            let mut wanted = HashMap::new();
            let visits = lists.add_wanted(&mut wanted);
            let mut every = HashMap::new();
            need(&mut every, lists.values().flatten().copied());
            assert_eq!(wanted, every);
            visits
        };
        assert_eq!(check(&lists), 1);
        lists.keep_lists(&live);
        assert_eq!(check(&lists), 1);
        lists.insert(*live.iter().next().unwrap(), vec![(shared, 9)]);
        assert!(check(&lists) > 1);
        lists.keep_lists(&HashSet::new());
        assert_eq!(check(&lists), 0);
    }

    #[test]
    fn chunk_lists_settle_sizes_and_count_entries_like_every_entry_would() {
        let [a, b, c, x, y] = ["a", "b", "c", "x", "y"].map(Hash::new);
        let mut lists = ChunkRefs::default();
        let check = |lists: &ChunkRefs, entries| {
            let (mut wanted, mut every) = (HashMap::from([(x, 7)]), HashMap::from([(x, 7)]));
            lists.add_wanted(&mut wanted);
            need(&mut every, lists.values().flatten().copied());
            assert_eq!(wanted, every);
            assert_eq!(lists.entries, entries);
            assert_eq!(lists.values().map(Vec::len).sum::<usize>(), entries);
            wanted
        };
        lists.insert(a, vec![(x, 9), (y, 5)]);
        assert_eq!(check(&lists, 2)[&x], 7, "the smallest size counts, also of another source");
        lists.insert(b, vec![(x, 3)]);
        assert!(lists.walk && check(&lists, 3)[&x] == 3);
        lists.insert(b, vec![(x, 9), (y, 5), (c, 1)]);
        check(&lists, 5);
        // Once the lists agree again, each chunk is looked at once.
        lists.insert(c, vec![]);
        lists.keep_lists(&HashSet::from([a, b]));
        assert!(!lists.walk && lists.refs.len() == 3);
        check(&lists, 5);
        lists.keep_lists(&HashSet::from([a]));
        assert_eq!((check(&lists, 2).len(), lists.refs.len()), (2, 2));
        // Too many to count twice.
        lists.entries += REFS_MAX;
        lists.insert(b, vec![(c, 1)]);
        lists.entries -= REFS_MAX;
        assert!(lists.walk && lists.refs.is_empty());
        check(&lists, 3);
    }

    #[test]
    fn completion_checks_visit_only_unfinished_blobs() {
        let mut blobs = Blobs::default();
        for i in 0..10_000u64 {
            let h = Hash::new(i.to_le_bytes());
            blobs.insert(h, Item { bytes: i, complete: false, used: Instant::now() });
            if i % 100 == 0 { blobs.remove(&h); }
            else if i % 100 != 1 { blobs.insert(h, Item { bytes: i + 1, complete: true, used: Instant::now() }); }
        }
        assert_eq!(blobs.incomplete.iter().count(), 100);
        assert_eq!(blobs.incomplete, blobs.iter().filter(|(_, b)| !b.complete).map(|(h, _)| *h).collect());
        assert_eq!(blobs.bytes, blobs.values().map(|b| u128::from(b.bytes)).sum::<u128>());
    }

    /// A storage device in a pool with two others, `donor` and `other`, that wants two copies.
    async fn three_boxes(cache: u64) -> Result<(PathBuf, Arc<Core>, watch::Sender<bool>, EndpointId, EndpointId)> {
        let home = std::env::temp_dir().join(format!("puddle-repair-placement-{:016x}", rand::random::<u64>()));
        let root = SecretKey::generate();
        let admin = Config::new(root.public(), "Archive".into(), "admin".into());
        let me = Config::new(root.public(), "Archive".into(), "replacement".into());
        let donor = Config::new(root.public(), "Archive".into(), "donor".into());
        let other = Config::new(root.public(), "Archive".into(), "other".into());
        let (mut log, _) = Log::create(&root, admin.as_device(), now_ms())?;
        for box_config in [&me, &donor, &other] {
            log.add(&root, box_config.as_device(), Role::Storage, now_ms())?;
        }
        log.set_copies(&root, Some(2), now_ms())?;
        me.init(&home, &log)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(),
            settings::Saved { cache: Some(cache), ..Default::default() });
        let (tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        Ok((home, core, tx, donor.key().public(), other.key().public()))
    }

    #[tokio::test]
    async fn waiting_copies_are_checked_again_and_replaced_when_the_files_change() -> Result<()> {
        const BIG: u64 = 256 << 20;
        let (home, core, _tx, donor, other) = three_boxes(64 << 30).await?;
        let now = core.started + Duration::from_secs(8);
        let hashes: Vec<_> = (0..6).map(|i| Hash::new(format!("short {i}"))).collect();
        {
            let mut st = core.state.write().unwrap();
            st.wanted.extend(hashes[..5].iter().map(|&h| (h, 100)));
            for id in [donor, other] {
                let mut p = holder(hashes[0], false);
                (p.ann.addr.id, p.ann.capacity, p.ann.free) = (id, Some(64 << 30), 0);
                p.complete = if id == other { hashes.iter().copied().collect() } else { HashSet::new() };
                st.peers.insert(id, p);
            }
        }
        let mut queue = Queue::default();
        core.refill(&mut queue, now);
        let waiting: Vec<_> = queue.items.iter().map(|c| c.hash).collect();
        assert_eq!(waiting.len(), 5);
        // Another device made the first copy meanwhile, the second is not wanted any more, and
        // the third is here.
        {
            let mut st = core.state.write().unwrap();
            st.peers.get_mut(&donor).unwrap().complete.insert(waiting[0]);
            st.wanted.remove(&waiting[1]);
            st.blobs.insert(waiting[2], Item { bytes: 100, complete: true, used: now });
        }
        assert_eq!(core.next_copy(&mut queue).map(|c| c.hash), Some(waiting[3]));

        // Another file is wanted. That is noticed once the list changes, but not too often.
        {
            let mut st = core.state.write().unwrap();
            st.wanted.insert(hashes[5], 100);
        }
        let has = |queue: &Queue| queue.items.iter().any(|c| c.hash == hashes[5]);
        core.refill(&mut queue, now + REFILL);
        assert!(!has(&queue));
        core.state.write().unwrap().generation += 1;
        core.refill(&mut queue, now + REFILL / 2);
        assert!(!has(&queue));
        core.refill(&mut queue, now + REFILL);
        assert!(has(&queue));
        // The same when only what is wanted changed, as on a storage device.
        core.state.write().unwrap().wanted.remove(&hashes[5]);
        core.state.write().unwrap().wanted_revision += 1;
        core.refill(&mut queue, now + REFILL * 2);
        assert!(!has(&queue));
        core.state.write().unwrap().wanted.insert(hashes[5], 100);
        core.state.write().unwrap().wanted_revision += 1;
        core.refill(&mut queue, now + REFILL * 3);
        assert!(has(&queue));
        // And after a change of the marks.
        core.state.write().unwrap().wanted.remove(&hashes[5]);
        core.marks.write().unwrap().refreshed = Some(now);
        core.refill(&mut queue, now + REFILL * 4);
        assert!(!has(&queue) && !queue.items.is_empty());

        // A batch is limited in bytes too.
        {
            let mut st = core.state.write().unwrap();
            let big: Vec<_> = (0..20).map(|i| Hash::new(format!("big {i}"))).collect();
            st.wanted = big.iter().map(|&h| (h, BIG)).collect();
            st.peers.get_mut(&other).unwrap().complete.extend(big);
        }
        assert_eq!(core.next_replicas(now).len() as u64, BATCH_BYTES / BIG);
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    #[tokio::test]
    async fn storage_repairs_copy_shortfalls_before_moving_other_blobs() -> Result<()> {
        let (home, core, _tx, donor, other) = three_boxes(697).await?;
        let me = core.ep.id();
        let short = Hash::new("missing its second storage copy");
        let moveable = (0u64..).map(|n| Hash::new(n.to_le_bytes()))
            .find(|h| fixed_ahead(h, me, donor) && fixed_ahead(h, other, donor)).unwrap();
        {
            let mut st = core.state.write().unwrap();
            st.wanted.extend([(short, 100), (moveable, 100)]);
            for (id, has_short) in [(donor, false), (other, true)] {
                let mut p = holder(moveable, false);
                p.ann.addr.id = id;
                p.ann.capacity = Some(697);
                p.ann.free = 97;
                if has_short { p.complete.insert(short); }
                st.peers.insert(id, p);
            }
        }
        // Both blobs fit, but a move spends space before we know which other copies need repair.
        let now = core.started + Duration::from_secs(8);
        let repairs: Vec<_> = core.next_replicas(now).into_iter().map(|c| c.hash).collect();

        // After repairing the shortage, take over a blob to make room on the full donor.
        // Four held blobs leave space for two more, including one to repair a new shortfall.
        {
            let mut st = core.state.write().unwrap();
            for hash in [short, Hash::new("local 1"), Hash::new("local 2"), Hash::new("local 3")] {
                st.blobs.insert(hash, Item { bytes: 100, complete: true, used: now });
            }
        }
        let moves: Vec<_> = core.next_replicas(now).into_iter().map(|c| c.hash).collect();

        // A single pass finds every repair that fits, even beyond the move limit.
        let missing: HashSet<_> = (0..200).map(|i| Hash::new(format!("repair {i}"))).collect();
        {
            let mut st = core.state.write().unwrap();
            st.wanted.extend(missing.iter().map(|&h| (h, 1)));
            st.peers.get_mut(&other).unwrap().complete.extend(missing.iter().copied());
            st.peers.get_mut(&donor).unwrap().ann.free = 0;
        }
        let batch: HashSet<_> = core.next_replicas(now).into_iter().map(|c| c.hash).collect();
        assert_eq!(batch, missing);
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        assert_eq!((repairs, moves), (vec![short], vec![moveable]));
        Ok(())
    }

    /// A server that is short of room repairs before it takes a file over from a computer, and
    /// never gives its last slot to a takeover.
    #[tokio::test]
    async fn a_takeover_never_takes_the_room_of_a_repair() -> Result<()> {
        // Room for one of the two files, and for both.
        for cache in [100, 1000] {
            let (home, core, _tx, full, computer) = three_boxes(cache).await?;
            let now = core.started + Duration::from_secs(8);
            // Whichever file comes first.
            for n in 0..20 {
                let [on_both, on_computer] = [0, 1].map(|i| Hash::new(format!("{n} {i}")));
                {
                    let mut st = core.state.write().unwrap();
                    st.wanted = [(on_both, 100), (on_computer, 100)].into();
                    let mut s = member(on_both, full, SERVER, true, 0);
                    s.ann.capacity = Some(100);
                    st.peers.insert(full, s);
                    let mut c = member(on_both, computer, COMPUTER, true, 1000);
                    c.complete.insert(on_computer);
                    st.peers.insert(computer, c);
                }
                let batch = || core.next_replicas(now);
                assert_eq!(batch().iter().map(|c| c.hash).collect::<Vec<_>>(), [on_computer], "the repair, {cache}");
                core.state.write().unwrap().blobs.insert(on_computer, Item { bytes: 100, complete: true, used: now });
                let after = batch();
                if cache == 100 {
                    assert!(after.is_empty());
                } else {
                    assert_eq!(after.iter().map(|c| c.hash).collect::<Vec<_>>(), [on_both], "then the takeover");
                    assert!(core.still_needed(Candidate { ..after[0] }));
                }
                core.state.write().unwrap().blobs.remove(&on_computer);
            }
            core.stop(Instant::now() + Duration::from_secs(2)).await;
            std::fs::remove_dir_all(home)?;
        }
        Ok(())
    }

    #[test]
    fn a_device_that_fails_to_take_a_file_over_is_passed_over() {
        let mut ids: Vec<_> = (0..4).map(|_| SecretKey::generate().public()).collect();
        let storage: HashSet<_> = ids.iter().copied().collect();
        let h = Hash::new("moving");
        ids.sort_by(|&a, &b| if fixed_ahead(&h, a, b) { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater });
        let (fails, me) = (ids[1], ids[2]);
        let mut st = State::default();
        for (id, has) in [(ids[0], true), (fails, false), (ids[3], true)] {
            let mut p = holder(h, false);
            p.ann.addr.id = id;
            p.ann.capacity = Some(1000);
            if !has { (p.complete, p.ann.free) = (Default::default(), 500) }
            st.peers.insert(id, p);
        }
        let place = |stalled| st.storage_place(&h, 10, me, false, 1000, &storage, &stalled, 2, Instant::now(), true);
        assert_eq!(place(HashSet::new()), Place::Owed, "the first one gets its chance, and is timed");
        assert_eq!(place(HashSet::from([fails])), Place::Take);
    }

    /// Three small boxes, each with room for six of eight equal blobs, and a computer that has
    /// them all. Whatever is copied first, every blob must end up on two boxes.
    #[test]
    fn small_devices_always_reach_two_copies() {
        const SIZE: u64 = 100;
        const CAPACITY: u64 = 697;
        let mut stuck = 0;
        for seed in 0u64..500 {
            let ids: Vec<_> = (0..3u64).map(|n| SecretKey::from_bytes(blake3::hash(&[seed, n].map(u64::to_le_bytes).concat()).as_bytes()).public()).collect();
            let storage: HashSet<_> = ids.iter().copied().collect();
            let blobs: Vec<_> = (0..8u64).map(|n| Hash::new([seed, n].map(u64::to_le_bytes).concat())).collect();
            let mut has: Vec<HashSet<Hash>> = vec![HashSet::new(); 3];
            let short = |has: &[HashSet<Hash>]| blobs.iter().any(|h| has.iter().filter(|b| b.contains(h)).count() < 2);
            for round in 0..200u64 {
                if !short(&has) { break }
                // On even seeds they all act on the same view, which is one round old for the others.
                let view = has.clone();
                for turn in 0..3 {
                    let i = ((seed / 2 + round + turn) % 3) as usize;
                    let seen = if seed % 2 == 0 { view.clone() } else { has.clone() };
                    let mut st = State::default();
                    let mut computer = holder(blobs[0], false);
                    computer.complete = blobs.iter().copied().collect();
                    st.peers.insert(computer.ann.addr.id, computer);
                    for j in (0..3).filter(|&j| j != i) {
                        let mut p = holder(blobs[0], false);
                        p.complete = seen[j].iter().copied().collect();
                        (p.ann.addr.id, p.ann.capacity) = (ids[j], Some(CAPACITY));
                        p.ann.free = CAPACITY - SIZE * seen[j].len() as u64;
                        st.peers.insert(ids[j], p);
                    }
                    let free = CAPACITY - SIZE * has[i].len() as u64;
                    let wants: Vec<_> = blobs.iter().filter(|&h| !has[i].contains(h) && st.storage_place(h, SIZE, ids[i], false, CAPACITY,
                        &storage, &HashSet::new(), 2, Instant::now(), room_to_move(free, SIZE)) == Place::Take).collect();
                    let Some(&&h) = wants.get(round as usize % wants.len().max(1)) else { continue };
                    if free >= SIZE {
                        has[i].insert(h);
                    } else if let Some(&old) = blobs.iter().find(|&h| has[i].contains(h) && st.safe_storage_surplus(h, ids[i], false, false, &storage, 2)) {
                        has[i].remove(&old);
                    }
                }
            }
            stuck += usize::from(short(&has));
        }
        assert_eq!(stuck, 0, "of 500 pools stayed short of copies");
    }

    #[test]
    fn a_blob_with_enough_copies_moves_only_to_let_a_full_device_drop_it() {
        let ids: Vec<_> = (0..3).map(|_| SecretKey::generate().public()).collect();
        let (me, storage) = (ids[2], ids.iter().copied().collect::<HashSet<_>>());
        for n in 0u64..50 {
            let h = Hash::new(&n.to_le_bytes());
            let last = if fixed_ahead(&h, ids[0], ids[1]) { ids[1] } else { ids[0] };
            let mut st = State::default();
            for &id in &ids[..2] {
                let mut p = holder(h, false);
                p.ann.addr.id = id;
                p.ann.capacity = Some(1000);
                st.peers.insert(id, p);
            }
            let place = |st: &State, moves| st.storage_place(&h, 10, me, false, 1000, &storage, &HashSet::new(), 2, Instant::now(), moves);
            let useful = fixed_ahead(&h, me, last);
            assert_eq!(place(&st, true) == Place::Take, useful, "taken only if the last holder can then drop its copy");
            assert_eq!(place(&st, false), Place::Leave, "nothing moves while there is room");
            st.peers.get_mut(&last).unwrap().ann.free = 500;
            assert_eq!(place(&st, true), Place::Leave, "the one that could drop it is not full");
        }
    }

    #[test]
    fn offload_needs_distinct_complete_storage_holders_at_the_target() {
        let h = Hash::new("offloaded-file");
        let mut st = State::default();
        let mut ids = HashSet::new();
        for _ in 0..2 {
            let mut p = holder(h, false);
            p.ann.capacity = Some(100);
            ids.insert(p.ann.addr.id);
            st.peers.insert(p.ann.addr.id, p);
        }
        assert!(st.backed_up_by_n(&h, &ids, 2));
        let id = *ids.iter().next().unwrap();
        st.peers.get_mut(&id).unwrap().last_seen = None;
        assert!(!st.backed_up_by_n(&h, &ids, 2));
        st.peers.get_mut(&id).unwrap().last_seen = Some(Instant::now());
        st.unconfirmed.insert(id, 1);
        assert!(!st.backed_up_by_n(&h, &ids, 2));
    }

    /// A disk with room to spare: recent mode frees nothing on it.
    const HEALTHY_DISK: (u64, u64) = (500 << 30, 1000 << 30);

    #[tokio::test]
    async fn published_index_survives_abrupt_exit() -> Result<()> {
        use std::{fs, process};
        const CHILD: &str = "PUDDLE_TEST_INDEX_CHILD";
        let (id, key) = ([1; 16], [2; 32]);
        if let Some(home) = std::env::var_os(CHILD) {
            let home = PathBuf::from(home);
            let dir = home.join("blobs");
            fs::create_dir(&dir)?;
            let mut opts = Options::new(&dir);
            // Keep the transaction open until publication explicitly commits it.
            opts.batch.max_write_duration = Duration::from_secs(60);
            opts.crash_consistency = CrashConsistency::PowerLoss;
            let store: Store = FsStore::load_with_opts(dir.join("blobs.db"), opts).await?.into();
            let file = store.blobs().add_bytes(b"contents".to_vec()).with_named_tag("file").await?;
            let mut index = Index::default();
            let body = FileBody::new(file.hash, 8, key, key, false);
            index.write("draft", SecretKey::generate().public(), Body::File(body), 1, 1);
            let mut parts = index.encode(16);
            let slot = parts.iter().position(Option::is_some).unwrap();
            let bucket = parts[slot].take().unwrap();
            let bytes = crypto::seal_bytes(&listing_key(&key), b"index", &bucket);
            let bucket = store.blobs().add_bytes(bytes).with_named_tag("bucket").await?;
            let mut root = Root { buckets: vec![None; 16] };
            root.buckets[slot] = Some(bucket.hash);
            let root = store.blobs().add_bytes(postcard::to_stdvec(&root)?).with_named_tag("root").await?;
            save_index(&store, &home, id, root.hash, None).await?;
            process::exit(0); // No shutdown or destructors.
        }

        let home = std::env::temp_dir().join(format!("puddle-exit-{}", rand::random::<u64>()));
        fs::create_dir(&home)?;
        let status = process::Command::new(std::env::current_exe()?)
            .args(["--exact", "node::storage::tests::published_index_survives_abrupt_exit"])
            .env(CHILD, &home).env("HOME", &home).status()?;
        assert!(status.success());
        let store = open_store(&home, true).await?;
        let (index, _) = load_index(&store, &home, &Ring::from([(id, key)])).await
            .context("reopening the published index")?;
        assert!(index.records.contains_key("draft"));
        for tag in ["file", "bucket", "root"] {
            let hash = store.tags().get(tag).await?.unwrap().hash;
            let data = store.blobs().get_bytes(hash).await?;
            assert_eq!(Hash::new(&data), hash);
        }
        store.shutdown().await?;
        // A failed database sync must leave the readable index in place.
        let saved = saved_index(&home)?;
        assert!(save_index(&store, &home, id, Hash::new(b"other"), None).await.is_err());
        assert_eq!(saved_index(&home)?, saved);
        fs::remove_dir_all(home)?;
        Ok(())
    }

    #[test]
    fn damaged_publication_is_never_loaded_as_an_empty_index() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("puddle-index-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("index.json");
        assert_eq!(saved_index(&dir).unwrap(), None);
        let pointer = ([1u8; 16], Hash::new(b"root"));
        let bytes = serde_json::to_vec(&pointer).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(saved_index(&dir).is_err());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(saved_index(&dir).is_err());
        fs::remove_dir(&path).unwrap();
        write_private(&path, &bytes).unwrap();
        assert_eq!(saved_index(&dir).unwrap(), Some(pointer));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_copy_that_failed_is_tried_again_soon_and_then_less_often() {
        let at = Instant::now();
        for (failures, wait) in [(1, 10), (2, 20), (3, 40), (4, 60), (u32::MAX, 60)] {
            assert!(skipped(&(at, failures), at + Duration::from_secs(wait - 1)), "{failures}");
            assert!(!skipped(&(at, failures), at + Duration::from_secs(wait)), "{failures}");
        }
    }

    #[test]
    fn restart_distinguishes_both_sides_of_the_index_rename() {
        let meta = Meta(4, 12, Some((1, 2, 3, 0o755)));
        let staged = Staged {
            base: Some([2; 32]),
            clean: Some(meta),
            pending: Some(Pending { previous: Some([1; 32]), between: vec![], exec: true }),
            since: Instant::now(),
            interim: None,
            generation: 5,
            known: false,
            lost: None,
        };
        let bytes = serde_json::to_vec(&staged).unwrap();
        let restart = |record: Option<&Record>| {
            let mut file: Staged = serde_json::from_slice(&bytes).unwrap();
            file.recover(record);
            assert!(file.pending.is_none());
            (file.base, file.clean)
        };
        assert_eq!(restart(None), (Some([1; 32]), None));
        let mut index = Index::default();
        let me = SecretKey::generate().public();
        let mut body = FileBody::new(Hash::new(b"blob"), 4, [0; 32], [2; 32], false);
        index.write("file", me, Body::File(body.clone()), 1, 1);
        // Matching bytes alone cannot prove a chmod was published.
        assert_eq!(restart(index.records.get("file")), (Some([1; 32]), None));
        body.exec = true;
        index.write("file", me, Body::File(body), 2, 2);
        assert_eq!(restart(index.records.get("file")), (Some([2; 32]), Some(meta)));
    }

    #[test]
    fn scan_excludes_private_subtrees_and_links_outside_work() {
        use std::{fs, os::unix::fs::symlink};
        let dir = std::env::temp_dir().join(format!("puddle-scan-{}", rand::random::<u64>()));
        let work = dir.join("work");
        fs::create_dir(&dir).unwrap();
        fs::create_dir_all(work.join("docs/.Trash")).unwrap();
        fs::create_dir(dir.join("outside")).unwrap();
        fs::write(dir.join("outside/secret"), b"secret").unwrap();
        fs::write(work.join("docs/.Trash/secret"), b"secret").unwrap();
        fs::write(work.join("docs/.DS_Store"), b"draft").unwrap();
        fs::write(work.join("docs/public"), b"share").unwrap();
        symlink(dir.join("outside"), work.join("folder-link")).unwrap();
        symlink(dir.join("outside/secret"), work.join("docs/file-link")).unwrap();
        symlink(dir.join("missing"), work.join("broken")).unwrap();

        let found = scan(&work).unwrap().0;
        assert_eq!(found.len(), 1);
        assert_eq!(found["docs/public"], stat(&fs::metadata(work.join("docs/public")).unwrap()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_work_folder_is_not_an_empty_scan() {
        let root = std::env::temp_dir().join(format!("puddle-missing-{}", rand::random::<u64>()));
        assert!(scan(&root).is_err());
    }

    #[test]
    fn a_crash_after_several_imports_finds_the_one_that_was_saved() {
        let file = |n: u8| FileBody::new(Hash::new([n]), 4, [n; 32], [n; 32], false);
        let me = SecretKey::generate().public();
        let imported = |base: u8| Staged {
            base: Some([base; 32]),
            clean: Some(Meta(4, 12, None)),
            pending: Some(Pending { previous: Some([1; 32]), between: vec![[2; 32], [3; 32]], exec: false }),
            since: Instant::now(),
            interim: None,
            generation: 5,
            known: true,
            lost: None,
        };
        for saved in 1..=3u8 {
            // The last save is new, or had the contents of an older version again.
            for base in [4, 9] {
                let mut index = Index::default();
                for (n, over) in [(9, None), (1, Some([9; 32])), (2, Some([1; 32])), (3, Some([2; 32]))] {
                    if n == 9 || n <= saved { index.write_over("f", over, me, Body::File(file(n)), 1, 1); }
                }
                let mut staged = imported(base);
                staged.recover(index.records.get("f"));
                assert_eq!((staged.base, staged.is_clean()), (Some([saved; 32]), false), "version {saved} saved, then {base}");
            }
        }
    }

    #[test]
    fn legacy_work_records_preserve_the_base_but_require_rechecking() {
        let base = [7u8; 32];
        let old = serde_json::json!({
            "edited": {"base": base, "clean": [4, 12]},
            "new": {"base": null, "clean": null}
        });
        let staged: HashMap<String, Staged> = serde_json::from_value(old).unwrap();
        assert_eq!(staged["edited"].base, Some(base));
        assert_ne!(staged["edited"].clean, Some(Meta(4, 12, Some((1, 2, 3, 0o644)))));
        assert_eq!(staged["edited"].clean, Some(Meta(4, 12, None)));
        assert_eq!(staged["new"].clean, None);
    }

    #[test]
    fn clean_files_detect_metadata_changes_and_replacements() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("puddle-stat-{}", rand::random::<u64>()));
        let file = std::fs::File::create_new(&path).unwrap();
        let before = file.metadata().unwrap();
        let clean = stat(&before);
        file.set_permissions(std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(stat(&file.metadata().unwrap()), clean);
        std::fs::remove_file(&path).unwrap();
        let replacement = std::fs::File::create_new(&path).unwrap();
        replacement.set_modified(before.modified().unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_ne!(stat(&replacement.metadata().unwrap()), clean);
        assert_eq!(serde_json::from_slice::<Meta>(&serde_json::to_vec(&clean).unwrap()).unwrap(), clean);
    }

    #[tokio::test]
    async fn a_path_that_the_disk_does_not_take_leaves_the_other_files_to_share() -> Result<()> {
        use crate::files::DISK_PATH_MAX;
        let home = std::env::temp_dir().join(format!("puddle-deep-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("one".into()), None)?;
        std::fs::create_dir_all(home.join("tmp"))?;
        // So far down that the disk gives up on a path before the pool does. On a Mac that
        // is not far.
        let mut work = home.canonicalize()?.join("work");
        while work.as_os_str().len() + 900 < DISK_PATH_MAX {
            work.push("w".repeat(200));
        }
        std::fs::create_dir_all(work.join("a"))?;
        std::fs::write(work.join("other"), "other")?;
        let mut dir = work.join("a");
        for _ in 0..(DISK_PATH_MAX - work.as_os_str().len() - "/a/deep".len()) / 201 {
            dir.push("n".repeat(200));
        }
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("deep"), "deep")?;
        let found = scan(&work)?;
        assert_eq!((found.0.len(), found.1), (2, 0));
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        let end = Instant::now() + Duration::from_secs(60);
        while core.unshared().await? > 0 {
            assert!(Instant::now() < end, "the files were not shared");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Moved one byte beyond what the disk takes, by a longer name on the way.
        let over = DISK_PATH_MAX - dir.join("deep").as_os_str().len() + 1;
        let long = "b".repeat(1 + over);
        let moved = format!("{long}{}/deep", &dir.strip_prefix(&work)?.to_str().unwrap()[1..]);
        assert!(crate::index::path_ok(&moved), "the pool could not hold it either");
        std::fs::rename(work.join("a"), work.join(&long))?;
        let (found, passed) = scan(&work)?;
        assert_eq!(found.keys().collect::<Vec<_>>(), ["other"]);
        assert_eq!(passed, 1);
        // Whatever is there is not shared, and nobody may be told that all is.
        assert_eq!(core.unshared().await?, 1);
        while core.status().unindexed != 1 {
            assert!(Instant::now() < end, "the status says {} files are not shared", core.status().unindexed);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_shared_is_not_tried_at_every_scan() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let home = std::env::temp_dir().join(format!("puddle-retry-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("one".into()), None)?;
        let work = crate::layout::work(&home)?;
        let locked = work.join("locked");
        std::fs::write(&locked, b"one")?;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        // The test may run as a user that can read anything.
        if std::fs::read(&locked).is_err() {
            let (found, mut failed) = (scan(&work)?.0, Failed::new());
            assert_eq!(core.import(&found, &found, &mut failed).await, 1);
            assert_eq!(core.import(&found, &found, &mut failed).await, 0, "tried again at the next scan");
            assert_eq!(failed["locked"].2, RETRY);
            failed.get_mut("locked").unwrap().1 = Instant::now();
            assert_eq!(core.import(&found, &found, &mut failed).await, 1);
            assert_eq!(failed["locked"].2, RETRY * 2);
            assert!(failed["locked"].1 > Instant::now() + RETRY);
            // Once it changes it is tried at once.
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644))?;
            let found = scan(&work)?.0;
            core.import(&found, &found, &mut failed).await;
            assert!(failed.is_empty());
            assert!(core.already_imported("locked", found["locked"]));
        }
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
        Ok(())
    }

    #[tokio::test]
    async fn transient_upload_is_evicted_only_after_backup() -> Result<()> {
        use crate::files::{Backup, Files};
        let home = std::env::temp_dir().join(format!("puddle-phone-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("phone".into()), None)?;
        let work = crate::layout::work(&home)?;
        let mut set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(),
            settings::Saved { cache: Some(0), ..Default::default() });
        set.transient = true;
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        let files = Files::new(core.clone());
        assert!(!core.keeps_copies());
        assert_eq!(core.free(), 0);
        std::fs::write(work.join("photo"), b"one")?;
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);
        core.refresh_wanted().await;
        core.settle_on_stop().await;
        let h = {
            let mut st = core.state.write().unwrap();
            let h = *st.mine.iter().next().unwrap();
            st.blobs.items.get_mut(&h).unwrap().used = Instant::now() - RECENT;
            let other = holder(h, true);
            st.peers.insert(other.ann.addr.id, other);
            h
        };
        assert_eq!(files.backup("photo").await?, Backup { files: 1, backed_up: 0 });
        assert_eq!(core.status().only_here, 1);
        core.evict().await?;
        assert!(core.store.tags().get(blob_tag(&h)).await?.is_some());
        let mut mac = holder(h, false);
        mac.ann.capacity = Some(1000);
        let mac_id = mac.ann.addr.id;
        core.state.write().unwrap().peers.insert(mac_id, mac);
        assert_eq!(files.backup("").await?, Backup { files: 1, backed_up: 1 });
        assert_eq!(core.status().only_here, 0);
        core.evict_with(&|| HashSet::from([mac_id]), HEALTHY_DISK).await?;
        assert!(core.store.tags().get(blob_tag(&h)).await?.is_some(), "one copy short");
        let mut nas = holder(h, false);
        nas.ann.capacity = Some(1000);
        let nas_id = nas.ann.addr.id;
        core.state.write().unwrap().peers.insert(nas_id, nas);
        core.evict_with(&|| HashSet::from([mac_id, nas_id]), HEALTHY_DISK).await?;
        assert!(core.store.tags().get(blob_tag(&h)).await?.is_none());
        std::fs::write(work.join("photo"), b"two")?;
        std::fs::write(work.join("new"), b"three")?;
        assert_eq!(files.backup("photo").await?, Backup { files: 1, backed_up: 0 });
        assert_eq!(files.backup("").await?, Backup { files: 2, backed_up: 0 });
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    #[tokio::test]
    async fn offloading_waits_until_nobody_relies_on_the_copy() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-offload-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        core.change_members(|log, _| log.set_copies(&core.key, Some(1), now_ms()))?;
        for name in ["kept", "photo"] {
            std::fs::write(work.join(name), name)?;
        }
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);
        core.refresh_wanted().await;
        core.settle_on_stop().await;
        let hash = |name: &str| {
            let st = core.state.read().unwrap();
            let Body::File(f) = &st.index.records[name].heads[0].body else { panic!("not a file") };
            f.hash
        };
        let (kept, photo) = (hash("kept"), hash("photo"));
        core.rebuild();
        core.mark("kept", false).await?;
        core.rebuild();
        // Rank the peer after this writer so Extend keeps our copy while we are stable.
        let other = {
            let mut other = std::iter::repeat_with(|| holder(photo, false))
                .find(|p| fixed_ahead(&photo, core.ep.id(), p.ann.addr.id)).unwrap();
            other.ann.capacity = Some(1000);
            other.complete.insert(kept);
            other
        };
        let other_id = other.ann.addr.id;
        core.state.write().unwrap().peers.insert(other_id, other);
        let nobody: HashSet<EndpointId> = HashSet::new();
        let storage = HashSet::from([other_id]);
        let evict = async |keepers: HashSet<EndpointId>| {
            for b in core.state.write().unwrap().blobs.values_mut() {
                b.used = Instant::now() - RECENT;
            }
            core.evict_with(&|| keepers.clone(), HEALTHY_DISK).await.unwrap();
            let st = core.state.read().unwrap();
            (st.blobs.contains_key(&kept), st.blobs.contains_key(&photo))
        };
        let since = |t| *core.uncounted_since.lock().unwrap() = t;
        assert_eq!(evict(nobody.clone()).await, (true, true), "off by default");

        core.set_offload(true)?;
        assert!(core.set.uncounted());
        assert_eq!(core.free(), 0);
        since(None);
        assert_eq!(evict(storage.clone()).await, (true, true), "nobody has been told yet");
        since(Some(Instant::now()));
        assert_eq!(evict(storage.clone()).await, (true, true), "others may not have heard");

        let long_ago = Some(Instant::now() - NOT_COUNTED_AFTER);
        since(long_ago);
        assert_eq!(evict(nobody.clone()).await, (true, true), "an ordinary computer with the copies is no backup");
        core.state.write().unwrap().peers.values_mut().for_each(|p| p.ann.transient = true);
        assert_eq!(evict(storage.clone()).await, (true, true), "another offloading device is no backup");
        core.state.write().unwrap().peers.values_mut().for_each(|p| p.ann.transient = false);
        core.state.write().unwrap().peers.values_mut().for_each(|p| p.last_seen = None);
        assert_eq!(evict(storage.clone()).await, (true, true), "an offline storage device is no backup");
        core.state.write().unwrap().peers.values_mut().for_each(|p| p.last_seen = Some(Instant::now()));
        core.state.write().unwrap().unconfirmed.insert(other_id, 1);
        assert_eq!(evict(storage.clone()).await, (true, true), "a listing still unconfirmed is no backup");
        core.state.write().unwrap().unconfirmed.clear();
        core.set_offload(false)?;
        assert_eq!(evict(storage.clone()).await, (true, true), "turned off again");
        core.set_offload(true)?;
        since(long_ago);
        assert_eq!(evict(storage.clone()).await, (true, false), "only the marked file stays");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    /// Others go by another rule for a device that keeps everything. Until they know that this
    /// one no longer does, both could drop the last copy.
    #[cfg(feature = "service")]
    #[tokio::test]
    async fn a_device_told_to_keep_less_waits_until_others_know() -> Result<()> {
        use crate::orders::{Action, DeviceSettings, Founding, Hex32, KeepMode, Order, OrderMember, SignedOrder, service_pool_id, testing::{assertion, passkey}};
        let home = std::env::temp_dir().join(format!("puddle-keeper-{}", rand::random::<u64>()));
        let root = SecretKey::generate();
        let cfg = Config::new(root.public(), "test".into(), "a".into());
        let me = cfg.key().public();
        let (key, signing) = passkey(7);
        let sign = |pool_id: String, action| {
            let order = Order { version: 1, org_id: key.org_id.clone(), pool_id, executor: me, action, id: Hex32(rand::random()),
                issued_ms: now_ms(), expires_ms: now_ms() + 60_000 };
            SignedOrder { assertion: assertion(&order, &key, &signing), order }
        };
        let settings = |keep| DeviceSettings { keep, limit: None, mount: false };
        let create = sign("00".repeat(32), Action::CreatePool { name: "test".into(), copies: Some(1), members: vec![
            OrderMember { device: me, seal_key: Hex32(cfg.seal().public()), settings: settings(KeepMode::All) }] });
        let (log, _) = Log::found(&root, &cfg.as_device(), Founding { passkeys: vec![key.clone()], create }, now_ms())?;
        cfg.init(&home, &log)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        assert!(core.keeps_copies());
        std::fs::write(work.join("file"), "file")?;
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);
        core.refresh_wanted().await;
        core.settle_on_stop().await;
        core.rebuild();
        // It is the one that keeps everything here, so its own copy is the backup.
        let told = core.info("file").await?;
        assert_eq!((told["state"].as_str(), told["summary"].as_str()), (Some("stored"), Some("On a device that keeps everything")), "{told}");
        assert_eq!(core.info("").await?["stored"], 1);
        let h = {
            let mut st = core.state.write().unwrap();
            let Body::File(f) = &st.index.records["file"].heads[0].body else { panic!("not a file") };
            let h = f.hash;
            st.mine.clear();
            st.blobs.items.get_mut(&h).unwrap().used = Instant::now() - RECENT * 2;
            h
        };
        // Not members here, so they are soon forgotten again.
        let others = || {
            let mut st = core.state.write().unwrap();
            for mut p in [holder(h, false), holder(h, false)] {
                p.last_seen = Some(Instant::now());
                st.peers.insert(p.ann.addr.id, p);
            }
        };
        let limit = |n| { settings::save(&home, settings::Saved { cache: Some(n), ..Default::default() }).unwrap(); core.set.reload(); };
        let present = || core.state.read().unwrap().blobs.contains_key(&h);
        core.evict_with(&HashSet::new, HEALTHY_DISK).await?;
        core.change_members(|log, ring| log.carry_out(&cfg.key(), sign(service_pool_id(&root.public()),
            Action::SetDevice { device: me, settings: settings(KeepMode::Used) }), ring, now_ms()))?;
        limit(1);
        assert!(!core.keeps_copies());
        others();
        core.evict_with(&HashSet::new, HEALTHY_DISK).await?;
        assert!(present(), "others may still go by the old rule");
        *core.keeper_until.lock().unwrap() = Instant::now();
        others();
        core.evict_with(&HashSet::new, HEALTHY_DISK).await?;
        assert!(present(), "two nonkeepers do not satisfy the pool target");
        *core.uncounted_since.lock().unwrap() = Some(Instant::now() - NOT_COUNTED_AFTER);
        let mut server = holder(h, false);
        server.ann.capacity = Some(1000);
        let id = server.ann.addr.id;
        core.state.write().unwrap().peers.insert(id, server);
        core.evict_with(&|| HashSet::from([id]), HEALTHY_DISK).await?;
        assert!(!present(), "a confirmed keeper has the file");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    #[tokio::test]
    async fn recent_offload_gives_up_the_least_recently_used_copy() -> Result<()> {
        recent_eviction(None).await
    }

    #[tokio::test]
    async fn expired_copies_still_need_safe_storage() -> Result<()> {
        for mode in [settings::Offload::Off, settings::Offload::Recent] {
            recent_eviction(Some(mode)).await?;
        }
        Ok(())
    }

    async fn recent_eviction(timed: Option<settings::Offload>) -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-recent-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        core.change_members(|log, _| log.set_copies(&core.key, Some(1), now_ms()))?;
        for name in ["kept", "old", "recent"] {
            std::fs::write(work.join(name), name)?;
        }
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);
        core.refresh_wanted().await;
        core.settle_on_stop().await;
        let hash = |name: &str| {
            let st = core.state.read().unwrap();
            let Body::File(f) = &st.index.records[name].heads[0].body else { panic!("not a file") };
            f.hash
        };
        let (kept, old, recent) = (hash("kept"), hash("old"), hash("recent"));
        core.rebuild();
        core.mark("kept", false).await?;
        core.rebuild();
        // A storage device with a full copy of everything. The ordinary computer has none.
        let server = {
            let mut server = holder(kept, false);
            server.ann.capacity = Some(1000);
            server.complete.extend([old, recent]);
            server
        };
        let server_id = server.ann.addr.id;
        core.state.write().unwrap().peers.insert(server_id, server);
        let storage = HashSet::from([server_id]);
        *core.uncounted_since.lock().unwrap() = Some(Instant::now() - NOT_COUNTED_AFTER);
        let used_ago = |h: Hash, secs: u64| core.state.write().unwrap().blobs.items.get_mut(&h).unwrap().used = Instant::now() - Duration::from_secs(secs);
        used_ago(old, 600);
        used_ago(recent, 120);
        used_ago(kept, 600);
        let present = || {
            let st = core.state.read().unwrap();
            (st.blobs.contains_key(&old), st.blobs.contains_key(&recent), st.blobs.contains_key(&kept))
        };

        if let Some(mode) = timed {
            settings::save(&home, settings::Saved { cache_days: Some(1), ..mode.saved() })?;
            core.set.reload();
            assert!(core.set.uncounted());
            assert!(!core.keeps_copies());
            let later = Instant::now() + Duration::from_secs(86400 - 300);
            core.evict_with(&|| storage.clone(), HEALTHY_DISK).await?;
            assert_eq!(present(), (true, true, true), "not old enough");
            *core.uncounted_since.lock().unwrap() = None;
            core.evict_at(&|| storage.clone(), HEALTHY_DISK, later).await?;
            assert_eq!(present(), (true, true, true), "others still rely on us");
            *core.uncounted_since.lock().unwrap() = Some(Instant::now() - NOT_COUNTED_AFTER);
            core.evict_at(&HashSet::new, HEALTHY_DISK, later).await?;
            assert_eq!(present(), (true, true, true), "no safe backup");
            core.state.write().unwrap().staged.insert("old".into(), Staged {
                base: None, clean: None, since: Instant::now(), pending: None, interim: None, generation: 0, known: false, lost: None,
            });
            core.evict_at(&|| storage.clone(), HEALTHY_DISK, later).await?;
            assert_eq!(present(), (true, true, true), "unsettled upload");
            core.state.write().unwrap().staged.clear();
            // Change the evidence between selection and deletion.
            let checked = std::sync::atomic::AtomicBool::new(false);
            core.evict_at(&|| {
                if checked.swap(true, Ordering::Relaxed) { HashSet::new() } else { storage.clone() }
            }, HEALTHY_DISK, later).await?;
            assert_eq!(present(), (true, true, true), "backup went away");
            checked.store(false, Ordering::Relaxed);
            core.evict_at(&|| {
                if checked.swap(true, Ordering::Relaxed) { used_ago(old, 120) }
                storage.clone()
            }, HEALTHY_DISK, later).await?;
            assert_eq!(present(), (true, true, true), "read during eviction");
            used_ago(old, 600);
            core.evict_at(&|| storage.clone(), HEALTHY_DISK, later).await?;
            assert_eq!(present(), (false, true, true), "only the expired, unmarked copy");
            core.stop(Instant::now() + Duration::from_secs(2)).await;
            std::fs::remove_dir_all(home)?;
            return Ok(());
        }

        // Recent mode without a limit: nothing leaves while the disk has room.
        settings::save(&home, settings::Offload::Recent.saved())?;
        core.set.reload();
        assert!(core.set.recent() && !core.set.cache_limited());
        core.evict_with(&|| storage.clone(), HEALTHY_DISK).await?;
        assert_eq!(present(), (true, true, true), "no limit");

        // Over a limit, but no storage device: nothing leaves.
        let total: u64 = core.state.read().unwrap().blobs.values().map(|b| b.bytes).sum();
        settings::save(&home, settings::Saved { cache: Some(total - 1), ..Default::default() })?;
        core.set.reload();
        assert!(core.set.cache_limited());
        core.evict_with(&|| HashSet::new(), HEALTHY_DISK).await?;
        assert_eq!(present(), (true, true, true), "over the limit without a storage device");

        // Over the limit with one: the least recently used copy goes, and only that one.
        core.evict_with(&|| storage.clone(), HEALTHY_DISK).await?;
        assert_eq!(present(), (false, true, true), "the least recently used copy goes first");

        // A file being edited keeps its copy, even when the cache is far over its limit.
        core.state.write().unwrap().staged.insert("recent".into(), Staged {
            base: None, clean: None, since: Instant::now(), pending: None, interim: None, generation: 0, known: false, lost: None,
        });
        settings::save(&home, settings::Saved { cache: Some(1), ..Default::default() })?;
        core.set.reload();
        core.evict_with(&|| storage.clone(), HEALTHY_DISK).await?;
        assert_eq!(present(), (false, true, true), "a file being edited stays");
        core.state.write().unwrap().staged.clear();

        // A change that is not published yet keeps everything too.
        core.state.write().unwrap().generation += 1;
        core.evict_with(&|| storage.clone(), HEALTHY_DISK).await?;
        assert_eq!(present(), (false, true, true), "nothing leaves before the change is published");
        core.state.write().unwrap().generation -= 1;

        core.evict_with(&|| storage.clone(), HEALTHY_DISK).await?;
        assert_eq!(present(), (false, false, true), "and once it is, the marked copy alone stays");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    #[test]
    fn unstable_sources_never_delay_repair_or_satisfy_the_target() {
        let h = Hash::new("photo");
        let mut st = State::default();
        let me = SecretKey::generate().public();
        let mut laptop = holder(h, true);
        laptop.ann.capacity = Some(u64::MAX);
        laptop.ann.free = u64::MAX;
        let id = laptop.ann.addr.id;
        let storage = HashSet::from([id, me]);
        st.peers.insert(id, laptop);
        let place = |st: &State| st.storage_place(&h, 10, me, false, 1, &storage, &HashSet::new(), 1, Instant::now(), false);
        assert_eq!(place(&st), Place::Take);
        assert!(!st.backed_up_by_n(&h, &storage, 1));
        // A legacy peer can serve data but has not agreed to the pool's eviction rule.
        st.peers.get_mut(&id).unwrap().ann.transient = false;
        assert_eq!(place(&st), Place::Take);
        assert!(!st.backed_up_by_n(&h, &storage, 1));
        st.peers.get_mut(&id).unwrap().ann.stable = true;
        assert_eq!(place(&st), Place::Leave);
        assert!(st.backed_up_by_n(&h, &storage, 1));
        assert!(!st.backed_up_by_n(&h, &storage, 2));
        assert!(!st.backed_up_by_n(&h, &HashSet::new(), 1));
        st.pending.insert(id, 1);
        assert!(!st.backed_up_by_n(&h, &storage, 1));
        st.pending.clear();
        st.peers.get_mut(&id).unwrap().last_seen = None;
        assert!(!st.backed_up_by_n(&h, &storage, 1));
    }

    #[test]
    fn low_disk_frees_only_the_shortfall() {
        const GIB: u64 = 1 << 30;
        let t0 = Instant::now();
        let total = 100 * GIB;
        let mut p = Pressure::default();
        assert_eq!(p.need(t0, 3 * GIB, total), 2 * GIB, "the threshold is 5% of the volume");
        assert_eq!(p.need(t0, 6 * GIB, total), 0);
        assert_eq!(p.need(t0, 0, 0), 0, "a volume that cannot report its size gets no rounds");
        assert_eq!(p.need(t0, 0, 10 * GIB), 2 * GIB, "at least 2 GiB");
        assert_eq!(p.need(t0, 0, 1000 * GIB), 20 * GIB, "at most 20 GiB");
    }

    #[test]
    fn low_disk_waits_for_the_space_to_come_back() {
        const GIB: u64 = 1 << 30;
        let t0 = Instant::now();
        let total = 100 * GIB;
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut p = Pressure::default();
        assert_eq!(p.need(t0, 4 * GIB, total), GIB);
        p.dropped(t0, 4 * GIB, GIB);
        assert_eq!(p.need(at(89), 4 * GIB, total), 0, "no round for 90 seconds after a drop");
        // Half of what was dropped came back: the next round may run at once.
        assert_eq!(p.need(at(90), 4 * GIB + GIB / 2, total), GIB / 2);

        let mut p = Pressure::default();
        assert_eq!(p.need(t0, 4 * GIB, total), GIB);
        p.dropped(t0, 4 * GIB, GIB);
        assert_eq!(p.need(at(90), 4 * GIB, total), 0, "the space did not come back");
        assert_eq!(p.need(at(90 + 3599), 4 * GIB, total), 0, "and the next round waits an hour");
        assert_eq!(p.need(at(90 + 3600), 4 * GIB, total), GIB);

        // Each time it happens again the wait doubles, up to a day.
        let mut now = 90 + 3600;
        for hours in [2, 4, 8, 16, 24, 24] {
            // Two copies in one round count together.
            p.dropped(at(now), 4 * GIB, GIB / 2);
            p.dropped(at(now), 4 * GIB, GIB / 2);
            now += 90;
            assert_eq!(p.need(at(now), 4 * GIB + GIB / 4, total), 0);
            now += hours * 3600;
            assert_eq!(p.need(at(now - 1), 4 * GIB, total), 0, "{hours} hours");
            assert_eq!(p.need(at(now), 4 * GIB, total), GIB, "{hours} hours");
        }
        // Space that does come back ends that.
        p.dropped(at(now), 4 * GIB, GIB);
        assert_eq!(p.need(at(now + 90), 5 * GIB, total), 0);
        p.dropped(at(now + 100), 4 * GIB, GIB);
        assert_eq!(p.need(at(now + 190), 4 * GIB, total), 0);
        assert_eq!(p.need(at(now + 190 + 3600), 4 * GIB, total), GIB, "an hour again");
    }

    #[test]
    fn a_round_that_dropped_nothing_does_not_wait() {
        const GIB: u64 = 1 << 30;
        let t0 = Instant::now();
        let mut p = Pressure::default();
        p.dropped(t0, 4 * GIB, 0);
        assert_eq!(p.need(t0 + Duration::from_secs(1), 4 * GIB, 100 * GIB), GIB);
    }

    #[test]
    fn idle_eviction_skips_ordering_and_preserves_all_candidates() {
        let mut idle: Vec<_> = (0..10_000).rev().collect();
        let mut checks = 0;
        order_for_space(&mut idle, 0, |&n| { checks += 1; n });
        assert_eq!(checks, 0);
        let mut full = idle.clone();
        full.sort();
        order_for_space(&mut idle, 1, |&n| n);
        assert_eq!(idle, full);
    }

    #[test]
    fn recent_mode_gives_up_old_versions_then_least_recently_used() {
        let now = Instant::now();
        let minutes = |m: u64| now - Duration::from_secs(60 * m);
        assert!(leave_order(true, false, now) < leave_order(true, true, minutes(10)), "old versions first");
        assert!(leave_order(true, true, minutes(10)) < leave_order(true, true, minutes(1)), "then least recently used");
        assert_eq!(leave_order(false, false, minutes(1)), leave_order(false, true, minutes(1)), "other modes do not sort by version");
        assert!(leave_order(false, true, minutes(10)) < leave_order(false, false, minutes(1)));
    }

    #[test]
    fn background_copies_leave_disk_space() {
        const G: u64 = 1 << 30;
        assert_eq!(copy_room(Some(5 * G), 2 * G, 100 * G, 200 * G), 3 * G);
        assert_eq!(copy_room(Some(5 * G), 6 * G, 100 * G, 200 * G), 0);
        assert_eq!(copy_room(Some(500 * G), 0, 100 * G, 200 * G), disk_budget(100 * G));
        assert_eq!(copy_room(None, 60 * G, 100 * G, 200 * G), 90 * G, "a disk without a limit keeps a reserve");
        assert_eq!(copy_room(None, 0, G, 30 * G), 0);
        assert_eq!(disk_budget(0), 0);
        assert_eq!(disk_budget(256 << 20), 0);
        assert_eq!(disk_budget(356 << 20), 99 << 20);
    }

    #[test]
    fn copies_cost_pieces() {
        assert_eq!(units(0), 2);
        assert_eq!(units(2 * PIECE), 2);
        assert_eq!(units(2 * PIECE + 1), 3);
        assert_eq!(units(40 << 20), BUDGET);
        assert_eq!(units(u64::MAX), BUDGET);
    }

    #[test]
    fn only_what_systems_make_is_private() {
        for path in [".DS_Store", "a/._b.txt", ".Trash/x", ".Trash-1000/files/x", "a/.fseventsd/y"] {
            assert!(hidden(path), "{path}");
        }
        for path in ["a/b.txt", ".git/HEAD", "a/.env", ".gitignore", ".Trash.txt", "..."] {
            assert!(!hidden(path), "{path}");
        }
        let dir = std::env::temp_dir().join(format!("puddle-folders-{}", rand::random::<u64>()));
        for path in ["a/.git/refs/tags", ".Trashes/501", "known/.x"] {
            std::fs::create_dir_all(dir.join(path)).unwrap();
        }
        let mut found = unknown_folders(&dir, |p| ["a", "known"].contains(&p));
        found.sort();
        assert_eq!(found, ["a/.git", "a/.git/refs", "a/.git/refs/tags", "known/.x"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn every_file_finds_a_place_when_leaving() -> Result<()> {
        let dest = std::env::temp_dir().join(format!("puddle-test-place-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dest)?;
        // Different names to the pool, some of them the same to a Mac.
        let paths = ["Readme.txt", "README.txt", "docs/x", "Docs/x", "caf\u{e9}", "cafe\u{301}", "a", "A/b", "A/c/d", "same", "SAME"];
        let body = |path: &str| {
            let text = if path.eq_ignore_ascii_case("same") { "same" } else { path };
            FileBody::new(Hash::new(path), text.len() as u64, [0; 32], *blake3::hash(text.as_bytes()).as_bytes(), false)
        };
        let texts = |dir: &Path| {
            let (mut out, mut todo) = (Vec::new(), vec![dir.to_owned()]);
            while let Some(dir) = todo.pop() {
                for e in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
                    if e.is_dir() { todo.push(e) } else { out.push(std::fs::read_to_string(e).unwrap()) }
                }
            }
            out.sort();
            out.dedup();
            out
        };
        for path in paths {
            let place = free_place(&dest, path, &body(path))?;
            if let Some(place) = place {
                ensure!(place.symlink_metadata().is_err(), "{path} would overwrite {}", place.display());
                std::fs::write(place, if body(path).len() == 4 && path.len() == 4 { "same" } else { path })?;
            }
        }
        let mut all: Vec<String> = paths.iter().filter(|p| **p != "SAME").map(|p| p.to_string()).collect();
        all.sort();
        assert_eq!(texts(&dest), all);
        // Trying again finds them all.
        for path in paths {
            assert_eq!(free_place(&dest, path, &body(path))?, None, "{path}");
        }
        // A file being edited, newer than what is stored, is not joined by the older one.
        std::fs::write(dest.join("docs/x"), "newer")?;
        assert_eq!(free_place(&dest, "docs/x", &body("docs/x"))?, None);
        std::fs::remove_dir_all(&dest)?;
        Ok(())
    }

    fn test_noise(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed | 1;
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let bytes = s.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    #[test]
    fn list_cache_evicts_least_recently_used_within_memory_budget() {
        let make = |n: usize, seed: u8| {
            let chunks = (0..n).map(|i| chunks::Chunk {
                hash: Hash::new([seed, i as u8]),
                size: 1 << 20,
                key: [seed; 32],
            }).collect();
            Arc::new(ChunkList::new(chunks).unwrap())
        };
        let (a, b, c) = (make(4, 1), make(4, 2), make(4, 3));
        let one = a.memory_bytes();
        let mut cache = ListCache::with_limit(one * 2 + 16);
        let (ha, hb, hc) = (Hash::new("a"), Hash::new("b"), Hash::new("c"));
        cache.insert(ha, a.clone());
        cache.insert(hb, b.clone());
        // Touch `a` so `b` becomes least recently used.
        assert!(cache.get(&ha).is_some());
        cache.insert(hc, c.clone());
        assert!(cache.get(&ha).is_some(), "recently used list stays");
        assert!(cache.get(&hb).is_none(), "least recently used list evicted");
        assert!(cache.get(&hc).is_some(), "newly inserted list stays");
        assert!(cache.bytes <= cache.limit);
        // Oversized entry is skipped without panicking.
        let huge = make(64, 9);
        assert!(huge.memory_bytes() > cache.limit);
        cache.insert(Hash::new("huge"), huge);
        assert!(cache.get(&Hash::new("huge")).is_none());
    }

    #[tokio::test]
    async fn chunked_read_across_borders_fetch_and_corrupted_chunk_fail() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-chunk-rw-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();

        let data = test_noise((6 << 20) + 123, 77);
        std::fs::write(work.join("video.bin"), &data)?;
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);

        let body = {
            let st = core.state.read().unwrap();
            let Body::File(f) = &st.index.records["video.bin"].heads[0].body else { panic!("not a file") };
            assert!(f.is_chunked());
            assert_eq!(f.len(), data.len() as u64);
            assert!(st.chunks.contains_key(&f.hash), "sealing caches chunk list immediately");
            f.clone()
        };

        // Read across every chunk border, plus whole file and empty range.
        let list = core.chunk_list(&body).await?;
        assert!(list.chunks().len() >= 3);
        assert!(core.read(&body, 0..0).await?.is_empty());
        let mut off = 0u64;
        for c in list.chunks() {
            off += c.size;
            if off < body.len() {
                let start = off.saturating_sub(70_000);
                let end = (off + 70_000).min(body.len());
                let got = core.read(&body, start..end).await?;
                assert_eq!(got, &data[start as usize..end as usize], "border at {off}");
            }
        }
        assert_eq!(core.read(&body, 0..body.len()).await?, data);

        // fetch_file reassembles the file byte-for-byte, and rejects a chunk list whose
        // decrypted chunks do not match `f.plain` (even when every chunk decrypts cleanly).
        let fetched = home.join("tmp/fetched-ok");
        core.fetch_file(&body, &fetched).await?;
        assert_eq!(std::fs::read(&fetched)?, data);
        std::fs::remove_file(&fetched)?;
        {
            let list_raw = core.store.blobs().export_ranges(body.hash, 0..body.sealed()).concatenate().await?;
            let list_plain = crypto::open_range(&body.key, body.blob_size(), 0..body.blob_size(), &list_raw)?;
            let list_size = list_plain.len() as u64;
            let list_hash = *blake3::hash(&list_plain).as_bytes();
            let mut wrong_plain = body.plain;
            wrong_plain[0] ^= 1;
            let secret = crypto::derive(&core.pool_key().unwrap().1, "files");
            let bad_key = crypto::chunk_list_key(&secret, &list_hash, list_size, &wrong_plain, body.len());
            let mut bad_sealed = list_plain;
            crypto::seal_segments_in_place(&bad_key, &mut bad_sealed)?;
            let bad_tag = core.store.blobs().add_bytes(bad_sealed.clone()).temp_tag().await?;
            let bad_body = FileBody::new(bad_tag.hash(), list_size, bad_key, wrong_plain, false);
            assert!(bad_body.is_chunked());
            core.state.write().unwrap().blobs.insert(bad_tag.hash(), Item {
                bytes: bad_sealed.len() as u64, complete: true, used: Instant::now(),
            });
            let wrong_dst = home.join("tmp/fetched-wrong-plain");
            assert!(core.fetch_file(&bad_body, &wrong_dst).await.is_err());
            assert!(!wrong_dst.exists(), "hash mismatch must not expose output");
        }

        // Corrupt the second chunk on disk (flip a byte in place).
        let target = &list.chunks()[1];
        let border = list.chunks()[0].size;
        let blob_path = home.join("blobs/data").join(format!("{}.data", target.hash.to_hex()));
        let mut raw_bytes = std::fs::read(&blob_path)?;
        raw_bytes[17] ^= 0xff;
        std::fs::write(&blob_path, &raw_bytes)?;

        // Reading across the border into the corrupted chunk must fail and suspect that chunk.
        assert!(core.read(&body, border - 64..border + 64).await.is_err());
        assert!(core.state.read().unwrap().damaged.contains(&target.hash));

        // Reading only the first (healthy) chunk still succeeds.
        assert_eq!(core.read(&body, 0..1024).await?, &data[..1024]);

        // fetch_file must fail and leave no partial/corrupt destination behind.
        let bad_dst = home.join("tmp/fetched-bad");
        assert!(core.fetch_file(&body, &bad_dst).await.is_err());
        assert!(!bad_dst.exists(), "corrupted fetch must not expose output");

        // Restore the chunk, stop, and verify `export` (used by `puddle leave`).
        raw_bytes[17] ^= 0xff;
        std::fs::write(&blob_path, &raw_bytes)?;
        core.stop(Instant::now() + Duration::from_secs(2)).await;

        let dest = home.join("exported");
        std::fs::create_dir(&dest)?;
        let cfg = Config::load_with(&home, None)?;
        export(&home, &dest, &cfg).await?;
        assert_eq!(std::fs::read(dest.join("video.bin"))?, data);

        // If a chunk is missing from the store (collected after its tag goes), `export` skips
        // the incomplete file cleanly.
        let dest2 = home.join("exported-missing");
        std::fs::create_dir(&dest2)?;
        {
            let dir = home.join("blobs");
            let mut opts = Options::new(&dir);
            opts.gc = Some(collect_every(Duration::from_millis(50)));
            let store: Store = FsStore::load_with_opts(dir.join("blobs.db"), opts).await?.into();
            store.tags().delete(blob_tag(&target.hash)).await?;
            tokio::time::timeout(Duration::from_secs(5), async {
                while store.blobs().has(target.hash).await.unwrap_or(true) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }).await?;
            store.shutdown().await?;
        }
        export(&home, &dest2, &cfg).await?;
        assert!(!dest2.join("video.bin").exists());

        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[tokio::test]
    async fn wanted_includes_chunks_of_current_history_and_snapshots() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-wanted-chunks-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();

        let data1 = test_noise((5 << 20) + 17, 11);
        std::fs::write(work.join("big.bin"), &data1)?;
        core.import_now().await;
        assert_eq!(core.status().unindexed, 1);
        let gen1 = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(gen1).await);
        core.refresh_wanted().await;
        core.rebuild();

        let (body1, chunks1) = {
            let st = core.state.read().unwrap();
            let Body::File(f) = &st.index.records["big.bin"].heads[0].body else { panic!() };
            assert!(f.is_chunked());
            let chunks = st.chunks[&f.hash].clone();
            assert!(chunks.len() >= 2);
            assert!(st.wanted_known);
            assert_eq!(st.wanted.get(&f.hash), Some(&f.sealed()));
            for &(h, s) in &chunks {
                assert_eq!(st.wanted.get(&h), Some(&s), "current chunk missing from wanted");
            }
            (f.clone(), chunks)
        };

        // Take a snapshot of v1; the snapshot manifest itself must never be chunked.
        core.settle_on_stop().await;
        core.unindexed.store(0, Ordering::Relaxed);
        let snap_reply = core.tag("v1".into()).await?;
        assert!(snap_reply.to_string().contains("v1"));
        {
            let st = core.state.read().unwrap();
            let Body::File(m) = &st.index.records[&format!("{TAG_PREFIX}v1")].heads[0].body else { panic!() };
            assert!(!m.is_chunked(), "snapshot manifests must never be chunked");
        }

        // Replace with v2 so v1 is in history, then delete and prune history so v1 lives only in the snapshot.
        let data2 = test_noise((5 << 20) + 23, 22);
        std::fs::write(work.join("big.bin"), &data2)?;
        core.staged_new("big.bin", Some(body1.plain));
        core.import_now().await;
        let gen2 = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(gen2).await);
        core.refresh_wanted().await;
        core.rebuild();
        core.settle_on_stop().await;
        let (body2, chunks2) = {
            let st = core.state.read().unwrap();
            let Body::File(f) = &st.index.records["big.bin"].heads[0].body else { panic!() };
            assert_eq!(st.index.records["big.bin"].heads.len(), 1);
            let c2 = st.chunks[&f.hash].clone();
            // History keeps v1's chunks in wanted too.
            for &(h, s) in &chunks1 {
                assert_eq!(st.wanted.get(&h), Some(&s), "historical chunk missing from wanted");
            }
            (f.clone(), c2)
        };

        core.delete("big.bin");
        {
            let mut st = core.state.write().unwrap();
            st.index.records.get_mut("big.bin").unwrap().past.clear();
            st.generation += 1;
        }
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert!(st.wanted_known);
            // v1 is still named by snapshot "v1", so its list and every chunk stay in wanted.
            assert_eq!(st.wanted.get(&body1.hash), Some(&body1.sealed()));
            for &(h, s) in &chunks1 {
                assert_eq!(st.wanted.get(&h), Some(&s), "snapshot chunk missing from wanted");
            }
            // v2 was never snapshotted and its history was cleared.
            assert!(!st.wanted.contains_key(&body2.hash));
            for &(h, _) in &chunks2 {
                assert!(!st.wanted.contains_key(&h));
            }
        }

        // Delete the snapshot: v1's list and chunks leave wanted.
        core.edit(|index, me, now| index.write(&format!("{TAG_PREFIX}v1"), me, Body::Deleted, now, now));
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert!(st.wanted_known);
            assert!(!st.wanted.contains_key(&body1.hash));
            for &(h, _) in &chunks1 {
                assert!(!st.wanted.contains_key(&h));
            }
        }

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[tokio::test]
    async fn unreadable_list_never_shrinks_published_wanted_and_survives_restart() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-4a-wanted-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let work = crate::layout::work(&home)?;

        async fn open(home: &Path, work: &Path) -> Result<Arc<Core>> {
            let set = Settings::new(home.to_owned(), work.to_owned(), RelayMode::Disabled, Discovery::default(), Default::default());
            let (_tx, mut stop) = watch::channel(false);
            start(Config::load_with(home, None)?, set, &mut stop).await?.context("stopped")
        }

        async fn wait_wanted(
            core: &Core,
            home: &Path,
            pred: impl Fn(&HashMap<Hash, u64>) -> bool,
        ) -> HashMap<Hash, u64> {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                core.publish.notify_one();
                if let Some((w, _)) = load_wanted(&core.store, home).await && pred(&w.blobs) {
                    return w.blobs;
                }
                assert!(Instant::now() < deadline, "timed out waiting for published wanted list");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        let core = open(&home, &work).await?;
        let data_a = test_noise((5 << 20) + 1, 101);
        std::fs::write(work.join("a.bin"), &data_a)?;
        core.import_now().await;
        core.refresh_wanted().await;
        let blobs_a: HashSet<Hash> = {
            let st = core.state.read().unwrap();
            let Body::File(fa) = &st.index.records["a.bin"].heads[0].body else { panic!() };
            let mut expected = HashSet::from([fa.hash]);
            expected.extend(st.chunks[&fa.hash].iter().map(|(h, _)| *h));
            expected
        };
        let w = wait_wanted(&core, &home, |w| blobs_a.iter().all(|h| w.contains_key(h))).await;
        for h in &blobs_a {
            assert!(w.contains_key(h));
        }
        assert!(home.join("wanted.json").is_file());

        // Inject a chunked file whose list blob is unavailable anywhere.
        let secret = [9; 32];
        let missing_plain = *blake3::hash(b"missing 10MB file").as_bytes();
        let missing_key = crypto::chunk_list_key(&secret, &[4; 32], 256, &missing_plain, 10 << 20);
        let missing_body = FileBody::new(Hash::new("missing-chunk-list"), 256, missing_key, missing_plain, false);
        assert!(missing_body.is_chunked());
        core.edit(|index, me, now| index.write("missing.bin", me, Body::File(missing_body.clone()), now, now));

        // Add an unreferenced blob and confirm eviction does not drop it while wanted_known is false.
        let orphan = Hash::new("orphan-blob");
        core.store.tags().set(blob_tag(&orphan), raw(orphan)).await?;
        core.state.write().unwrap().blobs.insert(orphan, Item {
            bytes: 123, complete: true, used: Instant::now() - RECENT - Duration::from_secs(10),
        });
        core.refresh_wanted().await;
        assert!(!core.state.read().unwrap().wanted_known);
        core.evict().await?;
        assert!(core.state.read().unwrap().blobs.contains_key(&orphan), "must not evict as unwanted when wanted_known is false");

        // While missing.bin's list is unreadable, delete a.bin from the index AND add a new file b.bin:
        // published wanted must NEVER lose a.bin's blobs, yet MUST gain b.bin's chunks!
        let data_b = test_noise((5 << 20) + 2, 102);
        std::fs::write(work.join("b.bin"), &data_b)?;
        core.import_now().await;
        std::fs::remove_file(work.join("a.bin")).ok();
        {
            let mut st = core.state.write().unwrap();
            st.index.records.remove("a.bin");
            st.staged.remove("a.bin");
            st.generation += 1;
        }
        core.refresh_wanted().await;
        assert!(!core.state.read().unwrap().wanted_known);
        let blobs_b: HashSet<Hash> = {
            let st = core.state.read().unwrap();
            let Body::File(fb) = &st.index.records["b.bin"].heads[0].body else { panic!() };
            let mut eb = HashSet::from([fb.hash]);
            eb.extend(st.chunks[&fb.hash].iter().map(|(h, _)| *h));
            eb
        };
        let w = wait_wanted(&core, &home, |w| blobs_b.iter().all(|h| w.contains_key(h))).await;
        for h in blobs_a.iter().chain(&blobs_b) {
            assert!(w.contains_key(h), "published wanted dropped a previously wanted blob or missed a new chunk");
        }

        // Restart in that exact state (missing.bin still unreadable) and add c.bin.
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        let core = open(&home, &work).await?;
        assert!(!core.state.read().unwrap().wanted_known);
        let data_c = test_noise((5 << 20) + 3, 103);
        std::fs::write(work.join("c.bin"), &data_c)?;
        core.import_now().await;
        core.refresh_wanted().await;
        assert!(!core.state.read().unwrap().wanted_known);
        let blobs_c: HashSet<Hash> = {
            let st = core.state.read().unwrap();
            let Body::File(fc) = &st.index.records["c.bin"].heads[0].body else { panic!() };
            let mut ec = HashSet::from([fc.hash]);
            ec.extend(st.chunks[&fc.hash].iter().map(|(h, _)| *h));
            ec
        };
        let w = wait_wanted(&core, &home, |w| blobs_c.iter().all(|h| w.contains_key(h))).await;
        for h in blobs_a.iter().chain(&blobs_b).chain(&blobs_c) {
            assert!(w.contains_key(h), "after restart published wanted must keep a & b and add c");
        }
        core.stop(Instant::now() + Duration::from_secs(2)).await;

        // If persisted wanted.json is unavailable on restart while a list is unreadable,
        // do not publish a smaller wanted list at all.
        std::fs::remove_file(home.join("wanted.json"))?;
        let core = open(&home, &work).await?;
        assert!(!core.state.read().unwrap().wanted_known);
        let data_d = test_noise((5 << 20) + 4, 104);
        std::fs::write(work.join("d.bin"), &data_d)?;
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!home.join("wanted.json").exists(), "must not publish a smaller wanted list without baseline");
        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[tokio::test]
    async fn only_here_and_backed_up_count_one_file_and_require_all_chunks() -> Result<()> {
        use crate::files::{Backup, Files};
        let home = std::env::temp_dir().join(format!("puddle-backed-chunk-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        let files = Files::new(core.clone());

        let data = test_noise((6 << 20) + 99, 55);
        std::fs::write(work.join("movie.bin"), &data)?;
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);
        core.refresh_wanted().await;
        core.rebuild();
        core.settle_on_stop().await;

        let (body, chunks) = {
            let st = core.state.read().unwrap();
            let Body::File(f) = &st.index.records["movie.bin"].heads[0].body else { panic!() };
            assert!(f.is_chunked());
            (f.clone(), st.chunks[&f.hash].clone())
        };
        assert!(chunks.len() >= 3);
        let total_bytes: u64 = body.sealed() + chunks.iter().map(|(_, s)| *s).sum::<u64>();

        let s = core.fresh_status();
        assert_eq!((s.files, s.shared, s.only_here, s.only_here_bytes), (1, 1, 1, total_bytes));
        assert_eq!(s.last_copies, 0, "chunks of my current file are not other members’ files");
        assert_eq!(s.used_bytes, Some(total_bytes));
        assert_eq!(s.cached, total_bytes, "own uploads use the storage budget too");
        let i = s.inventory.unwrap();
        assert_eq!((i.held, i.needs_backup), (1, 1));
        assert_eq!(files.backup("movie.bin").await?, Backup { files: 1, backed_up: 0 });
        assert_eq!(core.only_here(), HashSet::from([body.hash]));

        // Peer holds the list and all chunks EXCEPT the last one: still NOT backed up.
        let mut peer1 = holder(body.hash, false);
        for &(h, _) in &chunks[..chunks.len() - 1] {
            peer1.complete.insert(h);
        }
        let p1_id = peer1.ann.addr.id;
        core.state.write().unwrap().peers.insert(p1_id, peer1);
        let last_chunk = *chunks.last().unwrap();
        let s = core.fresh_status();
        assert_eq!((s.only_here, s.only_here_bytes), (1, last_chunk.1));
        assert_eq!(files.backup("movie.bin").await?, Backup { files: 1, backed_up: 0 });
        assert_eq!(core.only_here(), HashSet::from([body.hash]));

        // Second peer holds the remaining chunk: now all blobs are elsewhere, so it IS backed up.
        let peer2 = holder(last_chunk.0, false);
        core.state.write().unwrap().peers.insert(peer2.ann.addr.id, peer2);
        let s = core.fresh_status();
        assert_eq!((s.only_here, s.only_here_bytes), (0, 0));
        assert_eq!(s.inventory.unwrap().needs_backup, 0);
        assert_eq!(files.backup("movie.bin").await?, Backup { files: 1, backed_up: 1 });
        assert!(core.only_here().is_empty());

        // Check `last_copies` counts 1 file (not N chunks) when authored by another member.
        {
            let mut st = core.state.write().unwrap();
            st.peers.clear();
            let other_author = SecretKey::generate().public();
            st.index.records.get_mut("movie.bin").unwrap().heads[0].author = other_author;
            st.mine.clear();
        }
        let s = core.fresh_status();
        assert_eq!((s.shared, s.only_here, s.last_copies), (0, 0, 1));

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn extend_distributes_a_stable_writers_files_without_disk_pressure() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let storage = HashSet::from([a, b]);
        let mut moved = 0;
        for n in 0..100u64 {
            let h = Hash::new(n.to_le_bytes());
            let mut writer = holder(h, false);
            writer.ann.addr.id = a;
            writer.ann.capacity = Some(1000);
            writer.ann.free = 900;
            let mut receiver = State::default();
            receiver.peers.insert(a, writer);
            let place = receiver.storage_place(&h, 10, b, false, 1000, &storage, &HashSet::new(), 1, Instant::now(), true);
            if place != Place::Take { continue }
            moved += 1;
            let mut source = State::default();
            source.blobs.insert(h, Item { bytes: 10, complete: true, used: Instant::now() });
            source.mine.insert(h);
            assert!(!source.can_release(&h, a, false, false, true, &storage, 1));
            let mut peer = holder(h, false);
            peer.ann.addr.id = b;
            peer.ann.capacity = Some(1000);
            source.peers.insert(b, peer);
            assert!(source.can_release(&h, a, false, false, true, &storage, 1));
            assert!(!source.can_release(&h, a, false, false, true, &storage, 2));
            assert!(!receiver.safe_storage_surplus(&h, b, false, false, &storage, 1));
        }
        assert!((1..100).contains(&moved));
    }

    #[tokio::test]
    async fn a_computer_stops_listing_a_copy_before_it_drops_it() -> Result<()> {
        let solo = crate::node::testing::Solo::new("computer").await;
        let core = solo.core.clone();
        let h = Hash::new("on a server too");
        core.store.tags().set(blob_tag(&h), raw(h)).await?;
        // One that is behind this device in the fixed order, which a server would not go by.
        let (other, id) = (0u64..).map(|_| Config::new(core.pool, "test".into(), "server".into()))
            .map(|c| { let id = c.key().public(); (c, id) }).find(|(_, id)| fixed_ahead(&h, core.ep.id(), *id)).unwrap();
        core.change_members(|log, _| {
            log.add(&core.key, other.as_device(), Role::Storage, now_ms())?;
            log.set_copies(&core.key, Some(1), now_ms())
        })?;
        core.set_fallback(true)?;
        // Nothing then works out again what the pool needs, which would not have this blob.
        solo.quiet().await;
        let server = || {
            let mut p = holder(h, false);
            (p.ann.addr.id, p.ann.capacity) = (id, Some(1000));
            p
        };
        {
            let mut st = core.state.write().unwrap();
            st.wanted.insert(h, 100);
            st.blobs.insert(h, Item { bytes: 100, complete: true, used: Instant::now() - RECENT - Duration::from_secs(10) });
            st.peers.insert(id, server());
        }
        let storage = HashSet::from([core.ep.id(), id]);
        let keepers = || storage.clone();
        let evict = || core.evict_with(&keepers, HEALTHY_DISK);
        let held = || core.state.read().unwrap().blobs.contains_key(&h);
        let out = || core.state.read().unwrap().withdrawn.get(&h).copied();
        evict().await?;
        assert!(held() && out().is_some(), "first it only stops listing it");
        let end = Instant::now() + Duration::from_secs(20);
        while out().flatten().is_none() {
            assert!(Instant::now() < end, "never announced");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let first = out();
        evict().await?;
        assert!(held() && out() == first, "the wait goes on");
        assert_eq!(core.fresh_status().copies.unwrap().short_bytes, 0, "the server's copy is the one");
        // A server that goes away brings it back.
        core.state.write().unwrap().peers.get_mut(&id).unwrap().complete.clear();
        evict().await?;
        assert!(held() && out().is_none());
        // So does becoming a server, which then goes by the fixed order.
        core.state.write().unwrap().peers.insert(id, server());
        evict().await?;
        assert!(out().is_some());
        core.set_fallback(false)?;
        evict().await?;
        assert!(held() && out().is_none());
        core.set_fallback(true)?;
        evict().await?;
        let long_ago = Instant::now().checked_sub(2 * crate::node::WITHDRAWN_FOR);
        core.state.write().unwrap().withdrawn.insert(h, long_ago);
        evict().await?;
        assert!(held(), "others may still take it for a server");
        *core.tier_since.lock().unwrap() = long_ago.unwrap();
        // It asks the server first, which does not exist, and so cannot show its copy.
        core.evict_proven(&keepers, HEALTHY_DISK, Instant::now(), true).await?;
        assert!(held() && out().is_some());
        core.evict_proven(&keepers, HEALTHY_DISK, Instant::now(), true).await?;
        assert!(held() && out().is_none(), "the copy here can be the only good one, so it is listed again");
        core.doubted.lock().unwrap().clear();
        core.evict_proven(&keepers, HEALTHY_DISK, Instant::now(), true).await?;
        assert!(held() && out().is_none(), "and is never withdrawn without a proof");
        core.state.write().unwrap().withdrawn.insert(h, long_ago);
        evict().await?;
        assert!(!held() && out().is_none());
        solo.end().await;
        Ok(())
    }

    /// What a computer announces while it waits to drop a copy. A server that leaves then knows
    /// that its own is the last one it can count on.
    #[tokio::test]
    async fn a_server_that_heard_a_withdrawal_counts_its_copy_as_the_last() -> Result<()> {
        let solo = crate::node::testing::Solo::new("leaves").await;
        let core = solo.core.clone();
        let file = solo.share("photo", b"a photo").await;
        solo.quiet().await;
        let mut computer = holder(file.hash, false);
        let mac = Config::new(core.pool, "test".into(), "mac".into());
        let id = mac.key().public();
        (computer.ann.addr.id, computer.ann.capacity, computer.ann.fallback) = (id, Some(1000), COMPUTER);
        core.change_members(|log, _| log.add(&core.key, mac.as_device(), Role::Editor, now_ms()))?;
        core.state.write().unwrap().peers.insert(id, computer);
        assert!(crate::leave::risks(&core.fresh_status()).is_none());
        // With enough servers it may have dropped the copy since it was last heard.
        let server = Config::new(core.pool, "test".into(), "server".into());
        core.change_members(|log, _| {
            log.add(&core.key, server.as_device(), Role::Storage, now_ms())?;
            log.set_copies(&core.key, Some(1), now_ms())
        })?;
        solo.quiet().await;
        assert!(crate::leave::risks(&core.fresh_status()).is_none(), "it is online");
        let heard = core.state.write().unwrap().peers.get_mut(&id).unwrap().last_seen.replace(Instant::now() - wire::OFFLINE_AFTER - Duration::from_secs(1));
        assert!(crate::leave::risks(&core.fresh_status()).is_some());
        core.state.write().unwrap().peers.get_mut(&id).unwrap().last_seen = heard;
        // Its next listing leaves the copy out.
        core.state.write().unwrap().peers.get_mut(&id).unwrap().complete.clear();
        assert_eq!(core.fresh_status().only_here, 1);
        assert!(crate::leave::risks(&core.fresh_status()).is_some());
        solo.end().await;
        Ok(())
    }

    #[tokio::test]
    async fn eviction_never_drops_a_chunk_wanted_by_another_file() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-shared-evict-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("mac".into()), None)?;
        let work = crate::layout::work(&home)?;
        let set = Settings::new(home.clone(), work.clone(), RelayMode::Disabled, Discovery::default(),
            settings::Saved { cache: Some(1), ..Default::default() });
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&home, None)?, set, &mut stop).await?.unwrap();
        core.change_members(|log, _| log.set_copies(&core.key, Some(1), now_ms()))?;

        let orig = test_noise(8 << 20, 333);
        let mut edited = Vec::with_capacity(orig.len() + 10);
        edited.extend_from_slice(&orig[..100]);
        edited.extend_from_slice(b"0123456789");
        edited.extend_from_slice(&orig[100..]);
        std::fs::write(work.join("a.bin"), &orig)?;
        std::fs::write(work.join("b.bin"), &edited)?;
        core.import_now().await;
        let generation = core.state.read().unwrap().generation;
        assert!(core.wait_for_import(generation).await);
        core.refresh_wanted().await;
        core.settle_on_stop().await;

        let (list_a, list_b, shared, only_a) = {
            let st = core.state.read().unwrap();
            let Body::File(fa) = &st.index.records["a.bin"].heads[0].body else { panic!() };
            let Body::File(fb) = &st.index.records["b.bin"].heads[0].body else { panic!() };
            let ca: HashSet<Hash> = st.chunks[&fa.hash].iter().map(|(h, _)| *h).collect();
            let cb: HashSet<Hash> = st.chunks[&fb.hash].iter().map(|(h, _)| *h).collect();
            let shared: HashSet<Hash> = ca.intersection(&cb).copied().collect();
            let only_a: HashSet<Hash> = ca.difference(&cb).copied().collect();
            assert!(!shared.is_empty() && !only_a.is_empty());
            (fa.hash, fb.hash, shared, only_a)
        };

        // Remove a.bin completely (including history) while b.bin remains; mark all blobs idle.
        {
            let mut st = core.state.write().unwrap();
            st.index.records.remove("a.bin");
            st.generation += 1;
            // Also make b.bin authored by someone else so `mine` alone is not what protects shared chunks.
            st.index.records.get_mut("b.bin").unwrap().heads[0].author = SecretKey::generate().public();
            for b in st.blobs.values_mut() {
                b.used = Instant::now() - RECENT - Duration::from_secs(10);
            }
        }
        core.refresh_wanted().await;
        core.rebuild();
        core.evict().await?;

        {
            let st = core.state.read().unwrap();
            assert!(!st.blobs.contains_key(&list_a), "deleted file's list blob should be evicted");
            for h in &only_a {
                assert!(!st.blobs.contains_key(h), "unshared chunk of deleted file should be evicted");
            }
            assert!(st.blobs.contains_key(&list_b), "live file's list blob must stay");
            for h in &shared {
                assert!(st.blobs.contains_key(h), "chunk shared with live file must stay");
            }
        }

        // On an offloading computer with a storage backup, chunks can leave while the list stays.
        let mut storage_peer = holder(list_b, false);
        storage_peer.ann.capacity = Some(1000);
        for &(h, _) in &core.state.read().unwrap().chunks[&list_b] {
            storage_peer.complete.insert(h);
        }
        let sid = storage_peer.ann.addr.id;
        core.state.write().unwrap().peers.insert(sid, storage_peer);
        core.set_offload(true)?;
        *core.uncounted_since.lock().unwrap() = Some(Instant::now() - NOT_COUNTED_AFTER);
        {
            let mut st = core.state.write().unwrap();
            st.published = st.generation;
            st.wanted_generation = st.generation;
            for b in st.blobs.values_mut() {
                b.used = Instant::now() - RECENT - Duration::from_secs(10);
            }
        }
        core.evict_with(&|| HashSet::from([sid]), HEALTHY_DISK).await?;
        {
            let st = core.state.read().unwrap();
            assert!(st.blobs.contains_key(&list_b), "trusted device must keep live chunk list even when offloading");
            for &(h, _) in &st.chunks[&list_b] {
                assert!(!st.blobs.contains_key(&h), "backed-up chunk should offload");
            }
        }

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }
}
