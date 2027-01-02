// SPDX-License-Identifier: MPL-2.0
//! Torrent-style transfer: blobs are cut into pieces, and every piece is fetched
//! from whichever peer currently looks fastest. BLAKE3 tree hashing lets each
//! piece be verified on its own, so partially downloaded blobs are served too.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ops::Range,
    sync::{Arc, Mutex, RwLock, atomic::{AtomicU64, Ordering}},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use bao_tree::ChunkNum;
use iroh::{Endpoint, EndpointId, endpoint::{Connection, ConnectionError}};
use iroh_blobs::{
    Hash,
    api::{Store, blobs::{BlobStatus, Bitfield}, remote::GetProgressItem},
    get::GetError,
    protocol::{ChunkRanges, ChunkRangesExt, GetRequest, ObserveRequest},
};
use n0_future::StreamExt;
use rand::seq::SliceRandom;
use tokio::{sync::{Semaphore, watch}, task::JoinSet, time::timeout};

use crate::gate::Gate;

pub const PIECE: u64 = 1 << 20;
/// Above this size, a blob's size is proved before its pieces are counted.
const PROVE_ABOVE: u64 = 256 << 20;
/// Pieces fetched at once when copying a whole file.
const PARALLEL: usize = 32;
/// Pieces requested from one peer at a time; more would only queue at its uplink.
const PER_PEER: u32 = 16;
/// Ask a second peer for the same piece when the first takes this long, or three
/// times its usual time if that is longer.
const HEDGE_AFTER: Duration = Duration::from_secs(2);
/// Give up on a request when no data arrives for this long. Slow is fine.
const STALL: Duration = Duration::from_secs(10);
const MAX_READAHEAD: u64 = 32;
/// Calls to the store at once. It queues only ten per blob and fails the rest, while a
/// kernel reads a file with far more. This leaves room for the pieces being stored.
const STORE_CALLS: usize = 4;
/// Attempts at something in our own store, which can be busy for a moment.
const STORE_TRIES: u32 = 6;

/// Try a call to our own store again while it is busy. Adding a large file takes long, so
/// it must not hold one of the turns that reads wait for.
pub(crate) async fn again<T, F: Future<Output = Result<T>>>(call: impl Fn() -> F) -> Result<T> {
    let mut attempt = 0;
    loop {
        let res = call().await;
        attempt += 1;
        if res.is_ok() || attempt == STORE_TRIES {
            return res;
        }
        tokio::time::sleep(store_pause(attempt)).await;
    }
}

fn store_pause(attempt: u32) -> Duration {
    Duration::from_millis(10 << attempt)
}

type Outcome = Option<Result<(), String>>;

/// Who might have a blob: (complete holders, partial holders).
pub type Providers = (Vec<EndpointId>, Vec<EndpointId>);
type FindProviders = dyn Fn(&Hash) -> Providers + Send + Sync;

#[derive(Default, Clone)]
struct PeerStats {
    inflight: u32,
    /// Smoothed seconds per piece.
    secs: f64,
    bytes: u64,
    /// Consecutive failures, and when to try again.
    failures: u32,
    retry_at: Option<Instant>,
}

enum Pick {
    Peer(EndpointId),
    /// Somebody has the piece, but all of them are at their request limit.
    Busy,
    Nobody,
}

struct RemoteHave {
    at: Instant,
    ranges: ChunkRanges,
}

#[derive(Default)]
struct ReadState {
    next: u64,
    window: u64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct DownloadProgress {
    pub id: u64,
    pub verified: u64,
    pub total: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct TransferSample {
    pub pid: u32,
    /// Monotonic milliseconds since the pool started.
    pub sample: u64,
    pub downloaded: u64,
    pub downloads: Vec<DownloadProgress>,
}

type Downloads = Mutex<BTreeMap<u64, (Hash, DownloadProgress)>>;

struct Download<'a> {
    active: &'a Downloads,
    id: u64,
}

impl Download<'_> {
    fn verified(&self, bytes: u64) {
        self.active.lock().unwrap().get_mut(&self.id).unwrap().1.verified += bytes;
    }
}

impl Drop for Download<'_> {
    fn drop(&mut self) {
        self.active.lock().unwrap().remove(&self.id);
    }
}

pub struct Swarm {
    store: Store,
    ep: Endpoint,
    gate: Gate,
    alpn: Vec<u8>,
    find: RwLock<Arc<FindProviders>>,
    conns: Mutex<HashMap<EndpointId, Arc<tokio::sync::Mutex<Option<Connection>>>>>,
    stats: Mutex<HashMap<EndpointId, PeerStats>>,
    inflight: Mutex<HashMap<(Hash, u64), watch::Receiver<Outcome>>>,
    remote_have: Mutex<HashMap<(Hash, EndpointId), RemoteHave>>,
    reads: Mutex<HashMap<Hash, ReadState>>,
    store_calls: Semaphore,
    downloads: Downloads,
    next_download: AtomicU64,
}

/// The blob has another size than the one given. Its last chunk proves that.
#[derive(Debug)]
pub struct WrongSize(pub u64);

impl std::fmt::Display for WrongSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the file list has the wrong size for a blob of {} bytes", self.0)
    }
}

impl std::error::Error for WrongSize {}

pub fn piece_range(piece: u64, size: u64) -> Range<u64> {
    piece * PIECE..((piece + 1) * PIECE).min(size)
}

/// Pieces of `range` that `have` does not fully cover.
fn missing(have: &ChunkRanges, range: Range<u64>, size: u64) -> Vec<u64> {
    if range.is_empty() {
        return vec![];
    }
    (range.start / PIECE..range.end.div_ceil(PIECE))
        .filter(|p| !ChunkRanges::bytes(piece_range(*p, size)).is_subset(have))
        .collect()
}

impl Swarm {
    pub fn new(store: Store, ep: Endpoint, gate: Gate, alpn: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            store,
            ep,
            gate,
            alpn,
            find: RwLock::new(Arc::new(|_| Default::default())),
            conns: Default::default(),
            stats: Default::default(),
            inflight: Default::default(),
            remote_have: Default::default(),
            reads: Default::default(),
            store_calls: Semaphore::new(STORE_CALLS),
            downloads: Default::default(),
            next_download: Default::default(),
        })
    }

    pub fn set_providers(&self, f: Arc<FindProviders>) {
        *self.find.write().unwrap() = f;
    }

    /// Bytes received from each peer so far.
    pub fn downloaded(&self) -> HashMap<EndpointId, u64> {
        self.stats.lock().unwrap().iter().map(|(k, v)| (*k, v.bytes)).collect()
    }

    pub fn downloaded_total(&self) -> u64 {
        self.stats.lock().unwrap().values().map(|s| s.bytes).sum()
    }

    pub fn download_progress(&self) -> Vec<DownloadProgress> {
        // Concurrent whole-blob callers share piece requests. Show the oldest
        // caller for each blob so it only appears once.
        let mut seen = HashSet::new();
        self.downloads.lock().unwrap().values()
            .filter(|(hash, _)| seen.insert(*hash))
            .map(|(_, progress)| progress.clone())
            .collect()
    }

    /// Reuse one connection per peer; concurrent callers share a single dial.
    async fn connect(&self, peer: EndpointId) -> Result<Connection> {
        let slot = self.conns.lock().unwrap().entry(peer).or_default().clone();
        let mut slot = slot.lock().await;
        if let Some(c) = slot.as_ref().filter(|c| c.close_reason().is_none()) {
            return Ok(c.clone());
        }
        let c = match self.dial(peer).await {
            // While any connection to a device is open, iroh dials the address it last
            // chose for it, even when that belonged to a process that has since died.
            // Only closing them all makes it look up where the device is now.
            Err(_) if self.gate.reset(&peer) => self.dial(peer).await?,
            r => r?,
        };
        *slot = Some(c.clone());
        Ok(c)
    }

    async fn dial(&self, peer: EndpointId) -> Result<Connection> {
        timeout(Duration::from_secs(10), self.ep.connect(peer, &self.alpn))
            .await
            .context("connect timed out")?
            .map_err(|e| anyhow!("connect: {e}"))
    }

    /// Stop reusing a connection. A peer that restarted leaves one behind that
    /// looks alive until it times out.
    pub fn disconnect(&self, peer: EndpointId) {
        self.conns.lock().unwrap().remove(&peer);
    }

    /// The size of a blob that is stored here in full.
    async fn stored_size(&self, hash: Hash) -> Result<Option<u64>> {
        Ok(match self.store.blobs().status(hash).await? {
            BlobStatus::Complete { size } => Some(size),
            _ => None,
        })
    }

    /// Read a listing that is stored here.
    pub async fn read_small(&self, hash: Hash, max: u64) -> Result<Vec<u8>> {
        self.fetch_small(hash, &[], max).await
    }

    /// Fetch a small blob (an index listing) in full, refusing oversized ones
    /// before downloading them.
    pub async fn fetch_small(&self, hash: Hash, from: &[EndpointId], max: u64) -> Result<Vec<u8>> {
        self.store_small(hash, from, max).await?;
        Ok(self.store.blobs().get_bytes(hash).await?.to_vec())
    }

    /// The same without reading it into memory. Returns its size. One that is already here may
    /// be a file of any size, which a listing names.
    pub async fn store_small(&self, hash: Hash, from: &[EndpointId], max: u64) -> Result<u64> {
        let fits = |size: u64| if size <= max { Ok(size) } else { Err(anyhow!("listing of {size} bytes is too large")) };
        let Some(size) = self.stored_size(hash).await? else {
            let mut last = anyhow!("no peer to fetch from");
            // A peer that restarted leaves a connection behind that looks alive until it times
            // out. Then ask it again at once: the next chance comes with its next announcement.
            let mut again = None;
            let mut peers = from.iter();
            while let Some(peer) = again.take().or_else(|| peers.next().map(|p| (p, true))) {
                let (peer, retry) = peer;
                let mut used = None;
                let attempt = async {
                    let conn = self.connect(*peer).await?;
                    used = Some(conn.clone());
                    let tail = GetRequest::blob_ranges(hash, ChunkRanges::last_chunk());
                    self.store.remote().execute_get(conn.clone(), tail).await?;
                    let size = self.store.blobs().observe(hash).await?.validated_size();
                    match size {
                        Some(s) if s <= max => {}
                        _ => bail!("listing size {size:?} not acceptable"),
                    }
                    self.store.remote().fetch(conn, hash).await?;
                    Ok(())
                };
                match timeout(Duration::from_secs(60), attempt).await {
                    Ok(Ok(())) => return fits(self.stored_size(hash).await?.context("the listing is gone")?),
                    Ok(Err(e)) => last = e,
                    Err(_) => last = anyhow!("timed out"),
                }
                self.disconnect(*peer);
                let lost = matches!(used.and_then(|c| c.close_reason()), Some(ConnectionError::TimedOut | ConnectionError::Reset));
                again = (retry && lost).then_some((peer, false));
            }
            return Err(last);
        };
        fits(size)
    }

    /// Fetch a whole blob into another store. Every byte is checked against the hash as it
    /// arrives, and our own store is neither asked nor changed.
    pub async fn fetch_into(&self, into: &Store, hash: Hash, size: u64) -> Result<()> {
        let (peers, _) = self.find.read().unwrap().clone()(&hash);
        let patience = Duration::from_secs(60 + size / (64 << 10));
        let mut last = anyhow!("no online device has a full copy");
        for peer in peers {
            let attempt = async {
                let conn = self.connect(peer).await?;
                into.remote().fetch(conn, hash).await?;
                anyhow::Ok(())
            };
            match timeout(patience, attempt).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => last = e,
                Err(_) => last = anyhow!("timed out"),
            }
            self.disconnect(peer);
        }
        Err(last)
    }

    /// Call our own store, waiting for a turn and trying again while it is busy.
    async fn local<T, F: Future<Output = Result<T>>>(&self, call: impl Fn() -> F) -> Result<T> {
        again(|| async {
            let _turn = self.store_calls.acquire().await?;
            call().await
        })
        .await
    }

    /// Which parts of a blob are stored here.
    pub(crate) async fn have(&self, hash: Hash) -> Result<Bitfield> {
        self.local(|| async move { Ok(self.store.blobs().observe(hash).await?) }).await
    }

    /// Read bytes for the mounted volume, fetching what is missing and reading
    /// ahead while access looks sequential.
    pub async fn read(self: &Arc<Self>, hash: Hash, size: u64, range: Range<u64>) -> Result<Vec<u8>> {
        self.read_ahead(hash, size, &range);
        self.ensure(hash, size, range.clone()).await?;
        self.stored(hash, range).await
    }

    /// Read bytes that `ensure` has put here.
    pub(crate) async fn stored(&self, hash: Hash, range: Range<u64>) -> Result<Vec<u8>> {
        let data = self.local(|| async {
            Ok(self.store.blobs().export_ranges(hash, range.clone()).concatenate().await?)
        }).await?;
        if data.len() as u64 != range.end - range.start {
            bail!("short read: the listing advertised the wrong size");
        }
        Ok(data)
    }

    /// Begin fetching `range` without waiting for it.
    pub(crate) async fn start(self: &Arc<Self>, hash: Hash, size: u64, range: Range<u64>) -> Result<()> {
        for piece in missing(&self.have(hash).await?.ranges, range, size) {
            drop(self.start_piece(hash, piece, size));
        }
        Ok(())
    }

    fn read_ahead(self: &Arc<Self>, hash: Hash, size: u64, range: &Range<u64>) {
        let window = {
            let mut reads = self.reads.lock().unwrap();
            if reads.len() > 4096 {
                reads.clear();
            }
            let r = reads.entry(hash).or_default();
            // The kernel issues reads concurrently, so allow some reordering.
            let near = range.start <= r.next + 4 * PIECE && range.end + 4 * PIECE >= r.next;
            r.window = if near { (r.window * 2).clamp(2, MAX_READAHEAD) } else { 0 };
            r.next = if near { r.next.max(range.end) } else { range.end };
            r.window
        };
        let ahead = range.end..(range.end + window * PIECE).min(size);
        if !ahead.is_empty() {
            let this = self.clone();
            self.gate.tasks().spawn(async move { this.ensure(hash, size, ahead).await.ok(); });
        }
    }

    /// Make sure `range` is stored locally.
    pub async fn ensure(self: &Arc<Self>, hash: Hash, size: u64, range: Range<u64>) -> Result<()> {
        let have = self.have(hash).await?;
        if have.is_complete() {
            return Ok(());
        }
        let waits: Vec<_> = missing(&have.ranges, range, size)
            .into_iter()
            .map(|p| self.start_piece(hash, p, size))
            .collect();
        for w in waits {
            wait_piece(w).await?;
        }
        Ok(())
    }

    /// Copy a whole blob. `size` comes from another member, who may be wrong: then this fails
    /// with `WrongSize`, and the caller decides whether there is room for the real one.
    pub async fn fetch_all(self: &Arc<Self>, hash: Hash, size: u64, space: impl Fn() -> bool) -> Result<()> {
        let have = self.have(hash).await?;
        if have.is_complete() {
            return Ok(());
        }
        if size == 0 && hash == Hash::EMPTY {
            // Empty files have no pieces to request.
            drop(self.store.blobs().add_bytes(Vec::<u8>::new()).temp_tag().await?);
            return Ok(());
        }
        let wrong = |proven: Option<u64>| proven.filter(|real| *real != size).map(|real| anyhow!(WrongSize(real)));
        if let Some(e) = wrong(have.validated_size()) {
            return Err(e);
        }
        if size > PROVE_ABOVE {
            let proven = self.proven_size(hash).await?;
            if let Some(e) = wrong(proven) {
                return Err(e);
            }
            proven.context("no online device can prove the size of this blob")?;
        }
        let result = self.fetch_pieces(hash, size, &have, space).await;
        if result.is_ok() && self.store.blobs().has(hash).await? {
            return Ok(());
        }
        // Only now, so that an ordinary copy does not take longer.
        Err(match (wrong(self.proven_size(hash).await?), result) {
            (Some(e), _) | (None, Err(e)) => e,
            (None, Ok(())) => anyhow!("blob incomplete after download"),
        })
    }

    /// The size that the last chunk of a blob proves, from here or from an online peer.
    async fn proven_size(self: &Arc<Self>, hash: Hash) -> Result<Option<u64>> {
        let (full, partial) = self.find.read().unwrap().clone()(&hash);
        // Some may list what they do not have, so go on until one proves it.
        let mut peers: Vec<_> = partial.into_iter().chain(full).collect();
        peers.shuffle(&mut rand::rng());
        let mut asking = JoinSet::new();
        loop {
            if let Some(size) = self.have(hash).await?.validated_size() {
                return Ok(Some(size));
            }
            while asking.len() < 4 && let Some(peer) = peers.pop() {
                let this = self.clone();
                asking.spawn(self.gate.tasks().track(async move { timeout(Duration::from_secs(10), this.ask(peer, hash)).await }));
            }
            if self.gate.tasks().stopping() {
                bail!("stopping");
            }
            if asking.join_next().await.is_none() { return Ok(None) }
        }
    }

    /// Pieces go in random order so that peers downloading at the same time end up with
    /// different parts to trade.
    async fn fetch_pieces(self: &Arc<Self>, hash: Hash, size: u64, have: &Bitfield, space: impl Fn() -> bool) -> Result<()> {
        let mut pieces = missing(&have.ranges, 0..size, size);
        let remaining: u64 = pieces.iter().map(|&piece| {
            let range = piece_range(piece, size);
            range.end - range.start
        }).sum();
        let id = self.next_download.fetch_add(1, Ordering::Relaxed);
        let progress = DownloadProgress { id, verified: size - remaining, total: size };
        self.downloads.lock().unwrap().insert(id, (hash, progress));
        let download = Download { active: &self.downloads, id };
        pieces.shuffle(&mut rand::rng());
        let mut running = JoinSet::new();
        for p in pieces {
            if running.len() >= PARALLEL {
                download.verified(running.join_next().await.unwrap()??);
            }
            // Other pools and applications can consume space during a long copy.
            if !space() { bail!("not enough disk space") }
            let rx = self.start_piece(hash, p, size);
            let range = piece_range(p, size);
            running.spawn(self.gate.tasks().track(async move {
                wait_piece(rx).await?;
                anyhow::Ok(range.end - range.start)
            }));
        }
        while let Some(r) = running.join_next().await {
            download.verified(r??);
        }
        Ok(())
    }

    /// Start fetching a piece, or attach to a fetch that is already running.
    fn start_piece(self: &Arc<Self>, hash: Hash, piece: u64, size: u64) -> watch::Receiver<Outcome> {
        let mut inflight = self.inflight.lock().unwrap();
        if let Some(rx) = inflight.get(&(hash, piece)) {
            return rx.clone();
        }
        let (tx, rx) = watch::channel(None);
        inflight.insert((hash, piece), rx.clone());
        let this = self.clone();
        tokio::spawn(self.gate.tasks().track(async move {
            let res = this.gate.tasks().until_stop(this.fetch_piece(hash, piece, size)).await
                .unwrap_or_else(|| Err(anyhow!("stopping")));
            this.inflight.lock().unwrap().remove(&(hash, piece));
            tx.send(Some(res.map_err(|e| format!("{e:#}")))).ok();
        }));
        rx
    }

    async fn fetch_piece(self: &Arc<Self>, hash: Hash, piece: u64, size: u64) -> Result<()> {
        let mut tried = HashSet::new();
        let mut running: JoinSet<(EndpointId, Result<()>)> = JoinSet::new();
        let mut started: HashMap<EndpointId, (Instant, Duration)> = HashMap::new();
        let mut last = anyhow!("no online peer has this data");
        loop {
            let overdue = started.values().all(|(t, patience)| t.elapsed() >= *patience);
            if running.len() < 2 && overdue {
                match self.pick(hash, piece, size, &tried).await {
                    Pick::Peer(peer) => {
                        tried.insert(peer);
                        started.insert(peer, (Instant::now(), self.patience(peer)));
                        let this = self.clone();
                        // Count the slot now, before anyone else picks this peer.
                        let slot = Slot::new(self, peer);
                        running.spawn(self.gate.tasks().track(async move {
                            let _slot = slot;
                            (peer, this.fetch_from(peer, hash, piece, size).await)
                        }));
                    }
                    Pick::Busy if running.is_empty() => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    Pick::Nobody if running.is_empty() => return Err(last),
                    Pick::Busy | Pick::Nobody => {}
                }
            }
            tokio::select! {
                Some(res) = running.join_next() => {
                    let (peer, res) = res?;
                    started.remove(&peer);
                    match res {
                        Ok(()) => {
                            // Whoever was overtaken is slow or gone: use it less.
                            // Dropping the set cancels its request.
                            for (p, (t, patience)) in started {
                                if t.elapsed() >= patience {
                                    self.punish(p);
                                }
                            }
                            return Ok(());
                        }
                        Err(e) => last = e,
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }

    fn patience(&self, peer: EndpointId) -> Duration {
        let usual = self.stats.lock().unwrap().get(&peer).map_or(0.0, |s| s.secs);
        HEDGE_AFTER.max(Duration::from_secs_f64(usual * 3.0))
    }

    /// Avoid a peer for a while, longer each time in a row.
    fn punish(&self, peer: EndpointId) {
        let mut stats = self.stats.lock().unwrap();
        let s = stats.entry(peer).or_default();
        // Many pieces fail together when a peer vanishes; count that once.
        if s.retry_at.is_none_or(|t| t <= Instant::now()) {
            s.failures += 1;
            s.retry_at = Some(Instant::now() + Duration::from_secs(1 << s.failures.min(5)));
            drop(stats);
            self.disconnect(peer);
        }
    }

    /// Choose the peer expected to deliver soonest, given its speed and queue.
    async fn pick(&self, hash: Hash, piece: u64, size: u64, tried: &HashSet<EndpointId>) -> Pick {
        let find = self.find.read().unwrap().clone();
        let (mut peers, partial) = find(&hash);
        let want = ChunkRanges::bytes(piece_range(piece, size));
        for p in partial {
            if !tried.contains(&p) && want.is_subset(&self.remote_ranges(p, hash).await) {
                peers.push(p);
            }
        }
        peers.retain(|p| !tried.contains(p));
        if peers.is_empty() {
            return Pick::Nobody;
        }
        peers.shuffle(&mut rand::rng());
        let stats = self.stats.lock().unwrap();
        let cost = |p: &EndpointId| {
            let s = stats.get(p).cloned().unwrap_or_default();
            // A failing peer goes last but stays usable if it is the only one.
            let penalty = if s.retry_at.is_some_and(|t| t > Instant::now()) { 1e6 } else { 0.0 };
            penalty + f64::from(s.inflight + 1) * s.secs.max(0.005)
        };
        peers
            .into_iter()
            .filter(|p| stats.get(p).is_none_or(|s| s.inflight < PER_PEER))
            .min_by(|a, b| cost(a).total_cmp(&cost(b)))
            .map_or(Pick::Busy, Pick::Peer)
    }

    /// Whether a peer has a blob, tried by fetching its last chunk, which also proves the
    /// size. If the peer hangs up instead, says why. Peers refuse `observe`.
    pub(crate) async fn ask(&self, peer: EndpointId, hash: Hash) -> Result<(), Option<ConnectionError>> {
        let conn = self.connect(peer).await.map_err(|_| None)?;
        let tail = GetRequest::blob_ranges(hash, ChunkRanges::last_chunk());
        match self.store.remote().execute_get(conn.clone(), tail).await {
            Ok(_) => Ok(()),
            Err(_) => Err(conn.close_reason()),
        }
    }

    /// Have a peer show that it has a blob, by a random piece of it that is checked against the
    /// hash. Nothing is stored. Unlike `ask` this says something about all of the blob.
    pub(crate) async fn prove(&self, peer: EndpointId, hash: Hash, size: u64) -> Result<()> {
        let chunk = ChunkNum(rand::random_range(0..size.div_ceil(1024).max(1)));
        let attempt = async {
            let conn = self.connect(peer).await?;
            iroh_blobs::get::request::get_chunk_probe(&conn, &hash, chunk).await?;
            anyhow::Ok(())
        };
        let shown = timeout(STALL, attempt).await.context("no answer").and_then(|r| r);
        if shown.is_err() {
            self.disconnect(peer);
        }
        shown
    }

    /// Ask a peer which parts of a blob it has, cached briefly.
    async fn remote_ranges(&self, peer: EndpointId, hash: Hash) -> ChunkRanges {
        if let Some(h) = self.remote_have.lock().unwrap().get(&(hash, peer))
            && h.at.elapsed() < Duration::from_secs(1)
        {
            return h.ranges.clone();
        }
        let ask = async {
            let conn = self.connect(peer).await.ok()?;
            let stream = self.store.remote().observe(conn, ObserveRequest::new(hash));
            tokio::pin!(stream);
            stream.next().await?.ok()
        };
        let ranges = match timeout(Duration::from_secs(2), ask).await {
            Ok(Some(b)) => b.ranges,
            _ => ChunkRanges::empty(),
        };
        let mut cache = self.remote_have.lock().unwrap();
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert((hash, peer), RemoteHave { at: Instant::now(), ranges: ranges.clone() });
        ranges
    }

    async fn fetch_from(&self, peer: EndpointId, hash: Hash, piece: u64, size: u64) -> Result<()> {
        let range = piece_range(piece, size);
        let want = ChunkRanges::bytes(range.clone());
        let start = Instant::now();
        let attempt = || async {
            let conn = self.connect(peer).await?;
            let req = GetRequest::blob_ranges(hash, want.clone());
            let mut progress = self.store.remote().execute_get(conn, req).stream();
            loop {
                match timeout(STALL, progress.next()).await.context("transfer stalled")? {
                    Some(GetProgressItem::Progress(_)) => {}
                    Some(GetProgressItem::Done(_)) => break,
                    Some(GetProgressItem::Error(e)) => return Err(e.into()),
                    None => bail!("transfer ended early"),
                }
            }
            if !want.is_subset(&self.have(hash).await?.ranges) {
                bail!("peer did not have the piece");
            }
            anyhow::Ok(())
        };
        // A failure of our own store says nothing about the peer.
        let ours = |e: &anyhow::Error| matches!(e.downcast_ref(), Some(GetError::LocalFailure { .. }));
        let mut attempts = 1;
        let res = loop {
            match attempt().await {
                Err(e) if ours(&e) && attempts < STORE_TRIES => {
                    tokio::time::sleep(store_pause(attempts)).await;
                    attempts += 1;
                }
                r => break r,
            }
        };
        match &res {
            Ok(()) => {
                let mut stats = self.stats.lock().unwrap();
                let s = stats.entry(peer).or_default();
                let t = start.elapsed().as_secs_f64();
                s.secs = if s.secs == 0.0 { t } else { s.secs * 0.8 + t * 0.2 };
                s.bytes += range.end - range.start;
                s.failures = 0;
                s.retry_at = None;
            }
            Err(e) => {
                tracing::debug!(peer = %peer.fmt_short(), piece, "piece failed: {e:#}");
                if !ours(e) {
                    self.punish(peer);
                }
            }
        }
        res
    }
}

/// Counts a request against a peer, even if the request gets cancelled.
struct Slot(Arc<Swarm>, EndpointId);

impl Slot {
    fn new(swarm: &Arc<Swarm>, peer: EndpointId) -> Self {
        swarm.stats.lock().unwrap().entry(peer).or_default().inflight += 1;
        Self(swarm.clone(), peer)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(s) = self.0.stats.lock().unwrap().get_mut(&self.1) {
            s.inflight -= 1;
        }
    }
}

async fn wait_piece(mut rx: watch::Receiver<Outcome>) -> Result<()> {
    let out = rx.wait_for(Option::is_some).await.map_err(|_| anyhow!("fetch aborted"))?.clone();
    out.expect("waited for Some").map_err(|e| anyhow!(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_download_tracks_verified_bytes_and_removes_finished_work() {
        let active = Downloads::default();
        let hash = Hash::new(b"download");
        let total = PIECE + 37;
        active.lock().unwrap().insert(0, (hash, DownloadProgress { id: 0, verified: PIECE, total }));

        let download = Download { active: &active, id: 0 };
        download.verified(37);
        assert_eq!(active.lock().unwrap()[&0].1.verified, total);

        drop(download);
        assert!(active.lock().unwrap().is_empty());
    }

    async fn open(name: &str) -> (std::path::PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("puddle-{name}-{:016x}", rand::random::<u64>()));
        (dir.clone(), iroh_blobs::store::fs::FsStore::load(&dir).await.unwrap().into())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_listing_over_the_limit_is_refused_even_if_it_is_stored_here() {
        let (dir, store) = open("small").await;
        let hash = store.blobs().add_bytes(vec![7; 2 << 20]).await.unwrap().hash;
        let ep = Endpoint::builder(iroh::endpoint::presets::Minimal).bind().await.unwrap();
        let swarm = Swarm::new(store.clone(), ep, Gate::default(), vec![]);
        assert!(swarm.fetch_small(hash, &[], (2 << 20) - 1).await.is_err());
        assert_eq!(swarm.fetch_small(hash, &[], 2 << 20).await.unwrap().len(), 2 << 20);
        store.shutdown().await.ok();
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_learns_the_real_size_from_the_blob() {
        use iroh::{address_lookup::memory::MemoryLookup, protocol::Router};
        let ((d1, has), (d2, wants)) = (open("has").await, open("wants").await);
        let real = 3 * PIECE;
        let a = Endpoint::builder(iroh::endpoint::presets::Minimal).bind().await.unwrap();
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(a.addr());
        let b = Endpoint::builder(iroh::endpoint::presets::Minimal).address_lookup(lookup).bind().await.unwrap();
        let from = a.id();
        let router = Router::builder(a).accept(iroh_blobs::ALPN, iroh_blobs::BlobsProtocol::new(&has, None)).spawn();
        let swarm = Swarm::new(wants.clone(), b, Gate::default(), iroh_blobs::ALPN.to_vec());
        // Many list it, and only the last has it.
        let claims: Vec<_> = (0..20).map(|_| iroh::SecretKey::generate().public()).collect();
        swarm.set_providers(Arc::new(move |_| (claims.clone(), vec![from])));
        let hash = has.blobs().add_bytes(vec![9; real as usize]).await.unwrap().hash;
        assert_eq!(swarm.proven_size(hash).await.unwrap(), Some(real));
        swarm.set_providers(Arc::new(move |_| (vec![from], vec![])));
        for (i, claim) in [0, PIECE, real + 1, 9 * PIECE, 1 << 50].into_iter().enumerate() {
            let hash = has.blobs().add_bytes(vec![i as u8; real as usize]).await.unwrap().hash;
            let copy = |size| timeout(Duration::from_secs(20), swarm.fetch_all(hash, size, || true));
            // With a size that is close the copy can succeed at once.
            if let Err(e) = copy(claim).await.expect("timed out") {
                assert_eq!(e.downcast_ref::<WrongSize>().map(|w| w.0), Some(real), "claimed {claim}: {e:#}");
                copy(real).await.unwrap().unwrap();
            }
            assert_eq!(wants.blobs().get_bytes(hash).await.unwrap().len() as u64, real);
            copy(claim).await.unwrap().unwrap();
        }
        router.shutdown().await.ok();
        for s in [has, wants] { s.shutdown().await.ok(); }
        for d in [d1, d2] { std::fs::remove_dir_all(d).ok(); }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_listing_is_fetched_from_a_device_that_started_again() {
        use iroh::{address_lookup::memory::MemoryLookup, endpoint::{QuicTransportConfig, presets::Minimal}, protocol::Router};
        let ((d1, has), (d2, wants)) = (open("again-has").await, open("again-wants").await);
        let key = iroh::SecretKey::generate();
        let lookup = MemoryLookup::new();
        let brief = QuicTransportConfig::builder().max_idle_timeout(Some(Duration::from_secs(2).try_into().unwrap())).build();
        let b = Endpoint::builder(Minimal).address_lookup(lookup.clone()).transport_config(brief).bind().await.unwrap();
        let swarm = Swarm::new(wants.clone(), b, Gate::default(), iroh_blobs::ALPN.to_vec());
        let add = async |n| has.blobs().add_bytes(vec![n; 1000]).await.unwrap().hash;
        let (first, second) = (add(1).await, add(2).await);
        // In a runtime of its own, which ends as a killed process does: nobody is told.
        let old = std::thread::spawn({
            let (key, has, lookup) = (key.clone(), has.clone(), lookup.clone());
            move || {
                let life = tokio::runtime::Runtime::new().unwrap();
                let router = life.block_on(async {
                    let a = Endpoint::builder(Minimal).secret_key(key).bind().await.unwrap();
                    lookup.add_endpoint_info(a.addr());
                    Router::builder(a).accept(iroh_blobs::ALPN, iroh_blobs::BlobsProtocol::new(&has, None)).spawn()
                });
                std::mem::forget(router);
                life
            }
        }).join().unwrap();
        assert_eq!(swarm.fetch_small(first, &[key.public()], 1000).await.unwrap(), [1; 1000]);
        old.shutdown_background();
        let a = Endpoint::builder(Minimal).secret_key(key.clone()).bind().await.unwrap();
        lookup.set_endpoint_info(a.addr());
        let router = Router::builder(a).accept(iroh_blobs::ALPN, iroh_blobs::BlobsProtocol::new(&has, None)).spawn();
        let got = timeout(Duration::from_secs(20), swarm.fetch_small(second, &[key.public()], 1000)).await.unwrap();
        assert_eq!(got.unwrap(), [2; 1000], "given up with the old connection");
        router.shutdown().await.ok();
        for s in [has, wants] { s.shutdown().await.ok(); }
        for d in [d1, d2] { std::fs::remove_dir_all(d).ok(); }
    }

    /// The store fails calls beyond ten waiting for one blob, and a kernel reads ahead with more.
    #[tokio::test(flavor = "multi_thread")]
    async fn many_reads_of_one_file_at_once() {
        let dir = std::env::temp_dir().join(format!("puddle-reads-{:016x}", rand::random::<u64>()));
        let store: Store = iroh_blobs::store::fs::FsStore::load(&dir).await.unwrap().into();
        let data = vec![7; 4 * PIECE as usize];
        let hash = store.blobs().add_bytes(data).await.unwrap().hash;
        let ep = Endpoint::builder(iroh::endpoint::presets::Minimal).bind().await.unwrap();
        let swarm = Swarm::new(store.clone(), ep, Gate::default(), vec![]);
        let mut reads = JoinSet::new();
        for i in 0..400 {
            let swarm = swarm.clone();
            let at = i % 4 * PIECE;
            reads.spawn(async move { swarm.read(hash, 4 * PIECE, at..at + 16384).await });
        }
        while let Some(read) = reads.join_next().await {
            assert_eq!(read.unwrap().unwrap().len(), 16384);
        }
        store.shutdown().await.ok();
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn missing_pieces() {
        let size = 3 * PIECE + 5;
        let have = ChunkRanges::bytes(PIECE..2 * PIECE);
        assert_eq!(missing(&have, 0..size, size), vec![0, 2, 3]);
        assert_eq!(missing(&have, PIECE + 1..PIECE + 9, size), Vec::<u64>::new());
        assert_eq!(missing(&have, 2 * PIECE - 1..2 * PIECE + 1, size), vec![2]);
        assert_eq!(missing(&have, 5..5, size), Vec::<u64>::new());
        assert_eq!(piece_range(3, size), 3 * PIECE..size);
    }
}
