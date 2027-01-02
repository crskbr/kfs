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
            for peer in from {
                let attempt = async {
                    let conn = self.connect(*peer).await?;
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

    /// Copy a whole blob. Pieces go in random order so that peers downloading at
    /// the same time end up with different parts to trade.
    pub async fn fetch_all(self: &Arc<Self>, hash: Hash, size: u64, space: impl Fn() -> bool) -> Result<()> {
        let have = self.have(hash).await?;
        if size == 0 && !have.is_complete() {
            // Empty files have no pieces to request. Verify their content ID.
            let empty = self.store.blobs().add_bytes(Vec::<u8>::new()).temp_tag().await?;
            if empty.hash() != hash {
                bail!("invalid empty file hash");
            }
            return Ok(());
        }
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
        if !self.store.blobs().has(hash).await? {
            bail!("blob incomplete after download");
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
