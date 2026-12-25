//! The daemon: shares a folder, keeps the index in sync, replicates and evicts.
pub mod tags;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ops::Range,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey,
    address_lookup::memory::MemoryLookup, endpoint::{QuicTransportConfig, presets}, protocol::Router,
};
use iroh_blobs::{
    BlobFormat, BlobsProtocol, Hash, HashAndFormat,
    api::{
        Store,
        blobs::{AddPathOptions, ImportMode},
    },
    store::{
        GcConfig,
        fs::{FsStore, options::Options},
    },
};
use iroh_gossip::{Event, Gossip, GossipSender, TopicId};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::{
    config::{Config, Ticket, write_private},
    index::{Announcement, FileEntry, GossipMsg, Holds, Kind, Node, Peer, Signed, Tree},
    swarm::Swarm,
};

const HEARTBEAT: Duration = Duration::from_secs(10);
pub const OFFLINE_AFTER: Duration = Duration::from_secs(35);
/// Larger sizes in a listing can only be nonsense.
const MAX_FILE: u64 = 1 << 50;
const MAX_LISTING: u64 = 64 << 20;
/// Cached blobs read this recently are never evicted.
const RECENT: Duration = Duration::from_secs(60);

pub struct Settings {
    pub home: PathBuf,
    pub share: PathBuf,
    pub name: String,
    pub cache: u64,
    pub replicas: usize,
    pub relay: RelayMode,
    /// Only use addresses from the ticket and from other members.
    pub no_discovery: bool,
}

/// A shared file as last seen on disk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Local {
    size: u64,
    mtime_ns: u128,
    hash: Hash,
}

#[derive(Default)]
struct State {
    own: BTreeMap<String, Local>,
    /// Blobs of other peers kept here, with bytes stored and completeness.
    cache: HashMap<Hash, CacheItem>,
    peers: HashMap<EndpointId, Peer>,
    replicas: tags::Replicas,
    deleted: Vec<tags::Deletion>,
    /// Newest sequence number being processed per peer.
    pending: HashMap<EndpointId, u64>,
}

#[derive(Clone)]
struct CacheItem {
    bytes: u64,
    complete: bool,
    used: Instant,
}

pub struct Core {
    pub set: Settings,
    key: SecretKey,
    ticket: Ticket,
    pool: [u8; 32],
    ep: Endpoint,
    lookup: MemoryLookup,
    store: Store,
    swarm: Arc<Swarm>,
    gossip: GossipSender,
    state: RwLock<State>,
    cache_gate: tokio::sync::Mutex<()>,
    tree: RwLock<Arc<Tree>>,
    versions: RwLock<tags::Versions>,
    pub mount_gate: tokio::sync::RwLock<()>,
    /// Every file node served so far, so open files survive index changes.
    seen: Mutex<HashMap<u64, Node>>,
    /// Replications that failed recently, so one bad file cannot block the rest.
    skip: Mutex<HashMap<Hash, Instant>>,
    dirty: Notify,
    publish: Notify,
    started: Instant,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn raw(hash: Hash) -> HashAndFormat {
    HashAndFormat { hash, format: BlobFormat::Raw }
}

fn own_tag(h: &Hash) -> String {
    format!("own/{}", h.to_hex())
}

fn cache_tag(h: &Hash) -> String {
    format!("cache/{}", h.to_hex())
}

pub async fn start(cfg: Config, set: Settings) -> Result<(Arc<Core>, Router)> {
    let blobs_dir = set.home.join("blobs");
    std::fs::create_dir_all(&blobs_dir)?;
    let mut opts = Options::new(&blobs_dir);
    opts.gc = Some(GcConfig { interval: Duration::from_secs(30), add_protected: None });
    let store: Store = FsStore::load_with_opts(blobs_dir.join("blobs.db"), opts)
        .await
        .context("opening the blob store (is another kfs using this --home?)")?
        .into();

    // No central directory: addresses come from the ticket, from other members,
    // from the local network, and from the BitTorrent mainline DHT.
    let lookup = MemoryLookup::new();
    for p in &cfg.ticket.peers {
        lookup.add_endpoint_info(p.clone());
    }
    let mut b = Endpoint::builder(presets::Minimal)
        .secret_key(cfg.key.clone())
        // Notice vanished peers in seconds rather than half a minute.
        .transport_config(
            QuicTransportConfig::builder()
                .max_idle_timeout(Some(Duration::from_secs(10).try_into()?))
                .keep_alive_interval(Duration::from_secs(3))
                .build(),
        )
        .relay_mode(set.relay.clone())
        .address_lookup(lookup.clone());
    if !set.no_discovery {
        b = b
            .address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder())
            .address_lookup(iroh_mainline_address_lookup::DhtAddressLookup::builder());
    }
    let ep = b.bind().await.map_err(|e| anyhow::anyhow!("binding: {e}"))?;

    let blob_alpn = cfg.ticket.alpn("blobs");
    let gossip_alpn = cfg.ticket.alpn("gossip");
    let gossip = Gossip::builder().alpn(&gossip_alpn).max_message_size(8192).spawn(ep.clone());
    let router = Router::builder(ep.clone())
        .accept(&blob_alpn, BlobsProtocol::new(&store, None))
        .accept(&gossip_alpn, gossip.clone())
        .spawn();
    let swarm = Swarm::new(store.clone(), ep.clone(), blob_alpn);

    let pool = cfg.ticket.derive("pool-id");
    let topic = TopicId::from_bytes(cfg.ticket.derive("topic"));
    let known: Vec<Signed> = std::fs::read(set.home.join("peers.bin"))
        .ok()
        .and_then(|b| postcard::from_bytes(&b).ok())
        .unwrap_or_default();
    let mut boot: HashSet<EndpointId> = cfg.ticket.peers.iter().map(|p| p.id).collect();
    for a in known.iter().filter_map(|s| s.open(&pool).ok()) {
        lookup.add_endpoint_info(a.addr.clone());
        boot.insert(a.addr.id);
    }
    boot.remove(&ep.id());
    let topic = gossip.subscribe(topic, boot.into_iter().collect()).await?;
    let (sender, mut events) = topic.split();

    let core = Arc::new(Core {
        set,
        key: cfg.key,
        ticket: cfg.ticket,
        pool,
        ep,
        lookup,
        store,
        swarm: swarm.clone(),
        gossip: sender,
        state: Default::default(),
        cache_gate: Default::default(),
        versions: Default::default(),
        mount_gate: Default::default(),
        tree: RwLock::new(Arc::new(Tree::empty())),
        seen: Default::default(),
        skip: Default::default(),
        dirty: Notify::new(),
        publish: Notify::new(),
        started: Instant::now(),
    });
    let weak = Arc::downgrade(&core);
    swarm.set_providers(Arc::new(move |h| {
        weak.upgrade().map(|c| c.providers(h)).unwrap_or_default()
    }));
    core.load_local().await?;
    if !core.is_global() {
        core.start_tags().await?;
        if core.set.replicas > 0 {
            core.restore_replicas().await?;
            spawn_loop(&core, |c| async move { c.replicate_tags().await });
        }
    }
    for s in known {
        core.accept(s, false, vec![]);
    }

    let c = core.clone();
    tokio::spawn(async move {
        while let Some(ev) = events.next().await {
            match ev {
                Ok(Event::Received(m)) => match postcard::from_bytes(&m.content) {
                    Ok(GossipMsg::Live(s)) => c.accept(s, true, vec![m.delivered_from]),
                    Ok(GossipMsg::Stored(s)) => c.accept(s, false, vec![m.delivered_from]),
                    Err(e) => tracing::debug!("bad gossip message: {e}"),
                },
                Ok(Event::NeighborUp(_)) => {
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
        if !c.ep.is_closed() {
            tracing::error!("gossip stopped; restart kfs to reconnect");
        }
    });
    if core.is_global() {
        let dht = n0_mainline::Dht::client()?;
        spawn_loop(&core, |c| async move {
            crate::rendezvous::run(dht, c.ep.id(), &c.gossip).await;
        });
    }
    spawn_loop(&core, |c| async move { c.scan_loop().await });
    spawn_loop(&core, |c| async move { c.publish_loop().await });
    spawn_loop(&core, |c| async move { c.tree_loop().await });
    spawn_loop(&core, |c| async move { c.rejoin_loop(&ticket_peers(&c)).await });
    spawn_loop(&core, |c| async move { c.storage_loop().await });
    Ok((core, router))
}

fn ticket_peers(c: &Core) -> Vec<EndpointId> {
    c.ticket.peers.iter().map(|p| p.id).filter(|p| *p != c.ep.id()).collect()
}

fn spawn_loop<F: Future<Output = ()> + Send + 'static>(c: &Arc<Core>, f: impl FnOnce(Arc<Core>) -> F) {
    tokio::spawn(f(c.clone()));
}

impl Core {
    pub fn is_global(&self) -> bool {
        self.ticket.is_global()
    }

    pub fn node(&self, ino: u64) -> Option<Node> {
        if let Some(tree) = self.checkout() {
            return tree.nodes.get(&ino).cloned();
        }
        let tree = self.tree.read().unwrap().clone();
        if let Some(n) = tree.nodes.get(&ino) {
            return Some(n.clone());
        }
        self.seen.lock().unwrap().get(&ino).cloned()
    }

    pub async fn read(&self, hash: Hash, size: u64, range: Range<u64>) -> Result<Vec<u8>> {
        self.keep(hash).await?;
        self.swarm.read(hash, size, range).await
    }

    /// Register a remote blob as cached before its first byte arrives, so garbage
    /// collection leaves it alone and others learn we have parts of it.
    async fn keep(&self, hash: Hash) -> Result<()> {
        {
            let mut st = self.state.write().unwrap();
            if let Some(c) = st.cache.get_mut(&hash) {
                c.used = Instant::now();
                return Ok(());
            }
            if st.own.values().any(|l| l.hash == hash) {
                return Ok(());
            }
        }
        let _gate = self.cache_gate.lock().await;
        self.store.tags().set(cache_tag(&hash), raw(hash)).await?;
        let item = CacheItem { bytes: 0, complete: false, used: Instant::now() };
        self.state.write().unwrap().cache.entry(hash).or_insert(item);
        self.publish.notify_one();
        Ok(())
    }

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
            return;
        }
        {
            let mut st = self.state.write().unwrap();
            let newest = st.peers.get(&id).map_or(0, |p| p.ann.seq);
            if a.seq <= newest.max(st.pending.get(&id).copied().unwrap_or(0)) {
                return;
            }
            if let Some(p) = st.peers.get_mut(&id)
                && p.ann.files == a.files
                && p.ann.holds == a.holds
            {
                let was_online = p.online();
                p.ann = a.clone();
                p.signed = s;
                if live {
                    p.last_seen = Some(Instant::now());
                    if !was_online {
                        self.dirty.notify_one();
                    }
                }
                self.lookup.add_endpoint_info(a.addr);
                return;
            }
            st.pending.insert(id, a.seq);
        }
        self.lookup.add_endpoint_info(a.addr.clone());
        let this = self.clone();
        tokio::spawn(async move {
            let seq = a.seq;
            let res = this.load_listings(&a, via).await;
            let mut relay = None;
            {
                let mut st = this.state.write().unwrap();
                if st.pending.get(&id) == Some(&seq) {
                    st.pending.remove(&id);
                }
                match res {
                    Ok((files, mut holds)) => {
                        if !this.is_global() {
                            if let Err(e) = this.merge_deletions(&mut st, &holds.deleted) {
                                tracing::warn!("saving tag deletions: {e:#}");
                                return;
                            }
                            tags::filter(&mut holds.tags, &holds.owners, &st.deleted);
                        }
                        let old = st.peers.get(&id);
                        if old.is_none_or(|p| p.ann.seq < seq) {
                            let seen = old.and_then(|p| p.last_seen);
                            if !live {
                                relay = Some(s.clone());
                            }
                            let peer = Peer {
                                ann: a,
                                signed: s,
                                files,
                                complete: holds.complete.into_iter().collect(),
                                tags: holds.tags,
                                owners: holds.owners,
                                partial: holds.partial.into_iter().collect(),
                                last_seen: if live { Some(Instant::now()) } else { seen },
                            };
                            st.peers.insert(id, peer);
                        }
                    }
                    // The next heartbeat carries a newer seq and triggers a retry.
                    Err(e) => tracing::debug!(peer = %id.fmt_short(), "listing unavailable: {e:#}"),
                }
            }
            this.dirty.notify_one();
            if let Some(s) = relay {
                this.relay(s).await;
            }
        });
    }

    async fn load_listings(&self, a: &Announcement, via: Vec<EndpointId>) -> Result<(Vec<FileEntry>, Holds)> {
        let mut from = vec![a.addr.id];
        from.extend(via.into_iter().filter(|v| *v != a.addr.id));
        let mut out = Vec::new();
        for (kind, hash) in [("files", a.files), ("holds", a.holds)] {
            let _guard = self.store.tags().temp_tag(raw(hash)).await?;
            out.push(self.swarm.fetch_small(hash, &from, MAX_LISTING).await?);
            self.store.tags().set(format!("meta/{}/{kind}", a.addr.id), raw(hash)).await?;
        }
        let mut files: Vec<FileEntry> = postcard::from_bytes(&out[0])?;
        files.retain(|f| f.size <= MAX_FILE && crate::index::path_ok(&f.path));
        // Older members publish only the two hash vectors.
        let ((complete, partial), tail) = postcard::take_from_bytes(&out[1])?;
        let (tags, tail) = if tail.is_empty() { (BTreeMap::new(), tail) } else { postcard::take_from_bytes(tail)? };
        let (owners, deleted) = if tail.is_empty() || self.is_global() {
            (BTreeMap::new(), Vec::new())
        } else {
            postcard::from_bytes(tail)?
        };
        Ok((files, Holds { complete, partial, tags, owners, deleted }))
    }

    // ---- sharing the local folder ----

    /// Restore what this node already stores.
    async fn load_local(&self) -> Result<()> {
        let saved: BTreeMap<String, Local> = std::fs::read(self.set.home.join("files-index.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut own = BTreeMap::new();
        for (path, l) in saved {
            if self.store.blobs().has(l.hash).await? {
                own.insert(path, l);
            }
        }
        let mut cache = HashMap::new();
        let tags = self.store.tags().list_prefix("cache/").await?;
        tokio::pin!(tags);
        while let Some(t) = tags.next().await {
            let hash = t?.hash;
            let b = self.store.blobs().observe(hash).await?;
            let item = CacheItem { bytes: b.total_bytes(), complete: b.is_complete(), used: Instant::now() };
            cache.insert(hash, item);
        }
        let mut st = self.state.write().unwrap();
        st.own = own;
        st.cache = cache;
        drop(st);
        self.dirty.notify_one();
        Ok(())
    }

    async fn scan_loop(&self) {
        let mut previous = HashMap::new();
        loop {
            let root = self.set.share.clone();
            match tokio::task::spawn_blocking(move || scan(&root)).await {
                Ok(Ok(found)) => {
                    self.import(&found, &previous).await;
                    previous = found;
                }
                // Never treat an unreadable folder as "everything was deleted".
                Ok(Err(e)) => tracing::warn!("cannot scan the shared folder: {e:#}"),
                Err(e) => tracing::warn!("scan: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn import(&self, found: &HashMap<String, (u64, u128)>, previous: &HashMap<String, (u64, u128)>) {
        let own = self.state.read().unwrap().own.clone();
        let mut changed = false;
        for (path, meta) in found {
            if own.get(path).is_some_and(|l| (l.size, l.mtime_ns) == *meta) {
                continue;
            }
            // Wait until a file is unchanged for one full scan: it may still be
            // in the middle of being copied into the folder.
            if previous.get(path) != Some(meta) {
                continue;
            }
            match self.import_one(path, *meta).await {
                Ok(Some(l)) => {
                    self.state.write().unwrap().own.insert(path.clone(), l);
                    changed = true;
                    self.publish.notify_one();
                    self.dirty.notify_one();
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(path, "cannot share file: {e:#}"),
            }
        }
        {
            let mut st = self.state.write().unwrap();
            let before = st.own.len();
            st.own.retain(|p, _| found.contains_key(p));
            changed |= st.own.len() != before;
        }
        if !changed {
            return;
        }
        let (now, json) = {
            let st = self.state.read().unwrap();
            let now: HashSet<Hash> = st.own.values().map(|l| l.hash).collect();
            (now, serde_json::to_vec(&st.own).expect("serializes"))
        };
        if let Err(e) = write_private(&self.set.home.join("files-index.json"), &json) {
            tracing::warn!("saving the share list: {e:#}");
        }
        for l in own.values().filter(|l| !now.contains(&l.hash)) {
            self.store.tags().delete(own_tag(&l.hash)).await.ok();
        }
        self.publish.notify_one();
        self.dirty.notify_one();
    }

    async fn import_one(&self, path: &str, meta: (u64, u128)) -> Result<Option<Local>> {
        let full = self.set.share.join(path);
        // Copy mode uses an APFS clone: an instant snapshot sharing the same disk
        // blocks, so later edits cannot corrupt what peers are downloading.
        let opts = AddPathOptions { path: full.clone(), format: BlobFormat::Raw, mode: ImportMode::Copy };
        let tag = self.store.blobs().add_path_with_opts(opts).temp_tag().await?;
        let hash = tag.hash();
        let size = self.store.blobs().observe(hash).await?.size();
        if stat(&std::fs::symlink_metadata(&full)?) != meta || size != meta.0 {
            return Ok(None); // changed while importing; the next scan retries
        }
        self.store.tags().set(own_tag(&hash), raw(hash)).await?;
        Ok(Some(Local { size, mtime_ns: meta.1, hash }))
    }

    // ---- announcing ----

    async fn publish_loop(&self) {
        let mut last: Option<(Vec<FileEntry>, Holds, Hash, Hash)> = None;
        loop {
            if let Err(e) = self.publish_once(&mut last).await {
                tracing::warn!("announcing: {e:#}");
            }
            tokio::select! {
                _ = self.publish.notified() => tokio::time::sleep(Duration::from_millis(500)).await,
                _ = tokio::time::sleep(HEARTBEAT) => {}
            }
        }
    }

    async fn publish_once(&self, last: &mut Option<(Vec<FileEntry>, Holds, Hash, Hash)>) -> Result<()> {
        self.refresh_cache().await?;
        let (files, holds) = {
            let st = self.state.read().unwrap();
            let files: Vec<_> = st
                .own
                .iter()
                .map(|(path, l)| FileEntry {
                    path: path.clone(),
                    size: l.size,
                    mtime: (l.mtime_ns / 1_000_000) as u64,
                    hash: l.hash,
                })
                .collect();
            let mut complete: HashSet<Hash> = st.own.values().map(|l| l.hash).collect();
            complete.extend(st.cache.iter().filter(|(_, c)| c.complete).map(|(h, _)| *h));
            let versions = self.versions.read().unwrap();
            complete.extend(&versions.pinned);
            let mut holds = Holds {
                owners: st.replicas.owners.iter().map(|(n,id)| (n.clone(),*id))
                    .chain(versions.local.keys().map(|n| (n.clone(),self.ep.id()))).collect(),
                deleted: st.deleted.clone(),
                tags: st.replicas.names.iter().chain(&versions.local).map(|(n,h)| (n.clone(),*h)).collect(),
                partial: st.cache.iter().filter(|(_, c)| !c.complete).map(|(h, _)| *h).collect(),
                complete: complete.into_iter().collect(),
            };
            holds.complete.sort_by_key(|h| *h.as_bytes());
            holds.partial.sort_by_key(|h| *h.as_bytes());
            (files, holds)
        };
        let unchanged = last.as_ref().filter(|l| l.0 == files && l.1 == holds).map(|l| (l.2, l.3));
        let (fh, hh) = match unchanged {
            Some(x) => x,
            None => {
                let id = self.ep.id();
                let mut hashes = Vec::new();
                for (kind, bytes) in
                    [("files", postcard::to_stdvec(&files)?), ("holds", postcard::to_stdvec(&holds)?)]
                {
                    let tag = format!("meta/{id}/{kind}");
                    hashes.push(self.store.blobs().add_bytes(bytes).with_named_tag(tag).await?.hash);
                }
                *last = Some((files, holds, hashes[0], hashes[1]));
                (hashes[0], hashes[1])
            }
        };
        let ann = Announcement {
            addr: self.addr(),
            name: self.set.name.clone(),
            seq: now_ms(),
            files: fh,
            holds: hh,
            free: self.free(),
        };
        let msg = GossipMsg::Live(Signed::new(&ann, &self.key, &self.pool));
        self.gossip.broadcast(postcard::to_stdvec(&msg)?.into()).await?;
        Ok(())
    }

    fn addr(&self) -> EndpointAddr {
        let a = self.ep.addr();
        EndpointAddr::from_parts(a.id, a.addrs.into_iter().take(24))
    }

    /// Gossip can lose every neighbor (sleep, network change): keep redialing.
    async fn rejoin_loop(&self, ticket_peers: &[EndpointId]) {
        loop {
            tokio::time::sleep(HEARTBEAT).await;
            let peers: HashSet<_> = {
                let st = self.state.read().unwrap();
                if st.peers.values().any(Peer::online) {
                    continue;
                }
                ticket_peers.iter().chain(st.peers.keys()).copied().collect()
            };
            if !peers.is_empty() {
                self.gossip.join_peers(peers.into_iter().collect()).await.ok();
            }
        }
    }

    // ---- merged view ----

    async fn tree_loop(&self) {
        let mut online = HashSet::new();
        let mut saved = Instant::now();
        loop {
            let forced = tokio::select! {
                _ = self.dirty.notified() => true,
                _ = tokio::time::sleep(Duration::from_secs(3)) => false,
            };
            let now_online: HashSet<EndpointId> = {
                let st = self.state.read().unwrap();
                st.peers.iter().filter(|(_, p)| p.online()).map(|(id, _)| *id).collect()
            };
            if forced || now_online != online {
                online = now_online;
                self.rebuild();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if saved.elapsed() > Duration::from_secs(5) {
                saved = Instant::now();
                self.save_peers();
            }
        }
    }

    pub fn save_peers(&self) {
        let known: Vec<Signed> =
            self.state.read().unwrap().peers.values().map(|p| p.signed.clone()).collect();
        let bytes = postcard::to_stdvec(&known).expect("serializes");
        if let Err(e) = write_private(&self.set.home.join("peers.bin"), &bytes) {
            tracing::warn!("saving peers: {e:#}");
        }
    }

    /// Show a file while somebody online (or this Mac) has all of it.
    fn entries(&self) -> Vec<FileEntry> {
        let st = self.state.read().unwrap();
        let mut avail: HashSet<Hash> = st.own.values().map(|l| l.hash).collect();
        avail.extend(st.cache.iter().filter(|(_, c)| c.complete).map(|(h, _)| *h));
        for p in st.peers.values().filter(|p| p.online()) {
            avail.extend(p.complete.iter().copied());
        }
        let own = st.own.iter().map(|(path, l)| FileEntry {
            path: path.clone(),
            size: l.size,
            mtime: (l.mtime_ns / 1_000_000) as u64,
            hash: l.hash,
        });
        let theirs = st.peers.values().flat_map(|p| p.files.iter().cloned());
        own.chain(theirs).filter(|e| avail.contains(&e.hash)).collect()
    }

    fn rebuild(&self) {
        let entries = self.entries();
        let prev = self.tree.read().unwrap().clone();
        let next = Arc::new(Tree::build(&entries, &prev, now_ms()));
        {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() > 1_000_000 {
                seen.clear();
            }
            for (id, n) in &prev.nodes {
                if matches!(n.kind, Kind::File { .. }) && !next.nodes.contains_key(id) {
                    seen.insert(*id, n.clone());
                }
            }
        }
        *self.tree.write().unwrap() = next;
    }

    // ---- storage ----

    /// Refresh how much of each incomplete cached blob has arrived.
    async fn refresh_cache(&self) -> Result<()> {
        let open: Vec<Hash> = {
            let st = self.state.read().unwrap();
            st.cache.iter().filter(|(_, c)| !c.complete).map(|(h, _)| *h).collect()
        };
        for h in open {
            let b = self.store.blobs().observe(h).await?;
            if let Some(c) = self.state.write().unwrap().cache.get_mut(&h) {
                c.bytes = b.total_bytes();
                c.complete = b.is_complete();
                if c.complete {
                    self.dirty.notify_one();
                }
            }
        }
        Ok(())
    }

    fn cache_used(&self) -> u64 {
        self.state.read().unwrap().cache.values().map(|c| c.bytes).sum()
    }

    fn free(&self) -> u64 {
        if self.set.replicas == 0 { 0 } else { self.set.cache.saturating_sub(self.cache_used()) }
    }

    async fn storage_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if let Err(e) = self.evict().await {
                tracing::warn!("evicting: {e:#}");
            }
            if let Some((hash, size)) = self.next_replica() {
                let res = async {
                    self.keep(hash).await?;
                    self.swarm.fetch_all(hash, size).await
                };
                match res.await {
                    Ok(()) => tracing::info!(hash = %hash.fmt_short(), size, "replicated"),
                    Err(e) => {
                        tracing::debug!(hash = %hash.fmt_short(), "replication: {e:#}");
                        self.skip.lock().unwrap().insert(hash, Instant::now());
                    }
                }
                self.publish.notify_one();
            }
        }
    }

    /// Drop blobs nobody lists any more, then the least recently used ones while
    /// over budget, starting with those other peers also have.
    async fn evict(&self) -> Result<()> {
        self.refresh_cache().await?;
        let _gate = self.cache_gate.lock().await;
        let drop: Vec<Hash> = {
            let st = self.state.read().unwrap();
            let listed: HashSet<Hash> =
                st.peers.values().flat_map(|p| p.files.iter().map(|f| f.hash)).collect();
            let mut used: u64 = st.cache.values().map(|c| c.bytes).sum();
            let mut idle: Vec<_> = st.cache.iter()
                .filter(|(h, c)| !st.replicas.pins.contains(*h) && c.used.elapsed() > RECENT)
                .collect();
            idle.sort_by_key(|(h, c)| {
                let elsewhere = st.peers.values().any(|p| p.online() && p.complete.contains(*h));
                (listed.contains(*h), !elsewhere, c.used)
            });
            idle.into_iter()
                .take_while(|(h, c)| {
                    let go = !listed.contains(*h) || used > self.set.cache;
                    used = used.saturating_sub(c.bytes);
                    go
                })
                .map(|(h, _)| *h)
                .collect()
        };
        for h in drop {
            self.state.write().unwrap().cache.remove(&h);
            self.store.tags().delete(cache_tag(&h)).await?;
            self.publish.notify_one();
            self.dirty.notify_one();
        }
        Ok(())
    }

    /// Pick a file with too few copies that this node should hold. Rendezvous
    /// hashing makes peers agree on who takes which file without talking.
    fn next_replica(&self) -> Option<(Hash, u64)> {
        // Let the index settle first, or everything looks under-replicated.
        if self.set.replicas == 0 || self.started.elapsed() < Duration::from_secs(12) {
            return None;
        }
        let (me, free) = (self.ep.id(), self.free());
        let skip = {
            let mut skip = self.skip.lock().unwrap();
            skip.retain(|_, t| t.elapsed() < Duration::from_secs(120));
            skip.clone()
        };
        let st = self.state.read().unwrap();
        let mine: HashSet<Hash> = st
            .own
            .values()
            .map(|l| l.hash)
            .chain(st.cache.iter().filter(|(_, c)| c.complete).map(|(h, _)| *h))
            .collect();
        let online: Vec<_> = st.peers.iter().filter(|(_, p)| p.online()).collect();
        for f in st.peers.values().flat_map(|p| &p.files) {
            if mine.contains(&f.hash) || f.size > free || skip.contains_key(&f.hash) {
                continue;
            }
            let holders = online.iter().filter(|(_, p)| p.complete.contains(&f.hash)).count();
            if holders == 0 || holders >= self.set.replicas {
                continue;
            }
            let score = |id: &EndpointId| *blake3::hash(&[f.hash.as_bytes().as_slice(), id.as_bytes()].concat()).as_bytes();
            let my = score(&me);
            let ahead = online
                .iter()
                .filter(|(id, p)| !p.complete.contains(&f.hash) && p.ann.free >= f.size && score(id) > my)
                .count();
            if ahead < self.set.replicas - holders {
                return Some((f.hash, f.size));
            }
        }
        None
    }

    // ---- status ----

    /// An invite listing several members, so it works while any of them is up.
    pub fn invite(&self) -> String {
        let mut t = self.ticket.clone();
        let st = self.state.read().unwrap();
        t.peers = std::iter::once(self.addr())
            .chain(st.peers.values().filter(|p| p.online()).map(|p| p.ann.addr.clone()).take(4))
            .collect();
        t.encode()
    }

    pub fn status(&self) -> Status {
        let down = self.swarm.downloaded();
        let st = self.state.read().unwrap();
        let mut peers: Vec<_> = st
            .peers
            .iter()
            .map(|(id, p)| PeerStatus {
                id: id.fmt_short().to_string(),
                name: p.ann.name.chars().filter(|c| !c.is_control()).collect(),
                online: p.online(),
                files: p.files.len(),
                downloaded: down.get(id).copied().unwrap_or(0),
            })
            .collect();
        peers.sort_by(|a, b| (!a.online, &a.name, &a.id).cmp(&(!b.online, &b.name, &b.id)));
        Status {
            pid: std::process::id(),
            updated: now_ms(),
            pool: self.ticket.name.clone(),
            files: self.tree.read().unwrap().file_count(),
            shared: st.own.len(),
            cached: st.cache.values().map(|c| c.bytes).sum(),
            cache_limit: self.set.cache,
            peers,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Status {
    pub pid: u32,
    pub updated: u64,
    pub pool: String,
    pub files: usize,
    pub shared: usize,
    pub cached: u64,
    pub cache_limit: u64,
    pub peers: Vec<PeerStatus>,
}

#[derive(Serialize, Deserialize)]
pub struct PeerStatus {
    pub id: String,
    pub name: String,
    pub online: bool,
    pub files: usize,
    pub downloaded: u64,
}

fn stat(m: &std::fs::Metadata) -> (u64, u128) {
    let t = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    (m.len(), t.unwrap_or_default().as_nanos())
}

/// List regular files. Hidden files and symlinks are skipped, so a link inside
/// the folder can never expose something outside it.
fn scan(root: &Path) -> Result<HashMap<String, (u64, u128)>> {
    let mut out = HashMap::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        let list = match std::fs::read_dir(&dir) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir != root => continue,
            Err(e) => return Err(e).with_context(|| dir.display().to_string()),
        };
        for entry in list {
            let entry = entry?;
            if entry.file_name().as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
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
    Ok(out)
}
