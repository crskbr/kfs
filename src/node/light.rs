// SPDX-License-Identifier: MPL-2.0
//! Fetches single files with very little memory, for an iOS extension that is killed at
//! 20 MiB. It has no file list, joins no gossip and announces nothing, so it cannot
//! change the pool. It shares the blob store with the full engine: the caller holds the
//! pool lock, and what it downloads is ordinary cache to the engine that starts next.
//!
//! A large file is its chunk list, then its chunks in order. The list is read into memory,
//! so it has a budget. A chunk never is in memory whole: it goes from the store to the file
//! a part at a time.
use std::{io::Write, os::unix::fs::PermissionsExt, path::{Path, PathBuf}};

use iroh::endpoint::ConnectionError;

use super::{storage::{MAX_FILE, blob_tag}, verify::{self, Check, Spare}, *};
use crate::{chunks::{self, ChunkList}, embedded::Problem, files::Temp, gate::NOT_A_MEMBER, index::FileBody, swarm::PIECE};

/// Plaintext waited for at once.
const STEP: u64 = 16 * crypto::SEGMENT;
/// Plaintext decrypted at once.
const PART: u64 = 2 * crypto::SEGMENT;
/// Encrypted bytes requested beyond the ones being decrypted.
const AHEAD: u64 = 4 * PIECE;
/// Bytes in transit from one device. They are in memory until the store has them.
const WINDOW: u32 = 3 << 20;
/// Members asked at the same time whether they have a file.
const ASK: usize = 16;
const ANSWER: Duration = Duration::from_secs(8);
/// How long to wait for more holders once one has been found.
const OTHERS: Duration = Duration::from_millis(300);
/// Times in a row that finding holders again may lead to no progress.
const TRIES: u32 = 3;
/// Left free, since iOS and other apps need room as well.
const SPARE: u64 = 32 << 20;
/// Largest chunk list read into memory, in plaintext. It holds about 60,000 chunks, which is
/// a file of about 1 TiB.
pub const LIST_BUDGET: u64 = 4 << 20;

/// One blob of a file, in the order it is written: the whole file, or one of its chunks.
struct Blob<'a> {
    hash: Hash,
    /// Encrypted size, as the store counts it.
    sealed: u64,
    /// Plaintext size.
    plain: u64,
    key: &'a Key,
}

/// The blobs of `f` in order: the whole file, or else each chunk of its list.
fn blobs<'a>(f: &'a FileBody, list: Option<&'a ChunkList>) -> impl Iterator<Item = Blob<'a>> + 'a {
    let whole = list.is_none().then(|| Blob { hash: f.hash, sealed: f.sealed(), plain: f.len(), key: &f.key });
    whole.into_iter().chain(list.into_iter().flat_map(|l| {
        l.chunks().iter().map(|c| Blob { hash: c.hash, sealed: crypto::sealed_size(c.size), plain: c.size, key: &c.key })
    }))
}

pub struct Light {
    home: PathBuf,
    ep: Endpoint,
    store: Store,
    swarm: Arc<Swarm>,
    gate: Gate,
    /// Storage devices first: they are the most likely to be on and to have it.
    members: Vec<EndpointId>,
    /// One fetch at a time, to bound memory. The holders found are for its file only.
    turn: tokio::sync::Mutex<()>,
    /// Who the swarm may ask for each blob being fetched. Only the current blobs have an entry.
    providers: Arc<std::sync::Mutex<HashMap<Hash, Vec<EndpointId>>>>,
    /// Every member that has answered for a blob in this fetch. The next blob tries them first.
    known: std::sync::Mutex<Vec<EndpointId>>,
    /// Reads from the store that fail from now on.
    #[cfg(test)]
    fail_reads: std::sync::atomic::AtomicU32,
}

impl Light {
    /// The caller holds the pool lock until after `close`.
    pub async fn open(cfg: &Config, home: PathBuf, relay: RelayMode) -> Result<Self> {
        let (key, pool) = (cfg.key(), cfg.pool);
        ensure!(cfg.joining.is_none(), Problem::NotRunning);
        let log = Log::decode(pool, &std::fs::read(home.join("members.bin")).context("reading the member list")?)
            .context("the member list is damaged")?;
        let view = log.view();
        match view.role(&key.public()) {
            None => return Err(Problem::NotMember.into()),
            Some(Role::Storage) => return Err(Problem::StorageInvite.into()),
            Some(_) => {}
        }
        let mut members: Vec<_> = view.members.keys().copied().filter(|id| *id != key.public()).collect();
        members.sort_by_key(|id| !view.keeps_copies(id));

        let lookup = MemoryLookup::new();
        for p in &cfg.peers {
            lookup.add_endpoint_info(p.clone());
        }
        for a in saved_peers(&home).iter().flatten().filter_map(|s| s.open(&pool).ok()) {
            lookup.add_endpoint_info(a.addr);
        }
        let gate = Gate::new(alpn(&pool, "join"), alpn(&pool, "share"));
        gate.set(members.iter().copied().collect());
        // It names no protocols, so nobody can open a connection to this device.
        let ep = endpoint(&key, &lookup, relay, Discovery::default())?
            .transport_config(transport()?.receive_window(WINDOW.into()).build())
            .hooks(gate.clone())
            .bind()
            .await
            .map_err(|e| anyhow::anyhow!("binding: {e}"))?;
        // Leave collecting unused blobs to the engine, which knows what is in use.
        let store = match open_store(&home, false).await {
            Ok(store) => store,
            Err(e) => {
                ep.close().await;
                return Err(e);
            }
        };
        let swarm = Swarm::new(store.clone(), ep.clone(), gate.clone(), alpn(&pool, "blobs"));
        let providers: Arc<std::sync::Mutex<HashMap<Hash, Vec<EndpointId>>>> = Default::default();
        let table = providers.clone();
        swarm.set_providers(Arc::new(move |h| (table.lock().unwrap().get(h).cloned().unwrap_or_default(), vec![])));
        Ok(Self { home, ep, store, swarm, gate, members, turn: Default::default(), providers, known: Default::default(),
            #[cfg(test)]
            fail_reads: Default::default() })
    }

    /// Ends running fetches, and returns once the store and network are closed.
    pub async fn close(&self) {
        self.gate.tasks().cancel();
        self.gate.tasks().drained().await;
        self.ep.close().await;
        stop::close_store(&self.store).await;
    }

    /// Write the decrypted file to `destination`, which must not exist. Dropping the
    /// future cancels it. The verified pieces stay, so that another fetch continues.
    pub async fn fetch(&self, f: &FileBody, destination: &Path, progress: impl FnMut(u64, u64)) -> Result<()> {
        let fetch = self.fetch_now(f, destination, progress);
        self.gate.tasks().until_stop(fetch).await.unwrap_or_else(|| Err(Problem::Cancelled.into()))
    }

    /// Progress counts bytes of the file, not of what is stored.
    async fn fetch_now(&self, f: &FileBody, destination: &Path, mut progress: impl FnMut(u64, u64)) -> Result<()> {
        let total = f.len();
        ensure!(total <= MAX_FILE, Problem::Damaged);
        // Refused before anything is fetched: the list would not fit in the memory budget.
        ensure!(!f.is_chunked() || f.blob_size() <= LIST_BUDGET, Problem::TooLarge);
        ensure!(destination.symlink_metadata().is_err(), Problem::Exists);
        let dir = destination.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let _turn = self.turn.lock().await;
        progress(0, total);
        ensure!(room(dir, total)?, Problem::NoSpace);

        // The list comes first: nothing is known about the chunks before it.
        let list = if f.is_chunked() { Some(self.list(f).await?) } else { None };
        ensure!(room(&self.home, self.missing(f, list.as_ref()).await?)?, Problem::NoSpace);

        let (tmp, mut file) = Temp::create(dir.join(format!(".puddle-export-{:032x}", rand::random::<u128>())))
            .map_err(anyhow::Error::from)?;
        if f.exec {
            file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
        let mut plain = blake3::Hasher::new();
        let mut written = 0u64;
        {
            // Each part is written as soon as it is decrypted, and counted in the whole-file hash.
            let mut sink = |data: &[u8]| -> Result<()> {
                plain.update(data);
                file.write_all(data)?;
                written += data.len() as u64;
                progress(written, total);
                Ok(())
            };
            let mut all = blobs(f, list.as_ref()).peekable();
            while let Some(b) = all.next() {
                let next = all.peek().map(|n| (n.hash, n.sealed));
                self.blob(&b, next, &mut sink).await?;
            }
        }
        ensure!(*plain.finalize().as_bytes() == f.plain, Problem::Damaged);
        // A large file takes a while to reach the disk. Do not hold up cancelling.
        tokio::task::spawn_blocking(move || file.sync_all()).await??;
        std::fs::hard_link(&tmp.0, destination)?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Reads a chunk list into memory. Its plaintext is at most `LIST_BUDGET` bytes.
    async fn list(&self, f: &FileBody) -> Result<ChunkList> {
        let list = Blob { hash: f.hash, sealed: f.sealed(), plain: f.blob_size(), key: &f.key };
        let mut plain = Vec::with_capacity(f.blob_size() as usize);
        self.blob(&list, None, &mut |data: &[u8]| -> Result<()> {
            plain.extend_from_slice(data);
            Ok(())
        }).await?;
        chunks::decode(&plain, f.len()).map_err(|_| Problem::Damaged.into())
    }

    /// Sealed bytes of the file's blobs that are not in the store yet.
    async fn missing(&self, f: &FileBody, list: Option<&ChunkList>) -> Result<u64> {
        let mut missing = 0;
        for b in blobs(f, list) {
            if b.plain > 0 {
                let have = self.swarm.have(b.hash).await?;
                if !have.is_complete() {
                    missing += b.sealed.saturating_sub(have.total_bytes());
                }
            }
        }
        Ok(missing)
    }

    /// Fetches what is missing of one blob, and hands its plaintext to `sink` in order. The
    /// parts that are verified stay in the store, as cache, so that another fetch goes on.
    async fn blob(&self, b: &Blob<'_>, next: Option<(Hash, u64)>, sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let complete = b.plain == 0 || self.swarm.have(b.hash).await?.is_complete();
        if !complete {
            self.store.tags().set(blob_tag(&b.hash), raw(b.hash)).await?;
            self.provide(b.hash).await?;
        }
        if let Some((hash, sealed)) = next {
            self.ahead(hash, sealed).await?;
        }
        let (mut offset, mut tries, mut mended) = (0, 0, false);
        while offset < b.plain {
            let end = (offset + STEP).min(b.plain);
            let range = crypto::sealed_range(offset..end, b.plain);
            if !complete {
                self.swarm.start(b.hash, b.sealed, range.end..(range.end + AHEAD).min(b.sealed)).await?;
                if let Err(e) = self.swarm.ensure(b.hash, b.sealed, range.clone()).await {
                    tracing::debug!("fetching: {e:#}");
                    tries += 1;
                    // The disk can fill up meanwhile, which looks like a failed piece.
                    ensure!(room(&self.home, 0)?, Problem::NoSpace);
                    ensure!(tries < TRIES, Problem::Unavailable);
                    self.find(b.hash).await?;
                    continue;
                }
                tries = 0;
            }
            // In small parts: the system keeps large buffers around after they are freed.
            while offset < end {
                let part = offset..(offset + PART).min(end);
                let data = self.swarm.stored(b.hash, crypto::sealed_range(part.clone(), b.plain)).await;
                #[cfg(test)]
                let data = if self.fail_reads.fetch_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |n| n.checked_sub(1)).is_ok() { Err(anyhow::anyhow!("test")) } else { data };
                let read = data.is_ok();
                let data = match data.and_then(|data| crypto::open_range(b.key, b.plain, part.clone(), &data)) {
                    Ok(data) => data,
                    Err(_) if !mended => {
                        self.mend(b).await?;
                        mended = true;
                        continue;
                    }
                    // Only what was read can be damaged.
                    Err(_) => return Err(if read { Problem::Damaged } else { Problem::Unavailable }.into()),
                };
                sink(&data)?;
                offset = part.end;
            }
            tokio::task::yield_now().await;
        }
        self.providers.lock().unwrap().remove(&b.hash);
        Ok(())
    }

    /// Replaces a copy here that cannot be read with one from another device. It stays until the
    /// other is here in full, as in the engine. Does nothing if the copy is fine: then it is worth
    /// one more try.
    async fn mend(&self, b: &Blob<'_>) -> Result<()> {
        if !self.swarm.have(b.hash).await?.is_complete() {
            self.swarm.ensure(b.hash, b.sealed, 0..b.sealed).await.map_err(|_| Problem::Unavailable)?;
        }
        if matches!(verify::check(&self.store, b.hash).await, Ok(Check::Verified)) {
            return Ok(());
        }
        self.find(b.hash).await?;
        // The good copy, and the same once more while it is put in place.
        ensure!(room(&self.home, b.sealed.saturating_mul(2))?, Problem::NoSpace);
        let spare = Spare::open(self.home.join("tmp").join(format!("repair-{:016x}", rand::random::<u64>()))).await?;
        let result = spare.replace(&self.swarm, &self.store, b.hash, b.sealed).await;
        spare.close().await;
        result.map_err(|e| {
            tracing::debug!("replacing a damaged copy: {e:#}");
            Problem::Unavailable.into()
        })
    }

    /// Starts the first part of the next blob, so that the border between two blobs is not slow.
    async fn ahead(&self, hash: Hash, sealed: u64) -> Result<()> {
        if self.swarm.have(hash).await?.is_complete() {
            return Ok(());
        }
        self.store.tags().set(blob_tag(&hash), raw(hash)).await?;
        self.known_providers(hash);
        self.swarm.start(hash, sealed, 0..AHEAD.min(sealed)).await
    }

    /// Gives `hash` the members that have answered so far. With none yet, asks them all.
    async fn provide(&self, hash: Hash) -> Result<()> {
        if self.known.lock().unwrap().is_empty() {
            return self.find(hash).await;
        }
        self.known_providers(hash);
        Ok(())
    }

    fn known_providers(&self, hash: Hash) {
        let known = self.known.lock().unwrap().clone();
        if !known.is_empty() {
            self.providers.lock().unwrap().insert(hash, known);
        }
    }

    /// Nobody announces to us what they hold, so ask, and use whoever answers.
    async fn find(&self, hash: Hash) -> Result<()> {
        let mut asks = n0_future::stream::iter(self.members.clone())
            .map(|peer| async move {
                (peer, tokio::time::timeout(ANSWER, self.swarm.ask(peer, hash)).await.unwrap_or(Err(None)))
            })
            .buffered_unordered(ASK);
        let (mut holders, mut refused) = (vec![], false);
        let mut enough: Option<tokio::time::Instant> = None;
        while let Some((peer, answer)) = match enough {
            Some(at) => tokio::time::timeout_at(at, asks.next()).await.unwrap_or(None),
            None => asks.next().await,
        } {
            match answer {
                Ok(()) => {
                    holders.push(peer);
                    enough.get_or_insert_with(|| tokio::time::Instant::now() + OTHERS);
                }
                Err(Some(ConnectionError::ApplicationClosed(c))) if c.error_code == NOT_A_MEMBER.into() => refused = true,
                Err(_) => {}
            }
        }
        drop(asks);
        if holders.is_empty() {
            return Err(if refused { Problem::NotMember } else { Problem::Unavailable }.into());
        }
        {
            let mut known = self.known.lock().unwrap();
            for peer in &holders {
                if !known.contains(peer) {
                    known.push(*peer);
                }
            }
        }
        self.providers.lock().unwrap().insert(hash, holders);
        Ok(())
    }
}

fn room(dir: &Path, need: u64) -> Result<bool> {
    let v = rustix::fs::statvfs(dir)?;
    Ok(v.f_bavail.saturating_mul(v.f_frsize) >= need.saturating_add(SPARE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    fn noise(n: usize) -> Vec<u8> {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        (0..n).map(|_| { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s as u8 }).collect()
    }

    /// Files a temporary file of the fetch left behind in `dir`.
    fn leftovers(dir: &Path) -> usize {
        std::fs::read_dir(dir).unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".puddle-export"))
            .count()
    }

    /// A pool with a running holder of `big.bin` = `data`, and a light device in the same pool.
    async fn pool(dir: &Path, data: &[u8]) -> Result<(Arc<Core>, Light, FileBody)> {
        let (a_home, l_home) = (dir.join("alice"), dir.join("light"));
        std::fs::create_dir_all(&a_home)?;
        std::fs::create_dir_all(&l_home)?;
        let root = SecretKey::generate();
        let alice_cfg = Config::new(root.public(), "test".into(), "alice".into());
        let light_cfg = Config::new(root.public(), "test".into(), "phone".into());
        let now = now_ms();
        let (mut log, _) = Log::create(&root, alice_cfg.as_device(), now)?;
        log.add(&root, light_cfg.as_device(), Role::Reader, now + 1)?;
        alice_cfg.init(&a_home, &log)?;
        light_cfg.init(&l_home, &log)?;

        let work = crate::layout::work(&a_home)?;
        let set = Settings::new(a_home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let alice = start(Config::load_with(&a_home, None)?, set, &mut stop).await?.context("stopped")?;
        std::fs::write(alice.set.work.join("big.bin"), data)?;
        alice.import_now().await;
        alice.refresh_wanted().await;
        alice.rebuild();
        let body = match alice.tree.read().unwrap().find("big.bin").map(|n| n.kind.clone()) {
            Some(crate::index::Kind::File(f)) => f,
            _ => bail!("big.bin missing"),
        };
        let mut loaded = Config::load_with(&l_home, None)?;
        loaded.peers = vec![alice.addr()];
        loaded.save(&l_home)?;
        let light = Light::open(&loaded, l_home, RelayMode::Disabled).await?;
        Ok((alice, light, body))
    }

    /// Stops both devices and removes what the test made.
    async fn finish(dir: &Path, alice: Arc<Core>, light: Light) {
        light.close().await;
        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fetches_a_chunked_file_byte_for_byte() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-light-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let data = noise(12 << 20);
        let (alice, light, body) = pool(&dir, &data).await?;
        assert!(body.is_chunked());
        let out = dir.join("out");
        let mut last = (0, 0);
        light.fetch(&body, &out, |n, total| last = (n, total)).await?;
        assert!(std::fs::read(&out)? == data);
        assert_eq!(last, (data.len() as u64, data.len() as u64), "progress counts bytes of the file");
        assert_eq!(leftovers(&dir), 0);
        finish(&dir, alice, light).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chunks_already_here_are_not_fetched_again() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-light-again-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let data = noise(12 << 20);
        let (alice, light, body) = pool(&dir, &data).await?;
        light.fetch(&body, &dir.join("first"), |_, _| {}).await?;
        let before = light.swarm.downloaded_total();
        assert!(before > 0);
        light.fetch(&body, &dir.join("second"), |_, _| {}).await?;
        assert_eq!(light.swarm.downloaded_total(), before, "the second fetch downloaded again");
        assert!(std::fs::read(dir.join("second"))? == data);
        finish(&dir, alice, light).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn interrupted_fetch_continues_where_it_stopped() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-light-stop-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let data = noise(24 << 20);
        let total = data.len() as u64;
        let (alice, light, body) = pool(&dir, &data).await?;
        let out = dir.join("out");
        let seen = AtomicU64::new(0);
        let fetch = light.fetch(&body, &out, |n, _| seen.store(n, SeqCst));
        tokio::select! {
            r = fetch => bail!("finished before it was stopped: {r:?}"),
            _ = async { while seen.load(SeqCst) < total / 2 { tokio::time::sleep(Duration::from_millis(5)).await } } => {}
        }
        assert!(!out.exists());
        assert_eq!(leftovers(&dir), 0, "a stopped fetch leaves no temporary file");
        let first = light.swarm.downloaded_total();
        light.fetch(&body, &out, |_, _| {}).await?;
        assert!(std::fs::read(&out)? == data);
        // Everything is sent once: what the stopped fetch had is not sent again.
        let sealed: u64 = alice.chunk_list(&body).await?.compact().iter().map(|(_, s)| s).sum::<u64>() + body.sealed();
        let downloaded = light.swarm.downloaded_total();
        assert!(first > 0 && downloaded <= sealed + AHEAD, "downloaded {downloaded} of {sealed} bytes in all");
        finish(&dir, alice, light).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn damaged_chunk_is_replaced_or_refused() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-light-bad-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let data = noise(12 << 20);
        let (alice, light, body) = pool(&dir, &data).await?;
        light.fetch(&body, &dir.join("first"), |_, _| {}).await?;
        // Damage one chunk in the light device's store, where it is counted as complete.
        let victim = alice.chunk_list(&body).await?.compact()[1].0;
        let path = dir.join("light/blobs/data").join(format!("{}.data", victim.to_hex()));
        let mut bytes = std::fs::read(&path)?;
        bytes[128] ^= 1;
        std::fs::write(&path, &bytes)?;
        let out = dir.join("out");
        light.fetch(&body, &out, |_, _| {}).await?;
        assert!(std::fs::read(&out)? == data);
        bytes[128] ^= 1;
        assert!(std::fs::read(&path)? == bytes, "the damaged copy is still there");
        assert_eq!(std::fs::read_dir(dir.join("light/tmp"))?.count(), 0);
        // With nobody to get a good one from, it says so. iOS then tries again later.
        bytes[128] ^= 1;
        std::fs::write(&path, &bytes)?;
        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        let out = dir.join("again");
        let err = light.fetch(&body, &out, |_, _| {}).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<Problem>(), Some(Problem::Unavailable)), "{err:#}");
        assert!(!out.exists() && std::fs::read(&path)? == bytes);
        assert_eq!(leftovers(&dir), 0);
        finish(&dir, alice, light).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_read_is_not_called_damage() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-light-read-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let data = noise(900_000);
        let (alice, light, body) = pool(&dir, &data).await?;
        light.fetch(&body, &dir.join("first"), |_, _| {}).await?;
        light.fail_reads.store(1, SeqCst);
        light.fetch(&body, &dir.join("second"), |_, _| {}).await?;
        assert!(std::fs::read(dir.join("second"))? == data);
        light.fail_reads.store(1000, SeqCst);
        let err = light.fetch(&body, &dir.join("third"), |_, _| {}).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<Problem>(), Some(Problem::Unavailable)), "{err:#}");
        light.fail_reads.store(0, SeqCst);
        // Here the file itself is wrong.
        let wrong = FileBody::new(body.hash, body.len(), [1; 32], body.plain, false);
        let err = light.fetch(&wrong, &dir.join("fourth"), |_, _| {}).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<Problem>(), Some(Problem::Damaged)), "{err:#}");
        finish(&dir, alice, light).await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chunk_list_over_the_budget_is_refused_before_anything_is_fetched() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-light-big-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let (alice, light, _) = pool(&dir, &noise(5 << 20)).await?;
        // A file of 100 GiB whose list is one byte over the budget.
        let key = crypto::chunk_list_key(&[4; 32], &[8; 32], LIST_BUDGET + 1, &[7; 32], 100 << 30);
        let body = FileBody::new(Hash::new("list"), LIST_BUDGET + 1, key, [7; 32], false);
        assert!(body.is_chunked());
        let out = dir.join("out");
        let err = light.fetch(&body, &out, |_, _| {}).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<Problem>(), Some(Problem::TooLarge)), "{err:#}");
        assert!(!out.exists());
        finish(&dir, alice, light).await;
        Ok(())
    }

    /// Peak memory of reading a chunk list at the budget: its plaintext, then its entries.
    /// The test runs itself as a child that only decodes, and prints the peak.
    /// cargo test -p puddle --lib list_at_budget_memory -- --ignored --nocapture
    #[test]
    #[ignore = "measures"]
    fn list_at_budget_memory() {
        const ME: &str = "node::light::tests::list_at_budget_memory";
        let dir = std::env::temp_dir().join("puddle-light-list-memory");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("list");
        // About 68 bytes per entry, so this many entries make a list of the whole budget.
        let n = ((LIST_BUDGET - chunks::NOTICE.len() as u64) / 68) as usize;
        let total_size = n as u64 * (16 << 20);
        if let Ok(path) = std::env::var("PUDDLE_LIST_CHILD") {
            let plain = std::fs::read(&path).unwrap();
            let list = chunks::decode(&plain, total_size).unwrap();
            return println!("entries {}", list.chunks().len());
        }
        let chunks: Vec<chunks::Chunk> = (0..n)
            .map(|i| chunks::Chunk { hash: Hash::new(i.to_le_bytes()), size: 16 << 20, key: [i as u8; 32] })
            .collect();
        let plain = chunks::encode(&chunks).unwrap();
        assert!(plain.len() as u64 <= LIST_BUDGET);
        std::fs::write(&file, &plain).unwrap();
        drop((plain, chunks));
        let out = std::process::Command::new("/usr/bin/time").arg("-l")
            .arg(std::env::current_exe().unwrap()).args([ME, "--exact", "--ignored", "--nocapture"])
            .env("PUDDLE_LIST_CHILD", &file).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let err = String::from_utf8_lossy(&out.stderr);
        let peak: f64 = err.lines().find(|l| l.contains("peak memory footprint")).unwrap()
            .split_whitespace().next().unwrap().parse().unwrap();
        println!("a list of {n} entries ({} KiB): peak {:.1} MiB", std::fs::metadata(&file).unwrap().len() >> 10, peak / 1048576.0);
        std::fs::remove_dir_all(&dir).ok();
    }
}
