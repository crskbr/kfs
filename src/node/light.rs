// SPDX-License-Identifier: MPL-2.0
//! Fetches single files with very little memory, for an iOS extension that is killed at
//! 20 MiB. It has no file list, joins no gossip and announces nothing, so it cannot
//! change the pool. It shares the blob store with the full engine: the caller holds the
//! pool lock, and what it downloads is ordinary cache to the engine that starts next.
use std::{io::Write, os::unix::fs::PermissionsExt, path::{Path, PathBuf}};

use iroh::endpoint::ConnectionError;

use super::{storage::{MAX_FILE, blob_tag}, *};
use crate::{embedded::Problem, files::Temp, gate::NOT_A_MEMBER, index::FileBody, swarm::PIECE};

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
        members.sort_by_key(|id| view.role(id) != Some(Role::Storage));

        let lookup = MemoryLookup::new();
        for p in &cfg.peers {
            lookup.add_endpoint_info(p.clone());
        }
        for a in saved_peers(&home).iter().filter_map(|s| s.open(&pool).ok()) {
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
        Ok(Self { home, ep, store, swarm, gate, members, turn: Default::default() })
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

    async fn fetch_now(&self, f: &FileBody, destination: &Path, mut progress: impl FnMut(u64, u64)) -> Result<()> {
        ensure!(!f.is_chunked(), "large (chunked) files are not supported by the light client yet");
        let size = f.blob_size();
        ensure!(size <= MAX_FILE, Problem::Damaged);
        ensure!(destination.symlink_metadata().is_err(), Problem::Exists);
        let dir = destination.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let sealed = f.sealed();
        let _turn = self.turn.lock().await;
        progress(0, size);

        let have = self.swarm.have(f.hash).await?;
        let complete = size == 0 || have.is_complete();
        let missing = if complete { 0 } else { sealed.saturating_sub(have.total_bytes()) };
        ensure!(room(dir, size)? && room(&self.home, size + missing)?, Problem::NoSpace);
        if !complete {
            // The same name the engine uses. From here on it counts as cached, so the engine
            // keeps it within its limit and drops it if the file leaves the pool.
            self.store.tags().set(blob_tag(&f.hash), raw(f.hash)).await?;
            self.find(f.hash).await?;
        }

        let (tmp, mut file) = Temp::create(dir.join(format!(".kfs-export-{:032x}", rand::random::<u128>())))
            .map_err(anyhow::Error::from)?;
        if f.exec {
            file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
        let mut plain = blake3::Hasher::new();
        let (mut offset, mut tries) = (0, 0);
        while offset < size {
            let end = (offset + STEP).min(size);
            let range = crypto::sealed_range(offset..end, size);
            if !complete {
                self.swarm.start(f.hash, sealed, range.end..(range.end + AHEAD).min(sealed)).await?;
                if let Err(e) = self.swarm.ensure(f.hash, sealed, range.clone()).await {
                    tracing::debug!("fetching: {e:#}");
                    tries += 1;
                    // The disk can fill up meanwhile, which looks like a failed piece.
                    ensure!(room(&self.home, 0)?, Problem::NoSpace);
                    ensure!(tries < TRIES, Problem::Unavailable);
                    self.find(f.hash).await?;
                    continue;
                }
                tries = 0;
            }
            // In small parts: the system keeps large buffers around after they are freed.
            while offset < end {
                let part = offset..(offset + PART).min(end);
                let data = self.swarm.stored(f.hash, crypto::sealed_range(part.clone(), size)).await?;
                let data = crypto::open_range(&f.key, size, part.clone(), &data).map_err(|_| Problem::Damaged)?;
                plain.update(&data);
                file.write_all(&data)?;
                offset = part.end;
            }
            progress(offset, size);
            tokio::task::yield_now().await;
        }
        ensure!(*plain.finalize().as_bytes() == f.plain, Problem::Damaged);
        // A large file takes a while to reach the disk. Do not hold up cancelling.
        tokio::task::spawn_blocking(move || file.sync_all()).await??;
        std::fs::hard_link(&tmp.0, destination)?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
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
        self.swarm.set_providers(Arc::new(move |h| if *h == hash { (holders.clone(), vec![]) } else { Default::default() }));
        Ok(())
    }
}

fn room(dir: &Path, need: u64) -> Result<bool> {
    let v = rustix::fs::statvfs(dir)?;
    Ok(v.f_bavail.saturating_mul(v.f_frsize) >= need.saturating_add(SPARE))
}
