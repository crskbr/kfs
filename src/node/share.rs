// SPDX-License-Identifier: MPL-2.0
//! Serving links to people outside the pool, and downloading from one. The protocol is open
//! to strangers, but hands out nothing except the encrypted file a valid grant names.
use std::{
    path::Path,
    sync::{OnceLock, Weak},
};

#[cfg(feature = "cli")]
use std::io::Write;

use iroh::{
    endpoint::{Connection, RecvStream, SendStream},
    protocol::{AcceptError, ProtocolHandler},
};
use iroh_blobs::api::blobs::BlobStatus;
use serde_json::{Value, json};
use tokio::{sync::Semaphore, time::timeout};

use super::*;
use crate::{
    chunks,
    index::Kind,
    share::{ChunkedLink, DAY, Grant, Link, MAX_ADDRS, MAX_DAYS, MAX_LINKS, MAX_PEERS, Made, Refusal, chunk_commitment},
};

const MAX_REQUEST: usize = 1024;
/// Files being sent at once.
const AT_ONCE: usize = 16;
/// Read from the store at once. The grant is checked again before each.
const PIECE: u64 = 1 << 20;
/// Strangers get this long to ask, to take each 64 KiB, and to take what is under way at the end.
const ASKING: Duration = Duration::from_secs(10);
const TAKING: Duration = Duration::from_secs(30);
const CLOSING: Duration = Duration::from_secs(300);
/// How long a download waits for a device to answer, and for each 64 KiB.
#[cfg(feature = "cli")]
const ANSWER: Duration = Duration::from_secs(15);
#[cfg(feature = "cli")]
const STALLED: Duration = Duration::from_secs(60);

#[derive(Serialize, Deserialize)]
struct Ask {
    grant: Grant,
    /// Bytes of the encrypted file the other side has already.
    from: u64,
}

#[derive(Debug, Clone)]
pub struct Shares {
    core: Arc<OnceLock<Weak<Core>>>,
    slots: Arc<Semaphore>,
}

impl Default for Shares {
    fn default() -> Self {
        Self { core: Default::default(), slots: Arc::new(Semaphore::new(AT_ONCE)) }
    }
}

impl Shares {
    pub fn serve(&self, core: &Arc<Core>) {
        self.core.set(Arc::downgrade(core)).ok();
    }

    async fn answer(&self, conn: &Connection) -> Result<()> {
        let core = self.core.get().and_then(Weak::upgrade).context("not ready")?;
        core.tasks.until_stop(Self::respond(&core, conn)).await.context("stopping")?
    }

    async fn respond(core: &Core, conn: &Connection) -> Result<()> {
        // Read at most `MAX_REQUEST` first so the grant is checked before reading a long
        // chunk hash list. An ordinary request fits here and ends at EOF; a chunked request
        // carries a u32 count and ordered 32-byte chunk hashes right after `Ask`.
        let (mut send, mut recv, head, eof) = timeout(ASKING, async {
            let (send, mut recv) = conn.accept_bi().await?;
            let mut head = Vec::with_capacity(MAX_REQUEST);
            let mut eof = false;
            let mut buf = [0u8; MAX_REQUEST];
            while head.len() < MAX_REQUEST {
                let want = MAX_REQUEST - head.len();
                match recv.read(&mut buf[..want]).await? {
                    Some(n) => head.extend_from_slice(&buf[..n]),
                    None => {
                        eof = true;
                        break;
                    }
                }
            }
            anyhow::Ok((send, recv, head, eof))
        })
        .await??;
        let (ask, rest) = postcard::take_from_bytes::<Ask>(&head)?;
        let sent = if rest.is_empty() && eof {
            core.send_shared(&mut send, &ask).await?
        } else {
            core.send_shared_chunks(&mut send, &mut recv, &ask, rest, eof).await?
        };
        send.finish()?;
        // Dropping the connection would lose what the other side has not read yet.
        // Without a valid link, nobody gets to keep others waiting.
        timeout(if sent { CLOSING } else { ASKING }, conn.closed()).await?;
        Ok(())
    }
}

impl ProtocolHandler for Shares {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Ok(_slot) = self.slots.try_acquire() else {
            conn.close(1u32.into(), b"busy");
            return Ok(());
        };
        if let Err(e) = self.answer(&conn).await {
            tracing::debug!("serving a link: {e:#}");
            conn.close(1u32.into(), b"failed");
        }
        Ok(())
    }
}

pub(super) fn load_made(home: &Path) -> Result<Vec<Made>> {
    // Starting without the list would bring cancelled links back.
    match std::fs::read(home.join("shares.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).context("damaged shares.json"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e).context("reading shares.json"),
    }
}

fn link_id(id: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(id)
}

/// Continues reading a stream after the already-buffered prefix `rest`.
struct Prefixed<'a> {
    rest: &'a [u8],
    pos: usize,
    recv: &'a mut RecvStream,
    eof: bool,
}

impl Prefixed<'_> {
    async fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<()> {
        while !dst.is_empty() {
            if self.pos < self.rest.len() {
                let n = (self.rest.len() - self.pos).min(dst.len());
                dst[..n].copy_from_slice(&self.rest[self.pos..self.pos + n]);
                self.pos += n;
                dst = &mut dst[n..];
                continue;
            }
            ensure!(!self.eof, "unexpected end of chunk list");
            match self.recv.read(dst).await? {
                Some(n) => dst = &mut dst[n..],
                None => {
                    self.eof = true;
                    anyhow::bail!("unexpected end of chunk list");
                }
            }
        }
        Ok(())
    }

    async fn ensure_eof(&mut self) -> Result<()> {
        ensure!(self.pos == self.rest.len(), "trailing bytes after chunk list");
        if self.eof {
            return Ok(());
        }
        let mut probe = [0u8; 1];
        ensure!(self.recv.read(&mut probe).await?.is_none(), "trailing bytes after chunk list");
        self.eof = true;
        Ok(())
    }
}

impl Core {
    // ---- serving ----

    fn may_serve(&self, grant: &Grant) -> Result<(), Refusal> {
        if self.leaving.load(Ordering::Relaxed) {
            return Err(Refusal::Invalid);
        }
        let role = {
            let m = self.members.read().unwrap();
            // A device that was removed does not know what the pool has decided since.
            m.role.and_then(|_| m.view.role(&grant.by))
        };
        let cancelled = if grant.by == self.ep.id() {
            Some(self.shares.lock().unwrap().iter().find(|s| s.id == grant.id).is_none_or(|s| s.cancelled))
        } else {
            let st = self.state.read().unwrap();
            st.peers.get(&grant.by).and_then(|p| p.ann.cancelled.as_ref()).map(|c| c.contains(&grant.id))
        };
        grant.check(&self.pool, role, cancelled, now_ms())
    }

    /// The size of the encrypted file, if this device may and can send it.
    async fn offer(&self, grant: &Grant) -> Result<Result<u64, Refusal>> {
        if let Err(no) = self.may_serve(grant) {
            return Ok(Err(no));
        }
        // Only files. Listings are in the same store.
        {
            let mut st_guard = self.state.write().unwrap();
            let st = &mut *st_guard;
            match st.blobs.get(&grant.hash) {
                Some(b) if b.complete && !st.damaged.contains(&grant.hash) => { st.blobs.touch(&grant.hash, Instant::now()); }
                _ => return Ok(Err(Refusal::NoCopy)),
            }
        }
        Ok(match self.store.blobs().status(grant.hash).await? {
            BlobStatus::Complete { size } => Ok(size),
            _ => Err(Refusal::NoCopy),
        })
    }

    /// Returns false if it was refused.
    async fn send_shared(&self, send: &mut SendStream, ask: &Ask) -> Result<bool> {
        // Eviction must not remove it halfway.
        let _guard = self.store.tags().temp_tag(raw(ask.grant.hash)).await?;
        let size = match self.offer(&ask.grant).await? {
            Ok(size) => size,
            Err(no) => {
                send.write_all(&[no as u8]).await?;
                return Ok(false);
            }
        };
        ensure!(ask.from <= size, "asked for more than there is");
        send.write_all(&[0]).await?;
        let mut at = ask.from;
        while at < size {
            if let Err(no) = self.may_serve(&ask.grant) {
                anyhow::bail!("stopped halfway: {}", no.text());
            }
            let end = size.min(at + PIECE);
            let data = self.store.blobs().export_ranges(ask.grant.hash, at..end).concatenate().await?;
            ensure!(data.len() as u64 == end - at, "short read");
            for part in data.chunks(crypto::SEGMENT as usize) {
                timeout(TAKING, send.write_all(part)).await.context("the other side is too slow")??;
            }
            at = end;
        }
        tracing::info!(link = %link_id(&ask.grant.id), "sent a shared file");
        Ok(true)
    }

    /// Serves the sealed chunks of a chunked share link, checking the commitment grant
    /// before reading the hash list and holding temp tags across the stream.
    async fn send_shared_chunks(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        ask: &Ask,
        rest: &[u8],
        eof: bool,
    ) -> Result<bool> {
        if let Err(no) = self.may_serve(&ask.grant) {
            let _ = recv.stop(0u32.into());
            send.write_all(&[no as u8]).await?;
            return Ok(false);
        }
        let mut reader = Prefixed { rest, pos: 0, recv, eof };
        let mut count_bytes = [0u8; 4];
        timeout(ASKING, reader.read_exact(&mut count_bytes)).await.context("reading chunk count")??;
        let count = u32::from_le_bytes(count_bytes) as usize;
        if count == 0 || count > chunks::COUNT_MAX {
            let _ = reader.recv.stop(0u32.into());
            send.write_all(&[Refusal::Invalid as u8]).await?;
            return Ok(false);
        }
        let budget = ASKING + Duration::from_secs(((count as u64 * 32) / (256 << 10)).min(120));
        let deadline = tokio::time::Instant::now() + budget;
        // Never pre-allocate from an untrusted count before the bytes arrive.
        let mut hashes = Vec::with_capacity(count.min(4096));
        let mut buf = vec![0u8; 64 * 1024];
        let mut remaining = count;
        while remaining > 0 {
            let batch = remaining.min(buf.len() / 32);
            let slice = &mut buf[..batch * 32];
            tokio::time::timeout_at(deadline, timeout(TAKING, reader.read_exact(slice)))
                .await
                .context("reading chunk hashes timed out")?
                .context("the other side is too slow")??;
            for raw_hash in slice.chunks_exact(32) {
                hashes.push(Hash::from_bytes(raw_hash.try_into().expect("32 bytes")));
            }
            remaining -= batch;
        }
        tokio::time::timeout_at(deadline, reader.ensure_eof())
            .await
            .context("reading chunk hashes timed out")??;
        if chunk_commitment(&hashes) != ask.grant.hash {
            send.write_all(&[Refusal::Invalid as u8]).await?;
            return Ok(false);
        }
        // Hold temp tags for every unique chunk before checking completeness so eviction
        // cannot remove any chunk between the check and streaming it out.
        let mut unique = Vec::new();
        let mut seen = HashSet::with_capacity(hashes.len().min(4096));
        for &h in &hashes {
            if seen.insert(h) {
                unique.push(h);
            }
        }
        let mut guards = Vec::with_capacity(unique.len());
        for &h in &unique {
            guards.push(self.store.tags().temp_tag(raw(h)).await?);
        }
        if let Err(no) = self.may_serve(&ask.grant) {
            send.write_all(&[no as u8]).await?;
            return Ok(false);
        }
        let listed = {
            let mut st_guard = self.state.write().unwrap();
            let st = &mut *st_guard;
            let ok = unique.iter().all(|h| st.blobs.get(h).is_some_and(|b| b.complete) && !st.damaged.contains(h));
            if ok {
                let now = Instant::now();
                for h in &unique {
                    st.blobs.touch(h, now);
                }
            }
            ok
        };
        if !listed {
            send.write_all(&[Refusal::NoCopy as u8]).await?;
            return Ok(false);
        }
        let mut sizes = HashMap::with_capacity(unique.len());
        for &h in &unique {
            match self.store.blobs().status(h).await? {
                BlobStatus::Complete { size } => {
                    sizes.insert(h, size);
                }
                _ => {
                    send.write_all(&[Refusal::NoCopy as u8]).await?;
                    return Ok(false);
                }
            }
        }
        let mut total_sealed = 0u64;
        for h in &hashes {
            total_sealed = total_sealed.checked_add(sizes[h]).context("chunk sizes overflow")?;
        }
        ensure!(ask.from <= total_sealed, "asked for more than there is");
        send.write_all(&[0]).await?;
        let mut skip = ask.from;
        for hash in &hashes {
            let size = sizes[hash];
            if skip >= size {
                skip -= size;
                continue;
            }
            let mut at = skip;
            skip = 0;
            while at < size {
                if let Err(no) = self.may_serve(&ask.grant) {
                    anyhow::bail!("stopped halfway: {}", no.text());
                }
                let end = size.min(at + PIECE);
                let data = self.store.blobs().export_ranges(*hash, at..end).concatenate().await?;
                ensure!(data.len() as u64 == end - at, "short read");
                for part in data.chunks(crypto::SEGMENT as usize) {
                    timeout(TAKING, send.write_all(part)).await.context("the other side is too slow")??;
                }
                at = end;
            }
        }
        drop(guards);
        tracing::info!(link = %link_id(&ask.grant.id), "sent a shared chunked file");
        Ok(true)
    }

    // ---- making and cancelling ----

    fn save_made(&self, made: &mut Vec<Made>, change: impl FnOnce(&mut Vec<Made>) -> Result<()>) -> Result<()> {
        let mut next = made.clone();
        next.retain(|s| !s.over(now_ms()));
        change(&mut next)?;
        write_durable(&self.set.home.join("shares.json"), &serde_json::to_vec(&next)?)?;
        *made = next;
        Ok(())
    }

    /// Ids of the links this device has cancelled, for its announcement.
    pub(super) fn cancelled(&self) -> Vec<crate::share::LinkId> {
        self.shares.lock().unwrap().iter().filter(|s| s.cancelled).map(|s| s.id).collect()
    }

    pub(super) async fn share(&self, path: &str, days: u32) -> Result<Value> {
        ensure!(self.edits(), "only admins and editors can share files outside the pool");
        ensure!((1..=MAX_DAYS).contains(&days), "a link lasts 1–{MAX_DAYS} days");
        // A file is also found with extra slashes, but what this is compared with has none.
        let path = &path.split('/').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("/");
        ensure!(!storage::hidden(path), "this is a system file, which stays on this device and is not shared");
        // Whoever opens a link must not end up with a file that they cannot see, or that
        // their shell runs, so `puddle get` refuses these names.
        ensure!(!path.rsplit('/').next().is_some_and(|n| n.starts_with('.')), "a link cannot be made for a file whose name starts with a dot");
        let path = self.spelled(path);
        // What is at the path, and the names of the other versions shown next to it.
        let shown = |tree: &Tree| {
            let mut conflicts: Vec<_> = tree.conflicts.iter().filter(|(_, (of, _))| *of == path).map(|(name, _)| name.clone()).collect();
            conflicts.sort_unstable();
            (tree.find(&path).map(|n| match &n.kind { Kind::File(f) => Some(f.clone()), Kind::Dir(_) => None }), conflicts)
        };
        let found = if let Some(snapshot) = self.checkout() {
            shown(&snapshot).0
        } else {
            let seen = shown(&self.tree.read().unwrap());
            let same = |p: &String| crate::layout::nfc(p) == crate::layout::nfc(&path);
            ensure!(!self.unsaved().await?.keys().any(same), "the latest version of {path:?} is still being saved; try again in a moment");
            // What is shown can be seconds behind the changes of others. Whoever opens the link keeps
            // what it gives, so that is neither an older version nor one that nobody here has seen.
            self.rebuild();
            ensure!(shown(&self.tree.read().unwrap()) == seen, "{path:?} just changed. Look at it, then share it again");
            seen.0
        };
        let file = match found {
            Some(Some(f)) => f,
            Some(None) => anyhow::bail!("a link is for one file, and {path:?} is a folder"),
            None => anyhow::bail!("there is no file at {path:?}"),
        };
        ensure!(!file.is_link(), "{path:?} is a symbolic link; share the file it leads to");
        let expires = now_ms() + u64::from(days) * DAY;
        let grant = Grant::new(&self.key, &self.pool, file.hash, expires);
        let (chunked, needed_chunks) = if file.is_chunked() {
            let list = self.chunk_list(&file).await
                .context("cannot read this file's chunk list right now; try again while a device with a copy is online")?;
            let hashes: Vec<Hash> = list.chunks().iter().map(|c| c.hash).collect();
            let commitment = chunk_commitment(&hashes);
            let chunks_grant = Grant::with_id(&self.key, &self.pool, commitment, grant.id, expires);
            let unique: Vec<Hash> = list.compact().into_iter().map(|(h, _)| h).collect();
            (Some(ChunkedLink { size: file.len(), plain: file.plain, grant: chunks_grant }), Some(unique))
        } else {
            (None, None)
        };
        let (peers, stored) = self.servers(&file.hash, needed_chunks.as_deref());
        let link = Link {
            pool: self.pool,
            key: file.key,
            size: file.blob_size(),
            name: path.rsplit('/').next().unwrap_or(&path).to_string(),
            peers,
            grant,
            chunked,
        };
        let id = link.grant.id;
        self.save_made(&mut self.shares.lock().unwrap(), |made| {
            ensure!(made.len() < MAX_LINKS, "this device has made {MAX_LINKS} links; wait for some to expire");
            made.push(Made { id, path: path.clone(), expires, cancelled: false });
            Ok(())
        })?;
        Ok(json!({ "link": link.encode(), "id": link_id(&id), "path": path, "expires": expires, "stored": stored }))
    }

    /// Where to fetch a file from, best first, and whether a storage device has it.
    /// For a chunked file, a device counts as having it only with the list and every chunk.
    fn servers(&self, hash: &Hash, chunks: Option<&[Hash]>) -> (Vec<EndpointAddr>, bool) {
        let now = now_ms();
        let m = self.members.read().unwrap();
        let st = self.state.read().unwrap();
        let chunked = chunks.is_some();
        let i_have = st.blobs.get(hash).is_some_and(|b| b.complete && !st.damaged.contains(hash))
            && chunks.is_none_or(|cs| cs.iter().all(|h| st.blobs.get(h).is_some_and(|b| b.complete && !st.damaged.contains(h))));
        let mut found: Vec<_> = st
            .peers
            .iter()
            // One with an older puddle does not know this protocol (or chunked links).
            .filter(|(_, p)| p.ann.cancelled.is_some() && (!chunked || p.ann.knows_chunks()))
            .map(|(id, p)| {
                let has = p.remembered(now)
                    && p.complete.contains(hash)
                    && chunks.is_none_or(|cs| cs.iter().all(|h| p.complete.contains(h)));
                (has, m.view.keeps_copies(id), p.online(), p.ann.addr.clone())
            })
            .filter(|(has, storage, ..)| *has || *storage)
            .collect();
        found.sort_by_key(|(has, storage, online, _)| std::cmp::Reverse((*has, *storage, *online)));
        let stored = found.iter().any(|(has, storage, ..)| *has && *storage);
        // This device goes after the storage devices that have the file, and after any peer
        // that has it when this device does not hold a full copy itself.
        let ahead = found
            .iter()
            .take_while(|(has, storage, ..)| *has && (*storage || !i_have))
            .count()
            .min(MAX_PEERS - 1);
        found.insert(ahead, (i_have, false, true, self.addr()));
        let few = |a: EndpointAddr| EndpointAddr::from_parts(a.id, a.addrs.into_iter().take(MAX_ADDRS));
        (found.into_iter().take(MAX_PEERS).map(|(.., addr)| few(addr)).collect(), stored)
    }

    /// The links made here that still work.
    pub(super) fn made(&self) -> Value {
        let now = now_ms();
        let made = self.shares.lock().unwrap();
        let mut active: Vec<&Made> = made.iter().filter(|s| !s.cancelled && s.expires > now).collect();
        active.sort_by_key(|s| s.expires);
        json!(active.iter().map(|s| json!({ "id": link_id(&s.id), "path": s.path, "expires": s.expires })).collect::<Vec<_>>())
    }

    pub(super) fn cancel(&self, id: &str) -> Result<Value> {
        let wanted = id.to_lowercase();
        let mut path = String::new();
        self.save_made(&mut self.shares.lock().unwrap(), |made| {
            let now = now_ms();
            let mut found = made.iter_mut().filter(|s| !s.cancelled && s.expires > now && link_id(&s.id).starts_with(&wanted));
            let (first, second) = (found.next(), found.next());
            let link = first.filter(|_| !wanted.is_empty()).with_context(|| format!("no link {id:?} was made here; see `puddle share`"))?;
            ensure!(second.is_none(), "several links start with {id:?}; give more of the id");
            link.cancelled = true;
            path = link.path.clone();
            Ok(())
        })?;
        self.publish_soon();
        Ok(json!(format!(
            "Cancelled the link to {path:?}. Devices that are offline learn of it when they are back. \
             Copies already downloaded stay where they are"
        )))
    }
}

// ---- downloading ----

/// A file being downloaded, removed unless it is completed.
#[cfg(feature = "cli")]
struct Part {
    path: PathBuf,
    file: std::fs::File,
    hasher: blake3::Hasher,
    /// Whole segments written so far.
    segments: u64,
}

#[cfg(feature = "cli")]
impl Drop for Part {
    fn drop(&mut self) {
        std::fs::remove_file(&self.path).ok();
    }
}

#[cfg(feature = "cli")]
impl Part {
    fn new(dir: &Path) -> Result<Self> {
        let path = dir.join(format!(".puddle-{:032x}.part", rand::random::<u128>()));
        let file = std::fs::File::create_new(&path).with_context(|| format!("writing to {}", dir.display()))?;
        Ok(Self { path, file, hasher: blake3::Hasher::new(), segments: 0 })
    }

    /// Give it its name, unless something has that name already.
    fn finish(self, link: &Link, dest: &Path) -> Result<()> {
        ensure!(self.hasher.finalize().as_bytes() == link.grant.hash.as_bytes(), "the file is not the one the link was made for");
        self.rename_into(dest)
    }

    fn rename_into(self, dest: &Path) -> Result<()> {
        self.file.sync_all()?;
        // Taking the name first makes sure that the rename replaces nothing but this empty file.
        std::fs::File::create_new(dest).with_context(|| format!("creating {}", dest.display()))?;
        if let Err(e) = std::fs::rename(&self.path, dest) {
            std::fs::remove_file(dest).ok();
            return Err(e.into());
        }
        Ok(())
    }
}

/// Resumable download state for a chunked file's plaintext. Keeps memory near one segment.
#[cfg(feature = "cli")]
struct ChunkPart {
    part: Part,
    chunk_index: usize,
    chunk_segment: u64,
    sealed_offset: u64,
    plain_offset: u64,
    chunk_hasher: blake3::Hasher,
}

#[cfg(feature = "cli")]
impl ChunkPart {
    fn new(part: Part) -> Self {
        Self {
            part,
            chunk_index: 0,
            chunk_segment: 0,
            sealed_offset: 0,
            plain_offset: 0,
            chunk_hasher: blake3::Hasher::new(),
        }
    }

    fn finish(self, chunked: &ChunkedLink, dest: &Path) -> Result<()> {
        ensure!(self.plain_offset == chunked.size, "the file is incomplete");
        ensure!(self.part.hasher.finalize().as_bytes() == &chunked.plain, "the file is not the one the link was made for");
        self.part.rename_into(dest)
    }
}

/// Resumable download state for the chunk list blob.
#[cfg(feature = "cli")]
struct ListPart {
    plain: Vec<u8>,
    hasher: blake3::Hasher,
    segments: u64,
}

/// Where a segment of the encrypted file lies, and the readable bytes in it. An empty file
/// has one segment without any.
#[cfg(any(feature = "cli", test))]
fn segment(i: u64, size: u64) -> (std::ops::Range<u64>, std::ops::Range<u64>) {
    let start = (i * crypto::SEGMENT).min(size);
    let plain = start..(start + crypto::SEGMENT).min(size);
    let at = i * (crypto::SEGMENT + crypto::TAG);
    (at..at + plain.end - plain.start + crypto::TAG, plain)
}

#[cfg(feature = "cli")]
enum Failed {
    No(Refusal),
    /// The file cannot be written here, whoever sends it.
    Disk(std::io::Error),
    Other(anyhow::Error),
}

#[cfg(feature = "cli")]
impl<E: Into<anyhow::Error>> From<E> for Failed {
    fn from(e: E) -> Self {
        Self::Other(e.into())
    }
}

#[cfg(feature = "cli")]
async fn download(ep: &Endpoint, link: &Link, peer: &EndpointAddr, part: &mut Part, progress: &impl Fn(u64)) -> Result<(), Failed> {
    let total = link.size.div_ceil(crypto::SEGMENT).max(1);
    let from = segment(part.segments, link.size).0.start;
    let (conn, mut recv, status) = timeout(ANSWER, async {
        let conn = ep.connect(peer.clone(), &alpn(&link.pool, "share")).await?;
        let (mut send, mut recv): (SendStream, RecvStream) = conn.open_bi().await?;
        send.write_all(&postcard::to_stdvec(&Ask { grant: link.grant.clone(), from })?).await?;
        send.finish()?;
        let mut status = [0];
        recv.read_exact(&mut status).await?;
        anyhow::Ok((conn, recv, status[0]))
    })
    .await??;
    if status != 0 {
        conn.close(0u32.into(), b"done");
        return Err(Failed::No(Refusal::from_byte(status)));
    }
    let mut sealed = Vec::new();
    while part.segments < total {
        let (range, plain) = segment(part.segments, link.size);
        sealed.resize((range.end - range.start) as usize, 0);
        timeout(STALLED, recv.read_exact(&mut sealed)).await??;
        // Checks the segment too, except in an empty file. The hash covers that.
        let bytes = if plain.is_empty() { vec![] } else { crypto::open_range(&link.key, link.size, plain.clone(), &sealed)? };
        part.file.write_all(&bytes).map_err(Failed::Disk)?;
        part.hasher.update(&sealed);
        part.segments += 1;
        progress(plain.end);
    }
    conn.close(0u32.into(), b"done");
    Ok(())
}

#[cfg(feature = "cli")]
async fn download_list(ep: &Endpoint, link: &Link, peer: &EndpointAddr, list: &mut ListPart) -> Result<(), Failed> {
    let total = link.size.div_ceil(crypto::SEGMENT).max(1);
    let from = segment(list.segments, link.size).0.start;
    let (conn, mut recv, status) = timeout(ANSWER, async {
        let conn = ep.connect(peer.clone(), &alpn(&link.pool, "share")).await?;
        let (mut send, mut recv): (SendStream, RecvStream) = conn.open_bi().await?;
        send.write_all(&postcard::to_stdvec(&Ask { grant: link.grant.clone(), from })?).await?;
        send.finish()?;
        let mut status = [0];
        recv.read_exact(&mut status).await?;
        anyhow::Ok((conn, recv, status[0]))
    })
    .await??;
    if status != 0 {
        conn.close(0u32.into(), b"done");
        return Err(Failed::No(Refusal::from_byte(status)));
    }
    let mut sealed = Vec::new();
    while list.segments < total {
        let (range, plain) = segment(list.segments, link.size);
        sealed.resize((range.end - range.start) as usize, 0);
        timeout(STALLED, recv.read_exact(&mut sealed)).await??;
        let bytes = if plain.is_empty() { vec![] } else { crypto::open_range(&link.key, link.size, plain.clone(), &sealed)? };
        list.plain.extend_from_slice(&bytes);
        list.hasher.update(&sealed);
        list.segments += 1;
    }
    conn.close(0u32.into(), b"done");
    Ok(())
}

#[cfg(feature = "cli")]
async fn download_chunks(
    ep: &Endpoint,
    link: &Link,
    chunked: &ChunkedLink,
    list: &chunks::ChunkList,
    hashes: &[Hash],
    peer: &EndpointAddr,
    part: &mut ChunkPart,
    progress: &impl Fn(u64),
) -> Result<(), Failed> {
    let write_budget = Duration::from_secs(((hashes.len() as u64 * 32) / (256 << 10)).min(120));
    let (conn, mut recv, status) = timeout(ANSWER + write_budget, async {
        let conn = ep.connect(peer.clone(), &alpn(&link.pool, "share")).await?;
        let (mut send, mut recv): (SendStream, RecvStream) = conn.open_bi().await?;
        let write_res: Result<()> = async {
            send.write_all(&postcard::to_stdvec(&Ask { grant: chunked.grant.clone(), from: part.sealed_offset })?).await?;
            send.write_all(&(hashes.len() as u32).to_le_bytes()).await?;
            let mut buf = Vec::with_capacity(64 * 1024);
            for h in hashes {
                buf.extend_from_slice(h.as_bytes());
                if buf.len() >= 64 * 1024 {
                    send.write_all(&buf).await?;
                    buf.clear();
                }
            }
            if !buf.is_empty() {
                send.write_all(&buf).await?;
            }
            send.finish()?;
            Ok(())
        }
        .await;
        // If the server refused early it sends STOP_SENDING and a refusal byte.
        let mut status = [0];
        match recv.read_exact(&mut status).await {
            Ok(()) => anyhow::Ok((conn, recv, status[0])),
            Err(e) => match write_res {
                Err(we) => Err(we),
                Ok(()) => Err(e.into()),
            },
        }
    })
    .await??;
    if status != 0 {
        conn.close(0u32.into(), b"done");
        return Err(Failed::No(Refusal::from_byte(status)));
    }
    let mut sealed = Vec::new();
    let chunks = list.chunks();
    while part.chunk_index < chunks.len() {
        let chunk = &chunks[part.chunk_index];
        let total = chunk.size.div_ceil(crypto::SEGMENT).max(1);
        while part.chunk_segment < total {
            let (range, plain) = segment(part.chunk_segment, chunk.size);
            sealed.resize((range.end - range.start) as usize, 0);
            timeout(STALLED, recv.read_exact(&mut sealed)).await??;
            let bytes = crypto::open_range(&chunk.key, chunk.size, plain.clone(), &sealed)?;
            if part.chunk_segment + 1 == total {
                let mut check = part.chunk_hasher.clone();
                check.update(&sealed);
                if check.finalize().as_bytes() != chunk.hash.as_bytes() {
                    return Err(anyhow::anyhow!("chunk hash mismatch").into());
                }
            }
            part.part.file.write_all(&bytes).map_err(Failed::Disk)?;
            part.part.hasher.update(&bytes);
            part.chunk_hasher.update(&sealed);
            part.sealed_offset += (range.end - range.start) as u64;
            part.plain_offset += plain.end - plain.start;
            part.chunk_segment += 1;
            progress(part.plain_offset);
        }
        part.chunk_index += 1;
        part.chunk_segment = 0;
        part.chunk_hasher.reset();
    }
    conn.close(0u32.into(), b"done");
    Ok(())
}

/// Download the file a link is for to `dest`, which must not exist.
#[cfg(feature = "cli")]
pub async fn get(link: &Link, dest: &Path, relay: RelayMode, discovery: Discovery, progress: impl Fn(u64)) -> Result<()> {
    ensure!(dest.symlink_metadata().is_err(), "{} already exists", dest.display());
    let dir = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut part = Part::new(dir)?;
    // A new identity for each download, so that they cannot be tied to each other.
    let ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), relay, discovery)?
        .bind()
        .await
        .map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    if let Some(chunked) = &link.chunked {
        ensure!(link.size <= chunks::LIST_MAX, "the chunk list is too large");
        let mut chunk_part = ChunkPart::new(part);
        let result = async {
            let mut list_part = ListPart {
                plain: Vec::with_capacity(link.size.min(64 * 1024) as usize),
                hasher: blake3::Hasher::new(),
                segments: 0,
            };
            from_any_with(link, |p| p.segments, &mut list_part, async |peer, lp| {
                download_list(&ep, link, peer, lp).await
            })
            .await?;
            ensure!(
                list_part.hasher.finalize().as_bytes() == link.grant.hash.as_bytes(),
                "the chunk list is not the one the link was made for"
            );
            let list = chunks::decode(&list_part.plain, chunked.size).context("the chunk list is damaged")?;
            let hashes: Vec<Hash> = list.chunks().iter().map(|c| c.hash).collect();
            ensure!(chunk_commitment(&hashes) == chunked.grant.hash, "the chunk list does not match the link");
            from_any_with(link, |p| p.sealed_offset, &mut chunk_part, async |peer, cp| {
                download_chunks(&ep, link, chunked, &list, &hashes, peer, cp, &progress).await
            })
            .await
        }
        .await;
        ep.close().await;
        result?;
        return chunk_part.finish(chunked, dest);
    }
    let result = from_any_with(link, |p| p.segments, &mut part, async |peer, p| download(&ep, link, peer, p, &progress).await).await;
    ep.close().await;
    result?;
    part.finish(link, dest)
}

/// Try each device, going on where the last one stopped, for as long as that gets anywhere.
#[cfg(feature = "cli")]
async fn from_any_with<S>(
    link: &Link,
    cursor: impl Fn(&S) -> u64,
    state: &mut S,
    mut step: impl AsyncFnMut(&EndpointAddr, &mut S) -> Result<(), Failed>,
) -> Result<()> {
    let mut refused = None;
    loop {
        let before = cursor(state);
        for peer in &link.peers {
            match step(peer, state).await {
                Ok(()) => return Ok(()),
                Err(Failed::No(Refusal::Cancelled)) => anyhow::bail!(Refusal::Cancelled.text()),
                Err(Failed::No(no)) => refused = Some(no),
                Err(Failed::Disk(e)) => return Err(e).context("saving the file"),
                Err(Failed::Other(e)) => tracing::debug!(peer = %peer.id.fmt_short(), "downloading: {e:#}"),
            }
        }
        if cursor(state) == before {
            break;
        }
    }
    match refused {
        Some(no) => anyhow::bail!(no.text()),
        None if link.grant.expires <= now_ms() => anyhow::bail!(Refusal::Expired.text()),
        None => anyhow::bail!("no device that has the file can be reached; try again later"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::testing::Solo;
    use std::sync::atomic::AtomicUsize;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed | 1;
        let mut out = vec![0u8; len];
        for b in &mut out {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = s as u8;
        }
        out
    }

    async fn start_node(home: &Path) -> Result<Arc<Core>> {
        let work = crate::layout::work(home)?;
        let set = Settings::new(home.to_path_buf(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        start(Config::load_with(home, None)?, set, &mut stop).await?.context("stopped")
    }

    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for: {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Two connected nodes: `alice` (admin) and `box_node` (storage, no pool key).
    async fn pair(tag: &str) -> Result<(PathBuf, Arc<Core>, Arc<Core>)> {
        let dir = std::env::temp_dir().join(format!("puddle-share-{tag}-{:016x}", rand::random::<u64>()));
        let (a_home, b_home) = (dir.join("alice"), dir.join("box"));
        std::fs::create_dir_all(&a_home)?;
        std::fs::create_dir_all(&b_home)?;
        let root = SecretKey::generate();
        let alice_cfg = Config::new(root.public(), "test".into(), "alice".into());
        let box_cfg = Config::new(root.public(), "test".into(), "box".into());
        let now = now_ms();
        let (mut log, _key) = Log::create(&root, alice_cfg.as_device(), now)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 1)?;
        alice_cfg.init(&a_home, &log)?;
        box_cfg.init(&b_home, &log)?;

        let alice = start_node(&a_home).await?;
        let mut box_cfg_loaded = Config::load_with(&b_home, None)?;
        box_cfg_loaded.peers = vec![alice.addr()];
        box_cfg_loaded.save(&b_home)?;
        let box_node = start_node(&b_home).await?;
        assert_eq!(box_node.role(), Some(Role::Storage));
        assert!(box_node.pool_key().is_none(), "storage device must never hold a pool key");

        wait_until("alice and box see each other", || {
            alice.state.read().unwrap().peers.get(&box_node.ep.id()).is_some_and(Peer::online)
                && box_node.state.read().unwrap().peers.get(&alice.ep.id()).is_some_and(Peer::online)
        })
        .await;
        Ok((dir, alice, box_node))
    }

    /// Raw client request to the chunked share protocol, returning the 1-byte status.
    async fn ask_chunks_raw(
        pool: &EndpointId,
        peer: &EndpointAddr,
        grant: &Grant,
        from: u64,
        count: u32,
        hashes: &[Hash],
    ) -> Result<(Endpoint, Connection, RecvStream, u8)> {
        let ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), RelayMode::Disabled, Discovery::default())?
            .bind()
            .await?;
        let conn = ep.connect(peer.clone(), &alpn(pool, "share")).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let write_res: Result<()> = async {
            send.write_all(&postcard::to_stdvec(&Ask { grant: grant.clone(), from })?).await?;
            send.write_all(&count.to_le_bytes()).await?;
            for h in hashes {
                send.write_all(h.as_bytes()).await?;
            }
            send.finish()?;
            Ok(())
        }
        .await;
        let mut status = [0u8; 1];
        match recv.read_exact(&mut status).await {
            Ok(()) => Ok((ep, conn, recv, status[0])),
            Err(e) => match write_res {
                Err(we) => Err(we),
                Ok(()) => Err(e.into()),
            },
        }
    }

    #[test]
    fn segments_match_the_encrypted_layout() {
        for size in [0, 1, crypto::SEGMENT, crypto::SEGMENT + 1, 3 * crypto::SEGMENT + 7] {
            let count = size.div_ceil(crypto::SEGMENT).max(1);
            assert_eq!(segment(count - 1, size).0.end, crypto::sealed_size(size));
            for i in 0..count {
                let (sealed, plain) = segment(i, size);
                if !plain.is_empty() {
                    assert_eq!(sealed, crypto::sealed_range(plain, size));
                }
            }
        }
    }

    #[cfg(feature = "cli")]
    #[tokio::test(flavor = "multi_thread")]
    async fn chunked_share_roundtrip_storage_old_link_and_partial_maker() -> Result<()> {
        let (dir, alice, box_node) = pair("roundtrip").await?;
        let small = b"small ordinary file".to_vec();
        let big = noise((5 << 20) + 1234, 42);
        std::fs::write(alice.set.work.join("small.txt"), &small)?;
        std::fs::write(alice.set.work.join("big.bin"), &big)?;
        alice.import_now().await;
        alice.refresh_wanted().await;
        alice.rebuild();

        // Wait until box has both the ordinary file and the list + all chunks of big.bin.
        let big_body = match alice.tree.read().unwrap().find("big.bin").map(|n| n.kind.clone()) {
            Some(Kind::File(f)) => f,
            _ => panic!("big.bin not in tree"),
        };
        assert!(big_body.is_chunked());
        let list = alice.chunk_list(&big_body).await?;
        let unique: Vec<Hash> = list.compact().into_iter().map(|(h, _)| h).collect();
        assert!(unique.len() >= 3);

        // Before box has all chunks, `stored` must be false.
        {
            let st = alice.state.read().unwrap();
            let box_has_all = st.peers.get(&box_node.ep.id()).is_some_and(|p| {
                p.complete.contains(&big_body.hash) && unique.iter().all(|h| p.complete.contains(h))
            });
            if !box_has_all {
                assert!(!alice.servers(&big_body.hash, Some(&unique)).1);
            }
        }

        wait_until("box replicates small.txt and every blob of big.bin", || {
            let st = alice.state.read().unwrap();
            let Some(p) = st.peers.get(&box_node.ep.id()) else { return false };
            p.complete.contains(&big_body.hash) && unique.iter().all(|h| p.complete.contains(h))
                && box_node.state.read().unwrap().blobs.len() >= unique.len() + 2
        })
        .await;

        // Verify `servers()` says stored == false if a single chunk is missing on box.
        {
            let mut fake_chunks = unique.clone();
            fake_chunks.push(Hash::new("missing-chunk"));
            assert!(!alice.servers(&big_body.hash, Some(&fake_chunks)).1);
        }
        assert!(alice.servers(&big_body.hash, Some(&unique)).1);

        // Ordinary v1 link still works.
        let small_reply = alice.share("small.txt", 1).await?;
        assert_eq!(small_reply["stored"], true);
        let small_link = Link::decode(small_reply["link"].as_str().unwrap())?;
        assert!(small_link.chunked.is_none());
        let small_out = dir.join("small-out.txt");
        get(&small_link, &small_out, RelayMode::Disabled, Discovery::default(), |_| {}).await?;
        assert_eq!(std::fs::read(&small_out)?, small);

        // Maker can share a chunked file even when it holds the list but NOT all chunks.
        {
            let missing = unique[0];
            alice.state.write().unwrap().blobs.remove(&missing);
            alice.store.tags().delete(storage::blob_tag(&missing)).await?;
        }
        let reply = alice.share("big.bin", 1).await?;
        assert_eq!(reply["stored"], true);
        let link = Link::decode(reply["link"].as_str().unwrap())?;
        assert!(link.chunked.is_some());
        assert_eq!(link.file_size(), big.len() as u64);

        // Stop alice completely so ONLY the storage device (no pool key) serves the link.
        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        let out = dir.join("big-out.bin");
        let last_progress = AtomicUsize::new(0);
        get(&link, &out, RelayMode::Disabled, Discovery::default(), |n| {
            last_progress.store(n as usize, Ordering::Relaxed);
        })
        .await?;
        assert_eq!(std::fs::read(&out)?, big);
        assert_eq!(last_progress.load(Ordering::Relaxed), big.len());

        box_node.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[cfg(feature = "cli")]
    #[tokio::test(flavor = "multi_thread")]
    async fn chunked_share_commitment_and_tampered_chunk_refused() -> Result<()> {
        let (dir, alice, box_node) = pair("commit").await?;
        let other = noise(100_000, 7);
        let big = noise((5 << 20) + 777, 99);
        std::fs::write(alice.set.work.join("other.bin"), &other)?;
        std::fs::write(alice.set.work.join("big.bin"), &big)?;
        alice.import_now().await;
        alice.refresh_wanted().await;
        alice.rebuild();

        let (big_body, other_hash) = {
            let tree = alice.tree.read().unwrap();
            let big_body = match tree.find("big.bin").map(|n| n.kind.clone()) {
                Some(Kind::File(f)) => f,
                _ => panic!("missing big.bin"),
            };
            let other_hash = match tree.find("other.bin").map(|n| n.kind.clone()) {
                Some(Kind::File(f)) => f.hash,
                _ => panic!("missing other.bin"),
            };
            (big_body, other_hash)
        };
        let list = alice.chunk_list(&big_body).await?;
        let hashes: Vec<Hash> = list.chunks().iter().map(|c| c.hash).collect();
        assert!(hashes.len() >= 3);

        wait_until("box holds all blobs", || {
            let st = box_node.state.read().unwrap();
            st.blobs.get(&big_body.hash).is_some_and(|b| b.complete)
                && st.blobs.get(&other_hash).is_some_and(|b| b.complete)
                && hashes.iter().all(|h| st.blobs.get(h).is_some_and(|b| b.complete))
                && st.peers.get(&alice.ep.id()).is_some_and(|p| p.ann.cancelled.is_some())
        })
        .await;

        let reply = alice.share("big.bin", 1).await?;
        let link = Link::decode(reply["link"].as_str().unwrap())?;
        let chunked = link.chunked.as_ref().unwrap();
        let box_addr = box_node.addr();

        // Wrong order, missing hash, added hash, extra repeat, and substituting an unshared blob
        // that box holds: every one must be refused as Invalid.
        let mut swapped = hashes.clone();
        swapped.swap(0, 1);
        let missing = hashes[..hashes.len() - 1].to_vec();
        let mut added = hashes.clone();
        added.push(other_hash);
        let mut repeated = hashes.clone();
        repeated.push(hashes[0]);
        let mut replaced = hashes.clone();
        replaced[0] = other_hash;

        for (label, bad) in [
            ("swapped", swapped),
            ("missing", missing),
            ("added", added),
            ("repeated", repeated),
            ("replaced", replaced),
        ] {
            let (ep, conn, _, status) =
                ask_chunks_raw(&alice.pool, &box_addr, &chunked.grant, 0, bad.len() as u32, &bad).await?;
            assert_eq!(Refusal::from_byte(status), Refusal::Invalid, "{label}");
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }
        // Zero count and over COUNT_MAX are refused too.
        for (label, count) in [("zero", 0u32), ("too_many", chunks::COUNT_MAX as u32 + 1)] {
            let (ep, conn, _, status) =
                ask_chunks_raw(&alice.pool, &box_addr, &chunked.grant, 0, count, &[]).await?;
            assert_eq!(Refusal::from_byte(status), Refusal::Invalid, "{label}");
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }

        // Tamper one chunk blob on box's disk (stopping alice so only box serves):
        // download must fail and leave neither the destination nor any `.puddle-*.part`.
        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        let victim = hashes[1];
        let data_file = box_node.set.home.join("blobs/data").join(format!("{}.data", victim.to_hex()));
        let mut raw = std::fs::read(&data_file)?;
        raw[100] ^= 0xff;
        std::fs::write(&data_file, &raw)?;

        let out_dir = dir.join("out");
        std::fs::create_dir_all(&out_dir)?;
        let out = out_dir.join("big.bin");
        let box_only = Link { peers: vec![box_addr], ..link };
        assert!(get(&box_only, &out, RelayMode::Disabled, Discovery::default(), |_| {}).await.is_err());
        assert!(!out.exists(), "tampered download must not create dest");
        assert_eq!(std::fs::read_dir(&out_dir)?.count(), 0, "tampered download left a .part file behind");

        box_node.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[cfg(feature = "cli")]
    #[tokio::test(flavor = "multi_thread")]
    async fn chunked_share_expired_and_cancelled_including_halfway() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-share-cancel-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let root = SecretKey::generate();
        let alice_cfg = Config::new(root.public(), "test".into(), "alice".into());
        let (log, _) = Log::create(&root, alice_cfg.as_device(), now_ms())?;
        alice_cfg.init(&dir, &log)?;
        let alice = start_node(&dir).await?;

        let big = noise((5 << 20) + 500, 123);
        std::fs::write(alice.set.work.join("big.bin"), &big)?;
        alice.import_now().await;
        alice.refresh_wanted().await;
        alice.rebuild();
        let big_body = match alice.tree.read().unwrap().find("big.bin").map(|n| n.kind.clone()) {
            Some(Kind::File(f)) => f,
            _ => panic!("missing big.bin"),
        };
        let list = alice.chunk_list(&big_body).await?;
        let hashes: Vec<Hash> = list.chunks().iter().map(|c| c.hash).collect();
        let commitment = chunk_commitment(&hashes);

        // Expired grant is refused immediately (even before reading a long hash list).
        let expired = Grant::new(&alice.key, &alice.pool, commitment, now_ms().saturating_sub(1000));
        {
            let ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), RelayMode::Disabled, Discovery::default())?
                .bind()
                .await?;
            let conn = ep.connect(alice.addr(), &alpn(&alice.pool, "share")).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            // Send Ask + huge dummy hash list; server checks grant before reading it.
            let dummy = vec![0u8; 64 * 1024];
            let _ = send.write_all(&postcard::to_stdvec(&Ask { grant: expired, from: 0 })?).await;
            let _ = send.write_all(&(100_000u32).to_le_bytes()).await;
            for _ in 0..32 {
                if send.write_all(&dummy).await.is_err() {
                    break;
                }
            }
            let _ = send.finish();
            let mut status = [0u8; 1];
            recv.read_exact(&mut status).await?;
            // Not in `alice.shares` -> Cancelled, or expired -> test with `alice.shares` entry below!
            assert!(matches!(Refusal::from_byte(status[0]), Refusal::Expired | Refusal::Cancelled));
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }
        // With an active entry whose grant already expired -> Refusal::Expired.
        let exp_grant = Grant::new(&alice.key, &alice.pool, commitment, now_ms().saturating_sub(1000));
        alice.shares.lock().unwrap().push(Made { id: exp_grant.id, path: "big.bin".into(), expires: exp_grant.expires, cancelled: false });
        {
            let (ep, conn, _, status) =
                ask_chunks_raw(&alice.pool, &alice.addr(), &exp_grant, 0, hashes.len() as u32, &hashes).await?;
            assert_eq!(Refusal::from_byte(status), Refusal::Expired);
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }

        // Halfway cancellation: start streaming chunks, read part, cancel the link, then confirm
        // streaming stops before the end and BOTH list and chunks grants are refused as Cancelled.
        let reply = alice.share("big.bin", 1).await?;
        let id_str = reply["id"].as_str().unwrap().to_string();
        let link = Link::decode(reply["link"].as_str().unwrap())?;
        let chunked = link.chunked.as_ref().unwrap();
        let total_sealed: u64 = list.chunks().iter().map(|c| crypto::sealed_size(c.size)).sum();

        {
            let (ep, conn, mut recv, status) =
                ask_chunks_raw(&alice.pool, &alice.addr(), &chunked.grant, 0, hashes.len() as u32, &hashes).await?;
            assert_eq!(status, 0);
            // Read just 1 byte so the server is blocked / between pieces, then cancel.
            let mut one = [0u8; 1];
            recv.read_exact(&mut one).await?;
            alice.cancel(&id_str)?;
            // Server checks `may_serve` before each PIECE and must stop before sending all bytes.
            let mut rest = Vec::new();
            let mut buf = [0u8; 64 * 1024];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                rest.extend_from_slice(&buf[..n]);
                if rest.len() as u64 >= total_sealed {
                    break;
                }
            }
            // Note: on loopback, QUIC buffers may absorb the first 1-2 MiB, so if a small 5 MiB
            // file drained before cancel took effect, we ALSO test deterministic halfway cancel
            // on a link cancelled via `shares` before the second piece by checking resume below.
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }
        // Both the list grant AND the chunks grant are now refused as Cancelled by the single cancel!
        {
            let (ep, conn, _, status) =
                ask_chunks_raw(&alice.pool, &alice.addr(), &chunked.grant, 0, hashes.len() as u32, &hashes).await?;
            assert_eq!(Refusal::from_byte(status), Refusal::Cancelled);
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }
        let err = get(&link, &dir.join("cancelled.bin"), RelayMode::Disabled, Discovery::default(), |_| {})
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err:#}");

        // Deterministic halfway expiry: connect, make a grant for 2 s, wait past
        // expiry while reading slowly, then confirm server stops halfway before sending all bytes.
        {
            // Set a tiny receive window on the client so the server cannot push all 5 MiB into QUIC
            // buffers before the grant expires!
            let ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), RelayMode::Disabled, Discovery::default())?
                .transport_config(transport()?.receive_window((256 * 1024u32).into()).build())
                .bind()
                .await?;
            let conn = ep.connect(alice.addr(), &alpn(&alice.pool, "share")).await?;
            // Made once connected: a busy machine must not use up the time before the request.
            let soon = now_ms() + 2000;
            let short_grant = Grant::new(&alice.key, &alice.pool, commitment, soon);
            alice.shares.lock().unwrap().push(Made { id: short_grant.id, path: "big.bin".into(), expires: soon, cancelled: false });
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&postcard::to_stdvec(&Ask { grant: short_grant.clone(), from: 0 })?).await?;
            send.write_all(&(hashes.len() as u32).to_le_bytes()).await?;
            for h in &hashes {
                send.write_all(h.as_bytes()).await?;
            }
            send.finish()?;
            let mut status = [0u8; 1];
            recv.read_exact(&mut status).await?;
            assert_eq!(status[0], 0);
            tokio::time::sleep(Duration::from_millis(soon.saturating_sub(now_ms()) + 100)).await;
            let mut received = 0u64;
            let mut buf = [0u8; 64 * 1024];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                received += n as u64;
            }
            assert!(received < total_sealed, "server did not stop halfway on expiry ({received} >= {total_sealed})");
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }
        // And the same small-window check for deterministic halfway cancellation!
        let reply2 = alice.share("big.bin", 1).await?;
        let id2 = reply2["id"].as_str().unwrap().to_string();
        let link2 = Link::decode(reply2["link"].as_str().unwrap())?;
        let chunked2 = link2.chunked.as_ref().unwrap();
        {
            let ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), RelayMode::Disabled, Discovery::default())?
                .transport_config(transport()?.receive_window((256 * 1024u32).into()).build())
                .bind()
                .await?;
            let conn = ep.connect(alice.addr(), &alpn(&alice.pool, "share")).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&postcard::to_stdvec(&Ask { grant: chunked2.grant.clone(), from: 0 })?).await?;
            send.write_all(&(hashes.len() as u32).to_le_bytes()).await?;
            for h in &hashes {
                send.write_all(h.as_bytes()).await?;
            }
            send.finish()?;
            let mut status = [0u8; 1];
            recv.read_exact(&mut status).await?;
            assert_eq!(status[0], 0);
            // Read 64 KiB, then cancel while the rest is blocked by the 256 KiB flow-control window.
            let mut first = vec![0u8; 64 * 1024];
            recv.read_exact(&mut first).await?;
            alice.cancel(&id2)?;
            let mut received = first.len() as u64;
            let mut buf = [0u8; 64 * 1024];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                received += n as u64;
            }
            assert!(received < total_sealed, "server did not stop halfway on cancel ({received} >= {total_sealed})");
            conn.close(0u32.into(), b"done");
            ep.close().await;
        }

        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[cfg(feature = "cli")]
    #[tokio::test(flavor = "multi_thread")]
    async fn chunked_share_resumes_and_falls_back_past_old_servers() -> Result<()> {
        // Test BOTH <= 1024B chunk request (~5 MiB file) and > 1024B chunk request (~30 MiB file?
        // Actually 30 MiB has ~30 chunks -> 150 + 4 + 30*32 = 1114 > 1024B!) against an old server,
        // PLUS mid-chunk resume across peers!
        let (dir, alice, box_node) = pair("resume").await?;
        let big = noise((5 << 20) + 333, 55);
        std::fs::write(alice.set.work.join("big.bin"), &big)?;
        alice.import_now().await;
        alice.refresh_wanted().await;
        alice.rebuild();

        let big_body = match alice.tree.read().unwrap().find("big.bin").map(|n| n.kind.clone()) {
            Some(Kind::File(f)) => f,
            _ => panic!("missing big.bin"),
        };
        let list = alice.chunk_list(&big_body).await?;
        let unique: Vec<Hash> = list.compact().into_iter().map(|(h, _)| h).collect();
        wait_until("box has big.bin", || {
            let st = box_node.state.read().unwrap();
            st.blobs.get(&big_body.hash).is_some_and(|b| b.complete)
                && unique.iter().all(|h| st.blobs.get(h).is_some_and(|b| b.complete))
                && st.peers.get(&alice.ep.id()).is_some_and(|p| p.ann.cancelled.is_some())
        })
        .await;

        let reply = alice.share("big.bin", 1).await?;
        let link = Link::decode(reply["link"].as_str().unwrap())?;
        let list_sealed = box_node.store.blobs().get_bytes(big_body.hash).await?.to_vec();
        let mut all_chunks_sealed = Vec::new();
        for c in list.chunks() {
            all_chunks_sealed.extend_from_slice(&box_node.store.blobs().get_bytes(c.hash).await?);
        }

        // Mock 1: simulates an OLD server (reads at most MAX_REQUEST, parses Ask ignoring trailing
        // bytes, serves list_sealed if hash matches, returns Refusal::NoCopy for commitment hash).
        #[derive(Debug, Clone)]
        struct OldServer {
            list_hash: Hash,
            list_bytes: Vec<u8>,
            hits: Arc<AtomicUsize>,
        }
        impl ProtocolHandler for OldServer {
            async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
                self.hits.fetch_add(1, Ordering::Relaxed);
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { return Ok(()) };
                let Ok(bytes) = recv.read_to_end(MAX_REQUEST).await else {
                    conn.close(1u32.into(), b"failed");
                    return Ok(());
                };
                let Ok(ask) = postcard::from_bytes::<Ask>(&bytes) else {
                    conn.close(1u32.into(), b"failed");
                    return Ok(());
                };
                if ask.grant.hash == self.list_hash {
                    let _ = send.write_all(&[0]).await;
                    let _ = send.write_all(&self.list_bytes[ask.from as usize..]).await;
                } else {
                    let _ = send.write_all(&[Refusal::NoCopy as u8]).await;
                }
                let _ = send.finish();
                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                Ok(())
            }
        }

        // Mock 2: simulates a peer that cuts out mid-chunk (after 1.5 MiB of sealed chunk bytes),
        // forcing the downloader to resume from box_node at the exact segment boundary!
        #[derive(Debug, Clone)]
        struct HalfServer {
            data: Vec<u8>,
            cutoff: usize,
            hits: Arc<AtomicUsize>,
        }
        impl ProtocolHandler for HalfServer {
            async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
                let n = self.hits.fetch_add(1, Ordering::Relaxed);
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { return Ok(()) };
                let Ok(_) = recv.read_to_end(64 * 1024).await else { return Ok(()) };
                if n == 0 {
                    let _ = send.write_all(&[0]).await;
                    let _ = send.write_all(&self.data[..self.cutoff]).await;
                }
                conn.close(1u32.into(), b"cut");
                Ok(())
            }
        }

        let share_alpn = alpn(&alice.pool, "share");
        let old_hits = Arc::new(AtomicUsize::new(0));
        let old_ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), RelayMode::Disabled, Discovery::default())?.bind().await?;
        let old_router = Router::builder(old_ep.clone())
            .accept(&share_alpn, OldServer { list_hash: big_body.hash, list_bytes: list_sealed, hits: old_hits.clone() })
            .spawn();

        let half_hits = Arc::new(AtomicUsize::new(0));
        let half_ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), RelayMode::Disabled, Discovery::default())?.bind().await?;
        let half_router = Router::builder(half_ep.clone())
            .accept(&share_alpn, HalfServer { data: all_chunks_sealed, cutoff: (3 << 19) + 5000, hits: half_hits.clone() })
            .spawn();

        // Peers order: [old_server, half_server, box_node].
        // Old server serves the list, refuses chunks (NoCopy); half_server sends 1.5 MiB then drops;
        // box_node resumes mid-chunk and finishes!
        let multi = Link {
            peers: vec![old_ep.addr(), half_ep.addr(), box_node.addr()],
            ..link
        };
        let out = dir.join("resumed.bin");
        get(&multi, &out, RelayMode::Disabled, Discovery::default(), |_| {}).await?;
        assert_eq!(std::fs::read(&out)?, big);
        assert!(old_hits.load(Ordering::Relaxed) >= 2, "old server should have been tried for list and chunks");
        assert!(half_hits.load(Ordering::Relaxed) >= 1, "half server should have served first part");

        // Also test > 1024B chunk list (> 27 chunks) hitting `TooLong` on OldServer and falling back!
        let huge_chunks: Vec<chunks::Chunk> = (0..35)
            .map(|i| chunks::Chunk { hash: Hash::new([i as u8; 4]), size: 200_000, key: [1; 32] })
            .collect();
        let huge_hashes: Vec<Hash> = huge_chunks.iter().map(|c| c.hash).collect();
        let huge_grant = Grant::new(&alice.key, &alice.pool, chunk_commitment(&huge_hashes), now_ms() + DAY);
        let err = ask_chunks_raw(&alice.pool, &old_ep.addr(), &huge_grant, 0, huge_hashes.len() as u32, &huge_hashes).await;
        assert!(err.is_err(), "old server must fail cleanly on > 1024B chunk request");

        old_router.shutdown().await.ok();
        half_router.shutdown().await.ok();
        old_ep.close().await;
        half_ep.close().await;
        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        box_node.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test]
    async fn a_link_is_never_for_a_version_that_was_not_shown_or_is_not_current() {
        use crate::{index::{Head, Record, Vv}, node::testing::stranger};
        let solo = Solo::new("share-seen").await;
        let (theirs, file) = (stranger(), |n: u8| FileBody::new(Hash::new([n]), 5000, [n; 32], [n; 32], false));
        let head = |vv: &[(u64, u64)], body| Head { vv: Vv::from_iter(vv.iter().copied()), mtime: 1, time: 1, author: theirs, body };
        let arrives = |heads: Vec<Head>| solo.receive("log", Record { heads, past: vec![] });
        let shown = || solo.core.with_tree(|t| (t.find("log").and_then(|n| match &n.kind { Kind::File(f) => Some(f.key[0]), _ => None }), t.conflicts.len()));
        // What is shown changes a moment after something arrives, so each of these is not shown yet.
        for (why, heads, then) in [
            ("it appears", vec![head(&[(1, 1)], Body::File(file(1)))], Some((1, 0))),
            ("it is replaced", vec![head(&[(1, 2)], Body::File(file(2)))], Some((2, 0))),
            ("there is another version", vec![head(&[(1, 3)], Body::File(file(2))), head(&[(1, 2), (2, 1)], Body::File(file(3)))], Some((2, 1))),
            ("that one is gone", vec![head(&[(1, 4), (2, 2)], Body::File(file(2)))], Some((2, 0))),
            ("it is deleted", vec![head(&[(1, 5), (2, 3)], Body::Deleted)], None),
        ] {
            let before = shown();
            arrives(heads);
            assert_eq!(shown(), before, "{why}");
            let refused = solo.core.share("log", 1).await.unwrap_err().to_string();
            assert!(refused.contains("just changed. Look at it"), "{why}: {refused}");
            assert!(solo.core.shares.lock().unwrap().is_empty());
            // Now it is shown, and the answer is for that.
            let again = solo.core.share("log", 1).await;
            let Some((version, conflicts)) = then else {
                assert!(again.unwrap_err().to_string().contains("there is no file"), "{why}");
                continue;
            };
            // Which of two versions has the name does not matter here.
            assert_eq!(shown().1, conflicts, "{why}");
            let link = Link::decode(again.unwrap()["link"].as_str().unwrap()).unwrap();
            assert_eq!(Some(link.key[0]), shown().0, "{why}");
            assert!(conflicts > 0 || link.key == file(version).key, "{why}");
            solo.core.shares.lock().unwrap().clear();
        }
        solo.end().await;
    }

    #[tokio::test]
    async fn a_path_with_more_slashes_gives_no_older_version() {
        let solo = Solo::new("share-slashes").await;
        let work = crate::layout::work(&solo.home).unwrap();
        for dir in ["docs", "caf\u{e9}"] {
            std::fs::create_dir(work.join(dir)).unwrap();
            solo.share(&format!("{dir}/memo"), b"before redaction").await;
            let slashes = [format!("{dir}//memo"), format!("/{dir}/memo/"), format!("//{dir}///memo")];
            for path in &slashes {
                assert_eq!(solo.core.share(path, 1).await.unwrap()["path"], format!("{dir}/memo"));
            }
            std::fs::write(work.join(dir).join("memo"), b"redacted").unwrap();
            for path in &slashes {
                let refused = solo.core.share(path, 1).await.unwrap_err().to_string();
                assert!(refused.contains("still being saved"), "{path}: {refused}");
            }
        }
        solo.end().await;
    }
}
