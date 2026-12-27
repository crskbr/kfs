// SPDX-License-Identifier: MPL-2.0
//! Serving links to people outside the pool, and downloading from one. The protocol is open
//! to strangers, but hands out nothing except the encrypted file a valid grant names.
use std::{
    path::Path,
    sync::{OnceLock, Weak},
};

#[cfg(feature = "cli")]
use std::io::Write;
#[cfg(feature = "cli")]
use iroh::endpoint::RecvStream;

use iroh::{
    endpoint::{Connection, SendStream},
    protocol::{AcceptError, ProtocolHandler},
};
use iroh_blobs::api::blobs::BlobStatus;
use serde_json::{Value, json};
use tokio::{sync::Semaphore, time::timeout};

use super::*;
use crate::{
    index::Kind,
    share::{DAY, Grant, Link, MAX_ADDRS, MAX_DAYS, MAX_LINKS, MAX_PEERS, Made, Refusal},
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
        let (mut send, ask) = timeout(ASKING, async {
            let (send, mut recv) = conn.accept_bi().await?;
            anyhow::Ok((send, postcard::from_bytes::<Ask>(&recv.read_to_end(MAX_REQUEST).await?)?))
        })
        .await??;
        let sent = core.send_shared(&mut send, &ask).await?;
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
        match self.state.write().unwrap().blobs.get_mut(&grant.hash) {
            Some(b) if b.complete => b.used = Instant::now(),
            _ => return Ok(Err(Refusal::NoCopy)),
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
        ensure!(!storage::hidden(path), "this is a system file, which stays on this device and is not shared");
        // Whoever opens a link must not end up with a file that they cannot see, or that
        // their shell runs, so `kfs get` refuses these names.
        ensure!(!path.rsplit('/').next().is_some_and(|n| n.starts_with('.')), "a link cannot be made for a file whose name starts with a dot");
        let path = self.spelled(path);
        let snapshot = self.checkout();
        if snapshot.is_none() {
            let same = |p: &String| crate::layout::nfc(p) == crate::layout::nfc(&path);
            ensure!(!self.unsaved().await?.keys().any(same), "the latest version of {path:?} is still being saved; try again in a moment");
        }
        let file = {
            let live = self.tree.read().unwrap();
            match snapshot.as_deref().unwrap_or(&live).find(&path).map(|n| &n.kind) {
                Some(Kind::File(f)) => f.clone(),
                Some(_) => anyhow::bail!("a link is for one file, and {path:?} is a folder"),
                None => anyhow::bail!("there is no file at {path:?}"),
            }
        };
        ensure!(!file.is_link(), "{path:?} is a symbolic link; share the file it leads to");
        ensure!(!file.is_chunked(), "share links for large (chunked) files are not supported yet");
        let expires = now_ms() + u64::from(days) * DAY;
        let grant = Grant::new(&self.key, &self.pool, file.hash, expires);
        let (peers, stored) = self.servers(&file.hash);
        let link = Link {
            pool: self.pool,
            key: file.key,
            size: file.blob_size(),
            name: path.rsplit('/').next().unwrap_or(&path).to_string(),
            peers,
            grant,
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
    fn servers(&self, hash: &Hash) -> (Vec<EndpointAddr>, bool) {
        let now = now_ms();
        let m = self.members.read().unwrap();
        let st = self.state.read().unwrap();
        let mut found: Vec<_> = st
            .peers
            .iter()
            // One with an older kfs does not know this protocol.
            .filter(|(_, p)| p.ann.cancelled.is_some())
            .map(|(id, p)| {
                let has = p.complete.contains(hash) && p.remembered(now);
                (has, m.view.role(id) == Some(Role::Storage), p.online(), p.ann.addr.clone())
            })
            .filter(|(has, storage, ..)| *has || *storage)
            .collect();
        found.sort_by_key(|(has, storage, online, _)| std::cmp::Reverse((*has, *storage, *online)));
        let stored = found.iter().any(|(has, storage, ..)| *has && *storage);
        // This device goes after the storage devices that have the file.
        let ahead = found.iter().take_while(|(has, storage, ..)| *has && *storage).count().min(MAX_PEERS - 1);
        found.insert(ahead, (true, false, true, self.addr()));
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
            let link = first.filter(|_| !wanted.is_empty()).with_context(|| format!("no link {id:?} was made here; see `kfs share`"))?;
            ensure!(second.is_none(), "several links start with {id:?}; give more of the id");
            link.cancelled = true;
            path = link.path.clone();
            Ok(())
        })?;
        self.publish.notify_one();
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
        let path = dir.join(format!(".kfs-{:032x}.part", rand::random::<u128>()));
        let file = std::fs::File::create_new(&path).with_context(|| format!("writing to {}", dir.display()))?;
        Ok(Self { path, file, hasher: blake3::Hasher::new(), segments: 0 })
    }

    /// Give it its name, unless something has that name already.
    fn finish(self, link: &Link, dest: &Path) -> Result<()> {
        ensure!(self.hasher.finalize().as_bytes() == link.grant.hash.as_bytes(), "the file is not the one the link was made for");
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
    let result = from_any(&ep, link, &mut part, &progress).await;
    ep.close().await;
    result?;
    part.finish(link, dest)
}

/// Try each device, going on where the last one stopped, for as long as that gets anywhere.
#[cfg(feature = "cli")]
async fn from_any(ep: &Endpoint, link: &Link, part: &mut Part, progress: &impl Fn(u64)) -> Result<()> {
    let mut refused = None;
    loop {
        let before = part.segments;
        for peer in &link.peers {
            match download(ep, link, peer, part, progress).await {
                Ok(()) => return Ok(()),
                Err(Failed::No(Refusal::Cancelled)) => anyhow::bail!(Refusal::Cancelled.text()),
                Err(Failed::No(no)) => refused = Some(no),
                Err(Failed::Disk(e)) => return Err(e).context("saving the file"),
                Err(Failed::Other(e)) => tracing::debug!(peer = %peer.id.fmt_short(), "downloading: {e:#}"),
            }
        }
        if part.segments == before {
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
}
