// SPDX-License-Identifier: MPL-2.0
//! Presents the pool as a writable volume. `Puddle` implements the volume once, in NFS
//! terms; `platform` connects it to the kernel. On macOS that is a server for the FSKit
//! extension in Puddle.app, on Linux an adapter for FUSE.
//!
//! What is shown is the pool's tree with the work folder on top: a file being written
//! or edited is a plain file there, anything else is read and decrypted on demand.
mod open;
pub mod root;
mod write;
#[cfg(target_os = "linux")]
#[path = "mount/fuse.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "mount/fskit.rs"]
mod platform;
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    ops::Range,
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

pub use platform::Mounted;

use anyhow::{Result, bail};
use bytes::Bytes;
use nfs3_server::{
    nfs3_types::nfs3::{
        FSF3_HOMOGENEOUS, FSINFO3resok, fattr3, filename3, ftype3, nfspath3, nfsstat3, nfstime3,
        post_op_attr, specdata3,
    },
    vfs::{DirEntryPlus, FileHandleU64, NextResult, NfsReadFileSystem, ReadDirPlusIterator},
};
use nfsstat3::*;

use crate::{
    files::{Error as FileError, Files, Item, Type, mtime_ms, shared_link_ok},
    index::{FileBody, ROOT, ino},
    node::Core,
};

/// How long one call may wait for a download. Afterwards it is asked again, while the
/// pieces keep downloading.
const WAIT: Duration = Duration::from_secs(8);
const MAX_TRANSFER: u32 = 1 << 20;
/// How long after a file was synced the drive's own cache is emptied.
#[cfg(target_os = "macos")]
const FLUSH_AFTER: Duration = Duration::from_secs(1);

type Res<T> = Result<T, nfsstat3>;

/// Which path each file id stands for. An id normally follows from the path, so that it is
/// the same after the next mount: backup programs and git take a file with another id for a
/// changed one and read all of it. It moves along when the file is renamed, and is never used
/// again in this mount once its file is gone. A file that comes to such a path gets a number
/// from a counter.
struct Ids {
    counter: std::ops::Range<u64>,
    /// Ids that followed from a path and are gone. Those of the counter need no record.
    retired: std::collections::HashSet<u64>,
    paths: HashMap<u64, Place>,
    /// Sorted, so that everything below a folder is found without a full search.
    ids: BTreeMap<Place, u64>,
    /// Last content and submillisecond timestamp reported to the system.
    versions: HashMap<u64, (crate::crypto::Key, u32)>,
}

/// A path and what is there. A file and a link of the same name never share an id: the system
/// does not let one turn into the other.
type Place = (String, Type);

impl Ids {
    fn new() -> Self {
        let root = (String::new(), Type::Dir);
        Self {
            counter: { let start = rand::random::<u64>() >> 2 | 16; start..start },
            retired: Default::default(),
            paths: HashMap::from([(ROOT, root.clone())]),
            ids: BTreeMap::from([(root, ROOT)]),
            versions: HashMap::new(),
        }
    }

    fn id(&mut self, kind: Type, path: &str) -> u64 {
        let key = (path.to_string(), kind);
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        let mut id = ino(match kind { Type::Dir => "d", Type::File => "f", Type::Link => "l" }, path);
        let taken = |ids: &Self, id| ids.paths.contains_key(&id) || ids.retired.contains(&id);
        if taken(self, id) || self.counter.contains(&id) {
            loop {
                id = self.counter.end;
                self.counter.end = id.checked_add(1).expect("exhausted file IDs");
                if !taken(self, id) { break }
            }
        }
        self.paths.insert(id, key.clone());
        self.ids.insert(key, id);
        id
    }

    // Size and mtime are how a change to a file is noticed. The pool stores
    // milliseconds, so use the remaining nanoseconds to distinguish successive
    // contents of the same handle. Zero is reserved for local files.
    fn sub_ms(&mut self, id: u64, plain: &crate::crypto::Key) -> u32 {
        let (last, tick) = self.versions.entry(id).or_insert((*plain, 1));
        if last != plain {
            *last = *plain;
            *tick = *tick % 999_999 + 1;
        }
        *tick
    }

    fn path(&self, id: u64) -> Option<Place> {
        self.paths.get(&id).cloned()
    }

    /// Everything at or below a path that is known by an id.
    fn below(&self, path: &str) -> Vec<Place> {
        let exact = [Type::File, Type::Dir, Type::Link].map(|kind| (path.to_string(), kind));
        let prefix = format!("{path}/");
        let inside = self.ids.range((prefix.clone(), Type::File)..).map(|(k, _)| k).take_while(|k| k.0.starts_with(&prefix));
        exact.into_iter().filter(|k| self.ids.contains_key(k)).chain(inside.cloned()).collect()
    }

    fn remove(&mut self, path: &str) {
        for key in self.below(path) {
            if let Some(id) = self.ids.remove(&key) {
                self.forget(id);
            }
        }
    }

    fn forget(&mut self, id: u64) {
        self.paths.remove(&id);
        self.versions.remove(&id);
        if !self.counter.contains(&id) {
            self.retired.insert(id);
        }
    }

    /// Take one id off its path. Whatever has it open goes on using it.
    fn detach(&mut self, id: u64) {
        if let Some(key) = self.paths.remove(&id) {
            self.ids.remove(&key);
            self.forget(id);
        }
    }

    /// Give a file's path to an id that is open. Returns the id that had it.
    fn attach(&mut self, id: u64, path: &str) -> Option<u64> {
        let key = (path.to_string(), Type::File);
        let old = self.ids.get(&key).copied().filter(|old| *old != id);
        self.remove(path);
        self.detach(id);
        self.paths.insert(id, key.clone());
        self.ids.insert(key, id);
        old
    }

    fn rename(&mut self, from: &str, to: &str) {
        self.remove(to);
        for key in self.below(from) {
            if let Some(id) = self.ids.remove(&key) {
                let new = (format!("{to}{}", &key.0[from.len()..]), key.1);
                self.paths.insert(id, new.clone());
                self.ids.insert(new, id);
            }
        }
    }
}

/// Files that are open and not in the work folder. Each keeps the version it was opened at.
/// When the pool comes to show another one at its path, the name gets a new id, as when a
/// file is replaced on a disk: who opens it from then on reads what is shown, and the old
/// id stays with those that have it open. Taken before `ids`.
#[derive(Default)]
struct Frozen {
    open: HashMap<u64, crate::crypto::Key>,
    /// Where an id was when it lost its path in this way.
    left: HashMap<u64, String>,
    /// `Core::changes` when the versions were last compared.
    seen: Option<u64>,
}

struct Puddle {
    core: Arc<Core>,
    files: Files,
    ids: Mutex<Ids>,
    frozen: Mutex<Frozen>,
    /// The drive's cache is about to be emptied.
    #[cfg(target_os = "macos")]
    flushing: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(all(test, target_os = "macos"))]
    flushes: Arc<std::sync::atomic::AtomicUsize>,
    uid: u32,
    gid: u32,
}

fn error(e: io::Error) -> nfsstat3 {
    match e.kind() {
        io::ErrorKind::NotFound => NFS3ERR_NOENT,
        io::ErrorKind::AlreadyExists => NFS3ERR_EXIST,
        io::ErrorKind::DirectoryNotEmpty => NFS3ERR_NOTEMPTY,
        io::ErrorKind::StorageFull => NFS3ERR_NOSPC,
        io::ErrorKind::PermissionDenied => NFS3ERR_ACCES,
        io::ErrorKind::InvalidFilename => NFS3ERR_NAMETOOLONG,
        _ => NFS3ERR_IO,
    }
}

impl From<FileError> for nfsstat3 {
    fn from(e: FileError) -> Self {
        match e {
            FileError::NotFound => NFS3ERR_NOENT,
            FileError::Exists => NFS3ERR_EXIST,
            FileError::IsFolder => NFS3ERR_ISDIR,
            FileError::NotFolder => NFS3ERR_NOTDIR,
            FileError::NotEmpty => NFS3ERR_NOTEMPTY,
            FileError::ReadOnly => NFS3ERR_ROFS,
            FileError::DeletesPaused | FileError::OverwritesPaused => NFS3ERR_PERM,
            FileError::Unavailable => NFS3ERR_JUKEBOX,
            FileError::NoSpace => NFS3ERR_NOSPC,
            FileError::BadName => NFS3ERR_INVAL,
            FileError::Io(e) => error(e),
            FileError::CrossDevice => NFS3ERR_XDEV,
        }
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

impl Puddle {
    fn new(core: Arc<Core>, uid: u32, gid: u32) -> Self {
        Self {
            files: Files::new(core.clone()),
            core,
            ids: Mutex::new(Ids::new()),
            frozen: Default::default(),
            #[cfg(target_os = "macos")]
            flushing: Default::default(),
            #[cfg(all(test, target_os = "macos"))]
            flushes: Default::default(),
            uid,
            gid,
        }
    }

    /// A sync leaves what was written in the drive's own cache on a Mac, where a power cut
    /// can lose it. Emptying that cache for every file makes copying many small files several
    /// times slower, and a program cannot ask for it either: the system passes no
    /// `F_FULLFSYNC` on to this volume. So it is emptied once, a moment after files were
    /// synced, which covers all that was written until then.
    #[cfg(target_os = "macos")]
    fn flush_soon(&self) {
        use std::sync::atomic::Ordering;
        if self.flushing.swap(true, Ordering::AcqRel) {
            return;
        }
        let (core, flushing) = (self.core.clone(), self.flushing.clone());
        #[cfg(test)]
        let flushes = self.flushes.clone();
        tokio::spawn(self.core.tasks.track(async move {
            core.tasks.until_stop(tokio::time::sleep(FLUSH_AFTER)).await;
            // What is synced from here on needs another.
            flushing.store(false, Ordering::Release);
            let work = core.set.work.clone();
            match core.tasks.blocking(move || fs::File::open(work)?.sync_all()).await {
                Ok(Err(e)) => tracing::warn!("emptying the drive's cache: {e}"),
                #[cfg(test)]
                Ok(Ok(())) => drop(flushes.fetch_add(1, Ordering::Relaxed)),
                _ => {}
            }
        }));
    }

    fn freeze(&self, id: u64, plain: crate::crypto::Key) {
        let mut frozen = self.frozen.lock().unwrap();
        frozen.open.insert(id, plain);
        frozen.seen = None;
    }

    fn thaw(&self, id: u64) {
        let mut frozen = self.frozen.lock().unwrap();
        frozen.open.remove(&id);
        frozen.left.remove(&id);
    }

    /// Whether a file that is being closed is not, or may not be, what its name shows by now.
    /// Nothing may have looked at the name since the other version arrived, so this does.
    fn parted(&self, id: u64) -> bool {
        let mut frozen = self.frozen.lock().unwrap();
        if frozen.left.contains_key(&id) {
            return true;
        }
        let Some(plain) = frozen.open.get(&id).copied() else { return false };
        // Deleted or replaced here. Nothing can be written through it any more.
        let Some((path, _)) = self.ids.lock().unwrap().path(id) else { return false };
        // Names are changing just now. Whoever uses it later finds out under the gate.
        let Ok(_gate) = self.core.mount_gate.try_read() else { return true };
        if self.still(&path, &plain) {
            return false;
        }
        self.ids.lock().unwrap().detach(id);
        frozen.left.insert(id, path);
        true
    }

    /// The path an open file had when the pool came to show another version there.
    fn left(&self, id: u64) -> Option<String> {
        self.frozen.lock().unwrap().left.get(&id).cloned()
    }

    /// Whether what is at `path` is still the version `plain`, or a copy of it being edited.
    fn still(&self, path: &str, plain: &crate::crypto::Key) -> bool {
        match self.files.look(path) {
            Ok(Some(Item::Remote { body, .. })) => body.plain == *plain,
            Ok(Some(Item::Local { meta, .. })) => meta.is_file() && self.core.seen(path).1 == Some(*plain),
            Ok(_) => false,
            // Not known to have changed.
            Err(_) => true,
        }
    }

    /// Take open files off the paths that show another version by now. The caller holds the
    /// mount gate, so no name changes meanwhile.
    fn retire(&self) {
        let mut frozen = self.frozen.lock().unwrap();
        let now = *self.core.changes.borrow();
        if frozen.open.is_empty() || frozen.seen == Some(now) {
            return;
        }
        frozen.seen = Some(now);
        let open: Vec<(u64, String)> = {
            let ids = self.ids.lock().unwrap();
            frozen.open.keys().filter_map(|id| Some((*id, ids.path(*id)?.0))).collect()
        };
        for (id, path) in open {
            if !self.still(&path, &frozen.open[&id]) {
                self.ids.lock().unwrap().detach(id);
                frozen.left.insert(id, path);
            }
        }
    }

    /// The same for one file, when a change is about to be made through it.
    fn retire_one(&self, id: u64, path: &str) {
        let mut frozen = self.frozen.lock().unwrap();
        if frozen.open.contains_key(&id) {
            self.ids.lock().unwrap().detach(id);
            frozen.left.insert(id, path.to_string());
        }
    }

    /// An open file was put into the work folder at `path`, which is its name from now on.
    fn adopt(&self, id: u64, path: &str) {
        let mut frozen = self.frozen.lock().unwrap();
        frozen.open.remove(&id);
        frozen.left.remove(&id);
        if let Some(old) = self.ids.lock().unwrap().attach(id, path)
            && frozen.open.contains_key(&old)
        {
            frozen.left.insert(old, path.to_string());
        }
        drop(frozen);
        // The folder lists another id for the name from here on.
        self.core.changed();
    }

    fn look(&self, path: &str) -> Res<Option<Item>> {
        Ok(self.files.look(path)?)
    }

    /// The path behind a handle, and what is there now.
    fn node(&self, id: u64) -> Res<(String, Item)> {
        let (path, kind) = self.ids.lock().unwrap().path(id).ok_or(NFS3ERR_STALE)?;
        let item = self.look(&path)?.filter(|i| i.kind() == kind).ok_or(NFS3ERR_STALE)?;
        Ok((path, item))
    }

    fn folder(&self, id: u64) -> Res<String> {
        match self.node(id)? {
            (path, Item::Dir { .. }) => Ok(path),
            _ => Err(NFS3ERR_NOTDIR),
        }
    }

    fn id_of(&self, path: &str, item: &Item) -> u64 {
        self.ids.lock().unwrap().id(item.kind(), path)
    }

    fn parent_id(&self, path: &str) -> u64 {
        self.ids.lock().unwrap().id(Type::Dir, path.rsplit_once('/').map_or("", |(dir, _)| dir))
    }

    fn children(&self, path: &str) -> Res<BTreeMap<String, Type>> {
        self.retire();
        Ok(self.files.children(path)?)
    }

    fn writable(&self) -> bool {
        self.files.writable()
    }

    fn attr(&self, id: u64, item: &Item) -> fattr3 {
        let (type_, mode, nlink, size, mtime) = match item {
            Item::Dir { mtime } => (ftype3::NF3DIR, 0o755, 2, 4096, *mtime),
            Item::Local { meta, .. } => {
                (ftype3::NF3REG, 0o644 | meta.permissions().mode() & 0o111, 1, meta.len(), mtime_ms(meta))
            }
            Item::Remote { body, mtime } => {
                (ftype3::NF3REG, if body.exec { 0o755 } else { 0o644 }, 1, body.len(), *mtime)
            }
        };
        let (type_, mode) = if item.kind() == Type::Link { (ftype3::NF3LNK, 0o777) } else { (type_, mode) };
        let secs = u32::try_from(mtime / 1000).unwrap_or(u32::MAX);
        let sub_ms = match item {
            Item::Remote { body, .. } if cfg!(target_os = "macos") => self.ids.lock().unwrap().sub_ms(id, &body.plain),
            _ => 0,
        };
        let time = nfstime3 { seconds: secs, nseconds: (mtime % 1000) as u32 * 1_000_000 + sub_ms };
        fattr3 {
            type_,
            mode: if self.writable() { mode } else { mode & !0o222 },
            nlink,
            uid: self.uid,
            gid: self.gid,
            size,
            used: size,
            rdev: specdata3 { specdata1: 0, specdata2: 0 },
            fsid: 0x706f_6f6c,
            fileid: id,
            atime: time,
            mtime: time,
            ctime: time,
        }
    }

    /// Read and decrypt part of a file, or ask the caller to try again.
    async fn fetch(&self, body: &FileBody, range: Range<u64>) -> Res<Bytes> {
        match tokio::time::timeout(WAIT, self.core.read(body, range)).await {
            Ok(Ok(data)) => Ok(data.into()),
            Ok(Err(e)) => {
                tracing::warn!("read failed: {e:#}");
                Err(NFS3ERR_IO)
            }
            Err(_) => Err(NFS3ERR_JUKEBOX),
        }
    }
}

fn read_at(file: &fs::File, offset: u64, count: u32) -> Res<Bytes> {
    let mut buf = vec![0; count as usize];
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(&mut buf[n..], offset + n as u64) {
            Ok(0) => break,
            Ok(more) => n += more,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(error(e)),
        }
    }
    buf.truncate(n);
    Ok(buf.into())
}

struct DirIter(std::vec::IntoIter<DirEntryPlus<FileHandleU64>>);

impl ReadDirPlusIterator<FileHandleU64> for DirIter {
    async fn next(&mut self) -> NextResult<DirEntryPlus<FileHandleU64>> {
        self.0.next().map_or(NextResult::Eof, NextResult::Ok)
    }
}

impl NfsReadFileSystem for Puddle {
    type Handle = FileHandleU64;

    fn root_dir(&self) -> FileHandleU64 {
        FileHandleU64::new(ROOT)
    }

    async fn lookup(&self, dir: &FileHandleU64, name: &filename3<'_>) -> Result<FileHandleU64, nfsstat3> {
        let _gate = self.core.mount_gate.read().await;
        self.retire();
        let folder = self.folder(dir.as_u64())?;
        let name = std::str::from_utf8(name.0.as_ref()).map_err(|_| NFS3ERR_NOENT)?;
        match name {
            "." => return Ok(*dir),
            ".." => return Ok(FileHandleU64::new(self.parent_id(&folder))),
            _ => {}
        }
        if name.contains('/') || !crate::index::path_ok(&join(&folder, name)) {
            return Err(NFS3ERR_NOENT);
        }
        let path = self.named(&folder, name)?;
        let item = self.look(&path)?.ok_or(NFS3ERR_NOENT)?;
        Ok(FileHandleU64::new(self.id_of(&path, &item)))
    }

    async fn getattr(&self, id: &FileHandleU64) -> Result<fattr3, nfsstat3> {
        Ok(self.attr(id.as_u64(), &self.node(id.as_u64())?.1))
    }

    async fn read(&self, id: &FileHandleU64, offset: u64, count: u32) -> Result<(Bytes, bool), nfsstat3> {
        // A client may ask for more than the advertised maximum.
        let count = count.min(MAX_TRANSFER);
        let gate = self.core.mount_gate.read().await;
        let (_, item) = self.node(id.as_u64())?;
        match item {
            Item::Dir { .. } => Err(NFS3ERR_ISDIR),
            item if item.kind() == Type::Link => Err(NFS3ERR_INVAL),
            Item::Local { path, .. } => match fs::File::open(&path) {
                Ok(f) => {
                    let data = read_at(&f, offset, count)?;
                    let end = offset + data.len() as u64 >= f.metadata().map_err(error)?.len();
                    Ok((data, end))
                }
                // Published and cleared away just now. The next try finds it in the pool.
                Err(e) if e.kind() == io::ErrorKind::NotFound => Err(NFS3ERR_JUKEBOX),
                Err(e) => Err(error(e)),
            },
            Item::Remote { body, .. } => {
                drop(gate);
                let len = body.len();
                let start = offset.min(len);
                let end = offset.saturating_add(u64::from(count)).min(len);
                if start == end {
                    return Ok((Bytes::new(), end == len));
                }
                Ok((self.fetch(&body, start..end).await?, end == len))
            }
        }
    }

    async fn readdirplus(
        &self,
        dir: &FileHandleU64,
        cookie: u64,
    ) -> Result<impl ReadDirPlusIterator<FileHandleU64>, nfsstat3> {
        let _gate = self.core.mount_gate.read().await;
        let folder = self.folder(dir.as_u64())?;
        // Order by id and use it as the cookie: a listing can then resume at the
        // right place even if entries came or went between two pages.
        let mut ids: Vec<_> = {
            let children = self.children(&folder)?;
            let mut table = self.ids.lock().unwrap();
            children.into_iter().map(|(name, kind)| (table.id(kind, &join(&folder, &name)), name)).collect()
        };
        ids.retain(|(id, _)| *id > cookie);
        ids.sort_unstable();
        let mut entries = Vec::with_capacity(ids.len());
        for (id, name) in ids {
            let Some(item) = self.look(&join(&folder, &name))? else { continue };
            entries.push(DirEntryPlus {
                fileid: id,
                name: filename3::from(name.into_bytes()),
                cookie: id,
                name_attributes: Some(self.attr(id, &item)),
                name_handle: Some(FileHandleU64::new(id)),
            });
        }
        Ok(DirIter(entries.into_iter()))
    }

    async fn readlink(&self, id: &FileHandleU64) -> Result<nfspath3<'_>, nfsstat3> {
        let gate = self.core.mount_gate.read().await;
        let (path, item) = self.node(id.as_u64())?;
        if item.kind() != Type::Link {
            return Err(NFS3ERR_INVAL);
        }
        let (target, shared) = match item {
            Item::Remote { body, .. } => {
                drop(gate);
                // Listing a folder reads all links in it, so do not wait in vain for each.
                if !self.core.reachable(&body.hash) {
                    return Err(NFS3ERR_IO);
                }
                (self.fetch(&body, 0..body.len()).await?.to_vec(), true)
            }
            Item::Local { path, .. } => (fs::read_link(path).map_err(error)?.into_os_string().into_encoded_bytes(), false),
            Item::Dir { .. } => return Err(NFS3ERR_INVAL),
        };
        // It may come from another device, or have been moved since. Only one that is on this
        // disk was made here: another device can share a link under a private name.
        let ok = |t: &str| if shared { shared_link_ok(&path, t) } else { self.files.link_ok(&path, t) };
        if !std::str::from_utf8(&target).is_ok_and(ok) {
            return Err(NFS3ERR_ACCES);
        }
        Ok(nfspath3::from(target))
    }

    async fn fsinfo(&self, root: &FileHandleU64) -> Result<FSINFO3resok, nfsstat3> {
        Ok(FSINFO3resok {
            obj_attributes: post_op_attr::Some(self.getattr(root).await?),
            rtmax: MAX_TRANSFER,
            rtpref: MAX_TRANSFER,
            rtmult: 4096,
            wtmax: MAX_TRANSFER,
            wtpref: MAX_TRANSFER,
            wtmult: 4096,
            dtpref: 64 * 1024,
            maxfilesize: i64::MAX as u64,
            time_delta: nfstime3 { seconds: 0, nseconds: 1_000_000 },
            properties: FSF3_HOMOGENEOUS,
        })
    }
}

pub async fn is_mounted(dir: &Path) -> Result<bool> {
    platform::is_mounted(dir).await
}

pub async fn mount(core: Arc<Core>, dir: &Path) -> Result<Mounted> {
    // A crashed daemon leaves a dead mount behind; even stat() can fail on it.
    if platform::is_mounted(dir).await? {
        platform::unmount(dir).await?;
    }
    fs::create_dir_all(dir)?;
    if fs::read_dir(dir)?.next().is_some() {
        bail!("mount point {} is not empty", dir.display());
    }
    let meta = fs::metadata(dir)?;
    platform::attach(Puddle::new(core, meta.uid(), meta.gid()), dir).await
}

pub async fn mount_root(
    base: &Path,
    dir: &Path,
    registry: Arc<root::RootRegistry>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(Mounted, Arc<root::RootFs>)> {
    if platform::is_mounted(dir).await? {
        platform::unmount(dir).await?;
    }
    fs::create_dir_all(dir)?;
    if fs::read_dir(dir)?.next().is_some() {
        bail!("mount point {} is not empty", dir.display());
    }
    let meta = fs::metadata(dir)?;
    let root = root::RootFs::new(base.to_owned(), meta.uid(), meta.gid(), registry);
    let mounted = platform::attach_root(root.clone(), dir, stop).await?;
    Ok((mounted, root))
}

/// Clears away a mount that a crashed puddle left behind.
pub async fn clear_dead(dir: &Path) {
    if platform::is_mounted(dir).await.unwrap_or(false)
        && let Err(e) = platform::unmount(dir).await
    {
        tracing::warn!("{e:#}");
    }
}

/// Clears away the folder an older puddle mounted a pool at. Files somebody put there while it
/// was not mounted stay, and are pointed out.
pub async fn clear_old(dir: &Path, has_files: impl FnOnce(&Path)) {
    if platform::is_mounted(dir).await.unwrap_or(false) && platform::unmount(dir).await.is_err() {
        return;
    }
    if fs::remove_dir(dir).is_err() && fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some()) {
        has_files(dir);
    }
    if let Some(root) = dir.parent() {
        fs::remove_dir(root).ok(); // only once it is empty
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positional_reads_stop_at_eof_and_follow_the_open_file() {
        use std::io::Seek;
        let path = std::env::temp_dir().join(format!("puddle-read-{}", rand::random::<u64>()));
        let mut file = fs::File::options().create_new(true).read(true).write(true).open(&path).unwrap();
        file.write_all_at(b"abcdef", 0).unwrap();
        fs::remove_file(&path).unwrap();
        fs::File::create_new(&path).unwrap().write_all_at(b"replacement", 0).unwrap();
        assert_eq!(&read_at(&file, 2, 3).unwrap()[..], b"cde");
        assert_eq!(&read_at(&file, 4, 100).unwrap()[..], b"ef");
        assert!(read_at(&file, 6, 1).unwrap().is_empty());
        assert!(read_at(&file, 99, 1).unwrap().is_empty());
        assert!(read_at(&file, 1, 0).unwrap().is_empty());
        assert_eq!(file.stream_position().unwrap(), 0);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn version_wrap_never_uses_the_local_timestamp() {
        let mut ids = Ids::new();
        let id = ids.id(Type::File, "file");
        ids.versions.insert(id, ([1; 32], 999_999));
        assert_eq!(ids.sub_ms(id, &[2; 32]), 1);
        assert_eq!(ids.sub_ms(id, &[2; 32]), 1);
        assert_eq!(ids.sub_ms(id, &[3; 32]), 2);
    }

    #[test]
    fn distinguishes_successive_versions_with_the_same_mtime() {
        let mut ids = Ids::new();
        let id = ids.id(Type::File, "a");
        let first = ids.sub_ms(id, &[1; 32]);
        assert_eq!(first, ids.sub_ms(id, &[1; 32]));
        ids.rename("a", "b");
        assert_eq!(first, ids.sub_ms(id, &[1; 32]));
        let next = ids.sub_ms(id, &[2; 32]);
        assert_ne!(first, next);
        assert_ne!(next, ids.sub_ms(id, &[1; 32]));
        ids.remove("b");
        assert!(ids.versions.is_empty());
        for _ in 0..10_000 {
            assert_ne!(ids.id(Type::File, "a"), id);
            ids.remove("a");
        }
        assert_eq!(ids.paths.len(), 1);
        assert_eq!(ids.paths.len(), ids.ids.len());
        assert_eq!(ids.path(id), None);
    }

    #[test]
    fn ids_are_the_same_after_another_mount() {
        let (mut one, mut two) = (Ids::new(), Ids::new());
        for (kind, path) in [(Type::Dir, "d"), (Type::File, "d/a"), (Type::Link, "d/a")] {
            assert_eq!(one.id(kind, path), two.id(kind, path), "{path} would be read again by every backup");
        }
        // A file that was closed at last, or that another replaced while it was open.
        let old = one.id(Type::File, "d/a");
        one.detach(old);
        let new = one.id(Type::File, "d/a");
        assert_ne!(new, old);
        one.attach(old, "d/a");
        assert_eq!((one.id(Type::File, "d/a"), one.path(new)), (old, None));
        // Saving over and over by way of the same temporary name takes no more memory.
        let before = one.retired.len();
        for _ in 0..100 {
            one.id(Type::File, "d/tmp");
            one.remove("d/tmp");
        }
        assert_eq!(one.retired.len(), before + 1);
    }

    #[test]
    fn ids_follow_renames_and_are_never_reused() {
        let mut ids = Ids::new();
        let (dir, a) = (ids.id(Type::Dir, "d"), ids.id(Type::File, "d/a"));
        assert_eq!(ids.id(Type::File, "d/a"), a);
        ids.rename("d", "e");
        assert_eq!((ids.path(dir), ids.path(a)), (Some(("e".into(), Type::Dir)), Some(("e/a".into(), Type::File))));
        // A new file at the old path is another file.
        let new = ids.id(Type::File, "d/a");
        assert_ne!(new, a);
        // Replacing a file by renaming over it leaves the old id dead.
        ids.rename("d/a", "e/a");
        assert_eq!((ids.path(new), ids.path(a)), (Some(("e/a".into(), Type::File)), None));
        // A link in place of a file is something else, and goes along with its folder too.
        let link = ids.id(Type::Link, "e/a");
        assert_ne!(link, new);
        ids.rename("e", "g");
        assert_eq!(ids.path(link), Some(("g/a".into(), Type::Link)));
        ids.rename("g", "e");
        // A name that merely starts the same is not below it.
        let other = ids.id(Type::File, "ex");
        ids.remove("e");
        assert_eq!((ids.path(new), ids.path(other)), (None, Some(("ex".into(), Type::File))));
    }
}
