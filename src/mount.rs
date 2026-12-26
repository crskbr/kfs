// SPDX-License-Identifier: MPL-2.0
//! Presents the pool as a writable volume. `Kfs` implements the volume once, in NFS
//! terms; `platform` connects it to the kernel. On macOS that is an NFS server on
//! localhost, on Linux an adapter for FUSE, because only root may mount NFS there.
//!
//! What is shown is the pool's tree with the work folder on top: a file being written
//! or edited is a plain file there, anything else is read and decrypted on demand.
mod write;
#[cfg(target_os = "linux")]
#[path = "mount/fuse.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "mount/nfs.rs"]
mod platform;
#[cfg(target_os = "macos")]
mod space;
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
    index::{FileBody, Kind, ROOT, Tree, ino},
    node::Core,
};

/// How long one NFS call may wait. Afterwards the kernel is told to retry, which
/// frees the request slot while the pieces keep downloading.
const WAIT: Duration = Duration::from_secs(8);
const MAX_TRANSFER: u32 = 1 << 20;

type Res<T> = Result<T, nfsstat3>;

/// What is at a path.
enum Item {
    Dir { mtime: u64 },
    /// A file in the work folder.
    Local { path: PathBuf, meta: fs::Metadata },
    Remote { body: FileBody, mtime: u64 },
}

impl Item {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }
}

/// Which path each file id stands for. An id normally follows from the path, so it
/// stays the same when the contents change. It moves along when the file is renamed,
/// and is never used again for another file once its file is gone.
struct Ids {
    paths: HashMap<u64, Option<Place>>,
    /// Sorted, so that everything below a folder is found without a full search.
    ids: BTreeMap<Place, u64>,
    /// Last content and submillisecond timestamp reported to the NFS client.
    versions: HashMap<u64, (crate::crypto::Key, u32)>,
}

/// A path, and whether it is a folder.
type Place = (String, bool);

impl Ids {
    fn new() -> Self {
        let root = (String::new(), true);
        Self {
            paths: HashMap::from([(ROOT, Some(root.clone()))]),
            ids: BTreeMap::from([(root, ROOT)]),
            versions: HashMap::new(),
        }
    }

    fn id(&mut self, dir: bool, path: &str) -> u64 {
        let key = (path.to_string(), dir);
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        let mut id = ino(if dir { "d" } else { "f" }, path);
        while self.paths.contains_key(&id) {
            id = rand::random::<u64>().max(16);
        }
        self.paths.insert(id, Some(key.clone()));
        self.ids.insert(key, id);
        id
    }

    // NFS reuses cached bytes when size and mtime match. The pool stores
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
        self.paths.get(&id).cloned().flatten()
    }

    /// Everything at or below a path that is known by an id.
    fn below(&self, path: &str) -> Vec<Place> {
        let exact = [false, true].map(|dir| (path.to_string(), dir));
        let prefix = format!("{path}/");
        let inside = self.ids.range((prefix.clone(), false)..).map(|(k, _)| k).take_while(|k| k.0.starts_with(&prefix));
        exact.into_iter().filter(|k| self.ids.contains_key(k)).chain(inside.cloned()).collect()
    }

    fn remove(&mut self, path: &str) {
        for key in self.below(path) {
            if let Some(id) = self.ids.remove(&key) {
                self.paths.insert(id, None);
                self.versions.remove(&id);
            }
        }
    }

    fn rename(&mut self, from: &str, to: &str) {
        self.remove(to);
        for key in self.below(from) {
            if let Some(id) = self.ids.remove(&key) {
                let new = (format!("{to}{}", &key.0[from.len()..]), key.1);
                self.paths.insert(id, Some(new.clone()));
                self.ids.insert(new, id);
            }
        }
    }
}

struct Kfs {
    core: Arc<Core>,
    ids: Mutex<Ids>,
    /// Open files the NFS client keeps under a `.nfs` name while deleting them.
    ghosts: Mutex<HashMap<String, (FileBody, u64)>>,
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
        _ => NFS3ERR_IO,
    }
}

fn mtime_ms(meta: &fs::Metadata) -> u64 {
    (meta.mtime() * 1000 + meta.mtime_nsec() / 1_000_000).max(0) as u64
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

impl Kfs {
    fn new(core: Arc<Core>, uid: u32, gid: u32) -> Self {
        Self { core, ids: Mutex::new(Ids::new()), ghosts: Default::default(), uid, gid }
    }

    fn work(&self, path: &str) -> PathBuf {
        self.core.set.work.join(path)
    }

    /// The file or folder with exactly this name in the work folder. The disk may
    /// ignore case where the pool does not. Links are never followed or shown.
    fn local(&self, path: &str) -> Res<Option<(PathBuf, fs::Metadata)>> {
        let full = self.work(path);
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(error(e)),
        };
        if !(meta.is_file() || meta.is_dir()) {
            return Ok(None);
        }
        if cfg!(target_os = "macos") && !path.is_empty() && !full.canonicalize().map_err(error)?.ends_with(path) {
            return Ok(None);
        }
        Ok(Some((full, meta)))
    }

    fn look(&self, path: &str) -> Res<Option<Item>> {
        let shown = |tree: &Tree| {
            tree.find(path).map(|n| match &n.kind {
                Kind::Dir(_) => Item::Dir { mtime: n.mtime },
                Kind::File(f) => Item::Remote { body: f.clone(), mtime: n.mtime },
            })
        };
        if let Some(tree) = self.core.checkout() {
            return Ok(shown(&tree));
        }
        let remote = self.core.with_tree(shown);
        Ok(match (self.local(path)?, remote) {
            (Some((path, meta)), _) if meta.is_file() => Some(Item::Local { path, meta }),
            (Some((_, meta)), Some(Item::Dir { mtime })) => Some(Item::Dir { mtime: mtime.max(mtime_ms(&meta)) }),
            (Some((_, meta)), _) => Some(Item::Dir { mtime: mtime_ms(&meta) }),
            (None, Some(item)) => Some(item),
            (None, None) => {
                self.ghosts.lock().unwrap().get(path).map(|(body, mtime)| Item::Remote { body: body.clone(), mtime: *mtime })
            }
        })
    }

    /// The path behind a handle, and what is there now.
    fn node(&self, id: u64) -> Res<(String, Item)> {
        let (path, dir) = self.ids.lock().unwrap().path(id).ok_or(NFS3ERR_STALE)?;
        let item = self.look(&path)?.filter(|i| i.is_dir() == dir).ok_or(NFS3ERR_STALE)?;
        Ok((path, item))
    }

    fn folder(&self, id: u64) -> Res<String> {
        match self.node(id)? {
            (path, Item::Dir { .. }) => Ok(path),
            _ => Err(NFS3ERR_NOTDIR),
        }
    }

    fn id_of(&self, path: &str, item: &Item) -> u64 {
        self.ids.lock().unwrap().id(item.is_dir(), path)
    }

    fn parent_id(&self, path: &str) -> u64 {
        self.ids.lock().unwrap().id(true, path.rsplit_once('/').map_or("", |(dir, _)| dir))
    }

    /// Names in a folder, and whether each is a folder.
    fn children(&self, path: &str) -> Res<BTreeMap<String, bool>> {
        let shown = |tree: &Tree| match tree.find(path).map(|n| &n.kind) {
            Some(Kind::Dir(children)) => children
                .iter()
                .map(|(name, id)| (name.clone(), matches!(tree.nodes.get(id).map(|n| &n.kind), Some(Kind::Dir(_)))))
                .collect(),
            _ => BTreeMap::new(),
        };
        if let Some(tree) = self.core.checkout() {
            return Ok(shown(&tree));
        }
        let mut out = self.core.with_tree(shown);
        if let Some((dir, _)) = self.local(path)? {
            for entry in fs::read_dir(dir).map_err(error)? {
                let entry = entry.map_err(error)?;
                let Ok(name) = entry.file_name().into_string() else { continue };
                let ty = entry.file_type().map_err(error)?;
                if (ty.is_file() || ty.is_dir()) && crate::index::path_ok(&name) {
                    out.insert(name, ty.is_dir());
                }
            }
        }
        Ok(out)
    }

    /// Whether changes are possible at all here.
    fn writable(&self) -> bool {
        self.core.edits() && self.core.checkout().is_none()
    }

    fn attr(&self, id: u64, item: &Item) -> fattr3 {
        let (type_, mode, nlink, size, mtime) = match item {
            Item::Dir { mtime } => (ftype3::NF3DIR, 0o755, 2, 4096, *mtime),
            Item::Local { meta, .. } => {
                (ftype3::NF3REG, 0o644 | meta.permissions().mode() & 0o111, 1, meta.len(), mtime_ms(meta))
            }
            Item::Remote { body, mtime } => {
                (ftype3::NF3REG, if body.exec { 0o755 } else { 0o644 }, 1, body.size, *mtime)
            }
        };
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

impl NfsReadFileSystem for Kfs {
    type Handle = FileHandleU64;

    fn root_dir(&self) -> FileHandleU64 {
        FileHandleU64::new(ROOT)
    }

    async fn lookup(&self, dir: &FileHandleU64, name: &filename3<'_>) -> Result<FileHandleU64, nfsstat3> {
        let _gate = self.core.mount_gate.read().await;
        let folder = self.folder(dir.as_u64())?;
        let name = std::str::from_utf8(name.0.as_ref()).map_err(|_| NFS3ERR_NOENT)?;
        match name {
            "." => return Ok(*dir),
            ".." => return Ok(FileHandleU64::new(self.parent_id(&folder))),
            _ => {}
        }
        let path = join(&folder, name);
        if name.contains('/') || !crate::index::path_ok(&path) {
            return Err(NFS3ERR_NOENT);
        }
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
                let start = offset.min(body.size);
                let end = offset.saturating_add(u64::from(count)).min(body.size);
                if start == end {
                    return Ok((Bytes::new(), end == body.size));
                }
                Ok((self.fetch(&body, start..end).await?, end == body.size))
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
            children.into_iter().map(|(name, is_dir)| (table.id(is_dir, &join(&folder, &name)), name)).collect()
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

    async fn readlink(&self, _: &FileHandleU64) -> Result<nfspath3<'_>, nfsstat3> {
        Err(NFS3ERR_NOTSUPP)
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
    platform::attach(Kfs::new(core, meta.uid(), meta.gid()), dir).await
}

/// Clears away the folder an older kfs mounted a pool at. Files somebody put there while it
/// was not mounted stay, and are pointed out.
pub async fn clear_old(dir: &Path) {
    if platform::is_mounted(dir).await.unwrap_or(false) && platform::unmount(dir).await.is_err() {
        return;
    }
    if fs::remove_dir(dir).is_err() && fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some()) {
        eprintln!("{} holds files that are not in the pool. Move them into it", dir.display());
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
        let path = std::env::temp_dir().join(format!("kfs-read-{}", rand::random::<u64>()));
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
    fn nfs_version_wrap_never_uses_the_local_timestamp() {
        let mut ids = Ids::new();
        let id = ids.id(false, "file");
        ids.versions.insert(id, ([1; 32], 999_999));
        assert_eq!(ids.sub_ms(id, &[2; 32]), 1);
        assert_eq!(ids.sub_ms(id, &[2; 32]), 1);
        assert_eq!(ids.sub_ms(id, &[3; 32]), 2);
    }

    #[test]
    fn nfs_distinguishes_successive_versions_with_the_same_mtime() {
        let mut ids = Ids::new();
        let id = ids.id(false, "a");
        let first = ids.sub_ms(id, &[1; 32]);
        assert_eq!(first, ids.sub_ms(id, &[1; 32]));
        ids.rename("a", "b");
        assert_eq!(first, ids.sub_ms(id, &[1; 32]));
        let next = ids.sub_ms(id, &[2; 32]);
        assert_ne!(first, next);
        assert_ne!(next, ids.sub_ms(id, &[1; 32]));
        ids.remove("b");
        assert!(ids.versions.is_empty());
    }

    #[test]
    fn ids_follow_renames_and_are_never_reused() {
        let mut ids = Ids::new();
        let (dir, a) = (ids.id(true, "d"), ids.id(false, "d/a"));
        assert_eq!(ids.id(false, "d/a"), a);
        ids.rename("d", "e");
        assert_eq!((ids.path(dir), ids.path(a)), (Some(("e".into(), true)), Some(("e/a".into(), false))));
        // A new file at the old path is another file.
        let new = ids.id(false, "d/a");
        assert_ne!(new, a);
        // Replacing a file by renaming over it leaves the old id dead.
        ids.rename("d/a", "e/a");
        assert_eq!((ids.path(new), ids.path(a)), (Some(("e/a".into(), false)), None));
        // A name that merely starts the same is not below it.
        let other = ids.id(false, "ex");
        ids.remove("e");
        assert_eq!((ids.path(new), ids.path(other)), (None, Some(("ex".into(), false))));
    }
}
