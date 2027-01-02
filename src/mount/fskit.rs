// SPDX-License-Identifier: MPL-2.0
//! macOS: a server on a private socket for the file system extension in Puddle.app. The
//! system mounts the socket's path, which starts the extension; it passes every file
//! operation on to here. The path holds neither a key nor the pool's folder. Mounting a
//! path makes the volume a local one.
//!
//! A frame is its length and then that many bytes. Integers are big endian. A request is
//! a tag, an operation and its arguments; a reply is the tag, an errno and the results;
//! a frame with tag 0 tells the extension that something changed.
use std::{
    collections::{HashMap, HashSet},
    fs::Permissions,
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use nfs3_server::{
    nfs3_types::nfs3::{fattr3, filename3, ftype3, nfspath3, nfsstat3, sattr3, set_mode3},
    vfs::{NfsFileSystem, NfsReadFileSystem},
};
use nfsstat3::*;
use rustix::io::Errno;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    process::Command,
    sync::{Notify, OwnedSemaphorePermit, RwLock, Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
};

use super::{
    Item, Puddle, MAX_TRANSFER, Type,
    open::{Changes, Files, Opened, id},
    root::{RootAttr, RootFs, RootKind},
    write::{FETCHES, Moved, naming},
};
use crate::index::ROOT;

const VERSION: u32 = 2;
const MAX_FRAME: usize = (2 << 20) + (64 << 10);
/// About as much as one reply to LIST holds.
const MAX_LIST: usize = 1 << 20;
/// Requests of one connection that are worked on at once.
const IN_FLIGHT: usize = 64;
/// How long a request may wait for a download.
const PATIENCE: Duration = Duration::from_secs(120);
/// How long the extension may be without a connection while the volume is still mounted.
const GRACE: Duration = Duration::from_secs(5);
/// Where macOS keeps what was moved to the Trash from a disk. A pool refuses to have one, so
/// Finder deletes at once, as on a network drive: the Trash would need the contents here, and
/// other devices lose the file either way.
const TRASH: &str = ".Trashes";
/// How long changes are gathered before the extension is told.
const SETTLE: Duration = Duration::from_millis(100);

const CHANGED: u8 = 1;
const GONE: u8 = 2;

const HELLO: u8 = 1;
const LOOKUP: u8 = 2;
const GETATTR: u8 = 3;
const SETATTR: u8 = 4;
const CREATE: u8 = 5;
const REMOVE: u8 = 6;
const RENAME: u8 = 7;
const OPEN: u8 = 8;
const CLOSE: u8 = 9;
const READ: u8 = 10;
const WRITE: u8 = 11;
const SYNC: u8 = 12;
const LIST: u8 = 13;
const STATFS: u8 = 14;
const FORGET: u8 = 15;
const SYMLINK: u8 = 16;
const READLINK: u8 = 17;

enum Request {
    Hello { version: u32 },
    Lookup { dir: u64, name: String },
    Getattr { id: u64 },
    Setattr { id: u64, mask: u8, mode: u32, size: u64, secs: i64, nanos: u32 },
    Create { dir: u64, name: String, folder: bool, mode: u32 },
    Remove { dir: u64, name: String, id: u64, folder: bool },
    Rename { from: u64, name: String, to: u64, new: String },
    Open { id: u64 },
    Close { id: u64 },
    Read { id: u64, offset: u64, len: u32 },
    Write { id: u64, offset: u64, data: Bytes },
    Sync { id: u64 },
    List { dir: u64, after: u64 },
    Statfs,
    Forget { id: u64 },
    Symlink { dir: u64, name: String, target: String },
    Readlink { id: u64 },
}

/// The rest of a frame. Every read is checked against what is there.
struct Cursor(Bytes);

impl Cursor {
    fn take(&mut self, n: usize) -> Option<Bytes> {
        (n <= self.0.len()).then(|| self.0.split_to(n))
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?[..].try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn i64(&mut self) -> Option<i64> {
        self.array().map(i64::from_be_bytes)
    }

    fn bytes(&mut self) -> Option<Bytes> {
        let n = self.u32()?;
        self.take(n as usize)
    }

    fn str(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?.to_vec()).ok()
    }

    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

/// None for anything malformed.
fn parse(frame: Bytes) -> Option<(u64, Request)> {
    let mut c = Cursor(frame);
    let tag = c.u64().filter(|t| *t > 0)?;
    let request = match c.u8()? {
        HELLO => Request::Hello { version: c.u32()? },
        LOOKUP => Request::Lookup { dir: c.u64()?, name: c.str()? },
        GETATTR => Request::Getattr { id: c.u64()? },
        SETATTR => Request::Setattr {
            id: c.u64()?,
            mask: c.u8()?,
            mode: c.u32()?,
            size: c.u64()?,
            secs: c.i64()?,
            nanos: c.u32()?,
        },
        CREATE => Request::Create { dir: c.u64()?, name: c.str()?, folder: c.flag()?, mode: c.u32()? },
        REMOVE => Request::Remove { dir: c.u64()?, name: c.str()?, id: c.u64()?, folder: c.flag()? },
        RENAME => Request::Rename { from: c.u64()?, name: c.str()?, to: c.u64()?, new: c.str()? },
        OPEN => Request::Open { id: c.u64()? },
        CLOSE => Request::Close { id: c.u64()? },
        READ => Request::Read { id: c.u64()?, offset: c.u64()?, len: c.u32()? },
        WRITE => Request::Write { id: c.u64()?, offset: c.u64()?, data: c.bytes()? },
        SYNC => Request::Sync { id: c.u64()? },
        LIST => Request::List { dir: c.u64()?, after: c.u64()? },
        STATFS => Request::Statfs,
        FORGET => Request::Forget { id: c.u64()? },
        SYMLINK => Request::Symlink { dir: c.u64()?, name: c.str()?, target: c.str()? },
        READLINK => Request::Readlink { id: c.u64()? },
        _ => return None,
    };
    c.0.is_empty().then_some((tag, request))
}

async fn read_frame(from: &mut (impl AsyncRead + Unpin)) -> io::Result<Bytes> {
    let len = from.read_u32().await? as usize;
    // Before anything is set aside for it.
    if len > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; len];
    from.read_exact(&mut frame).await?;
    Ok(frame.into())
}

fn frame(parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(4 + len);
    out.extend((len as u32).to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn reply(tag: u64, result: Result<Vec<u8>, Errno>) -> Vec<u8> {
    let (errno, payload) = match result {
        Ok(payload) => (0, payload),
        Err(e) => (e.raw_os_error() as u32, vec![]),
    };
    frame(&[&tag.to_be_bytes(), &errno.to_be_bytes(), &payload])
}

fn push(kind: u8, id: u64) -> Vec<u8> {
    frame(&[&0u64.to_be_bytes(), &[kind], &id.to_be_bytes()])
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct Attr {
    id: u64,
    parent: u64,
    dir: bool,
    link: bool,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    used: u64,
    secs: i64,
    nanos: u32,
}

impl Attr {
    const LEN: usize = 8 + 8 + 1 + 4 + 4 + 4 + 8 + 8 + 8 + 4;

    fn new(a: &fattr3, parent: u64) -> Self {
        Self {
            id: a.fileid,
            parent,
            dir: matches!(a.type_, ftype3::NF3DIR),
            link: matches!(a.type_, ftype3::NF3LNK),
            mode: a.mode & 0o7777,
            uid: a.uid,
            gid: a.gid,
            size: a.size,
            used: a.used,
            secs: a.mtime.seconds.into(),
            nanos: a.mtime.nseconds,
        }
    }

    fn from_root(a: &RootAttr) -> Self {
        Self {
            id: a.id,
            parent: a.parent,
            dir: a.kind == RootKind::Dir,
            link: a.kind == RootKind::Link,
            mode: a.mode & 0o7777,
            uid: a.uid,
            gid: a.gid,
            size: a.size,
            used: a.size.div_ceil(512) * 512,
            secs: a.secs,
            nanos: 0,
        }
    }

    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.id.to_be_bytes());
        out.extend(self.parent.to_be_bytes());
        out.push(if self.link { 2 } else { self.dir.into() });
        for n in [self.mode, self.uid, self.gid] {
            out.extend(n.to_be_bytes());
        }
        out.extend(self.size.to_be_bytes());
        out.extend(self.used.to_be_bytes());
        out.extend(self.secs.to_be_bytes());
        out.extend(self.nanos.to_be_bytes());
    }
}

fn attrs(all: &[&Attr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(all.len() * Attr::LEN);
    for a in all {
        a.put(&mut out);
    }
    out
}

fn errno(e: nfsstat3) -> Errno {
    match e {
        NFS3ERR_PERM => Errno::PERM,
        NFS3ERR_NOENT => Errno::NOENT,
        NFS3ERR_ACCES => Errno::ACCESS,
        NFS3ERR_EXIST => Errno::EXIST,
        NFS3ERR_NOTDIR => Errno::NOTDIR,
        NFS3ERR_ISDIR => Errno::ISDIR,
        NFS3ERR_INVAL => Errno::INVAL,
        NFS3ERR_NOSPC => Errno::NOSPC,
        NFS3ERR_ROFS => Errno::ROFS,
        NFS3ERR_NAMETOOLONG => Errno::NAMETOOLONG,
        NFS3ERR_NOTEMPTY => Errno::NOTEMPTY,
        NFS3ERR_STALE => Errno::STALE,
        NFS3ERR_XDEV => Errno::XDEV,
        NFS3ERR_NOTSUPP => Errno::OPNOTSUPP,
        _ => Errno::IO,
    }
}

async fn patiently<T>(f: impl Future<Output = Result<T, nfsstat3>>) -> Result<T, Errno> {
    tokio::time::timeout(PATIENCE, f).await.map_err(|_| Errno::TIMEDOUT)?.map_err(errno)
}

fn name3(name: String) -> filename3<'static> {
    filename3::from(name.into_bytes())
}

/// What the extension was last told about an id.
struct Known {
    parent: u64,
    dir: bool,
    /// Of what is cheap to read: the mode, and a file's size and time.
    attrs: blake3::Hash,
    /// The sum of a folder's `entry`s, once the extension relies on its names.
    names: Option<u128>,
    /// Goes up when `attrs` change, so that a slow look does not undo a newer one.
    rev: u64,
}

/// One name in a folder. Their sum does not depend on the order, and our own changes
/// are added and taken away without reading the folder again.
fn entry(name: &str, dir: bool, id: u64) -> u128 {
    let mut hash = blake3::Hasher::new();
    hash.update(&(name.len() as u64).to_be_bytes());
    hash.update(name.as_bytes());
    hash.update(&[dir.into()]);
    hash.update(&id.to_be_bytes());
    let mut out = [0; 16];
    out.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    u128::from_be_bytes(out)
}

/// One connection of the extension.
struct Conn {
    files: Arc<Files>,
    /// Frames to send. A reply carries the permit of its request until it is written.
    tx: mpsc::UnboundedSender<(Vec<u8>, Option<OwnedSemaphorePermit>)>,
    opens: Mutex<HashMap<u64, usize>>,
    /// The ids the extension has attributes of, and so has to hear about.
    known: Mutex<HashMap<u64, Known>>,
    /// Shared while changing names and adding that to `known`. Exclusive while reading a
    /// folder to compare, which so never sees one without the other. Taken before the
    /// mount gate.
    books: RwLock<()>,
    /// Files being changed, which are compared later.
    busy: Mutex<HashMap<u64, usize>>,
    /// Ids that could not be compared yet.
    again: Mutex<HashSet<u64>>,
    retry: Notify,
    /// How often a folder was read for a request.
    #[cfg(test)]
    scans: std::sync::atomic::AtomicUsize,
}

/// A lost connection undoes everything it had open.
impl Drop for Conn {
    fn drop(&mut self) {
        for (id, count) in self.opens.get_mut().unwrap().drain() {
            for _ in 0..count {
                self.files.release(id);
            }
        }
    }
}

struct Busy<'a>(&'a Conn, u64);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut busy = self.0.busy.lock().unwrap();
        if let Some(count) = busy.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                busy.remove(&self.1);
            }
        }
    }
}

impl Conn {
    fn new(files: Arc<Files>, tx: mpsc::UnboundedSender<(Vec<u8>, Option<OwnedSemaphorePermit>)>) -> Self {
        Self {
            files,
            tx,
            opens: Default::default(),
            known: Default::default(),
            books: Default::default(),
            busy: Default::default(),
            again: Default::default(),
            retry: Notify::new(),
            #[cfg(test)]
            scans: Default::default(),
        }
    }

    fn push(&self, kind: u8, id: u64) {
        self.tx.send((push(kind, id), None)).ok();
    }

    fn busy(&self, id: u64) -> Busy<'_> {
        *self.busy.lock().unwrap().entry(id).or_default() += 1;
        Busy(self, id)
    }

    /// The attributes of an id, and a signature of the cheap ones.
    fn look(&self, id: u64) -> Result<(Attr, blake3::Hash), nfsstat3> {
        let fs = &self.files.fs;
        let a = self.files.getattr(id)?;
        let path = fs.ids.lock().unwrap().path(id);
        let parent = match &path {
            Some((path, _)) => fs.parent_id(path),
            // Deleted while open.
            None => self.known.lock().unwrap().get(&id).map_or(ROOT, |k| k.parent),
        };
        let a = Attr::new(&a, parent);
        let mut hash = blake3::Hasher::new();
        hash.update(&a.mode.to_be_bytes());
        if !a.dir {
            hash.update(&a.size.to_be_bytes());
            hash.update(&a.secs.to_be_bytes());
            hash.update(&a.nanos.to_be_bytes());
        }
        Ok((a, hash.finalize()))
    }

    /// The names in a folder with their ids.
    fn names(&self, id: u64) -> Result<Vec<(u64, String, bool)>, nfsstat3> {
        let fs = &self.files.fs;
        let folder = fs.folder(id)?;
        let children = fs.children(&folder)?;
        let mut ids = fs.ids.lock().unwrap();
        Ok(children.into_iter().map(|(name, kind)| (ids.id(kind, &super::join(&folder, &name)), name, kind == Type::Dir)).collect())
    }

    fn sum(names: &[(u64, String, bool)]) -> u128 {
        names.iter().fold(0, |sum, (id, name, dir)| sum.wrapping_add(entry(name, *dir, *id)))
    }

    /// Attributes for a reply. `own` says that this request made the change, if any;
    /// otherwise what differs from before is pushed, lest this reply hide it.
    fn record(&self, id: u64, own: bool) -> Result<Attr, Errno> {
        let (a, attrs) = self.look(id).map_err(errno)?;
        let mut known = self.known.lock().unwrap();
        let k = known.entry(id).or_insert(Known { parent: a.parent, dir: a.dir, attrs, names: None, rev: 0 });
        k.parent = a.parent;
        if k.attrs != attrs {
            if !own {
                self.push(CHANGED, id);
            }
            k.attrs = attrs;
            k.rev += 1;
        }
        Ok(a)
    }

    async fn attr(&self, id: u64, own: bool) -> Result<Attr, Errno> {
        // A rename being made is seen before or after, never half done.
        let _gate = self.files.fs.core.mount_gate.read().await;
        self.record(id, own)
    }

    /// Before changing a file: what others changed there must not pass as our own.
    async fn catch_up(&self, id: u64) {
        if self.known.lock().unwrap().contains_key(&id) {
            self.attr(id, false).await.ok();
        }
    }

    fn counted(&self, id: u64) -> bool {
        self.known.lock().unwrap().get(&id).is_some_and(|k| k.names.is_some())
    }

    /// Note the names of a folder before the extension comes to rely on them, so that
    /// later changes to them show. Errors are left to the request itself.
    async fn rely(&self, dir: u64) {
        if self.counted(dir) {
            return;
        }
        let _books = self.books.write().await;
        let _gate = self.files.fs.core.mount_gate.read().await;
        if self.counted(dir) {
            return;
        }
        #[cfg(test)]
        self.scans.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Ok(names) = self.names(dir) else { return };
        if self.record(dir, false).is_ok()
            && let Some(k) = self.known.lock().unwrap().get_mut(&dir)
        {
            k.names = Some(Self::sum(&names));
        }
    }

    /// Add our own change to the names of a folder: an `entry`, or its negation.
    fn adjust(&self, dir: u64, by: u128) {
        if let Some(sum) = self.known.lock().unwrap().get_mut(&dir).and_then(|k| k.names.as_mut()) {
            *sum = sum.wrapping_add(by);
        }
    }

    fn later(&self, id: u64) {
        self.again.lock().unwrap().insert(id);
        self.retry.notify_one();
    }

    /// Tell the extension if a known id is no longer as it was. Blocks.
    fn check(&self, id: u64) {
        // An open file keeps its version. It is looked at again when it is closed.
        if self.files.is_open(id) {
            return;
        }
        // Closed, and kept because its name shows another version. To the extension that is a
        // file deleted while it was open: the kernel can go on using it until it lets go.
        if self.files.opened(id).is_some() && self.files.fs.ids.lock().unwrap().path(id).is_none() {
            if self.known.lock().unwrap().remove(&id).is_some() {
                self.push(GONE, id);
            }
            return;
        }
        let Some(dir) = self.known.lock().unwrap().get(&id).map(|k| k.dir) else { return };
        let _books = dir.then(|| self.books.blocking_write());
        let _gate = self.files.fs.core.mount_gate.blocking_read();
        let Some((rev, counted)) = self.known.lock().unwrap().get(&id).map(|k| (k.rev, k.names.is_some())) else { return };
        let now = self.look(id).and_then(|(_, attrs)| {
            Ok((attrs, if counted { Some(Self::sum(&self.names(id)?)) } else { None }))
        });
        let mut known = self.known.lock().unwrap();
        let Some(k) = known.get_mut(&id) else { return };
        // A folder's names only change under `books`, so what was read still counts.
        if !dir && (k.rev != rev || self.busy.lock().unwrap().contains_key(&id)) {
            self.later(id);
            return;
        }
        match now {
            Ok((attrs, names)) if attrs != k.attrs || names.is_some_and(|n| k.names != Some(n)) => {
                k.attrs = attrs;
                k.names = names.or(k.names);
                k.rev += 1;
                self.push(CHANGED, id);
            }
            Err(NFS3ERR_STALE) => {
                known.remove(&id);
                self.push(GONE, id);
            }
            _ => {}
        }
    }

    /// Compare what was put off, and with `all` everything that is known.
    fn refresh(&self, all: bool) {
        let mut ids = std::mem::take(&mut *self.again.lock().unwrap());
        if all {
            ids.extend(self.known.lock().unwrap().keys().copied());
        }
        for id in ids {
            self.check(id);
        }
    }

    async fn handle(self: &Arc<Self>, request: Request) -> Result<Vec<u8>, Errno> {
        let files = &self.files;
        let fs = &files.fs;
        if let Request::Create { dir: ROOT, name, .. } | Request::Symlink { dir: ROOT, name, .. }
            | Request::Rename { to: ROOT, new: name, .. } = &request
            && name == TRASH
        {
            return Err(Errno::NOTSUP);
        }
        Ok(match request {
            // Only as the first request, which is answered elsewhere.
            Request::Hello { .. } => return Err(Errno::INVAL),
            Request::Lookup { dir, name } => {
                self.rely(dir).await;
                let found = fs.lookup(&id(dir), &name3(name)).await.map_err(errno)?;
                attrs(&[&self.attr(found.as_u64(), false).await?])
            }
            Request::Getattr { id } => attrs(&[&self.attr(id, false).await?]),
            Request::Setattr { id, mask, mode, size, secs, nanos } => {
                if mask & 2 != 0 && size > i64::MAX as u64 {
                    return Err(Errno::FBIG);
                }
                let mtime = (mask & 4 != 0).then(|| {
                    // Times before 1970 are not kept.
                    let time = Duration::new(secs.max(0) as u64, nanos.min(999_999_999));
                    UNIX_EPOCH.checked_add(time).unwrap_or_else(SystemTime::now)
                });
                let changes = Changes { mode: (mask & 1 != 0).then_some(mode), size: (mask & 2 != 0).then_some(size), mtime };
                self.catch_up(id).await;
                let _busy = self.busy(id);
                patiently(files.setattr(id, changes)).await?;
                attrs(&[&self.attr(id, true).await?])
            }
            Request::Create { dir, name, folder, mode } => {
                self.rely(dir).await;
                let set = sattr3 { mode: set_mode3::Some(mode), ..Default::default() };
                let (parent, named) = (id(dir), name3(name.clone()));
                // Each attempt lets go of `books`: a folder that is read meanwhile must not wait.
                let made = naming(|| async {
                    let _books = self.books.read().await;
                    let made = fs.make(&parent, &named, folder, &set).await?.map(|made| made.0.as_u64());
                    if let Some(made) = made {
                        self.adjust(dir, entry(&name, folder, made));
                    }
                    Ok(made)
                });
                let made = made.await.map_err(errno)?;
                attrs(&[&self.attr(made, true).await?, &self.attr(dir, false).await?])
            }
            Request::Symlink { dir, name, target } => {
                self.rely(dir).await;
                let (parent, named, target) = (id(dir), name3(name.clone()), nfspath3::from(target.into_bytes()));
                let made = naming(|| async {
                    let _books = self.books.read().await;
                    let made = fs.link(&parent, &named, &target).await?.map(|made| made.0.as_u64());
                    if let Some(made) = made {
                        self.adjust(dir, entry(&name, false, made));
                    }
                    Ok(made)
                });
                let made = made.await.map_err(errno)?;
                attrs(&[&self.attr(made, true).await?, &self.attr(dir, false).await?])
            }
            Request::Readlink { id } => {
                let target = files.readlink(id).await.map_err(errno)?;
                let mut out = attrs(&[&self.attr(id, false).await?]);
                put_str(&mut out, &target);
                out
            }
            Request::Remove { dir, name, id: item, folder } => {
                self.rely(dir).await;
                let _books = self.books.read().await;
                // The name must still be the item meant when it is deleted.
                let _gate = fs.namespace_change().await.map_err(errno)?;
                let path = fs.child(&id(dir), &name3(name.clone())).map_err(errno)?;
                let found = fs.look(&path).map_err(errno)?.ok_or(Errno::NOENT)?;
                match (folder, matches!(found, Item::Dir { .. })) {
                    (true, false) => return Err(Errno::NOTDIR),
                    (false, true) => return Err(Errno::ISDIR),
                    _ => {}
                }
                if fs.id_of(&path, &found) != item {
                    return Err(Errno::STALE);
                }
                let removed = Attr::new(&files.getattr(item).map_err(errno)?, fs.parent_id(&path));
                fs.delete(&path).map_err(errno)?;
                self.known.lock().unwrap().remove(&item);
                self.adjust(dir, entry(&name, folder, item).wrapping_neg());
                attrs(&[&removed, &self.record(dir, false)?])
            }
            Request::Rename { from, name, to, new } => {
                self.rely(from).await;
                self.rely(to).await;
                let (old_name, new_name) = (name3(name.clone()), name3(new.clone()));
                let moving = fs.lookup(&id(from), &old_name).await.map_err(errno)?.as_u64();
                // Fetching it on the way out of the pool changes its attributes.
                let _busy = self.busy(moving);
                let attempts = naming(|| async {
                    let mut fetched = 0;
                    loop {
                        // Let go between attempts, and before a download or a file of another
                        // spelling is waited for: reading a folder needs `books` too.
                        let books = self.books.read().await;
                        let item = fs.lookup(&id(from), &old_name).await?.as_u64();
                        let dir = matches!(fs.node(item)?.1, Item::Dir { .. });
                        let replaced = match fs.lookup(&id(to), &new_name).await {
                            Ok(found) => Some((found.as_u64(), matches!(fs.node(found.as_u64())?.1, Item::Dir { .. }))),
                            Err(_) => None,
                        };
                        match fs.move_once(&id(from), &old_name, &id(to), &new_name).await? {
                            Moved::Done => {}
                            Moved::InTheWay => return Ok(None),
                            // Making way for it took it out again.
                            Moved::Fetch(..) if fetched == FETCHES => return Err(NFS3ERR_IO),
                            Moved::Fetch(path, body, mtime) => {
                                drop(books);
                                match fs.fetch_to_move(&path, body, mtime).await {
                                    Ok(()) => {
                                        fetched += 1;
                                        continue;
                                    }
                                    Err(NFS3ERR_JUKEBOX) => continue,
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        if from != to || name != new {
                            self.adjust(from, entry(&name, dir, item).wrapping_neg());
                            if let Some((old, old_dir)) = replaced {
                                self.adjust(to, entry(&new, old_dir, old).wrapping_neg());
                                if old != item {
                                    self.known.lock().unwrap().remove(&old);
                                }
                            }
                            self.adjust(to, entry(&new, dir, item));
                        }
                        return Ok(Some(item));
                    }
                });
                let item = patiently(attempts).await?;
                attrs(&[&self.attr(item, true).await?, &self.attr(from, false).await?, &self.attr(to, false).await?])
            }
            Request::Open { id } => {
                files.open(id).await.map_err(errno)?;
                // Nothing is awaited in between, so an abort cannot lose count.
                *self.opens.lock().unwrap().entry(id).or_default() += 1;
                vec![]
            }
            Request::Close { id } => {
                {
                    let mut opens = self.opens.lock().unwrap();
                    let Some(count) = opens.get_mut(&id) else { return Ok(vec![]) };
                    *count -= 1;
                    if *count == 0 {
                        opens.remove(&id);
                    }
                    files.release(id);
                }
                let this = self.clone();
                fs.core.tasks.blocking(move || this.check(id)).await.map_err(|_| Errno::IO)?;
                vec![]
            }
            Request::Read { id, offset, len } => {
                if offset > i64::MAX as u64 {
                    return Err(Errno::INVAL);
                }
                let data = patiently(files.read(id, offset, len.min(MAX_TRANSFER))).await?;
                let mut out = attrs(&[&self.attr(id, false).await?]);
                put_str(&mut out, &data);
                out
            }
            Request::Write { id, offset, data } => {
                if offset.checked_add(data.len() as u64).is_none_or(|end| end > i64::MAX as u64) {
                    return Err(Errno::FBIG);
                }
                self.catch_up(id).await;
                let _busy = self.busy(id);
                patiently(files.write(id, offset, &data)).await?;
                attrs(&[&self.attr(id, true).await?])
            }
            Request::Sync { id: item } => {
                match files.opened(item) {
                    // Not `sync_all`, which empties the drive's cache too: see `commit`.
                    Some(Opened::Local(file)) => rustix::fs::fsync(&*file)?,
                    // Shared already, so it is on disk.
                    Some(Opened::Remote(..)) => return Ok(vec![]),
                    None => match fs.commit(&id(item), 0, 0).await {
                        // Deleted since it was written, so there is nothing left to save.
                        Err(NFS3ERR_STALE) => {}
                        r => r.map_err(errno)?,
                    },
                }
                fs.flush_soon();
                vec![]
            }
            Request::List { dir, after } => {
                let _books = self.books.write().await;
                let _gate = fs.core.mount_gate.read().await;
                #[cfg(test)]
                self.scans.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut entries = self.names(dir).map_err(errno)?;
                self.record(dir, false)?;
                if let Some(k) = self.known.lock().unwrap().get_mut(&dir) {
                    k.names.get_or_insert_with(|| Self::sum(&entries));
                }
                entries.retain(|(id, ..)| *id > after);
                entries.sort_unstable();
                let (mut more, mut count, mut list) = (false, 0u32, Vec::new());
                for (id, name, _) in entries {
                    if list.len() + 4 + name.len() + Attr::LEN > MAX_LIST {
                        more = true;
                        break;
                    }
                    // Not recorded: the extension makes nothing of it until it looks it up.
                    let Ok((a, _)) = self.look(id) else { continue };
                    put_str(&mut list, name.as_bytes());
                    a.put(&mut list);
                    count += 1;
                }
                [&[u8::from(more)][..], &count.to_be_bytes(), &list].concat()
            }
            Request::Statfs => {
                let v = rustix::fs::statvfs(&fs.core.set.work)?;
                let mut out = (v.f_frsize as u32).to_be_bytes().to_vec();
                for n in [v.f_blocks, v.f_bfree, v.f_bavail, v.f_files, v.f_ffree] {
                    out.extend((n as u64).to_be_bytes());
                }
                out
            }
            Request::Forget { id } => {
                self.known.lock().unwrap().remove(&id);
                files.forget(id);
                vec![]
            }
        })
    }
}

/// The connections made so far, to notice that the extension is gone.
#[derive(Default)]
struct Live(Mutex<(usize, Option<Instant>)>);

impl Live {
    fn lost(&self) -> bool {
        let (open, since) = *self.0.lock().unwrap();
        open == 0 && since.is_some_and(|t| t.elapsed() > GRACE)
    }
}

struct Connected(Arc<Live>);

impl Connected {
    fn new(live: Arc<Live>) -> Self {
        live.0.lock().unwrap().0 += 1;
        Self(live)
    }
}

impl Drop for Connected {
    fn drop(&mut self) {
        let mut live = self.0.0.lock().unwrap();
        live.0 -= 1;
        live.1 = Some(Instant::now());
    }
}

struct Server {
    files: Arc<Files>,
    /// The volume's name.
    name: String,
    live: Arc<Live>,
    #[cfg(test)]
    conns: Mutex<Vec<std::sync::Weak<Conn>>>,
}

/// Until the connection ends or sends something malformed.
async fn connection(server: Arc<Server>, stream: UnixStream) {
    let (mut from, mut to) = stream.into_split();
    let Ok(first) = read_frame(&mut from).await else { return };
    let Some((tag, Request::Hello { version })) = parse(first) else { return };
    if version != VERSION {
        to.write_all(&reply(tag, Err(Errno::PROTONOSUPPORT))).await.ok();
        return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<(Vec<u8>, Option<OwnedSemaphorePermit>)>();
    let conn = Arc::new(Conn::new(server.files.clone(), tx));
    #[cfg(test)]
    server.conns.lock().unwrap().push(Arc::downgrade(&conn));
    let _connected = Connected::new(server.live.clone());
    // Before the first attributes are read, so that no change is missed.
    let mut changes = server.files.fs.core.changes.subscribe();
    let hello = conn.attr(ROOT, true).await.map(|root| {
        let mut out = VERSION.to_be_bytes().to_vec();
        put_str(&mut out, server.name.as_bytes());
        root.put(&mut out);
        out
    });
    conn.tx.send((reply(tag, hello), None)).ok();

    // These can outlive the connection briefly while JoinSet aborts them.
    let pool = &server.files.fs.core.tasks;
    let mut tasks = JoinSet::new();
    tasks.spawn(pool.track(async move {
        while let Some((frame, _permit)) = rx.recv().await {
            if to.write_all(&frame).await.is_err() {
                break;
            }
        }
    }));
    let watcher = conn.clone();
    tasks.spawn(pool.track(async move {
        let mut pause = SETTLE;
        loop {
            let changed = tokio::select! {
                r = changes.changed() => if r.is_err() { break } else { true },
                _ = watcher.retry.notified() => false,
            };
            tokio::time::sleep(pause).await;
            // What changes from here on wakes the next pass.
            let all = changed || changes.has_changed().unwrap_or(false);
            changes.borrow_and_update();
            let (conn, started) = (watcher.clone(), Instant::now());
            // It reads folders, which takes a while for many known ids.
            watcher.files.fs.core.tasks.blocking(move || conn.refresh(all)).await.ok();
            // Passes that are slow come less often, so as not to hold up a big copy.
            pause = SETTLE.max(started.elapsed() * 4);
        }
    }));
    let slots = Arc::new(Semaphore::new(IN_FLIGHT));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else { break };
        let Ok(next) = read_frame(&mut from).await else { break };
        let Some((tag, request)) = parse(next) else { break };
        if matches!(request, Request::Hello { .. }) {
            break;
        }
        let conn = conn.clone();
        tasks.spawn(pool.track(async move {
            let result = conn.handle(request).await;
            conn.tx.send((reply(tag, result), Some(permit))).ok();
        }));
        while tasks.try_join_next().is_some() {}
    }
}

pub struct Mounted {
    dir: PathBuf,
    socket: PathBuf,
    server: JoinHandle<()>,
    live: Arc<Live>,
    /// False only in tests, which speak to the server themselves.
    attached: bool,
}

/// Also closes the connections.
impl Drop for Mounted {
    fn drop(&mut self) {
        self.server.abort();
        std::fs::remove_file(&self.socket).ok();
    }
}

impl Mounted {
    pub async fn unmount(self) -> Result<()> {
        if self.attached { unmount(&self.dir).await } else { Ok(()) }
    }

    /// Unmounts unless a program is using the pool. Returns whether it is unmounted.
    pub async fn release(&self) -> Result<bool> {
        if !self.attached {
            return Ok(true);
        }
        let mut umount = Command::new("/sbin/umount");
        umount.arg(&self.dir).kill_on_drop(true);
        match tokio::time::timeout(Duration::from_secs(5), umount.output()).await {
            Ok(Ok(out)) if out.status.success() => Ok(true),
            _ => Ok(!is_mounted(&self.dir).await?),
        }
    }

    /// Whether the system still has it. It lets go when the user ejects the pool in Finder,
    /// and the extension can be stopped or crash.
    pub async fn is_live(&self) -> bool {
        if !self.attached {
            return true;
        }
        if self.live.lost() {
            return false;
        }
        let device = async |p: &Path| tokio::fs::symlink_metadata(p).await.map(|m| m.dev());
        let Some(parent) = self.dir.parent() else { return true };
        match (device(&self.dir).await, device(parent).await) {
            (Ok(own), Ok(outer)) => own != outer,
            (Err(e), _) => e.kind() != io::ErrorKind::NotFound,
            _ => true,
        }
    }
}

/// Follows from where the pool is kept and says nothing else. The extension makes the
/// volume's id from it.
fn socket_name(home: &Path) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"puddle volume").update(home.as_os_str().as_bytes());
    format!("{}.sock", &hash.finalize().to_hex()[..16])
}

/// The folder shared with the extension. macOS makes it, and lets a program in only after
/// that program has asked for it here, however it is signed.
fn group_folder(group: &str) -> Option<PathBuf> {
    let files = objc2_foundation::NSFileManager::defaultManager();
    let url = files.containerURLForSecurityApplicationGroupIdentifier(&objc2_foundation::NSString::from_str(group))?;
    Some(PathBuf::from(url.path()?.to_string()))
}

/// Where the server listens. The extension accepts no other folder.
fn socket_path(name: &str) -> Result<PathBuf> {
    let dir = match std::env::var_os("PUDDLE_SOCKET_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => option_env!("PUDDLE_APP_GROUP")
            .and_then(group_folder)
            .context("this puddle has no file system extension; use the one inside Puddle.app")?,
    };
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let path = dir.join(name);
    ensure!(path.as_os_str().len() <= 103, "the socket path is too long: {}", path.display());
    Ok(path)
}

/// Only this user, and the system on their behalf, may connect.
fn serve(server: Arc<Server>, socket: &Path) -> Result<JoinHandle<()>> {
    if socket.symlink_metadata().is_ok() {
        std::fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket).context("starting the file system server")?;
    std::fs::set_permissions(socket, Permissions::from_mode(0o600))?;
    let me = rustix::process::geteuid().as_raw();
    let pool = server.files.fs.core.tasks.clone();
    Ok(tokio::spawn(pool.track(async move {
        let mut connections = JoinSet::new();
        loop {
            let Some(accepted) = server.files.fs.core.tasks.until_stop(listener.accept()).await else { break };
            let stream = match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    tracing::warn!("file system server: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            match stream.peer_cred().map(|c| c.uid()) {
                Ok(uid) if uid == me || uid == 0 => {}
                other => {
                    tracing::warn!("refused a file system connection from {other:?}");
                    continue;
                }
            }
            connections.spawn(server.files.fs.core.tasks.until_stop(connection(server.clone(), stream)));
            while connections.try_join_next().is_some() {}
        }
    })))
}

/// Follows from where the shared root lives. Distinct domain from per-pool sockets.
fn root_socket_name(base: &Path) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"puddle root volume").update(base.as_os_str().as_bytes());
    format!("{}.sock", &hash.finalize().to_hex()[..16])
}

struct RootServer {
    root: Arc<RootFs>,
    name: String,
    live: Arc<Live>,
}

async fn root_connection(server: Arc<RootServer>, stream: UnixStream, mut stop: tokio::sync::watch::Receiver<bool>) {
    let (mut from, mut to) = stream.into_split();
    let Ok(first) = read_frame(&mut from).await else { return };
    let Some((tag, Request::Hello { version })) = parse(first) else { return };
    if version != VERSION {
        to.write_all(&reply(tag, Err(Errno::PROTONOSUPPORT))).await.ok();
        return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let _connected = Connected::new(server.live.clone());
    let mut changes = server.root.changes();
    let known: Arc<Mutex<HashMap<u64, Attr>>> = Default::default();
    let hello = server.root.getattr(ROOT).map_err(errno).map(|root| {
        let attr = Attr::from_root(&root);
        known.lock().unwrap().insert(ROOT, attr);
        let mut out = VERSION.to_be_bytes().to_vec();
        put_str(&mut out, server.name.as_bytes());
        attr.put(&mut out);
        out
    });
    tx.send(reply(tag, hello)).ok();

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(frame) = rx.recv().await {
            if to.write_all(&frame).await.is_err() {
                break;
            }
        }
    });
    let watch_root = server.root.clone();
    let watch_known = known.clone();
    let watch_tx = tx.clone();
    let mut watch_stop = stop.clone();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = watch_stop.wait_for(|s| *s) => break,
                r = changes.changed() => if r.is_err() { break },
            }
            tokio::time::sleep(SETTLE).await;
            changes.borrow_and_update();
            let ids: Vec<u64> = watch_known.lock().unwrap().keys().copied().collect();
            let mut root_pushed = false;
            for id in ids {
                match watch_root.getattr(id) {
                    Ok(a) => {
                        let attr = Attr::from_root(&a);
                        let mut map = watch_known.lock().unwrap();
                        if id == ROOT {
                            map.insert(ROOT, attr);
                            root_pushed = true;
                            watch_tx.send(push(CHANGED, ROOT)).ok();
                        } else if map.get(&id).is_some_and(|old| old != &attr) {
                            map.insert(id, attr);
                            watch_tx.send(push(CHANGED, id)).ok();
                        }
                    }
                    Err(NFS3ERR_STALE) => {
                        watch_known.lock().unwrap().remove(&id);
                        watch_tx.send(push(GONE, id)).ok();
                    }
                    _ => {}
                }
            }
            if !root_pushed && watch_known.lock().unwrap().contains_key(&ROOT) {
                watch_tx.send(push(CHANGED, ROOT)).ok();
            }
        }
    });

    loop {
        let next = tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            r = read_frame(&mut from) => match r {
                Ok(frame) => frame,
                Err(_) => break,
            },
        };
        let Some((tag, request)) = parse(next) else { break };
        if matches!(request, Request::Hello { .. }) {
            break;
        }
        let result: Result<Vec<u8>, Errno> = match request {
            Request::Hello { .. } => Err(Errno::INVAL),
            Request::Lookup { dir, name } => server.root.lookup(dir, &name).map_err(errno).map(|a| {
                let attr = Attr::from_root(&a);
                known.lock().unwrap().insert(attr.id, attr);
                attrs(&[&attr])
            }),
            Request::Getattr { id } => server.root.getattr(id).map_err(errno).map(|a| {
                let attr = Attr::from_root(&a);
                known.lock().unwrap().insert(attr.id, attr);
                attrs(&[&attr])
            }),
            Request::Setattr { .. }
            | Request::Create { .. }
            | Request::Remove { .. }
            | Request::Rename { .. }
            | Request::Write { .. }
            | Request::Symlink { .. } => Err(Errno::ROFS),
            Request::Open { id } => server.root.open(id).map_err(errno).map(|()| vec![]),
            Request::Close { .. } | Request::Sync { .. } => Ok(vec![]),
            Request::Read { id, offset, len } => {
                if offset > i64::MAX as u64 {
                    Err(Errno::INVAL)
                } else {
                    server.root.read(id, offset, len.min(MAX_TRANSFER)).map_err(errno).map(|(a, data)| {
                        let attr = Attr::from_root(&a);
                        let mut out = attrs(&[&attr]);
                        put_str(&mut out, &data);
                        out
                    })
                }
            }
            Request::Readlink { id } => server.root.readlink(id).map_err(errno).map(|(a, target)| {
                let attr = Attr::from_root(&a);
                let mut out = attrs(&[&attr]);
                put_str(&mut out, &target);
                out
            }),
            Request::List { dir, after } => server.root.list(dir).map_err(errno).map(|entries| {
                let (mut more, mut count, mut list) = (false, 0u32, Vec::new());
                for (id, name, a) in entries {
                    if id <= after {
                        continue;
                    }
                    let attr = Attr::from_root(&a);
                    if list.len() + 4 + name.len() + Attr::LEN > MAX_LIST {
                        more = true;
                        break;
                    }
                    put_str(&mut list, name.as_bytes());
                    attr.put(&mut list);
                    count += 1;
                }
                [&[u8::from(more)][..], &count.to_be_bytes(), &list].concat()
            }),
            Request::Statfs => rustix::fs::statvfs(server.root.base()).map(|v| {
                let mut out = (v.f_frsize as u32).to_be_bytes().to_vec();
                for n in [v.f_blocks, v.f_bfree, v.f_bavail, v.f_files, v.f_ffree] {
                    out.extend((n as u64).to_be_bytes());
                }
                out
            }),
            Request::Forget { id } => {
                known.lock().unwrap().remove(&id);
                Ok(vec![])
            }
        };
        if tx.send(reply(tag, result)).is_err() {
            break;
        }
    }
    drop(tx);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

fn serve_root(server: Arc<RootServer>, socket: &Path, mut stop: tokio::sync::watch::Receiver<bool>) -> Result<JoinHandle<()>> {
    if socket.symlink_metadata().is_ok() {
        std::fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket).context("starting the shared root file system server")?;
    std::fs::set_permissions(socket, Permissions::from_mode(0o600))?;
    let me = rustix::process::geteuid().as_raw();
    Ok(tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = stop.wait_for(|s| *s) => break,
                r = listener.accept() => r,
            };
            let stream = match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    tracing::warn!("shared root file system server: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            match stream.peer_cred().map(|c| c.uid()) {
                Ok(uid) if uid == me || uid == 0 => {}
                other => {
                    tracing::warn!("refused a shared root file system connection from {other:?}");
                    continue;
                }
            }
            connections.spawn(root_connection(server.clone(), stream, stop.clone()));
            while connections.try_join_next().is_some() {}
        }
        connections.abort_all();
    }))
}

pub(super) async fn attach_root(
    root: Arc<RootFs>,
    dir: &Path,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<Mounted> {
    let base = root.base().canonicalize().unwrap_or_else(|_| root.base().to_owned());
    let socket = socket_path(&root_socket_name(&base))?;
    let live: Arc<Live> = Default::default();
    let server = Arc::new(RootServer { root, name: "Puddle".into(), live: live.clone() });
    let server = serve_root(server, &socket, stop)?;
    let attached = std::env::var("PUDDLE_TEST_NO_ATTACH").as_deref() != Ok("1");
    let mounted = Mounted { dir: dir.to_owned(), socket, server, live, attached };
    finish_mount(mounted, true).await
}

/// Remove the trash an older puddle let macOS make, once the user has emptied it. Until then it
/// stays in use, so that what is in it can be put back.
fn clear_trash(work: &Path) {
    let trash = work.join(TRASH);
    for user in std::fs::read_dir(&trash).into_iter().flatten().flatten() {
        let only_system = std::fs::read_dir(user.path())
            .is_ok_and(|mut names| names.all(|n| n.is_ok_and(|n| n.file_name() == ".DS_Store")));
        if only_system {
            std::fs::remove_file(user.path().join(".DS_Store")).ok();
            std::fs::remove_dir(user.path()).ok();
        }
    }
    // Fails if anything is left in it.
    std::fs::remove_dir(trash).ok();
}

pub(super) async fn attach(fs: Puddle, dir: &Path) -> Result<Mounted> {
    clear_trash(&fs.core.set.work);
    let socket = socket_path(&socket_name(&fs.core.set.home.canonicalize()?))?;
    let live: Arc<Live> = Default::default();
    let name = dir.file_name().map_or_else(|| "puddle".into(), |n| n.to_string_lossy().into_owned());
    let server = Arc::new(Server {
        files: Arc::new(Files::new(fs)),
        name,
        live: live.clone(),
        #[cfg(test)]
        conns: Default::default(),
    });
    let server = serve(server, &socket)?;
    // For tests only: serve the protocol without mounting, which needs the extension.
    let attached = std::env::var("PUDDLE_TEST_NO_ATTACH").as_deref() != Ok("1");
    let mounted = Mounted { dir: dir.to_owned(), socket, server, live, attached };
    finish_mount(mounted, false).await
}

// Keep both kinds of volume off the desktop without changing Finder settings.
fn mount_command(socket: &Path, dir: &Path, read_only: bool) -> Command {
    let mut mount = Command::new("/sbin/mount");
    let options = if read_only { "nosuid,nodev,noexec,nobrowse,rdonly" } else { "nosuid,nodev,noexec,nobrowse" };
    mount.args(["-F", "-t", "puddle", "-o", options, "--"]).arg(socket).arg(dir);
    mount
}

async fn finish_mount(mounted: Mounted, read_only: bool) -> Result<Mounted> {
    if mounted.attached {
        let mut mount = mount_command(&mounted.socket, &mounted.dir, read_only);
        let out = tokio::time::timeout(Duration::from_secs(60), mount.kill_on_drop(true).output())
            .await
            .context("mounting took too long")??;
        if !out.status.success() {
            let said = [out.stdout, out.stderr].concat();
            let said = String::from_utf8_lossy(&said);
            if said.contains("is disabled") {
                bail!("turn on the Puddle file system extension in System Settings > General > Login Items & Extensions > By Category > File System Extensions");
            }
            bail!("mount failed: {}", said.trim());
        }
    }
    Ok(mounted)
}

pub(super) async fn is_mounted(dir: &Path) -> Result<bool> {
    let out = Command::new("/sbin/mount").output().await?;
    let resolved = dir.parent().and_then(|p| p.canonicalize().ok())
        .and_then(|p| dir.file_name().map(|name| p.join(name)));
    Ok(listed(&String::from_utf8_lossy(&out.stdout), resolved.as_deref().unwrap_or(dir)))
}

/// Whether the output of `mount` has a puddle volume at `dir`.
fn listed(mounts: &str, dir: &Path) -> bool {
    let needle = format!(" on {} (", dir.display());
    mounts.lines().any(|line| {
        line.split_once(&needle).is_some_and(|(from, what)| {
            // An older puddle that was killed leaves an NFS mount behind.
            what.starts_with("puddle,") || from == "127.0.0.1:/" || from.ends_with("nfs.sock>:/")
        })
    })
}

pub(super) async fn unmount(dir: &Path) -> Result<()> {
    // When puddle was killed, macOS can wait forever for a request that nobody will answer.
    // Nothing is lost by force: a write is in the work folder before it is answered.
    for (args, patience) in [(&[][..], 5), (&["-f"][..], 40)] {
        let mut umount = Command::new("/sbin/umount");
        umount.args(args).arg(dir).kill_on_drop(true);
        if let Ok(out) = tokio::time::timeout(Duration::from_secs(patience), umount.output()).await
            && out?.status.success()
        {
            return Ok(());
        }
    }
    // The first attempt may have finished during the second, which then fails.
    if is_mounted(dir).await? {
        bail!("could not unmount {}", dir.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        members::Log,
        node::{self, Discovery, Settings},
    };

    fn request(tag: u64, op: u8, payload: &[u8]) -> Vec<u8> {
        frame(&[&tag.to_be_bytes(), &[op], payload])
    }

    fn n(n: u64) -> [u8; 8] {
        n.to_be_bytes()
    }

    fn string(s: &str) -> Vec<u8> {
        let mut out = vec![];
        put_str(&mut out, s.as_bytes());
        out
    }

    fn body(frame: &[u8]) -> Bytes {
        Bytes::copy_from_slice(&frame[4..])
    }

    fn attr_from(c: &mut Cursor) -> Attr {
        let (id, parent, kind) = (c.u64().unwrap(), c.u64().unwrap(), c.u8().unwrap());
        assert!(kind <= 2);
        Attr {
            id,
            parent,
            dir: kind == 1,
            link: kind == 2,
            mode: c.u32().unwrap(),
            uid: c.u32().unwrap(),
            gid: c.u32().unwrap(),
            size: c.u64().unwrap(),
            used: c.u64().unwrap(),
            secs: c.i64().unwrap(),
            nanos: c.u32().unwrap(),
        }
    }

    #[test]
    fn frames_say_what_the_specification_does() {
        let payload = [&n(1)[..], &string("a b"), &[1], &0o755u32.to_be_bytes()].concat();
        let (tag, got) = parse(body(&request(7, CREATE, &payload))).unwrap();
        assert!(matches!(got, Request::Create { dir: 1, ref name, folder: true, mode: 0o755 } if name == "a b"));
        assert_eq!(tag, 7);
        let a = Attr { id: 16, parent: 1, dir: false, link: true, mode: 0o644, uid: 501, gid: 20, size: 3, used: 4, secs: -5, nanos: 6 };
        let mut out = vec![];
        a.put(&mut out);
        assert_eq!((out.len(), attr_from(&mut Cursor(out.into()))), (Attr::LEN, a));
        assert_eq!(push(GONE, 9), [&17u32.to_be_bytes()[..], &n(0), &[2], &n(9)].concat());
        assert_eq!(reply(3, Err(Errno::NOENT)), [&12u32.to_be_bytes()[..], &n(3), &2u32.to_be_bytes()].concat());
    }

    #[tokio::test]
    async fn malformed_frames_are_rejected() {
        let whole = request(1, WRITE, &[&n(16)[..], &n(0), &string("data")].concat());
        assert!(parse(body(&whole)).is_some());
        // Cut short anywhere, or with more than it says.
        for end in 4..whole.len() {
            assert!(parse(body(&whole[..end])).is_none(), "{end}");
        }
        assert!(parse(body(&[&whole[..], &[0]].concat())).is_none());
        // A length far beyond the frame, no tag, no such operation, bad text and flags.
        for bad in [
            request(1, WRITE, &[&n(16)[..], &n(0), &u32::MAX.to_be_bytes()].concat()),
            request(0, STATFS, &[]),
            request(1, 99, &[]),
            request(1, LOOKUP, &[&n(1)[..], &1u32.to_be_bytes(), &[0xff]].concat()),
            request(1, CREATE, &[&n(1)[..], &string("a"), &[2], &[0; 4]].concat()),
        ] {
            assert!(parse(body(&bad)).is_none(), "{bad:?}");
        }
        let kind = async |bytes: &[u8]| read_frame(&mut &bytes[..]).await.map_err(|e| e.kind());
        assert_eq!(kind(&u32::MAX.to_be_bytes()).await, Err(io::ErrorKind::InvalidData));
        assert_eq!(kind(&((MAX_FRAME + 1) as u32).to_be_bytes()).await, Err(io::ErrorKind::InvalidData));
        assert_eq!(kind(&whole[..whole.len() - 1]).await, Err(io::ErrorKind::UnexpectedEof));
        assert_eq!(kind(&whole).await, Ok(body(&whole)));
    }

    #[test]
    fn socket_names_are_as_the_extension_expects() {
        let name = socket_name(Path::new("/Users/me/Library/Puddle/family"));
        let hash = blake3::hash(b"puddle volume/Users/me/Library/Puddle/family").to_hex();
        assert_eq!(name, format!("{}.sock", &hash[..16]));
    }

    #[test]
    fn pool_and_shared_volume_stay_off_the_desktop() {
        for read_only in [false, true] {
            let mount = mount_command(Path::new("socket"), Path::new("dir"), read_only);
            let args: Vec<_> = mount.as_std().get_args().collect();
            let options: Vec<_> = args.windows(2).filter(|pair| pair[0] == "-o")
                .flat_map(|pair| pair[1].to_str().unwrap().split(',')).collect();
            assert!(options.contains(&"nobrowse"));
            assert_eq!(options.contains(&"rdonly"), read_only);
        }
    }

    #[test]
    fn finds_only_puddle_mounts() {
        let mounts = "file:///Users/me/Group%20Containers/T.puddle/1234.sock on /Users/me/puddle/a b (puddle, local)\n\
                      127.0.0.1:/ on /Users/me/puddle/old (nfs)\n\
                      <\\/Users/me/nfs.sock>:/ on /Users/me/puddle/older (nfs)\n\
                      server:/ on /Users/me/puddle/other (nfs)\n\
                      /dev/disk1 on /Users/me/puddle/disk (apfs)\n";
        let found = |name: &str| listed(mounts, &Path::new("/Users/me/puddle").join(name));
        assert!(found("a b") && found("old") && found("older"));
        assert!(!found("other") && !found("disk") && !found("a"));
    }

    /// The extension's end of a connection.
    struct Client {
        stream: UnixStream,
        tag: u64,
        pushes: Vec<(u8, u64)>,
    }

    impl Client {
        fn new(server: &Arc<Server>) -> Self {
            let (stream, other) = UnixStream::pair().unwrap();
            server.files.fs.core.tasks.spawn(connection(server.clone(), other));
            Self { stream, tag: 0, pushes: vec![] }
        }

        async fn next(&mut self) -> io::Result<Cursor> {
            tokio::time::timeout(Duration::from_secs(20), read_frame(&mut self.stream)).await.unwrap().map(Cursor)
        }

        async fn call(&mut self, op: u8, payload: &[u8]) -> Result<Cursor, u32> {
            self.tag += 1;
            self.stream.write_all(&request(self.tag, op, payload)).await.unwrap();
            loop {
                let mut c = self.next().await.unwrap();
                let tag = c.u64().unwrap();
                if tag == 0 {
                    self.pushes.push((c.u8().unwrap(), c.u64().unwrap()));
                    continue;
                }
                assert_eq!(tag, self.tag);
                return match c.u32().unwrap() {
                    0 => Ok(c),
                    e => Err(e),
                };
            }
        }

        async fn pushed(&mut self, want: (u8, u64)) {
            while !self.pushes.contains(&want) {
                let mut c = self.next().await.unwrap();
                assert_eq!(c.u64(), Some(0));
                self.pushes.push((c.u8().unwrap(), c.u64().unwrap()));
            }
        }
    }

    async fn pool(home: &Path) -> Arc<Server> {
        let root = iroh::SecretKey::generate();
        let cfg = Config::new(root.public(), "test".into(), "mac".into());
        let (log, _) = Log::create(&root, cfg.as_device(), node::now_ms()).unwrap();
        cfg.init(&home.join("home"), &log).unwrap();
        std::fs::create_dir(home.join("work")).unwrap();
        let flags = crate::settings::Saved::default();
        let set = Settings::new(home.join("home"), home.join("work"), iroh::RelayMode::Disabled, Discovery::default(), flags);
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let core = node::start(cfg, set, &mut stop).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while !core.readable() || !core.edits() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let files = Arc::new(Files::new(Puddle::new(core, 501, 20)));
        Arc::new(Server { files, name: "test".into(), live: Default::default(), conns: Default::default() })
    }

    #[test]
    fn an_old_trash_goes_only_when_it_is_empty() {
        let work = std::env::temp_dir().join(format!("puddle-trash-{}", rand::random::<u64>()));
        let mine = work.join(".Trashes/501");
        std::fs::create_dir_all(mine.join("folder")).unwrap();
        std::fs::write(mine.join(".DS_Store"), "").unwrap();
        clear_trash(&work);
        assert!(mine.join("folder").exists() && mine.join(".DS_Store").exists());
        std::fs::remove_dir(mine.join("folder")).unwrap();
        clear_trash(&work);
        assert!(work.exists() && !work.join(".Trashes").exists());
        clear_trash(&work);
        std::fs::remove_dir_all(work).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_was_synced_is_on_the_drive_a_moment_later() {
        use std::sync::atomic::Ordering;
        let home = std::env::temp_dir().join(format!("puddle-fskit-{}", rand::random::<u64>()));
        std::fs::create_dir(&home).unwrap();
        let server = pool(&home).await;
        let flushes = server.files.fs.flushes.clone();
        let mut c = Client::new(&server);
        c.call(HELLO, &VERSION.to_be_bytes()).await.ok().unwrap();
        let mut items = vec![];
        for name in ["a", "b", "c"] {
            let create = [&n(1)[..], &string(name), &[0], &0o644u32.to_be_bytes()].concat();
            let item = n(attr_from(&mut c.call(CREATE, &create).await.ok().unwrap()).id);
            c.call(OPEN, &item).await.ok().unwrap();
            c.call(WRITE, &[&item[..], &n(0), &string(name)].concat()).await.ok().unwrap();
            items.push(item);
        }
        assert_eq!(flushes.load(Ordering::Relaxed), 0);
        // Not once for each file, which is what makes a copy of many small files slow.
        for _ in 0..20 {
            for item in &items {
                c.call(SYNC, item).await.ok().unwrap();
            }
        }
        tokio::time::sleep(super::super::FLUSH_AFTER * 2).await;
        assert_eq!(flushes.load(Ordering::Relaxed), 1);
        // And again for what is synced after that.
        c.call(SYNC, &items[0]).await.ok().unwrap();
        tokio::time::sleep(super::super::FLUSH_AFTER * 2).await;
        assert_eq!(flushes.load(Ordering::Relaxed), 2);
        server.files.fs.core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_that_has_to_wait_does_not_hold_up_the_folder() {
        let home = std::env::temp_dir().join(format!("puddle-fskit-{}", rand::random::<u64>()));
        std::fs::create_dir(&home).unwrap();
        let server = pool(&home).await;
        std::fs::create_dir_all(home.join("home/tmp")).unwrap();
        server.files.fs.core.arrive("Readme.md", None, b"only in the pool").await;
        let mut c = Client::new(&server);
        c.call(HELLO, &VERSION.to_be_bytes()).await.ok().unwrap();
        let create = |name: &str| [&n(1)[..], &string(name), &[0], &0o644u32.to_be_bytes()].concat();
        let item = n(attr_from(&mut c.call(CREATE, &create("README.md")).await.ok().unwrap()).id);
        // The disk takes each of these for the name of that file, so they wait until it is
        // shared: a file that has to be fetched to leave the pool, and a new one.
        let leave = [&n(1)[..], &string("Readme.md"), &n(1), &string("._gone")].concat();
        for (op, payload) in [(RENAME, leave), (CREATE, create("readme.md"))] {
            c.call(WRITE, &[&item[..], &n(0), &string("not shared yet")].concat()).await.ok().unwrap();
            let waiting = c.tag + 1;
            c.stream.write_all(&request(waiting, op, &payload)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            c.stream.write_all(&request(waiting + 1, LIST, &[n(1), n(0)].concat())).await.unwrap();
            c.tag += 2;
            let asked = Instant::now();
            let mut answered = vec![];
            while answered.len() < 2 {
                let mut reply = c.next().await.unwrap();
                match reply.u64().unwrap() {
                    0 => {}
                    // Done once the other was shared, or given up.
                    tag if tag == waiting => answered.push(tag),
                    tag => {
                        assert_eq!(reply.u32(), Some(0));
                        assert!(asked.elapsed() < Duration::from_secs(1), "reading the folder waited for the name in {op}");
                        answered.push(tag);
                    }
                }
            }
            assert_eq!(answered, [waiting + 1, waiting], "{op}");
        }
        server.files.fs.core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serves_the_pool() {
        let home = std::env::temp_dir().join(format!("puddle-fskit-{}", rand::random::<u64>()));
        std::fs::create_dir(&home).unwrap();
        let server = pool(&home).await;
        let core = server.files.fs.core.clone();
        let closed = async |mut c: Client| assert!(c.next().await.is_err());

        // HELLO comes first, and only in the version spoken here.
        let mut early = Client::new(&server);
        early.stream.write_all(&request(1, STATFS, &[])).await.unwrap();
        closed(early).await;
        let mut newer = Client::new(&server);
        let refused = newer.call(HELLO, &(VERSION + 1).to_be_bytes()).await.err();
        assert_eq!(refused, Some(Errno::PROTONOSUPPORT.raw_os_error() as u32));
        closed(newer).await;

        let mut c = Client::new(&server);
        let mut hello = c.call(HELLO, &VERSION.to_be_bytes()).await.ok().unwrap();
        assert_eq!((hello.u32(), hello.str().as_deref()), (Some(VERSION), Some("test")));
        let root = attr_from(&mut hello);
        assert_eq!((root.id, root.parent, root.dir), (1, 1, true));

        // No trash, by any way to make one.
        let unsupported = Some(Errno::NOTSUP.raw_os_error() as u32);
        let trash = [&n(1)[..], &string(".Trashes"), &[1], &0o755u32.to_be_bytes()].concat();
        assert_eq!(c.call(CREATE, &trash).await.err(), unsupported);
        let trash = [&n(1)[..], &string("a"), &n(1), &string(".Trashes")].concat();
        assert_eq!(c.call(RENAME, &trash).await.err(), unsupported);

        let create = [&n(1)[..], &string("a"), &[0], &0o644u32.to_be_bytes()].concat();
        let mut made = c.call(CREATE, &create).await.ok().unwrap();
        let (file, dir) = (attr_from(&mut made), attr_from(&mut made));
        assert!(file.id >= 16 && !file.dir && file.parent == 1 && dir.id == 1);
        assert_eq!(c.call(CREATE, &create).await.err(), Some(Errno::EXIST.raw_os_error() as u32));
        let item = n(file.id);
        c.call(OPEN, &item).await.ok().unwrap();
        let mut written = c.call(WRITE, &[&item[..], &n(0), &string("hello")].concat()).await.ok().unwrap();
        assert_eq!(attr_from(&mut written).size, 5);
        c.call(SYNC, &item).await.ok().unwrap();
        let read = [&item[..], &n(1), &100u32.to_be_bytes()].concat();
        let mut data = c.call(READ, &read).await.ok().unwrap();
        attr_from(&mut data);
        assert_eq!(&data.bytes().unwrap()[..], b"ello");

        let rename = [&n(1)[..], &string("a"), &n(1), &string("b")].concat();
        let mut moved = c.call(RENAME, &rename).await.ok().unwrap();
        assert_eq!(attr_from(&mut moved).id, file.id);
        let listing = async |c: &mut Client| {
            let mut list = c.call(LIST, &[n(1), n(0)].concat()).await.ok().unwrap();
            assert_eq!(list.u8(), Some(0));
            let count = list.u32().unwrap();
            (0..count).map(|_| (list.str().unwrap(), attr_from(&mut list).id)).collect::<Vec<_>>()
        };
        assert_eq!(listing(&mut c).await, [("b".to_string(), file.id)]);

        let remove = |name: &str, id: u64, folder: u8| [&n(1)[..], &string(name), &n(id), &[folder]].concat();
        for (request, errno) in [
            (remove("b", file.id + 1, 0), Errno::STALE),
            (remove("b", file.id, 1), Errno::NOTDIR),
            (remove("a", file.id, 0), Errno::NOENT),
        ] {
            assert_eq!(c.call(REMOVE, &request).await.err(), Some(errno.raw_os_error() as u32));
        }
        let mut removed = c.call(REMOVE, &remove("b", file.id, 0)).await.ok().unwrap();
        assert_eq!(attr_from(&mut removed).size, 5);
        // Still open, so it keeps working.
        let mut data = c.call(READ, &read).await.ok().unwrap();
        attr_from(&mut data);
        assert_eq!(&data.bytes().unwrap()[..], b"ello");
        assert_eq!(listing(&mut c).await, []);
        assert_eq!(c.pushes, [], "its own changes are not pushed");

        // A change made elsewhere is pushed, and so is its undoing.
        core.make_dir("elsewhere");
        c.pushed((CHANGED, 1)).await;
        let mut found = c.call(LOOKUP, &[&n(1)[..], &string("elsewhere")].concat()).await.ok().unwrap();
        let folder = attr_from(&mut found).id;
        core.delete("elsewhere");
        c.pushed((GONE, folder)).await;
        c.call(SYNC, &n(folder)).await.ok().expect("what is deleted needs no saving");

        // A dropped connection closes what it had open.
        assert!(!core.pins.lock().unwrap().is_empty());
        drop(c);
        tokio::time::timeout(Duration::from_secs(20), async {
            while !core.pins.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_big_folder_is_not_read_for_each_change() {
        use std::sync::atomic::Ordering;
        let home = std::env::temp_dir().join(format!("puddle-fskit-{}", rand::random::<u64>()));
        std::fs::create_dir(&home).unwrap();
        let server = pool(&home).await;
        let core = server.files.fs.core.clone();
        let conn = |i: usize| server.conns.lock().unwrap()[i].upgrade().unwrap();

        let mut c = Client::new(&server);
        c.call(HELLO, &VERSION.to_be_bytes()).await.ok().unwrap();
        for i in 0..3000 {
            if i == 1500 {
                core.make_dir("outside");
            }
            let create = [&n(1)[..], &string(&format!("f{i}")), &[0], &0o644u32.to_be_bytes()].concat();
            c.call(CREATE, &create).await.ok().unwrap();
        }
        assert_eq!(conn(0).scans.load(Ordering::Relaxed), 1);
        c.pushed((CHANGED, 1)).await;

        // Our own changes of every kind, and publishing them, are not news.
        let looked = async |c: &mut Client, dir: u64, name: &str| {
            let mut found = c.call(LOOKUP, &[&n(dir)[..], &string(name)].concat()).await.ok().unwrap();
            attr_from(&mut found).id
        };
        let outside = looked(&mut c, 1, "outside").await;
        let rename = |from: u64, a: &str, to: u64, b: &str| [&n(from)[..], &string(a), &n(to), &string(b)].concat();
        c.call(RENAME, &rename(1, "f0", outside, "g")).await.ok().unwrap();
        c.call(RENAME, &rename(1, "f1", 1, "f2")).await.ok().unwrap();
        let item = looked(&mut c, 1, "f3").await;
        c.call(REMOVE, &[&n(1)[..], &string("f3"), &n(item), &[0]].concat()).await.ok().unwrap();
        tokio::time::sleep(Duration::from_secs(8)).await;
        c.call(STATFS, &[]).await.ok().unwrap();
        assert_eq!(c.pushes, [(CHANGED, 1)]);

        // Listing tells the extension of no new items.
        let mut other = Client::new(&server);
        other.call(HELLO, &VERSION.to_be_bytes()).await.ok().unwrap();
        let (mut after, mut total) = (0, 0);
        loop {
            let mut list = other.call(LIST, &[n(1), n(after)].concat()).await.ok().unwrap();
            let more = list.u8() == Some(1);
            for _ in 0..list.u32().unwrap() {
                list.str().unwrap();
                after = attr_from(&mut list).id;
                total += 1;
            }
            if !more {
                break;
            }
        }
        // 3000 files and a folder, less one moved, one replaced and one removed.
        assert_eq!(total, 2998);
        assert_eq!(conn(1).known.lock().unwrap().len(), 1);
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn serves_the_shared_root() {
        use super::super::root::{MountedPool, RootRegistry};
        let home = std::env::temp_dir().join(format!("puddle-fskit-root-{}", rand::random::<u64>()));
        let base = home.join("home");
        std::fs::create_dir_all(&base).unwrap();
        let pool_a = iroh::SecretKey::generate().public();
        let pool_b = iroh::SecretKey::generate().public();

        let reg = RootRegistry::new();
        let root = RootFs::new(base.clone(), 501, 20, reg.clone());
        let server = Arc::new(RootServer { root: root.clone(), name: "Puddle".into(), live: Default::default() });
        let (tx, stop) = tokio::sync::watch::channel(false);
        let (a, b) = UnixStream::pair().unwrap();
        tokio::spawn(root_connection(server, a, stop));
        let mut c = Client { stream: b, tag: 0, pushes: Vec::new() };

        let mut hello = c.call(HELLO, &VERSION.to_be_bytes()).await.ok().unwrap();
        assert_eq!((hello.u32(), hello.str().as_deref()), (Some(VERSION), Some("Puddle")));
        let r = attr_from(&mut hello);
        assert_eq!((r.id, r.parent, r.dir), (1, 1, true));

        // Unknown name returns ENOENT; writes return EROFS.
        assert_eq!(c.call(LOOKUP, &[&n(1)[..], &string("nope")].concat()).await.err(), Some(Errno::NOENT.raw_os_error() as u32));
        let create = [&n(1)[..], &string("file"), &[0], &0o644u32.to_be_bytes()].concat();
        assert_eq!(c.call(CREATE, &create).await.err(), Some(Errno::ROFS.raw_os_error() as u32));

        // Mounting pools (including one named like a domain) exposes them as symlinks and pushes CHANGED.
        let mnt_family = home.join("mnt/family");
        let mnt_kmbr = home.join("mnt/kmbr.io");
        reg.set_mounted(base.join("pools/family"), MountedPool { name: "family".into(), pool_id: pool_a, dir: mnt_family.clone() });
        reg.set_mounted(base.join("pools/kmbr.io"), MountedPool { name: "kmbr.io".into(), pool_id: pool_b, dir: mnt_kmbr.clone() });
        root.refresh();
        c.pushed((CHANGED, 1)).await;

        let mut kmbr = c.call(LOOKUP, &[&n(1)[..], &string("kmbr.io")].concat()).await.ok().unwrap();
        let kmbr_link = attr_from(&mut kmbr);
        assert!(kmbr_link.link);
        let mut link = c.call(READLINK, &n(kmbr_link.id)).await.ok().unwrap();
        attr_from(&mut link);
        assert_eq!(link.str().as_deref(), mnt_kmbr.to_str());

        let mut list = c.call(LIST, &[n(1), n(0)].concat()).await.ok().unwrap();
        assert_eq!(list.u8(), Some(0));
        let count = list.u32().unwrap();
        let mut names = Vec::new();
        for _ in 0..count {
            names.push(list.str().unwrap());
            attr_from(&mut list);
        }
        names.sort();
        assert_eq!(names, ["family", "kmbr.io"]);

        // Unmounting pushes GONE for the symlink and CHANGED for root.
        reg.clear_mounted(&base.join("pools/kmbr.io"));
        root.refresh();
        c.pushed((GONE, kmbr_link.id)).await;
        c.pushed((CHANGED, 1)).await;
        assert_eq!(c.call(LOOKUP, &[&n(1)[..], &string("kmbr.io")].concat()).await.err(), Some(Errno::NOENT.raw_os_error() as u32));

        tx.send(true).ok();
        std::fs::remove_dir_all(home).ok();
    }
}
