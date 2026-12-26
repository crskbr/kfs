// SPDX-License-Identifier: MPL-2.0
//! Linux: a FUSE filesystem, which an ordinary user can mount with `fusermount3`.
//! Every request is passed on to the same `Kfs` that macOS reaches through NFS.
//! Unlike NFS, FUSE tells us which files are open, so they keep working after they are
//! renamed, replaced or deleted, and readers keep seeing the version they opened.
use std::{
    collections::HashMap,
    ffi::OsStr,
    fs::File,
    io,
    os::unix::{ffi::OsStrExt, fs::{FileExt, MetadataExt, PermissionsExt}},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use fuser::{
    BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    InitFlags, KernelConfig, LockOwner, Mode, MountOption, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
    RequestId, SecurityContext, SetAttr, TimeOrNow, WriteFlags,
};
use nfs3_server::{
    nfs3_types::nfs3::{
        fattr3, filename3, ftype3, nfsstat3, nfstime3, sattr3, set_mode3, set_mtime, set_size3,
    },
    vfs::{FileHandleU64, NfsFileSystem, NfsReadFileSystem},
};
use nfsstat3::*;
use crate::index::FileBody;
use tokio::{process::Command, runtime::Handle, sync::oneshot};

use super::{Item, Kfs, error, read_at};

/// How long the kernel may reuse names and attributes before asking again.
const TTL: Duration = Duration::from_secs(1);
const FS_TYPE: &str = "kfs";
/// Handle of every open file. Directory handles count up from here.
const FILE: FileHandle = FileHandle(0);

type Res<T> = Result<T, nfsstat3>;
type Listing = Arc<Vec<(String, u64)>>;

struct Open {
    what: Opened,
    count: usize,
}

#[derive(Clone)]
enum Opened {
    /// In the work folder, which keeps it for as long as it is open.
    Local(Arc<File>),
    /// The version that was there when it was opened, until it is written to.
    Remote(FileBody, u64),
}

struct State {
    fs: Kfs,
    /// Open files by inode.
    open: Mutex<HashMap<u64, Open>>,
    dirs: Mutex<HashMap<u64, Listing>>,
    /// Reads in progress, which a signal to the reader cancels.
    reads: Mutex<HashMap<RequestId, oneshot::Sender<()>>>,
    next_dir: AtomicU64,
}

struct Fuse {
    state: Arc<State>,
    rt: Handle,
}

fn errno(e: nfsstat3) -> Errno {
    match e {
        NFS3ERR_PERM => Errno::EPERM,
        NFS3ERR_NOENT => Errno::ENOENT,
        NFS3ERR_ACCES => Errno::EACCES,
        NFS3ERR_EXIST => Errno::EEXIST,
        NFS3ERR_NOTDIR => Errno::ENOTDIR,
        NFS3ERR_ISDIR => Errno::EISDIR,
        NFS3ERR_INVAL => Errno::EINVAL,
        NFS3ERR_NOSPC => Errno::ENOSPC,
        NFS3ERR_ROFS => Errno::EROFS,
        NFS3ERR_NAMETOOLONG => Errno::ENAMETOOLONG,
        NFS3ERR_NOTEMPTY => Errno::ENOTEMPTY,
        NFS3ERR_STALE => Errno::ESTALE,
        NFS3ERR_XDEV => Errno::EXDEV,
        NFS3ERR_NOTSUPP => Errno::EOPNOTSUPP,
        _ => Errno::EIO,
    }
}

fn id(ino: INodeNo) -> FileHandleU64 {
    FileHandleU64::new(ino.0)
}

fn name3(name: &OsStr) -> filename3<'static> {
    filename3::from(name.as_bytes().to_vec())
}

fn attr(a: &fattr3) -> FileAttr {
    let time = UNIX_EPOCH + Duration::new(a.mtime.seconds.into(), a.mtime.nseconds);
    FileAttr {
        ino: INodeNo(a.fileid),
        size: a.size,
        blocks: a.used.div_ceil(512),
        atime: time,
        mtime: time,
        ctime: time,
        crtime: time,
        kind: if matches!(a.type_, ftype3::NF3DIR) { FileType::Directory } else { FileType::RegularFile },
        perm: a.mode as u16,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

impl State {
    fn opened(&self, ino: INodeNo) -> Option<Opened> {
        self.open.lock().unwrap().get(&ino.0).map(|o| o.what.clone())
    }

    async fn getattr(&self, ino: INodeNo) -> Res<FileAttr> {
        // The path of an open file may be gone or name another file by now.
        let item = match self.opened(ino) {
            None => return Ok(attr(&self.fs.getattr(&id(ino)).await?)),
            Some(Opened::Local(file)) => Item::Local { path: Default::default(), meta: file.metadata().map_err(error)? },
            Some(Opened::Remote(body, mtime)) => Item::Remote { body, mtime },
        };
        Ok(attr(&self.fs.attr(ino.0, &item)))
    }

    async fn lookup(&self, parent: INodeNo, name: &filename3<'_>) -> Res<FileAttr> {
        let found = self.fs.lookup(&id(parent), name).await?;
        self.getattr(INodeNo(found.as_u64())).await
    }

    fn pin(&self, file: &File, more: bool) {
        let Ok(meta) = file.metadata() else { return };
        let mut pins = self.fs.core.pins.lock().unwrap();
        let count = pins.entry(meta.ino()).or_default();
        *count = if more { *count + 1 } else { count.saturating_sub(1) };
        if *count == 0 {
            pins.remove(&meta.ino());
        }
    }

    fn open_local(&self, path: &Path) -> Res<Opened> {
        let file = File::options().read(true).write(true).open(path).map_err(error)?;
        self.pin(&file, true);
        Ok(Opened::Local(Arc::new(file)))
    }

    async fn open(&self, ino: INodeNo) -> Res<FileHandle> {
        // Keeps the file from being cleared away between looking and opening.
        let _gate = self.fs.core.mount_gate.read().await;
        let mut open = self.open.lock().unwrap();
        if let Some(o) = open.get_mut(&ino.0) {
            o.count += 1;
            return Ok(FILE);
        }
        let what = match self.fs.node(ino.0)?.1 {
            Item::Dir { .. } => return Err(NFS3ERR_ISDIR),
            Item::Local { path, .. } => self.open_local(&path)?,
            Item::Remote { body, mtime } => Opened::Remote(body, mtime),
        };
        open.insert(ino.0, Open { what, count: 1 });
        Ok(FILE)
    }

    fn release(&self, ino: INodeNo) {
        let mut open = self.open.lock().unwrap();
        if let Some(o) = open.get_mut(&ino.0) {
            o.count -= 1;
            if o.count == 0
                && let Some(Open { what: Opened::Local(file), .. }) = open.remove(&ino.0)
            {
                self.pin(&file, false);
            }
        }
    }

    async fn read(&self, ino: INodeNo, offset: u64, size: u32) -> Res<Bytes> {
        loop {
            let result = match self.opened(ino) {
                Some(Opened::Local(file)) => return read_at(&file, offset, size),
                Some(Opened::Remote(body, _)) => {
                    let start = offset.min(body.size);
                    let end = offset.saturating_add(size.into()).min(body.size);
                    if start == end {
                        return Ok(Bytes::new());
                    }
                    self.fs.fetch(&body, start..end).await
                }
                None => self.fs.read(&id(ino), offset, size).await.map(|(data, _)| data),
            };
            match result {
                // Still downloading. An NFS client would ask again; here we do.
                Err(NFS3ERR_JUKEBOX) => {}
                r => return r,
            }
        }
    }

    /// The file to change, fetched into the work folder on the first change.
    async fn editable(&self, ino: INodeNo, empty: bool) -> Res<Arc<File>> {
        loop {
            if let Some(Opened::Local(file)) = self.opened(ino) {
                return Ok(file);
            }
            let (path, _guard) = match self.fs.edit(ino.0, empty).await {
                Err(NFS3ERR_JUKEBOX) => continue,
                r => r?,
            };
            let mut open = self.open.lock().unwrap();
            match open.get_mut(&ino.0) {
                Some(Open { what: Opened::Local(file), .. }) => return Ok(file.clone()),
                Some(o) => o.what = self.open_local(&path)?,
                None => return File::options().write(true).open(path).map(Arc::new).map_err(error),
            }
        }
    }

    async fn write(&self, ino: INodeNo, offset: u64, data: &[u8]) -> Res<()> {
        let file = self.editable(ino, false).await?;
        let _guard = self.fs.mutation().await?;
        file.write_all_at(data, offset).map_err(error)
    }

    async fn setattr(&self, ino: INodeNo, set: SetAttr) -> Res<FileAttr> {
        if let Some(size) = set.size {
            let file = self.editable(ino, size == 0).await?;
            let _guard = self.fs.mutation().await?;
            file.set_len(size).map_err(error)?;
        }
        let mtime = set.mtime.map(|t| match t {
            TimeOrNow::SpecificTime(t) => t,
            TimeOrNow::Now => SystemTime::now(),
        });
        if let Some(Opened::Local(file)) = self.opened(ino) {
            // It may have been deleted, so use the open file rather than its path.
            if let Some(mode) = set.mode {
                let mode = if mode.bits() & 0o100 != 0 { 0o755 } else { 0o644 };
                file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(error)?;
            }
            if let Some(t) = mtime {
                file.set_modified(t).map_err(error)?;
            }
        } else if set.mode.is_some() || mtime.is_some() {
            let since = |t: SystemTime| t.duration_since(UNIX_EPOCH).unwrap_or_default();
            let change = sattr3 {
                mode: set.mode.map_or(set_mode3::None, |m| set_mode3::Some(u32::from(m.bits()))),
                mtime: mtime.map_or(set_mtime::DONT_CHANGE, |t| {
                    let (seconds, nseconds) = (since(t).as_secs() as u32, since(t).subsec_nanos());
                    set_mtime::SET_TO_CLIENT_TIME(nfstime3 { seconds, nseconds })
                }),
                size: set_size3::None,
                ..Default::default()
            };
            while let Err(e) = self.fs.setattr(&id(ino), change.clone()).await {
                if !matches!(e, NFS3ERR_JUKEBOX) {
                    return Err(e);
                }
            }
        }
        self.getattr(ino).await
    }

    async fn rename(&self, from: INodeNo, name: &OsStr, to: INodeNo, new: &OsStr, keep: bool) -> Res<()> {
        let (name, new) = (name3(name), name3(new));
        if keep && self.fs.lookup(&id(to), &new).await.is_ok() {
            return Err(NFS3ERR_EXIST);
        }
        loop {
            match self.fs.rename(&id(from), &name, &id(to), &new).await {
                Err(NFS3ERR_JUKEBOX) => {}
                r => return r,
            }
        }
    }

    /// Names are listed once per pass, so entries cannot move between pages.
    fn listing(&self, ino: INodeNo, fh: FileHandle, offset: u64) -> Res<Listing> {
        if offset > 0
            && let Some(list) = self.dirs.lock().unwrap().get(&fh.0)
        {
            return Ok(list.clone());
        }
        let folder = self.fs.folder(ino.0)?;
        let dots = [(".".to_string(), ino.0), ("..".to_string(), self.fs.parent_id(&folder))];
        let children = self.fs.children(&folder)?;
        let mut ids = self.fs.ids.lock().unwrap();
        let entries = children.into_iter().map(|(name, is_dir)| {
            let id = ids.id(is_dir, &super::join(&folder, &name));
            (name, id)
        });
        let list = Arc::new(dots.into_iter().chain(entries).collect::<Vec<_>>());
        self.dirs.lock().unwrap().insert(fh.0, list.clone());
        Ok(list)
    }

    async fn readdir(&self, ino: INodeNo, fh: FileHandle, offset: u64, reply: &mut ReplyDirectoryPlus) -> Res<()> {
        let list = self.listing(ino, fh, offset)?;
        for (i, (name, child)) in list.iter().enumerate().skip(offset as usize) {
            let next = i as u64 + 1;
            let full = if i < 2 {
                reply.add_without_attr(INodeNo(*child), next, FileType::Directory, name)
            } else {
                // Read attributes now, not with the names: the kernel trusts them
                // to be newer than any write it made before asking.
                let Ok(a) = self.getattr(INodeNo(*child)).await else { continue };
                reply.add(next, name, &TTL, &a, Generation(0))
            };
            if full {
                break;
            }
        }
        Ok(())
    }
}

impl Fuse {
    fn entry(&self, reply: ReplyEntry, f: impl Future<Output = Res<FileAttr>> + Send + 'static) {
        self.rt.spawn(async move {
            match f.await {
                Ok(a) => reply.entry(&TTL, &a, Generation(0)),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn empty(&self, reply: ReplyEmpty, f: impl Future<Output = Res<()>> + Send + 'static) {
        self.rt.spawn(async move {
            match f.await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn remove(&self, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let (s, name) = (self.state.clone(), name3(name));
        self.empty(reply, async move { s.fs.remove(&id(parent), &name).await });
    }
}

impl Filesystem for Fuse {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Listing a folder also delivers its attributes, which spares `ls -l` one
        // lookup, and so one directory scan, per file.
        config
            .add_capabilities(InitFlags::FUSE_DO_READDIRPLUS)
            .map_err(|_| io::Error::other("this kernel's FUSE is too old"))
    }

    fn interrupt(&self, _: &Request, request: RequestId) -> Result<(), Errno> {
        match self.state.reads.lock().unwrap().remove(&request) {
            Some(cancel) => {
                cancel.send(()).ok();
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        }
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let (s, name) = (self.state.clone(), name3(name));
        self.entry(reply, async move { s.lookup(parent, &name).await });
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        let s = self.state.clone();
        self.rt.spawn(async move {
            match s.getattr(ino).await {
                Ok(a) => reply.attr(&TTL, &a),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    /// Owners are not part of the pool. Accept and ignore them so that `cp -p` and
    /// similar tools work.
    fn setattr(&self, _: &Request, ino: INodeNo, set: SetAttr, _: Option<FileHandle>, _: bool, reply: ReplyAttr) {
        let s = self.state.clone();
        self.rt.spawn(async move {
            match s.setattr(ino, set).await {
                Ok(a) => reply.attr(&TTL, &a),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn mkdir(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        _: Mode,
        _: Mode,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let (s, name) = (self.state.clone(), name3(name));
        self.entry(reply, async move {
            s.fs.mkdir(&id(parent), &name, sattr3::default()).await.map(|(_, a)| attr(&a))
        });
    }

    fn unlink(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        self.remove(parent, name, reply);
    }

    fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        self.remove(parent, name, reply);
    }

    fn rename(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        if !RenameFlags::RENAME_NOREPLACE.contains(flags) {
            return reply.error(Errno::EINVAL);
        }
        let (s, name, newname) = (self.state.clone(), name.to_owned(), newname.to_owned());
        self.empty(reply, async move { s.rename(parent, &name, newparent, &newname, !flags.is_empty()).await });
    }

    fn open(&self, _: &Request, ino: INodeNo, _: OpenFlags, _: bool, reply: ReplyOpen) {
        let s = self.state.clone();
        self.rt.spawn(async move {
            match s.open(ino).await {
                Ok(fh) => reply.opened(fh, FopenFlags::empty()),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn create(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        _: Mode,
        _: OpenFlags,
        _: bool,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let (s, name) = (self.state.clone(), name3(name));
        self.rt.spawn(async move {
            let result = async {
                let set = sattr3 { mode: set_mode3::Some(mode.bits().into()), ..Default::default() };
                let (_, a) = s.fs.create(&id(parent), &name, set).await?;
                Ok((s.open(INodeNo(a.fileid)).await?, attr(&a)))
            };
            match result.await {
                Ok((fh, a)) => reply.created(&TTL, &a, Generation(0), fh, FopenFlags::empty()),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn read(
        &self,
        req: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let (s, request) = (self.state.clone(), req.request_id());
        let (cancel, cancelled) = oneshot::channel();
        s.reads.lock().unwrap().insert(request, cancel);
        self.rt.spawn(async move {
            let result = tokio::select! {
                r = s.read(ino, offset, size) => r.map_err(errno),
                Ok(()) = cancelled => Err(Errno::EINTR),
            };
            s.reads.lock().unwrap().remove(&request);
            match result {
                Ok(data) => reply.data(&data),
                Err(e) => reply.error(e),
            }
        });
    }

    fn write(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let (s, data) = (self.state.clone(), data.to_vec());
        self.rt.spawn(async move {
            match s.write(ino, offset, &data).await {
                Ok(()) => reply.written(data.len() as u32),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn release(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _: OpenFlags,
        _: Option<LockOwner>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        if fh == FILE {
            self.state.release(ino);
        }
        reply.ok();
    }

    fn fsync(&self, _: &Request, ino: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        let s = self.state.clone();
        self.empty(reply, async move { match s.opened(ino) {
            Some(Opened::Local(f)) => f.sync_all().map_err(error),
            _ => Ok(()),
        } });
    }

    fn opendir(&self, _: &Request, _: INodeNo, _: OpenFlags, reply: ReplyOpen) {
        reply.opened(FileHandle(self.state.next_dir.fetch_add(1, Ordering::Relaxed)), FopenFlags::empty());
    }

    fn readdirplus(&self, _: &Request, ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectoryPlus) {
        let s = self.state.clone();
        self.rt.spawn(async move {
            match s.readdir(ino, fh, offset, &mut reply).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn releasedir(&self, _: &Request, _: INodeNo, fh: FileHandle, _: OpenFlags, reply: ReplyEmpty) {
        self.state.dirs.lock().unwrap().remove(&fh.0);
        reply.ok();
    }

    /// File managers refuse to copy to a volume that reports no free space.
    fn statfs(&self, _: &Request, _: INodeNo, reply: ReplyStatfs) {
        match rustix::fs::statvfs(&self.state.fs.core.set.work) {
            Ok(v) => reply.statfs(
                v.f_blocks,
                v.f_bfree,
                v.f_bavail,
                v.f_files,
                v.f_ffree,
                v.f_bsize as u32,
                255,
                v.f_frsize as u32,
            ),
            Err(e) => reply.error(Errno::from_i32(e.raw_os_error())),
        }
    }
}

pub struct Mounted(BackgroundSession);

impl Mounted {
    pub async fn unmount(self) -> Result<()> {
        match tokio::task::spawn_blocking(move || self.0.umount_and_join()).await? {
            // Detached, but a program still has a file open. The kernel lets go of
            // it when kfs exits.
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => Ok(()),
            r => r.context("unmounting"),
        }
    }
}

pub(super) async fn attach(fs: Kfs, dir: &Path) -> Result<Mounted> {
    let state = State {
        fs,
        open: Default::default(),
        dirs: Default::default(),
        reads: Default::default(),
        next_dir: AtomicU64::new(FILE.0 + 1),
    };
    let fuse = Fuse { state: Arc::new(state), rt: Handle::current() };
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName(FS_TYPE.into()),
        MountOption::Subtype(FS_TYPE.into()),
        MountOption::DefaultPermissions,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoExec,
    ];
    let dir = dir.to_owned();
    let session = tokio::task::spawn_blocking(move || fuser::spawn_mount(fuse, dir, &config))
        .await?
        .context("mounting with FUSE, which needs /dev/fuse and the fuse3 package")?;
    Ok(Mounted(session))
}

pub(super) async fn is_mounted(dir: &Path) -> Result<bool> {
    Ok(listed(&std::fs::read("/proc/self/mountinfo")?, dir))
}

/// Whether mountinfo has a kfs volume at `dir`, which is already canonical.
fn listed(mountinfo: &[u8], dir: &Path) -> bool {
    // The kernel writes these characters as octal escapes.
    let mut escaped = Vec::new();
    for &b in dir.as_os_str().as_bytes() {
        match b {
            b' ' | b'\t' | b'\n' | b'\\' => escaped.extend(format!("\\{b:03o}").bytes()),
            _ => escaped.push(b),
        }
    }
    mountinfo.split(|b| *b == b'\n').any(|line| {
        let mut fields = line.split(|b| *b == b' ');
        // A variable number of optional fields ends with "-", then comes the type.
        fields.nth(4) == Some(&escaped) && fields.skip_while(|f| *f != b"-").nth(1) == Some(b"fuse.kfs")
    })
}

pub(super) async fn unmount(dir: &Path) -> Result<()> {
    // Lazily, so that programs still using a dead mount do not block a restart.
    for (program, args) in [("fusermount3", ["-u", "-z"].as_slice()), ("umount", &["-l"])] {
        let out = Command::new(program).args(args).arg("--").arg(dir).output().await;
        if out.is_ok_and(|o| o.status.success()) {
            return Ok(());
        }
    }
    bail!("could not unmount {}", dir.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_kfs_mounts() {
        let info = b"36 25 0:50 / /home/me/kfs/family\\040photos rw,nosuid shared:7 master:1 - fuse.kfs kfs rw\n\
                     37 25 0:51 / /home/me/kfs/other rw - ext4 /dev/sda rw\n\
                     38 25 0:52 / /home/me/kfs/plain rw - fuse.kfs kfs rw\n";
        assert!(listed(info, Path::new("/home/me/kfs/family photos")));
        assert!(listed(info, Path::new("/home/me/kfs/plain")));
        assert!(!listed(info, Path::new("/home/me/kfs/other")));
        assert!(!listed(info, Path::new("/home/me/kfs")));
    }
}
