// SPDX-License-Identifier: MPL-2.0
//! Linux: a FUSE filesystem, which an ordinary user can mount with `fusermount3`.
//! Every request is passed on to the same `Puddle` that macOS reaches through FSKit.
//! Which files are open is tracked in `open`.
use std::{
    collections::HashMap,
    ffi::OsStr,
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use fuser::{
    BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    InitFlags, KernelConfig, LockOwner, Mode, MountOption, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
    RequestId, SecurityContext, SetAttr, TimeOrNow, WriteFlags,
};
use nfs3_server::{
    nfs3_types::nfs3::{fattr3, filename3, ftype3, nfspath3, nfsstat3, sattr3, set_mode3},
    vfs::{NfsFileSystem, NfsReadFileSystem},
};
use nfsstat3::*;
use tokio::{process::Command, runtime::Handle, sync::oneshot};

use super::{
    Puddle, Res, error,
    open::{Changes, Files, Opened, id},
    root::{RootAttr, RootFs, RootKind},
};

/// How long the kernel may reuse names and attributes before asking again.
const TTL: Duration = Duration::from_secs(1);
const FS_TYPE: &str = "puddle";
/// Handle of every open file. Directory handles count up from here.
const FILE: FileHandle = FileHandle(0);

type Listing = Arc<Vec<(String, u64)>>;

struct State {
    files: Files,
    dirs: Mutex<HashMap<u64, Listing>>,
    /// Reads in progress, which a signal to the reader cancels.
    reads: Mutex<HashMap<RequestId, oneshot::Sender<()>>>,
    next_dir: AtomicU64,
    // Also covers synchronous callbacks already in progress at unmount.
    _active: tokio::sync::watch::Receiver<bool>,
}

struct Fuse {
    // A busy kernel mount can outlive unmount. Only Mounted and active
    // requests may keep the files and the pool alive, never that thread.
    state: Weak<State>,
    tasks: crate::node::tasks::Tasks,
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
        kind: match a.type_ {
            ftype3::NF3DIR => FileType::Directory,
            ftype3::NF3LNK => FileType::Symlink,
            _ => FileType::RegularFile,
        },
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
    fn getattr(&self, ino: INodeNo) -> Res<FileAttr> {
        Ok(attr(&self.files.getattr(ino.0)?))
    }

    async fn lookup(&self, parent: INodeNo, name: &filename3<'_>) -> Res<FileAttr> {
        let found = self.files.fs.lookup(&id(parent.0), name).await?;
        self.getattr(INodeNo(found.as_u64()))
    }

    async fn setattr(&self, ino: INodeNo, set: SetAttr) -> Res<FileAttr> {
        // Before reading the clock for "now".
        if let Some(size) = set.size {
            self.files.resize(ino.0, size).await?;
        }
        let changes = Changes {
            mode: set.mode.map(|m| u32::from(m.bits())),
            size: None,
            mtime: set.mtime.map(|t| match t {
                TimeOrNow::SpecificTime(t) => t,
                TimeOrNow::Now => SystemTime::now(),
            }),
        };
        Ok(attr(&self.files.setattr(ino.0, changes).await?))
    }

    /// Names are listed once per pass, so entries cannot move between pages.
    fn listing(&self, ino: INodeNo, fh: FileHandle, offset: u64) -> Res<Listing> {
        if offset > 0
            && let Some(list) = self.dirs.lock().unwrap().get(&fh.0)
        {
            return Ok(list.clone());
        }
        let fs = &self.files.fs;
        let folder = fs.folder(ino.0)?;
        let dots = [(".".to_string(), ino.0), ("..".to_string(), fs.parent_id(&folder))];
        let children = fs.children(&folder)?;
        let mut ids = fs.ids.lock().unwrap();
        let entries = children.into_iter().map(|(name, kind)| {
            let id = ids.id(kind, &super::join(&folder, &name));
            (name, id)
        });
        let list = Arc::new(dots.into_iter().chain(entries).collect::<Vec<_>>());
        self.dirs.lock().unwrap().insert(fh.0, list.clone());
        Ok(list)
    }

    async fn readdir(&self, ino: INodeNo, fh: FileHandle, offset: u64, reply: &mut ReplyDirectoryPlus) -> Res<()> {
        // A rename being made is seen before or after, never half done: listing takes open
        // files off the names that show another version, and would take them off the old name.
        let _gate = self.files.fs.core.mount_gate.read().await;
        let list = self.listing(ino, fh, offset)?;
        for (i, (name, child)) in list.iter().enumerate().skip(offset as usize) {
            let next = i as u64 + 1;
            let full = if i < 2 {
                reply.add_without_attr(INodeNo(*child), next, FileType::Directory, name)
            } else {
                // Read attributes now, not with the names: the kernel trusts them
                // to be newer than any write it made before asking.
                let Ok(a) = self.getattr(INodeNo(*child)) else { continue };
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
    fn active(&self) -> Option<Arc<State>> {
        self.state.upgrade().filter(|_| !self.tasks.stopping())
    }

    fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        self.rt.spawn(self.tasks.until_stop(work));
    }

    fn entry(&self, reply: ReplyEntry, f: impl Future<Output = Res<FileAttr>> + Send + 'static) {
        self.spawn(async move {
            match f.await {
                Ok(a) => reply.entry(&TTL, &a, Generation(0)),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn empty(&self, reply: ReplyEmpty, f: impl Future<Output = Res<()>> + Send + 'static) {
        self.spawn(async move {
            match f.await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn remove(&self, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let name = name3(name);
        self.empty(reply, async move { s.files.fs.remove(&id(parent.0), &name).await });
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

    fn forget(&self, _: &Request, ino: INodeNo, _: u64) {
        if let Some(s) = self.active() {
            s.files.forget(ino.0);
        }
    }

    fn interrupt(&self, _: &Request, request: RequestId) -> Result<(), Errno> {
        let s = self.active().ok_or(Errno::EIO)?;
        match s.reads.lock().unwrap().remove(&request) {
            Some(cancel) => {
                cancel.send(()).ok();
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        }
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let name = name3(name);
        self.entry(reply, async move { s.lookup(parent, &name).await });
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        self.spawn(async move {
            match s.getattr(ino) {
                Ok(a) => reply.attr(&TTL, &a),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    /// Owners are not part of the pool. Accept and ignore them so that `cp -p` and
    /// similar tools work.
    fn setattr(&self, _: &Request, ino: INodeNo, set: SetAttr, _: Option<FileHandle>, _: bool, reply: ReplyAttr) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        self.spawn(async move {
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
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let name = name3(name);
        self.entry(reply, async move {
            s.files.fs.mkdir(&id(parent.0), &name, sattr3::default()).await.map(|(_, a)| attr(&a))
        });
    }

    fn symlink(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        target: &Path,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let (name, target) = (name3(name), nfspath3::from(target.as_os_str().as_bytes().to_vec()));
        self.entry(reply, async move {
            s.files.fs.symlink(&id(parent.0), &name, &target, &sattr3::default()).await.map(|(_, a)| attr(&a))
        });
    }

    fn readlink(&self, _: &Request, ino: INodeNo, reply: ReplyData) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        self.spawn(async move {
            match s.files.readlink(ino.0).await {
                Ok(target) => reply.data(&target),
                Err(e) => reply.error(errno(e)),
            }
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
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let (name, newname) = (name.to_owned(), newname.to_owned());
        self.empty(reply, async move {
            s.files.rename(parent.0, &name3(&name), newparent.0, &name3(&newname), !flags.is_empty()).await
        });
    }

    fn open(&self, _: &Request, ino: INodeNo, _: OpenFlags, _: bool, reply: ReplyOpen) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        self.spawn(async move {
            match s.files.open(ino.0).await {
                Ok(()) => reply.opened(FILE, FopenFlags::empty()),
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
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let name = name3(name);
        self.spawn(async move {
            let result = async {
                let set = sattr3 { mode: set_mode3::Some(mode.bits().into()), ..Default::default() };
                let (_, a) = s.files.fs.create(&id(parent.0), &name, set).await?;
                s.files.open(a.fileid).await?;
                Ok(attr(&a))
            };
            match result.await {
                Ok(a) => reply.created(&TTL, &a, Generation(0), FILE, FopenFlags::empty()),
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
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let request = req.request_id();
        let (cancel, cancelled) = oneshot::channel();
        s.reads.lock().unwrap().insert(request, cancel);
        self.spawn(async move {
            let result = tokio::select! {
                r = s.files.read(ino.0, offset, size) => r.map_err(errno),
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
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        let data = data.to_vec();
        self.spawn(async move {
            match s.files.write(ino.0, offset, &data).await {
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
        if fh == FILE && let Some(s) = self.active() {
            s.files.release(ino.0);
        }
        reply.ok();
    }

    fn fsync(&self, _: &Request, ino: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        self.empty(reply, async move { match s.files.opened(ino.0) {
            Some(Opened::Local(f)) => f.sync_all().map_err(error),
            _ => Ok(()),
        } });
    }

    fn opendir(&self, _: &Request, _: INodeNo, _: OpenFlags, reply: ReplyOpen) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        reply.opened(FileHandle(s.next_dir.fetch_add(1, Ordering::Relaxed)), FopenFlags::empty());
    }

    fn readdirplus(&self, _: &Request, ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectoryPlus) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        self.spawn(async move {
            match s.readdir(ino, fh, offset, &mut reply).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn releasedir(&self, _: &Request, _: INodeNo, fh: FileHandle, _: OpenFlags, reply: ReplyEmpty) {
        if let Some(s) = self.active() {
            s.dirs.lock().unwrap().remove(&fh.0);
        }
        reply.ok();
    }

    /// File managers refuse to copy to a volume that reports no free space.
    fn statfs(&self, _: &Request, _: INodeNo, reply: ReplyStatfs) {
        let Some(s) = self.active() else { return reply.error(Errno::EIO) };
        match rustix::fs::statvfs(&s.files.fs.core.set.work) {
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

/// The last is where it is mounted.
pub struct Mounted(BackgroundSession, Box<dyn std::any::Any + Send + Sync>, PathBuf);

impl Mounted {
    /// Unmounts unless a program is using the pool. Returns whether it is unmounted.
    pub async fn release(&self) -> Result<bool> {
        // Without -z or -l, so that this fails for a mount in use.
        for (program, args) in [("fusermount3", ["-u"].as_slice()), ("umount", &[])] {
            let out = Command::new(program).args(args).arg("--").arg(&self.2).output().await;
            if out.is_ok_and(|o| o.status.success()) {
                return Ok(true);
            }
        }
        Ok(!is_mounted(&self.2).await?)
    }

    pub async fn unmount(self) -> Result<()> {
        let Mounted(session, _state, _) = self;
        match tokio::task::spawn_blocking(move || session.umount_and_join()).await? {
            // Detached, but a program still has a file open. The kernel lets go of
            // it when puddle exits.
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => Ok(()),
            r => r.context("unmounting"),
        }
    }
}

pub(super) async fn attach(fs: Puddle, dir: &Path) -> Result<Mounted> {
    let tasks = fs.core.tasks.clone();
    let state = Arc::new(State {
        files: Files::new(fs),
        dirs: Default::default(),
        reads: Default::default(),
        next_dir: AtomicU64::new(FILE.0 + 1),
        _active: tasks.ticket(),
    });
    let fuse = Fuse { state: Arc::downgrade(&state), tasks, rt: Handle::current() };
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName(FS_TYPE.into()),
        MountOption::Subtype(FS_TYPE.into()),
        MountOption::DefaultPermissions,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoExec,
    ];
    let place = dir.to_owned();
    let dir = dir.to_owned();
    let session = tokio::task::spawn_blocking(move || fuser::spawn_mount(fuse, dir, &config))
        .await?
        .context("mounting with FUSE, which needs /dev/fuse and the fuse3 package")?;
    Ok(Mounted(session, Box::new(state), place))
}

fn root_attr(a: &RootAttr) -> FileAttr {
    let time = UNIX_EPOCH + Duration::from_secs(a.secs.max(0) as u64);
    FileAttr {
        ino: INodeNo(a.id),
        size: a.size,
        blocks: a.size.div_ceil(512),
        atime: time,
        mtime: time,
        ctime: time,
        crtime: time,
        kind: match a.kind {
            RootKind::Dir => FileType::Directory,
            RootKind::Link => FileType::Symlink,
        },
        perm: a.mode as u16,
        nlink: a.nlink,
        uid: a.uid,
        gid: a.gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

struct RootFuse {
    root: Arc<RootFs>,
    dirs: Mutex<HashMap<u64, Arc<Vec<(String, RootAttr)>>>>,
    next_dir: AtomicU64,
}

impl Filesystem for RootFuse {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> io::Result<()> {
        config
            .add_capabilities(InitFlags::FUSE_DO_READDIRPLUS)
            .map_err(|_| io::Error::other("this kernel's FUSE is too old"))
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else { return reply.error(Errno::ENOENT) };
        match self.root.lookup(parent.0, name) {
            Ok(a) => reply.entry(&TTL, &root_attr(&a), Generation(0)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        match self.root.getattr(ino.0) {
            Ok(a) => reply.attr(&TTL, &root_attr(&a)),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn setattr(&self, _: &Request, _: INodeNo, _: SetAttr, _: Option<FileHandle>, _: bool, reply: ReplyAttr) {
        reply.error(Errno::EROFS);
    }

    fn mkdir(&self, _: &Request, _: INodeNo, _: &OsStr, _: Mode, _: Mode, _: Owner, _: &[SecurityContext<'_>], reply: ReplyEntry) {
        reply.error(Errno::EROFS);
    }

    fn symlink(&self, _: &Request, _: INodeNo, _: &OsStr, _: &Path, _: Owner, _: &[SecurityContext<'_>], reply: ReplyEntry) {
        reply.error(Errno::EROFS);
    }

    fn unlink(&self, _: &Request, _: INodeNo, _: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS);
    }

    fn rmdir(&self, _: &Request, _: INodeNo, _: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS);
    }

    fn rename(&self, _: &Request, _: INodeNo, _: &OsStr, _: INodeNo, _: &OsStr, _: RenameFlags, _: Option<Owner>, reply: ReplyEmpty) {
        reply.error(Errno::EROFS);
    }

    fn create(&self, _: &Request, _: INodeNo, _: &OsStr, _: Mode, _: Mode, _: OpenFlags, _: bool, _: Owner, _: &[SecurityContext<'_>], reply: ReplyCreate) {
        reply.error(Errno::EROFS);
    }

    fn write(&self, _: &Request, _: INodeNo, _: FileHandle, _: u64, _: &[u8], _: WriteFlags, _: OpenFlags, _: Option<LockOwner>, reply: ReplyWrite) {
        reply.error(Errno::EROFS);
    }

    fn readlink(&self, _: &Request, ino: INodeNo, reply: ReplyData) {
        match self.root.readlink(ino.0) {
            Ok((_, target)) => reply.data(&target),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn open(&self, _: &Request, ino: INodeNo, _: OpenFlags, _: bool, reply: ReplyOpen) {
        match self.root.open(ino.0) {
            Ok(()) => reply.opened(FILE, FopenFlags::empty()),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn read(&self, _: &Request, ino: INodeNo, _: FileHandle, offset: u64, size: u32, _: OpenFlags, _: Option<LockOwner>, reply: ReplyData) {
        match self.root.read(ino.0, offset, size) {
            Ok((_, data)) => reply.data(&data),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn release(&self, _: &Request, _: INodeNo, _: FileHandle, _: OpenFlags, _: Option<LockOwner>, _: bool, reply: ReplyEmpty) {
        reply.ok();
    }

    fn opendir(&self, _: &Request, _: INodeNo, _: OpenFlags, reply: ReplyOpen) {
        reply.opened(FileHandle(self.next_dir.fetch_add(1, Ordering::Relaxed)), FopenFlags::empty());
    }

    fn readdirplus(&self, _: &Request, ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectoryPlus) {
        let list = if offset > 0 {
            self.dirs.lock().unwrap().get(&fh.0).cloned()
        } else {
            None
        };
        let list = match list {
            Some(list) => list,
            None => {
                let dir_attr = match self.root.getattr(ino.0) {
                    Ok(a) => a,
                    Err(e) => return reply.error(errno(e)),
                };
                let parent_attr = self.root.getattr(dir_attr.parent).unwrap_or_else(|_| dir_attr.clone());
                let entries = match self.root.list(ino.0) {
                    Ok(e) => e,
                    Err(e) => return reply.error(errno(e)),
                };
                let mut rows = Vec::with_capacity(entries.len() + 2);
                rows.push((".".to_string(), dir_attr));
                rows.push(("..".to_string(), parent_attr));
                for (_, name, a) in entries {
                    rows.push((name, a));
                }
                let list = Arc::new(rows);
                self.dirs.lock().unwrap().insert(fh.0, list.clone());
                list
            }
        };
        for (i, (name, a)) in list.iter().enumerate().skip(offset as usize) {
            let next = i as u64 + 1;
            let full = if i < 2 {
                reply.add_without_attr(INodeNo(a.id), next, FileType::Directory, name)
            } else {
                reply.add(next, name, &TTL, &root_attr(a), Generation(0))
            };
            if full {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(&self, _: &Request, _: INodeNo, fh: FileHandle, _: OpenFlags, reply: ReplyEmpty) {
        self.dirs.lock().unwrap().remove(&fh.0);
        reply.ok();
    }

    fn statfs(&self, _: &Request, _: INodeNo, reply: ReplyStatfs) {
        match rustix::fs::statvfs(self.root.base()) {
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

pub(super) async fn attach_root(
    root: Arc<RootFs>,
    dir: &Path,
    _stop: tokio::sync::watch::Receiver<bool>,
) -> Result<Mounted> {
    let fuse = RootFuse { root: root.clone(), dirs: Default::default(), next_dir: AtomicU64::new(FILE.0 + 1) };
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName(FS_TYPE.into()),
        MountOption::Subtype(FS_TYPE.into()),
        MountOption::DefaultPermissions,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoExec,
        MountOption::RO,
    ];
    let place = dir.to_owned();
    let dir = dir.to_owned();
    let session = tokio::task::spawn_blocking(move || fuser::spawn_mount(fuse, dir, &config))
        .await?
        .context("mounting shared root with FUSE, which needs /dev/fuse and the fuse3 package")?;
    Ok(Mounted(session, Box::new(root), place))
}

pub(super) async fn is_mounted(dir: &Path) -> Result<bool> {
    Ok(listed(&std::fs::read("/proc/self/mountinfo")?, dir))
}

/// Whether mountinfo has a puddle volume at `dir`, which is already canonical.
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
        fields.nth(4) == Some(&escaped) && fields.skip_while(|f| *f != b"-").nth(1) == Some(b"fuse.puddle")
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
    fn finds_only_puddle_mounts() {
        let info = b"36 25 0:50 / /home/me/puddle/family\\040photos rw,nosuid shared:7 master:1 - fuse.puddle puddle rw\n\
                     37 25 0:51 / /home/me/puddle/other rw - ext4 /dev/sda rw\n\
                     38 25 0:52 / /home/me/puddle/plain rw - fuse.puddle puddle rw\n";
        assert!(listed(info, Path::new("/home/me/puddle/family photos")));
        assert!(listed(info, Path::new("/home/me/puddle/plain")));
        assert!(!listed(info, Path::new("/home/me/puddle/other")));
        assert!(!listed(info, Path::new("/home/me/puddle")));
    }
}
