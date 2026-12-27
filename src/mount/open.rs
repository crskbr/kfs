// SPDX-License-Identifier: MPL-2.0
//! Open files, for the kernels that say which files are open: FUSE on Linux and FSKit on
//! macOS. They keep working after they are renamed, replaced or deleted, and readers keep
//! seeing the version they opened.
use std::{
    collections::HashMap,
    fs::File,
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use nfs3_server::{
    nfs3_types::nfs3::{fattr3, nfsstat3, nfstime3, sattr3, set_mode3, set_mtime, set_size3},
    vfs::{FileHandleU64, NfsFileSystem, NfsReadFileSystem},
};
use nfsstat3::*;

use super::{Item, Kfs, Res, Type, error, read_at};
use crate::index::FileBody;

struct Open {
    what: Opened,
    count: usize,
}

#[derive(Clone)]
pub(super) enum Opened {
    /// In the work folder, which keeps it for as long as it is open.
    Local(Arc<File>),
    /// The version that was there when it was opened, until it is written to.
    Remote(FileBody, u64),
}

/// What `setattr` is to change.
#[derive(Default)]
pub(super) struct Changes {
    pub mode: Option<u32>,
    pub size: Option<u64>,
    pub mtime: Option<SystemTime>,
}

pub(super) struct Files {
    pub fs: Kfs,
    /// Open files by inode.
    open: Mutex<HashMap<u64, Open>>,
}

pub(super) fn id(ino: u64) -> FileHandleU64 {
    FileHandleU64::new(ino)
}

impl Files {
    pub fn new(fs: Kfs) -> Self {
        Self { fs, open: Default::default() }
    }

    pub fn opened(&self, ino: u64) -> Option<Opened> {
        self.open.lock().unwrap().get(&ino).map(|o| o.what.clone())
    }

    pub fn getattr(&self, ino: u64) -> Res<fattr3> {
        // The path of an open file may be gone or name another file by now.
        let item = match self.opened(ino) {
            None => self.fs.node(ino)?.1,
            Some(Opened::Local(file)) => Item::Local { path: Default::default(), meta: file.metadata().map_err(error)? },
            Some(Opened::Remote(body, mtime)) => Item::Remote { body, mtime },
        };
        Ok(self.fs.attr(ino, &item))
    }

    fn pin(&self, file: &File, more: bool) {
        let Ok(meta) = file.metadata() else { return };
        let mut pins = self.fs.core.pins.lock().unwrap();
        let count = pins.entry(meta.ino()).or_default();
        *count = if more { *count + 1 } else { count.saturating_sub(1) };
        if *count == 0 {
            pins.remove(&meta.ino());
            if pins.capacity() > 64 && pins.len() * 4 < pins.capacity() {
                pins.shrink_to_fit();
            }
        }
    }

    fn open_local(&self, path: &Path) -> Res<Opened> {
        let file = File::options().read(true).write(true).open(path).map_err(error)?;
        self.pin(&file, true);
        Ok(Opened::Local(Arc::new(file)))
    }

    pub async fn open(&self, ino: u64) -> Res<()> {
        // Keeps the file from being cleared away between looking and opening.
        let _gate = self.fs.core.mount_gate.read().await;
        let mut open = self.open.lock().unwrap();
        if let Some(o) = open.get_mut(&ino) {
            o.count += 1;
            return Ok(());
        }
        let what = match self.fs.node(ino)?.1 {
            Item::Dir { .. } => return Err(NFS3ERR_ISDIR),
            item if item.kind() == Type::Link => return Err(NFS3ERR_INVAL),
            Item::Local { path, .. } => self.open_local(&path)?,
            Item::Remote { body, mtime } => Opened::Remote(body, mtime),
        };
        open.insert(ino, Open { what, count: 1 });
        Ok(())
    }

    pub fn release(&self, ino: u64) {
        let mut open = self.open.lock().unwrap();
        if let Some(o) = open.get_mut(&ino) {
            o.count -= 1;
            if o.count == 0
                && let Some(Open { what: Opened::Local(file), .. }) = open.remove(&ino)
            {
                self.pin(&file, false);
            }
        }
    }

    pub async fn read(&self, ino: u64, offset: u64, size: u32) -> Res<Bytes> {
        loop {
            let result = match self.opened(ino) {
                Some(Opened::Local(file)) => return read_at(&file, offset, size),
                Some(Opened::Remote(body, _)) => {
                    let len = body.len();
                    let start = offset.min(len);
                    let end = offset.saturating_add(size.into()).min(len);
                    if start == end {
                        return Ok(Bytes::new());
                    }
                    self.fs.fetch(&body, start..end).await
                }
                None => self.fs.read(&id(ino), offset, size).await.map(|(data, _)| data),
            };
            match result {
                // Still downloading, so ask again.
                Err(NFS3ERR_JUKEBOX) => {}
                r => return r,
            }
        }
    }

    /// Where a link leads. Unlike a read, it gives up when that takes long: every program that
    /// only looks at the folder waits for it.
    pub async fn readlink(&self, ino: u64) -> Res<Vec<u8>> {
        match self.fs.readlink(&id(ino)).await {
            Ok(target) => Ok(target.0.as_ref().to_vec()),
            Err(NFS3ERR_JUKEBOX) => Err(NFS3ERR_IO),
            Err(e) => Err(e),
        }
    }

    /// The file to change, fetched into the work folder on the first change.
    async fn editable(&self, ino: u64, empty: bool) -> Res<Arc<File>> {
        loop {
            if let Some(Opened::Local(file)) = self.opened(ino) {
                return Ok(file);
            }
            let (path, _guard) = match self.fs.edit(ino, empty).await {
                Err(NFS3ERR_JUKEBOX) => continue,
                r => r?,
            };
            let mut open = self.open.lock().unwrap();
            match open.get_mut(&ino) {
                Some(Open { what: Opened::Local(file), .. }) => return Ok(file.clone()),
                Some(o) => o.what = self.open_local(&path)?,
                None => return File::options().write(true).open(path).map(Arc::new).map_err(error),
            }
        }
    }

    pub async fn write(&self, ino: u64, offset: u64, data: &[u8]) -> Res<()> {
        let file = self.editable(ino, false).await?;
        let _guard = self.fs.mutation().await?;
        file.write_all_at(data, offset).map_err(error)
    }

    pub async fn resize(&self, ino: u64, size: u64) -> Res<()> {
        let file = self.editable(ino, size == 0).await?;
        let _guard = self.fs.mutation().await?;
        file.set_len(size).map_err(error)
    }

    pub async fn setattr(&self, ino: u64, set: Changes) -> Res<fattr3> {
        if let Some(size) = set.size {
            self.resize(ino, size).await?;
        }
        let mtime = set.mtime;
        if let Some(Opened::Local(file)) = self.opened(ino) {
            // It may have been deleted, so use the open file rather than its path.
            if let Some(mode) = set.mode {
                let mode = if mode & 0o100 != 0 { 0o755 } else { 0o644 };
                file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(error)?;
            }
            if let Some(t) = mtime {
                file.set_modified(t).map_err(error)?;
            }
        } else if set.mode.is_some() || mtime.is_some() {
            let since = |t: SystemTime| t.duration_since(UNIX_EPOCH).unwrap_or_default();
            let change = sattr3 {
                mode: set.mode.map_or(set_mode3::None, set_mode3::Some),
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
        self.getattr(ino)
    }

    /// FSKit has its own, which keeps count of the names between attempts.
    #[cfg(target_os = "linux")]
    pub async fn rename(&self, from: u64, name: &nfs3_server::nfs3_types::nfs3::filename3<'_>, to: u64, new: &nfs3_server::nfs3_types::nfs3::filename3<'_>, keep: bool) -> Res<()> {
        if keep && self.fs.lookup(&id(to), new).await.is_ok() {
            return Err(NFS3ERR_EXIST);
        }
        loop {
            match self.fs.rename(&id(from), name, &id(to), new).await {
                Err(NFS3ERR_JUKEBOX) => {}
                r => return r,
            }
        }
    }
}
