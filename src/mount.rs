//! Presents the merged tree as a writable volume. `Kfs` implements the volume
//! once, in NFS terms; `platform` connects it to the kernel. On macOS that is an
//! NFS server on localhost, on Linux an adapter for FUSE, because only root may
//! mount NFS there.
mod local;
#[cfg(target_os = "linux")]
#[path = "mount/fuse.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "mount/nfs.rs"]
mod platform;
use std::{path::Path, sync::Arc, time::Duration};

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

use crate::{
    index::{Kind, Node, ROOT},
    node::Core,
};

/// How long one NFS call may wait. Afterwards the kernel is told to retry, which
/// frees the request slot while the pieces keep downloading.
const READ_WAIT: Duration = Duration::from_secs(8);

struct Kfs {
    core: Arc<Core>,
    local: std::sync::Mutex<std::collections::HashMap<u64, std::path::PathBuf>>,
    uid: u32,
    gid: u32,
}

impl Kfs {
    fn attr(&self, n: &Node) -> fattr3 {
        let (type_, mode, nlink, size) = match &n.kind {
            Kind::Dir(_) => (ftype3::NF3DIR, 0o755, 2, 4096),
            Kind::File { size, .. } => (ftype3::NF3REG, if self.local.lock().unwrap().contains_key(&n.ino) { 0o644 } else { 0o444 }, 1, *size),
        };
        let secs = u32::try_from(n.mtime / 1000).unwrap_or(u32::MAX);
        let time = nfstime3 { seconds: secs, nseconds: (n.mtime % 1000) as u32 * 1_000_000 };
        fattr3 {
            type_,
            mode: if self.core.checkout().is_some() { mode & !0o222 } else { mode },
            nlink,
            uid: self.uid,
            gid: self.gid,
            size,
            used: size,
            rdev: specdata3 { specdata1: 0, specdata2: 0 },
            fsid: 0x706f_6f6c,
            fileid: n.ino,
            atime: time,
            mtime: time,
            ctime: time,
        }
    }

    fn node(&self, id: &FileHandleU64) -> Result<Node, nfsstat3> {
        self.merged(id.as_u64())
    }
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
        let node = self.node(dir)?;
        let Kind::Dir(children) = &node.kind else {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        };
        let name = std::str::from_utf8(name.0.as_ref()).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        match name {
            "." => Ok(*dir),
            ".." => Ok(FileHandleU64::new(node.parent)),
            _ => children.get(name).map(|i| FileHandleU64::new(*i)).ok_or(nfsstat3::NFS3ERR_NOENT),
        }
    }

    async fn getattr(&self, id: &FileHandleU64) -> Result<fattr3, nfsstat3> {
        Ok(self.attr(&self.node(id)?))
    }

    async fn read(&self, id: &FileHandleU64, offset: u64, count: u32) -> Result<(Bytes, bool), nfsstat3> {
        let node = self.node(id)?;
        let Kind::File { hash, size } = node.kind else {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        };
        let start = offset.min(size);
        let end = offset.saturating_add(u64::from(count)).min(size);
        if start == end {
            return Ok((Bytes::new(), true));
        }
        if let Some(path) = self.file(id.as_u64())? {
            return Ok((self.read_local(&path, start, end)?, end == size));
        }
        match tokio::time::timeout(READ_WAIT, self.core.read(hash, size, start..end)).await {
            Ok(Ok(data)) => Ok((data.into(), end == size)),
            Ok(Err(e)) => {
                tracing::warn!(file = node.name, "read failed: {e:#}");
                Err(nfsstat3::NFS3ERR_IO)
            }
            Err(_) => Err(nfsstat3::NFS3ERR_JUKEBOX),
        }
    }

    async fn readdirplus(
        &self,
        dir: &FileHandleU64,
        cookie: u64,
    ) -> Result<impl ReadDirPlusIterator<FileHandleU64>, nfsstat3> {
        let node = self.node(dir)?;
        let Kind::Dir(children) = node.kind else {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        };
        // Order by id and use it as the cookie: a listing can then resume at the
        // right place even if entries came or went between two pages.
        let mut ids: Vec<_> = children.into_iter().filter(|(_, id)| *id > cookie).collect();
        ids.sort_by_key(|(_, id)| *id);
        let entries: Vec<_> = ids
            .into_iter()
            .filter_map(|(name, id)| {
                let n = self.merged(id).ok()?;
                Some(DirEntryPlus {
                    fileid: id,
                    name: filename3::from(name.into_bytes()),
                    cookie: id,
                    name_attributes: Some(self.attr(&n)),
                    name_handle: Some(FileHandleU64::new(id)),
                })
            })
            .collect();
        Ok(DirIter(entries.into_iter()))
    }

    async fn readlink(&self, _: &FileHandleU64) -> Result<nfspath3<'_>, nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }

    async fn fsinfo(&self, root: &FileHandleU64) -> Result<FSINFO3resok, nfsstat3> {
        const M: u32 = 1 << 20;
        Ok(FSINFO3resok {
            obj_attributes: post_op_attr::Some(self.getattr(root).await?),
            rtmax: M,
            rtpref: M,
            rtmult: 4096,
            wtmax: M,
            wtpref: M,
            wtmult: 4096,
            dtpref: 64 * 1024,
            maxfilesize: i64::MAX as u64,
            time_delta: nfstime3 { seconds: 0, nseconds: 1_000_000 },
            properties: FSF3_HOMOGENEOUS,
        })
    }
}

pub async fn mount(core: Arc<Core>, dir: &Path) -> Result<Mounted> {
    use std::os::unix::fs::MetadataExt;
    // A crashed daemon leaves a dead mount behind; even stat() can fail on it.
    if platform::is_mounted(dir).await? {
        platform::unmount(dir).await?;
    }
    std::fs::create_dir_all(dir)?;
    if std::fs::read_dir(dir)?.next().is_some() {
        bail!("mount point {} is not empty", dir.display());
    }
    let meta = std::fs::metadata(dir)?;
    let fs = Kfs { core, local: Default::default(), uid: meta.uid(), gid: meta.gid() };
    platform::attach(fs, dir).await
}
