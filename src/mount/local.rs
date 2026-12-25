//! Local entries are visible before the scanner has imported their contents.
//! A remote file handle never grants access to a local path.
use super::*;
use nfs3_server::{
    nfs3_types::nfs3::{createverf3, sattr3, set_size3, stable_how},
    vfs::NfsFileSystem,
};
use nfsstat3::*;
use std::{
    fs, io,
    os::unix::fs::{FileExt, MetadataExt},
    path::PathBuf,
};
type Handle = FileHandleU64;
type Res<T> = Result<T, nfsstat3>;

pub(super) fn error(e: io::Error) -> nfsstat3 {
    match e.kind() {
        io::ErrorKind::NotFound => NFS3ERR_NOENT,
        io::ErrorKind::AlreadyExists => NFS3ERR_EXIST,
        io::ErrorKind::DirectoryNotEmpty => NFS3ERR_NOTEMPTY,
        io::ErrorKind::StorageFull => NFS3ERR_NOSPC,
        io::ErrorKind::PermissionDenied => NFS3ERR_ACCES,
        _ => NFS3ERR_IO,
    }
}

/// Identifies a local file by its inode, so renaming it keeps open files valid.
pub(super) fn local_id(meta: &fs::Metadata) -> u64 {
    crate::index::ino("local", &meta.ino().to_string(), None)
}

pub(super) fn mtime_ms(meta: &fs::Metadata) -> u64 {
    (meta.mtime() * 1000 + meta.mtime_nsec() / 1_000_000).max(0) as u64
}

impl Kfs {
    // A checkout waits for in-flight mutations to finish before switching.
    pub(super) async fn mutation(&self) -> Res<tokio::sync::RwLockReadGuard<'_, ()>> {
        let guard = self.core.mount_gate.read().await;
        if self.core.checkout().is_some() {
            return Err(NFS3ERR_ROFS);
        }
        Ok(guard)
    }

    fn root(&self) -> &Path {
        &self.core.set.share
    }

    fn checked(&self, rel: &Path) -> Res<PathBuf> {
        let mut p = self.root().to_owned();
        for part in rel.components() {
            if !matches!(part, std::path::Component::Normal(_)) {
                return Err(NFS3ERR_ACCES);
            }
            p.push(part);
            if p.is_symlink() {
                return Err(NFS3ERR_ACCES);
            }
        }
        Ok(p)
    }

    // Directories use the same path-derived IDs as the distributed index.
    fn relative(&self, id: u64) -> Res<PathBuf> {
        if id == ROOT {
            return Ok(PathBuf::new());
        }
        if let Some(path) = self.local.lock().unwrap().get(&id).cloned() {
            return Ok(path);
        }
        let n = self.core.node(id).ok_or(NFS3ERR_STALE)?;
        if !matches!(n.kind, Kind::Dir(_)) {
            return Err(NFS3ERR_NOTDIR);
        }
        Ok(self.relative(n.parent)?.join(n.name))
    }

    pub(super) fn file(&self, id: u64) -> Res<Option<PathBuf>> {
        if self.core.checkout().is_some() { return Ok(None); }
        let rel = self.local.lock().unwrap().get(&id).cloned();
        rel.map(|p| self.checked(&p)).transpose()
    }

    fn child(&self, parent: &Handle, name: &filename3<'_>) -> Res<PathBuf> {
        let name = std::str::from_utf8(name.0.as_ref()).map_err(|_| NFS3ERR_INVAL)?;
        if name.contains('/') || !crate::index::path_ok(name) {
            return Err(NFS3ERR_INVAL);
        }
        let rel = self.relative(parent.as_u64())?.join(name);
        if !crate::index::path_ok(rel.to_str().ok_or(NFS3ERR_INVAL)?) {
            return Err(NFS3ERR_NAMETOOLONG);
        }
        self.checked(&rel)?;
        Ok(rel)
    }

    fn register(&self, rel: PathBuf, meta: &fs::Metadata) -> u64 {
        let id = if meta.is_dir() {
            crate::index::ino("d", rel.to_str().unwrap(), None)
        } else {
            local_id(meta)
        };
        self.local.lock().unwrap().insert(id, rel);
        id
    }

    pub(super) fn merged(&self, id: u64) -> Res<Node> {
        if let Some(tree) = self.core.checkout() {
            return tree.nodes.get(&id).cloned().ok_or(NFS3ERR_STALE);
        }
        let remote = self.core.node(id);
        let local = self.local.lock().unwrap().get(&id).cloned();
        let mut node = if let Some(rel) = local {
            let path = self.checked(&rel)?;
            let meta = path.metadata().map_err(error)?;
            let parent = match rel.parent().and_then(Path::to_str) {
                Some(s) if !s.is_empty() => crate::index::ino("d", s, None),
                _ => ROOT,
            };
            let kind = if meta.is_dir() {
                remote
                    .as_ref()
                    .map(|n| n.kind.clone())
                    .unwrap_or_else(|| Kind::Dir(Default::default()))
            } else {
                Kind::File {
                    size: meta.len(),
                    hash: iroh_blobs::Hash::from_bytes([0; 32]),
                }
            };
            Node {
                ino: id,
                parent,
                name: rel.file_name().unwrap().to_string_lossy().into_owned(),
                mtime: mtime_ms(&meta),
                kind,
            }
        } else {
            remote.clone().ok_or(NFS3ERR_STALE)?
        };
        if let Kind::Dir(children) = &mut node.kind {
            let rel = self.relative(id)?;
            let dir = self.checked(&rel)?;
            if !dir.exists() {
                return Ok(node);
            }
            let meta = dir.metadata().map_err(error)?;
            node.mtime = node
                .mtime
                .max(remote.map_or(0, |n| n.mtime))
                .max(mtime_ms(&meta));
            for entry in fs::read_dir(dir).map_err(error)? {
                let entry = entry.map_err(error)?;
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let ty = entry.file_type().map_err(error)?;
                if !(ty.is_file() || ty.is_dir()) || !crate::index::path_ok(&name) {
                    continue;
                }
                let Ok(meta) = entry.metadata() else { continue };
                let child = self.register(rel.join(&name), &meta);
                children.insert(name, child);
            }
        }
        Ok(node)
    }

    fn add(&self, dir: &Handle, name: &filename3<'_>, folder: bool) -> Res<(Handle, fattr3)> {
        let rel = self.child(dir, name)?;
        let path = self.checked(&rel)?;
        let parent = self.node(dir)?;
        let Kind::Dir(children) = parent.kind else {
            return Err(NFS3ERR_NOTDIR);
        };
        if children.contains_key(rel.file_name().unwrap().to_str().unwrap()) {
            return Err(NFS3ERR_EXIST);
        }
        fs::create_dir_all(path.parent().unwrap()).map_err(error)?;
        if folder {
            fs::create_dir(&path).map_err(error)?;
        } else {
            fs::File::create_new(&path).map_err(error)?;
        }
        let h = Handle::new(self.register(rel, &path.metadata().map_err(error)?));
        Ok((h, self.attr(&self.node(&h)?)))
    }

    fn writable(&self, id: &Handle) -> Res<fs::File> {
        let path = self.file(id.as_u64())?.ok_or(NFS3ERR_ACCES)?;
        fs::OpenOptions::new().write(true).open(path).map_err(error)
    }

    pub(super) fn read_local(&self, path: &Path, start: u64, end: u64) -> Res<Bytes> {
        let mut buf = vec![0; (end - start) as usize];
        let n = fs::File::open(path)
            .and_then(|f| f.read_at(&mut buf, start))
            .map_err(error)?;
        buf.truncate(n);
        Ok(buf.into())
    }
}

impl NfsFileSystem for Kfs {
    async fn setattr(&self, id: &Handle, attr: sattr3) -> Res<fattr3> {
        let _guard = self.mutation().await?;
        if let set_size3::Some(len) = attr.size {
            self.writable(id)?.set_len(len).map_err(error)?;
        }
        self.getattr(id).await
    }

    async fn write(
        &self,
        id: &Handle,
        offset: u64,
        data: Bytes,
        stable: stable_how,
    ) -> Res<(fattr3, stable_how)> {
        let _guard = self.mutation().await?;
        let f = self.writable(id)?;
        f.write_all_at(&data, offset).map_err(error)?;
        if !matches!(stable, stable_how::UNSTABLE) {
            f.sync_all().map_err(error)?;
        }
        Ok((self.getattr(id).await?, stable))
    }

    async fn commit(&self, id: &Handle, _: u64, _: u32) -> Res<()> {
        let _guard = self.mutation().await?;
        self.writable(id)?.sync_all().map_err(error)
    }

    async fn create(&self, dir: &Handle, name: &filename3<'_>, _: sattr3) -> Res<(Handle, fattr3)> {
        let _guard = self.mutation().await?;
        self.add(dir, name, false)
    }

    async fn create_exclusive(
        &self,
        dir: &Handle,
        name: &filename3<'_>,
        _: createverf3,
    ) -> Res<Handle> {
        let _guard = self.mutation().await?;
        self.add(dir, name, false).map(|v| v.0)
    }

    async fn mkdir(&self, dir: &Handle, name: &filename3<'_>, _: sattr3) -> Res<(Handle, fattr3)> {
        let _guard = self.mutation().await?;
        self.add(dir, name, true)
    }

    async fn remove(&self, dir: &Handle, name: &filename3<'_>) -> Res<()> {
        let _guard = self.mutation().await?;
        let rel = self.child(dir, name)?;
        let path = self.checked(&rel)?;
        if !path.exists() {
            return Err(NFS3ERR_ACCES);
        }
        if path.is_dir() {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
        .map_err(error)?;
        self.local.lock().unwrap().retain(|_, p| p != &rel);
        Ok(())
    }

    async fn rename<'a>(
        &self,
        from: &Handle,
        name: &filename3<'a>,
        to: &Handle,
        new: &filename3<'a>,
    ) -> Res<()> {
        let _guard = self.mutation().await?;
        let src = self.child(from, name)?;
        let dst = self.child(to, new)?;
        let dest = self.checked(&dst)?;
        if !dest.exists() && self.lookup(to, new).await.is_ok() {
            return Err(NFS3ERR_EXIST);
        }
        fs::create_dir_all(dest.parent().unwrap()).map_err(error)?;
        fs::rename(self.checked(&src)?, dest).map_err(error)?;
        self.local.lock().unwrap().retain(|_, p| {
            if *p == src {
                *p = dst.clone();
                true
            } else if let Ok(suffix) = p.strip_prefix(&src) {
                *p = dst.join(suffix);
                true
            } else {
                !p.starts_with(&dst)
            }
        });
        Ok(())
    }

    async fn symlink<'a>(
        &self,
        _: &Handle,
        _: &filename3<'a>,
        _: &nfspath3<'a>,
        _: &sattr3,
    ) -> Res<(Handle, fattr3)> {
        Err(NFS3ERR_NOTSUPP)
    }
}
