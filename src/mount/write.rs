// SPDX-License-Identifier: MPL-2.0
//! Changes made through the mount. New and edited files live in the work folder until
//! they are shared. Folders, deletions and renames of shared files go straight into
//! the index. Names starting with a dot never leave the work folder.
use nfs3_server::{
    nfs3_types::nfs3::{createverf3, sattr3, set_mode3, set_mtime, set_size3, stable_how},
    vfs::NfsFileSystem,
};
use tokio::sync::{RwLockReadGuard, RwLockWriteGuard};

use super::*;
use crate::node::{deletes::Deleted, storage::hidden};

type Handle = FileHandleU64;

/// Names the NFS client gives to files deleted while a program has them open.
fn ghost(path: &str) -> bool {
    path.rsplit('/').next().is_some_and(|n| n.starts_with(".nfs."))
}

/// Hand a file to the disk. `sync_all` would also empty the drive's own cache on macOS,
/// which makes copying many small files several times slower than to a normal folder.
fn sync(file: &fs::File) -> Res<()> {
    rustix::fs::fsync(file).map_err(|e| error(e.into()))
}

impl Kfs {
    /// Allows one change. Sharing and switching snapshots wait until it is made.
    pub(super) async fn mutation(&self) -> Res<RwLockReadGuard<'_, ()>> {
        let guard = self.core.mount_gate.read().await;
        if !self.writable() {
            return Err(NFS3ERR_ROFS);
        }
        Ok(guard)
    }

    // Keep path checks, disk operations and handle updates together. In
    // particular, a writer must not open a replacement under an old handle.
    async fn namespace_change(&self) -> Res<RwLockWriteGuard<'_, ()>> {
        let guard = self.core.mount_gate.write().await;
        if !self.writable() {
            return Err(NFS3ERR_ROFS);
        }
        Ok(guard)
    }

    fn child(&self, dir: &Handle, name: &filename3<'_>) -> Res<String> {
        let name = std::str::from_utf8(name.0.as_ref()).map_err(|_| NFS3ERR_INVAL)?;
        if name.contains('/') || !crate::index::path_ok(name) {
            return Err(NFS3ERR_INVAL);
        }
        let path = join(&self.folder(dir.as_u64())?, name);
        if !crate::index::path_ok(&path) {
            return Err(NFS3ERR_NAMETOOLONG);
        }
        Ok(path)
    }

    /// Have a file ready in the work folder, fetching it first if needed. With `empty`
    /// its contents are not needed. The guard keeps the file there.
    pub(super) async fn edit(&self, id: u64, empty: bool) -> Res<(PathBuf, RwLockReadGuard<'_, ()>)> {
        // Another device's change or the end of an earlier edit can get in between.
        for _ in 0..5 {
            let guard = self.mutation().await?;
            let (path, item) = self.node(id)?;
            let (body, mtime) = match item {
                Item::Dir { .. } => return Err(NFS3ERR_ISDIR),
                Item::Local { path, .. } => return Ok((path, guard)),
                Item::Remote { body, mtime } => (body, mtime),
            };
            // Fetching can take long, and must not hold up everything else.
            drop(guard);
            match tokio::time::timeout(WAIT, self.core.stage(&path, body, mtime, empty)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!("opening {path:?} for editing: {e:#}");
                    return Err(NFS3ERR_IO);
                }
                Err(_) => return Err(NFS3ERR_JUKEBOX),
            }
        }
        Err(NFS3ERR_IO)
    }

    /// Create the folders in the work folder that lead to a path.
    fn make_way(&self, path: &str) -> Res<PathBuf> {
        let full = self.work(path);
        fs::create_dir_all(full.parent().ok_or(NFS3ERR_INVAL)?).map_err(error)?;
        Ok(full)
    }

    fn add(&self, dir: &Handle, name: &filename3<'_>, folder: bool, attr: &sattr3) -> Res<(Handle, fattr3)> {
        let path = self.child(dir, name)?;
        if self.look(&path)?.is_some() {
            return Err(NFS3ERR_EXIST);
        }
        if folder && !hidden(&path) {
            self.core.make_dir(&path);
        } else if folder {
            fs::create_dir(self.make_way(&path)?).map_err(error)?;
        } else {
            let file = fs::File::create_new(self.make_way(&path)?).map_err(error)?;
            if let set_mode3::Some(mode) = attr.mode
                && mode & 0o100 != 0
            {
                file.set_permissions(fs::Permissions::from_mode(0o755)).map_err(error)?;
            }
            if !hidden(&path) {
                self.core.staged_new(&path, None);
            }
        }
        // Whatever had this name before, and may still be open, is another file.
        self.ids.lock().unwrap().remove(&path);
        let item = self.look(&path)?.ok_or(NFS3ERR_IO)?;
        let id = self.id_of(&path, &item);
        Ok((Handle::new(id), self.attr(id, &item)))
    }

    fn may_delete(&self, path: &str) -> Res<Option<Deleted>> {
        self.core.may_delete(path).map_err(|_| NFS3ERR_PERM)
    }

    fn delete(&self, path: &str) -> Res<()> {
        let item = self.look(path)?.ok_or(NFS3ERR_NOENT)?;
        if self.ghosts.lock().unwrap().remove(path).is_some() {
            self.ids.lock().unwrap().remove(path);
            return Ok(());
        }
        let counted = if item.is_dir() || hidden(path) { None } else { self.may_delete(path)? };
        let full = self.work(path);
        match &item {
            Item::Dir { .. } => {
                if !self.children(path)?.is_empty() {
                    return Err(NFS3ERR_NOTEMPTY);
                }
                match fs::remove_dir(&full) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
                    _ => {}
                }
            }
            Item::Local { path, .. } => fs::remove_file(path).map_err(error)?,
            Item::Remote { .. } => {}
        }
        if !hidden(path) {
            self.core.delete(path);
        }
        self.core.deleted(counted);
        self.core.prune_work(&full);
        self.ids.lock().unwrap().remove(path);
        Ok(())
    }

    /// Rename one file. Returns a version that has to be fetched first, if any.
    fn move_file(&self, from: &str, to: &str, item: Item) -> Res<Option<(FileBody, u64)>> {
        // Moving a file to a hidden folder, such as a trash, deletes it for everybody else.
        // A hidden name beside it is only a step in how some programs save.
        let away = ghost(to) || to.rsplit_once('/').is_some_and(|(dir, _)| hidden(dir));
        let counted = if away && !hidden(from) { self.may_delete(from)? } else { None };
        match item {
            Item::Remote { body, mtime } if ghost(to) => {
                self.ghosts.lock().unwrap().insert(to.to_string(), (body, mtime));
                self.core.delete(from);
            }
            Item::Remote { body, mtime } if hidden(to) => return Ok(Some((body, mtime))),
            Item::Remote { .. } if hidden(from) => return Err(NFS3ERR_ACCES),
            Item::Remote { .. } => {
                // A copy being edited there is what was replaced.
                if self.local(to)?.is_some() {
                    fs::remove_file(self.work(to)).map_err(error)?;
                }
                self.core.rename(from, to);
                self.core.unstage(to);
            }
            Item::Local { path, .. } => {
                let base = self.core.seen(to).1;
                fs::rename(&path, self.make_way(to)?).map_err(error)?;
                if !hidden(from) {
                    self.core.delete(from);
                }
                if !hidden(to) {
                    self.core.staged_new(to, base);
                }
                self.core.prune_work(&path);
            }
            Item::Dir { .. } => unreachable!("only for files"),
        }
        self.core.deleted(counted);
        Ok(None)
    }

    fn move_folder(&self, from: &str, to: &str) -> Res<()> {
        if !hidden(from) && hidden(to) {
            // Everything in it would have to be fetched. Programs then copy instead.
            return Err(NFS3ERR_XDEV);
        }
        // Let rename replace an empty directory atomically. A disk failure must
        // leave the shared tree and the previous destination intact.
        let local = self.local(from)?;
        if let Some((src, _)) = &local {
            fs::rename(src, self.make_way(to)?).map_err(error)?;
            self.core.prune_work(src);
        }
        if !hidden(from) {
            self.core.rename(from, to);
            if local.is_some() {
                self.core.restage(from, to);
            }
        } else if !hidden(to) {
            self.core.adopt(to).map_err(|_| NFS3ERR_IO)?;
        }
        Ok(())
    }
}

impl NfsFileSystem for Kfs {
    async fn setattr(&self, id: &Handle, attr: sattr3) -> Res<fattr3> {
        let ino = id.as_u64();
        if let set_size3::Some(len) = attr.size {
            let (path, _guard) = self.edit(ino, len == 0).await?;
            fs::File::options().write(true).open(path).and_then(|f| f.set_len(len)).map_err(error)?;
        }
        if let set_mode3::Some(mode) = attr.mode {
            let exec = match self.node(ino)?.1 {
                Item::Dir { .. } => None,
                Item::Local { meta, .. } => Some(meta.permissions().mode() & 0o100 != 0),
                Item::Remote { body, .. } => Some(body.exec),
            };
            // The only part of a mode that is shared.
            if exec.is_some_and(|e| e != (mode & 0o100 != 0)) {
                let (path, _guard) = self.edit(ino, false).await?;
                let mode = if mode & 0o100 != 0 { 0o755 } else { 0o644 };
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(error)?;
            }
        }
        // Copying tools set the time last. For a file that is already shared, a new time
        // alone is not worth a new version.
        if let set_mtime::SET_TO_CLIENT_TIME(t) = attr.mtime {
            let _guard = self.mutation().await?;
            if let Item::Local { path, .. } = self.node(ino)?.1 {
                let time = std::time::UNIX_EPOCH + Duration::new(t.seconds.into(), t.nseconds.min(999_999_999));
                fs::File::options().write(true).open(path).and_then(|f| f.set_modified(time)).map_err(error)?;
            }
        }
        self.getattr(id).await
    }

    async fn write(&self, id: &Handle, offset: u64, data: Bytes, stable: stable_how) -> Res<(fattr3, stable_how)> {
        let (path, _guard) = self.edit(id.as_u64(), false).await?;
        let f = fs::File::options().write(true).open(path).map_err(error)?;
        f.write_all_at(&data, offset).map_err(error)?;
        if !matches!(stable, stable_how::UNSTABLE) {
            sync(&f)?;
        }
        Ok((self.getattr(id).await?, stable))
    }

    async fn commit(&self, id: &Handle, _: u64, _: u32) -> Res<()> {
        match self.node(id.as_u64())?.1 {
            Item::Local { path, .. } => sync(&fs::File::open(path).map_err(error)?),
            // Shared already, so it is on disk.
            _ => Ok(()),
        }
    }

    async fn create(&self, dir: &Handle, name: &filename3<'_>, attr: sattr3) -> Res<(Handle, fattr3)> {
        let _guard = self.namespace_change().await?;
        self.add(dir, name, false, &attr)
    }

    async fn create_exclusive(&self, dir: &Handle, name: &filename3<'_>, _: createverf3) -> Res<Handle> {
        let _guard = self.namespace_change().await?;
        self.add(dir, name, false, &sattr3::default()).map(|v| v.0)
    }

    async fn mkdir(&self, dir: &Handle, name: &filename3<'_>, attr: sattr3) -> Res<(Handle, fattr3)> {
        let _guard = self.namespace_change().await?;
        self.add(dir, name, true, &attr)
    }

    async fn remove(&self, dir: &Handle, name: &filename3<'_>) -> Res<()> {
        let _guard = self.namespace_change().await?;
        self.delete(&self.child(dir, name)?)
    }

    async fn rename<'a>(&self, from: &Handle, name: &filename3<'a>, to: &Handle, new: &filename3<'a>) -> Res<()> {
        loop {
            let guard = self.namespace_change().await?;
            let (src, dst) = (self.child(from, name)?, self.child(to, new)?);
            let item = self.look(&src)?.ok_or(NFS3ERR_NOENT)?;
            if src == dst {
                return Ok(());
            }
            if item.is_dir() && dst.strip_prefix(&src).is_some_and(|rest| rest.starts_with('/')) {
                return Err(NFS3ERR_INVAL);
            }
            match self.look(&dst)? {
                Some(Item::Dir { .. }) if !item.is_dir() => return Err(NFS3ERR_ISDIR),
                Some(Item::Dir { .. }) if !self.children(&dst)?.is_empty() => return Err(NFS3ERR_NOTEMPTY),
                Some(Item::Local { .. } | Item::Remote { .. }) if item.is_dir() => return Err(NFS3ERR_NOTDIR),
                _ => {}
            }
            if item.is_dir() {
                self.move_folder(&src, &dst)?;
            } else if let Some((body, mtime)) = self.move_file(&src, &dst, item)? {
                // It leaves the pool, so its contents have to be here first.
                drop(guard);
                match tokio::time::timeout(WAIT, self.core.stage(&src, body, mtime, false)).await {
                    Ok(Ok(())) => continue,
                    Ok(Err(_)) => return Err(NFS3ERR_IO),
                    Err(_) => return Err(NFS3ERR_JUKEBOX),
                }
            }
            self.ids.lock().unwrap().rename(&src, &dst);
            return Ok(());
        }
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
