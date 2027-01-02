// SPDX-License-Identifier: MPL-2.0
//! Changes made through the mount. New and edited files live in the work folder until
//! they are shared. Folders, deletions and renames of shared files go straight into
//! the index. Names that systems make for themselves never leave the work folder.
use nfs3_server::{
    nfs3_types::nfs3::{createverf3, sattr3, set_mode3, set_mtime, set_size3, stable_how},
    vfs::NfsFileSystem,
};
use tokio::sync::{RwLockReadGuard, RwLockWriteGuard};

use super::*;

type Handle = FileHandleU64;

/// Hand a file to the disk. `sync_all` would also empty the drive's own cache on macOS,
/// which makes copying many small files several times slower than to a normal folder.
fn sync(file: &fs::File) -> Res<()> {
    rustix::fs::fsync(file).map_err(|e| error(e.into()))
}

/// A file that is still being shared can be in the way in the work folder, whose disk takes
/// names that differ only in case for one. An attempt then gives `None`, and is made again
/// for a little. Nothing is held between attempts: others go on changing names meanwhile.
pub(super) async fn naming<T, F: Future<Output = Res<Option<T>>>>(mut once: impl FnMut() -> F) -> Res<T> {
    for _ in 0..25 {
        if let Some(done) = once().await? {
            return Ok(done);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(NFS3ERR_EXIST)
}

/// How often a rename fetches the file before it fails.
pub(super) const FETCHES: usize = 5;

/// What one attempt to rename came to.
pub(super) enum Moved {
    Done,
    /// See `naming`.
    InTheWay,
    /// The file at this path leaves the pool, so its contents have to be here first.
    Fetch(String, FileBody, u64),
}

fn in_the_way<T>(made: Res<T>) -> Res<Option<T>> {
    match made {
        Err(NFS3ERR_JUKEBOX) => Ok(None),
        made => made.map(Some),
    }
}

impl Puddle {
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
    pub(super) async fn namespace_change(&self) -> Res<RwLockWriteGuard<'_, ()>> {
        let guard = self.core.mount_gate.write().await;
        if !self.writable() {
            return Err(NFS3ERR_ROFS);
        }
        Ok(guard)
    }

    pub(super) fn child(&self, dir: &Handle, name: &filename3<'_>) -> Res<String> {
        let name = std::str::from_utf8(name.0.as_ref()).map_err(|_| NFS3ERR_INVAL)?;
        if name.contains('/') || !crate::index::path_ok(name) {
            return Err(NFS3ERR_INVAL);
        }
        let folder = self.folder(dir.as_u64())?;
        if !crate::index::path_ok(&join(&folder, name)) {
            return Err(NFS3ERR_NAMETOOLONG);
        }
        self.named(&folder, name)
    }

    /// The path that a name in a folder stands for. Programs on a Mac write an accented
    /// letter as they like, so a name that is not there means the one that differs only
    /// in that. A pool can hold both, and then each means itself.
    pub(super) fn named(&self, folder: &str, name: &str) -> Res<String> {
        let path = join(folder, name);
        if cfg!(target_os = "macos") && !name.is_ascii() && !crate::node::storage::hidden(&path) && self.look(&path)?.is_none() {
            let nfc = crate::layout::nfc(name);
            let mut same = self.children(folder)?.into_keys().filter(|n| crate::layout::nfc(n) == nfc);
            if let (Some(one), None) = (same.next(), same.next()) {
                return Ok(join(folder, &one));
            }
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
            if item.kind() == Type::Link {
                return Err(NFS3ERR_INVAL);
            }
            let (body, mtime) = match item {
                Item::Dir { .. } => return Err(NFS3ERR_ISDIR),
                Item::Local { path, .. } => return Ok((path, guard)),
                Item::Remote { body, mtime } => (body, mtime),
            };
            // Fetching can take long, and must not hold up everything else.
            drop(guard);
            self.stage(&path, body, mtime, empty, false).await?;
        }
        Err(NFS3ERR_IO)
    }

    async fn stage(&self, path: &str, body: FileBody, mtime: u64, empty: bool, apart: bool) -> Res<()> {
        self.files.stage(path, body, mtime, empty, apart, WAIT).await.map_err(|e| {
            if !matches!(e, FileError::Unavailable) {
                tracing::warn!("opening {path:?} for editing: {e:#}");
            }
            e.into()
        })
    }

    /// The same for a file that was opened when the pool showed `body`. If another version is
    /// shown by now, that one is left alone: the change goes to a copy of what was opened,
    /// which is then shared as an edit made apart.
    pub(super) async fn edit_opened(&self, id: u64, body: &FileBody, mtime: u64, empty: bool) -> Res<(PathBuf, RwLockReadGuard<'_, ()>)> {
        let plain = Some(body.plain);
        for _ in 0..8 {
            let guard = self.mutation().await?;
            let at = self.ids.lock().unwrap().path(id).map(|(path, _)| path);
            let (path, apart) = match at {
                Some(path) => match self.look(&path)? {
                    Some(Item::Local { path: file, meta }) if meta.is_file() && self.core.seen(&path).1 == plain => {
                        return Ok((file, guard));
                    }
                    Some(Item::Remote { body: shown, .. }) if shown.plain == body.plain => (path, false),
                    _ => {
                        self.retire_one(id, &path);
                        continue;
                    }
                },
                // One that was deleted or replaced here is nobody's any more.
                None => match self.apart(&self.left(id).ok_or(NFS3ERR_STALE)?, &body.plain)? {
                    (path, Some(file)) => {
                        self.adopt(id, &path);
                        return Ok((file, guard));
                    }
                    (path, None) => (path, true),
                },
            };
            // Fetching can take long, and must not hold up everything else.
            drop(guard);
            self.stage(&path, body.clone(), mtime, empty, apart).await?;
        }
        Err(NFS3ERR_IO)
    }

    /// Where the copy of an opened version goes once the pool shows another one at its path,
    /// and the copy if it is there already. It takes the path itself unless something else is
    /// being edited there: the two versions then become a conflict like any other.
    fn apart(&self, path: &str, plain: &crate::crypto::Key) -> Res<(String, Option<PathBuf>)> {
        let names = std::iter::once(path.to_string()).chain((0..100).map(|n| crate::index::conflict_name(path, plain, n)));
        for name in names {
            match self.look(&name)? {
                Some(Item::Local { path: file, meta }) if meta.is_file() && self.core.seen(&name).1 == Some(*plain) => {
                    return Ok((name, Some(file)));
                }
                Some(Item::Local { .. } | Item::Dir { .. }) => {}
                Some(Item::Remote { body, .. }) if name != path && body.plain != *plain => {}
                _ if !crate::index::path_ok(&name) => {}
                _ => return Ok((name, None)),
            }
        }
        Err(NFS3ERR_IO)
    }

    fn add(&self, dir: &Handle, name: &filename3<'_>, folder: bool, attr: &sattr3) -> Res<(Handle, fattr3)> {
        let path = self.child(dir, name)?;
        let exec = matches!(attr.mode, set_mode3::Some(mode) if mode & 0o100 != 0);
        self.files.add(&path, folder, exec)?;
        // Whatever had this name before, and may still be open, is another file.
        self.ids.lock().unwrap().remove(&path);
        let item = self.look(&path)?.ok_or(NFS3ERR_IO)?;
        let id = self.id_of(&path, &item);
        Ok((Handle::new(id), self.attr(id, &item)))
    }

    /// One attempt to make a file or a folder. See `naming`.
    pub(super) async fn make(&self, dir: &Handle, name: &filename3<'_>, folder: bool, attr: &sattr3) -> Res<Option<(Handle, fattr3)>> {
        let _guard = self.namespace_change().await?;
        in_the_way(self.add(dir, name, folder, attr))
    }

    /// One attempt to make a link. See `naming`.
    pub(super) async fn link(&self, dir: &Handle, name: &filename3<'_>, target: &nfspath3<'_>) -> Res<Option<(Handle, fattr3)>> {
        let target = std::str::from_utf8(target.0.as_ref()).map_err(|_| NFS3ERR_INVAL)?;
        if target.len() as u64 > crate::index::LINK_MAX {
            return Err(NFS3ERR_NAMETOOLONG);
        }
        let place = || {
            let path = self.child(dir, name)?;
            if self.look(&path)?.is_some() { Err(NFS3ERR_EXIST) } else { Ok(path) }
        };
        let path = {
            let _guard = self.mutation().await?;
            place()?
        };
        // Encrypting takes a moment, and must not hold up everything else.
        let (body, _keep) = self.files.seal_link(&path, target).await?.unzip();
        let _guard = self.namespace_change().await?;
        if place()? != path {
            return Err(NFS3ERR_STALE);
        }
        match self.files.add_link(&path, target, body) {
            Err(FileError::Unavailable) => return Ok(None),
            made => made?,
        }
        self.ids.lock().unwrap().remove(&path);
        let item = self.look(&path)?.ok_or(NFS3ERR_IO)?;
        let id = self.id_of(&path, &item);
        Ok(Some((Handle::new(id), self.attr(id, &item))))
    }

    /// One attempt to rename. It does not fetch what it needs: that can take long, and the
    /// caller may hold what others wait for.
    pub(super) async fn move_once(&self, from: &Handle, name: &filename3<'_>, to: &Handle, new: &filename3<'_>) -> Res<Moved> {
        let _guard = self.namespace_change().await?;
        let (src, dst) = (self.child(from, name)?, self.child(to, new)?);
        match self.files.move_item(&src, &dst) {
            Err(FileError::Unavailable) => Ok(Moved::InTheWay),
            Err(e) => Err(e.into()),
            Ok(Some((body, mtime))) => Ok(Moved::Fetch(src, body, mtime)),
            Ok(None) => {
                if src != dst {
                    self.ids.lock().unwrap().rename(&src, &dst);
                }
                Ok(Moved::Done)
            }
        }
    }

    /// Fetch what `move_once` asked for. The caller holds nothing: this waits for a download,
    /// and for a file of another spelling that is still being shared.
    pub(super) async fn fetch_to_move(&self, path: &str, body: FileBody, mtime: u64) -> Res<()> {
        Ok(self.files.stage(path, body, mtime, false, false, WAIT).await?)
    }

    pub(super) fn delete(&self, path: &str) -> Res<()> {
        self.files.delete_current(path)?;
        self.ids.lock().unwrap().remove(path);
        Ok(())
    }
}

impl NfsFileSystem for Puddle {
    async fn setattr(&self, id: &Handle, attr: sattr3) -> Res<fattr3> {
        let ino = id.as_u64();
        // A link has no mode of its own, and its time is that of when it was made.
        if matches!(attr.size, set_size3::None) && self.node(ino)?.1.kind() == Type::Link {
            return self.getattr(id).await;
        }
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
            Item::Local { path, meta } if meta.is_file() => sync(&fs::File::open(path).map_err(error)?),
            // Shared already, so it is on disk.
            _ => Ok(()),
        }
    }

    async fn create(&self, dir: &Handle, name: &filename3<'_>, attr: sattr3) -> Res<(Handle, fattr3)> {
        naming(|| self.make(dir, name, false, &attr)).await
    }

    async fn create_exclusive(&self, dir: &Handle, name: &filename3<'_>, _: createverf3) -> Res<Handle> {
        let attr = sattr3::default();
        naming(|| self.make(dir, name, false, &attr)).await.map(|made| made.0)
    }

    async fn mkdir(&self, dir: &Handle, name: &filename3<'_>, attr: sattr3) -> Res<(Handle, fattr3)> {
        naming(|| self.make(dir, name, true, &attr)).await
    }

    async fn remove(&self, dir: &Handle, name: &filename3<'_>) -> Res<()> {
        let _guard = self.namespace_change().await?;
        self.delete(&self.child(dir, name)?)
    }

    async fn rename<'a>(&self, from: &Handle, name: &filename3<'a>, to: &Handle, new: &filename3<'a>) -> Res<()> {
        naming(|| async {
            let mut fetched = 0;
            loop {
                match self.move_once(from, name, to, new).await? {
                    Moved::Done => return Ok(Some(())),
                    Moved::InTheWay => return Ok(None),
                    // Making way for it took it out again.
                    Moved::Fetch(..) if fetched == FETCHES => return Err(NFS3ERR_IO),
                    Moved::Fetch(path, body, mtime) => {
                        self.fetch_to_move(&path, body, mtime).await?;
                        fetched += 1;
                    }
                }
            }
        }).await
    }

    async fn symlink<'a>(
        &self,
        dir: &Handle,
        name: &filename3<'a>,
        target: &nfspath3<'a>,
        _: &sattr3,
    ) -> Res<(Handle, fattr3)> {
        naming(|| self.link(dir, name, target)).await
    }
}
