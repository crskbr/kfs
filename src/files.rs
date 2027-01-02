// SPDX-License-Identifier: MPL-2.0
//! Path-based access to a running pool.

use std::{
    collections::BTreeMap,
    fs, io,
    io::{Read, Write},
    ops::Range,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    crypto,
    index::{FileBody, Kind, LINK_MAX, Tree, conflict_name, link_stays, path_ok},
    node::{Core, deletes::Deleted, storage::hidden},
};

/// An error operating on a file or folder in a pool.
#[derive(Debug)]
pub enum Error {
    NotFound,
    Exists,
    IsFolder,
    NotFolder,
    NotEmpty,
    ReadOnly,
    DeletesPaused,
    /// Many files were changed through this device's mount. Never on a phone.
    OverwritesPaused,
    Unavailable,
    NoSpace,
    BadName,
    Io(io::Error),
    #[doc(hidden)]
    CrossDevice,
}

type Result<T> = std::result::Result<T, Error>;

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::AlreadyExists => Self::Exists,
            io::ErrorKind::DirectoryNotEmpty => Self::NotEmpty,
            io::ErrorKind::StorageFull => Self::NoSpace,
            _ => Self::Io(error),
        }
    }
}

impl Error {
    pub(crate) fn from_engine(error: anyhow::Error) -> Self {
        if error.chain().any(|cause| cause.downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::StorageFull))
        {
            return Self::NoSpace;
        }
        match error.downcast::<io::Error>() {
            Ok(error) => error.into(),
            Err(error) => Self::Io(io::Error::other(error)),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            _ => write!(f, "{self:?}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// File operations on one running pool.
#[derive(Clone)]
pub struct Files {
    core: Arc<Core>,
}

/// The pool's hash of a file's contents.
pub type Version = [u8; 32];

/// One entry in the indexed view of the pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_ms: u64,
    pub version: Option<Version>,
    pub is_conflict: bool,
}

/// Files in a view and how many have a complete copy on another online,
/// non-transient member. This is a report by that member, not proof of storage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backup {
    pub files: usize,
    pub backed_up: usize,
}

/// The kinds of things that a folder shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Type { File, Dir, Link }

impl Type {
    fn of(body: &FileBody) -> Self {
        if body.is_link() { Self::Link } else { Self::File }
    }
}

/// What is at a path.
pub(crate) enum Item {
    Dir { mtime: u64 },
    /// A file in the work folder, or a link under a private name.
    Local {
        path: PathBuf,
        #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
        meta: fs::Metadata,
    },
    Remote { body: FileBody, mtime: u64 },
}

impl Item {
    pub(crate) fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    pub(crate) fn kind(&self) -> Type {
        match self {
            Self::Dir { .. } => Type::Dir,
            Self::Local { meta, .. } if meta.is_symlink() => Type::Link,
            Self::Local { .. } => Type::File,
            Self::Remote { body, .. } => Type::of(body),
        }
    }
}

/// The longest path that the disk of the work folder takes, counted from its root.
pub(crate) const DISK_PATH_MAX: usize = if cfg!(any(target_os = "macos", target_os = "ios")) { 1023 } else { 4095 };

/// Whether a link that the pool shares may lead from `path` to `target`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn shared_link_ok(path: &str, target: &str) -> bool {
    link_stays(path, target) && !hidden(target)
}

pub(crate) fn mtime_ms(meta: &fs::Metadata) -> u64 {
    (meta.mtime() * 1000 + meta.mtime_nsec() / 1_000_000).max(0) as u64
}

impl Files {
    pub(crate) fn new(core: Arc<Core>) -> Self {
        Self { core }
    }

    fn work(&self, path: &str) -> PathBuf {
        self.core.set.work.join(path)
    }

    /// The file or folder with exactly this name in the work folder. The disk may
    /// ignore case where the pool does not. Links are never followed, and shown only under
    /// private names: a shared one is in the index and never here.
    fn local(&self, path: &str) -> Result<Option<(PathBuf, fs::Metadata)>> {
        let full = self.work(path);
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            // A pool's path can be longer than this disk takes, or lead through a folder where
            // this disk has a file of another spelling. Then it is only in the pool.
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename | io::ErrorKind::NotADirectory) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if meta.is_symlink() && hidden(path) {
            // Its own name has to be looked up: asking for the real path would follow it.
            let mut names = fs::read_dir(full.parent().ok_or(Error::BadName)?)?.flatten().map(|e| e.file_name());
            return Ok(names.any(|n| Some(n.as_os_str()) == full.file_name()).then_some((full, meta)));
        }
        if !(meta.is_file() || meta.is_dir()) {
            return Ok(None);
        }
        if cfg!(any(target_os = "macos", target_os = "ios")) && !path.is_empty() && !full.canonicalize()?.ends_with(path) {
            return Ok(None);
        }
        Ok(Some((full, meta)))
    }

    fn with_view<T>(&self, read: impl FnOnce(&Tree) -> T) -> T {
        if let Some(tree) = self.core.checkout() { read(&tree) } else { self.core.with_tree(read) }
    }

    fn tree_item(tree: &Tree, path: &str) -> Option<Item> {
        tree.find(path).map(|n| match &n.kind {
            Kind::Dir(_) => Item::Dir { mtime: n.mtime },
            Kind::File(f) => Item::Remote { body: f.clone(), mtime: n.mtime },
        })
    }

    fn indexed(&self, path: &str) -> Option<Item> {
        self.with_view(|tree| Self::tree_item(tree, path))
    }

    pub(crate) fn look(&self, path: &str) -> Result<Option<Item>> {
        if let Some(tree) = self.core.checkout() {
            return Ok(Self::tree_item(&tree, path));
        }
        let remote = self.core.with_tree(|tree| Self::tree_item(tree, path));
        Ok(match (self.local(path)?, remote) {
            (Some((path, meta)), _) if !meta.is_dir() => Some(Item::Local { path, meta }),
            (Some((_, meta)), Some(Item::Dir { mtime })) => Some(Item::Dir { mtime: mtime.max(mtime_ms(&meta)) }),
            (Some((_, meta)), _) => Some(Item::Dir { mtime: mtime_ms(&meta) }),
            (None, Some(item)) => Some(item),
            (None, None) => None,
        })
    }

    /// Names in a folder, and what each is.
    pub(crate) fn children(&self, path: &str) -> Result<BTreeMap<String, Type>> {
        let shown = |tree: &Tree| match tree.find(path).map(|n| &n.kind) {
            Some(Kind::Dir(children)) => children
                .iter()
                .map(|(name, id)| (name.clone(), match tree.nodes.get(id).map(|n| &n.kind) {
                    Some(Kind::Dir(_)) => Type::Dir,
                    Some(Kind::File(f)) => Type::of(f),
                    None => Type::File,
                }))
                .collect(),
            _ => BTreeMap::new(),
        };
        if let Some(tree) = self.core.checkout() {
            return Ok(shown(&tree));
        }
        let mut out = self.core.with_tree(shown);
        if let Some((dir, _)) = self.local(path)? {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let Ok(name) = entry.file_name().into_string() else { continue };
                let ty = entry.file_type()?;
                if !crate::index::path_ok(&name) {
                    continue;
                }
                if ty.is_dir() {
                    out.insert(name, Type::Dir);
                } else if ty.is_file() {
                    out.insert(name, Type::File);
                } else if ty.is_symlink() && (hidden(path) || hidden(&name)) {
                    out.insert(name, Type::Link);
                }
            }
        }
        Ok(out)
    }

    /// Whether changes are possible at all here.
    pub(crate) fn writable(&self) -> bool {
        self.core.edits() && self.core.checkout().is_none()
    }

    /// Prepare a published file for editing. Mount callers retry after the wait
    /// expires, while the underlying stage task keeps fetching the file.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) async fn stage(
        &self, path: &str, body: FileBody, mtime: u64, empty: bool, apart: bool, wait: std::time::Duration,
    ) -> Result<()> {
        match tokio::time::timeout(wait, self.core.stage(path, body, mtime, empty, apart)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(Error::Io(io::Error::other(e))),
            Err(_) => Err(Error::Unavailable),
        }
    }

    /// Create the folders in the work folder that lead to a path, which `moving` is about to
    /// be renamed to. What is there under another spelling has to give way first, and if
    /// it is being changed the caller is to try again.
    fn make_way(&self, path: &str, moving: Option<&str>, folder: bool) -> Result<PathBuf> {
        self.core.make_room(path, moving, folder).map_err(|e| match e.kind() {
            io::ErrorKind::ResourceBusy => Error::Unavailable,
            // What a disk says that takes `docs` and `Docs` for one name.
            io::ErrorKind::NotADirectory => Error::NotFolder,
            _ => e.into(),
        })?;
        let full = self.work(path);
        fs::create_dir_all(full.parent().ok_or(Error::BadName)?)?;
        Ok(full)
    }

    pub(crate) fn add(&self, path: &str, folder: bool, exec: bool) -> Result<()> {
        if self.look(path)?.is_some() {
            return Err(Error::Exists);
        }
        if folder && !hidden(path) {
            self.core.make_dir(path);
        } else if folder {
            fs::create_dir(self.make_way(path, None, true)?)?;
        } else {
            let file = fs::File::create_new(self.make_way(path, None, false)?)?;
            if exec {
                file.set_permissions(fs::Permissions::from_mode(0o755))?;
            }
            if !hidden(path) {
                self.core.staged_new(path, None);
            }
        }
        Ok(())
    }

    /// Whether a link at `path` may lead to `target`. One under a private name is only here,
    /// and made here, so it may lead anywhere. For that reason no shared link may lead to one.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn link_ok(&self, path: &str, target: &str) -> bool {
        hidden(path) || shared_link_ok(path, target)
    }

    /// Encrypt a new link's target. None if the link is to stay on this device. The guard
    /// keeps the copy until it is in the index.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) async fn seal_link(&self, path: &str, target: &str) -> Result<Option<(FileBody, impl Sized + use<>)>> {
        if target.len() as u64 > LINK_MAX || !self.link_ok(path, target) {
            return Err(Error::Io(io::ErrorKind::PermissionDenied.into()));
        }
        if hidden(path) {
            return Ok(None);
        }
        let (tmp, mut file) = Temp::create(self.core.temp("link"))?;
        file.write_all(target.as_bytes())?;
        Ok(Some(self.core.seal_link(&tmp.0).await.map_err(Error::from_engine)?))
    }

    /// The caller holds the mount gate.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn add_link(&self, path: &str, target: &str, body: Option<FileBody>) -> Result<()> {
        if self.look(path)?.is_some() {
            return Err(Error::Exists);
        }
        match body {
            Some(body) => self.core.put_link(path, body),
            None => std::os::unix::fs::symlink(target, self.make_way(path, None, false)?)?,
        }
        Ok(())
    }

    fn may_delete(&self, path: &str) -> Result<Option<Deleted>> {
        let (record, plain) = self.core.seen(path);
        self.admit_delete(record, plain)
    }

    fn admit_delete(&self, record: String, plain: Option<Version>) -> Result<Option<Deleted>> {
        self.core.may_delete(record, plain).map_err(|_| Error::DeletesPaused)
    }

    /// Ask to replace what a file holds, if there is one at this path.
    pub(crate) fn may_overwrite(&self, path: &str) -> Result<()> {
        self.core.may_overwrite(path).map_err(|_| Error::OverwritesPaused)
    }

    pub(crate) fn delete_current(&self, path: &str) -> Result<()> {
        let item = self.look(path)?.ok_or(Error::NotFound)?;
        let counted = if item.is_dir() || hidden(path) { None } else { self.may_delete(path)? };
        let full = self.work(path);
        match &item {
            Item::Dir { .. } => {
                if !self.children(path)?.is_empty() {
                    return Err(Error::NotEmpty);
                }
                match fs::remove_dir(&full) {
                    // It is only in the pool, also where a file of another spelling has its
                    // folder's place on this disk.
                    Err(e) if !matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Err(e.into()),
                    _ => {}
                }
            }
            Item::Local { path, .. } => fs::remove_file(path)?,
            Item::Remote { .. } => {}
        }
        if !hidden(path) {
            self.core.delete(path);
        }
        self.core.deleted(counted);
        self.core.prune_work(&full);
        Ok(())
    }

    /// Rename one file. Returns a version that has to be fetched first, if any.
    fn move_file(&self, from: &str, to: &str, item: Item) -> Result<Option<(FileBody, u64)>> {
        if item.kind() == Type::Link && hidden(from) != hidden(to) {
            // The two are kept in different ways. Programs then make a new link.
            return Err(Error::CrossDevice);
        }
        // Moving a file to a private folder, such as a trash, deletes it for everybody else.
        let away = to.rsplit_once('/').is_some_and(|(dir, _)| hidden(dir));
        // A move into the trash can first request staging, then retry the
        // move. Count just the attempt which can actually change the index.
        let counted = if away && !hidden(from) && (!self.core.set.transient || matches!(item, Item::Local { .. })) {
            self.may_delete(from)?
        } else { None };
        let local = match item {
            Item::Local { path, .. } => {
                let target = self.make_way(to, Some(from), false)?;
                // Making way can take the file itself out of the work folder, as a shared
                // copy in a folder whose name is wanted: on a Mac `Pics/x` is in the way of
                // `pics`. Then it is moved as what the pool has.
                match self.look(from)?.ok_or(Error::NotFound)? {
                    Item::Local { .. } => Ok((path, target)),
                    item => Err(item),
                }
            }
            item => Err(item),
        };
        match local {
            Err(Item::Remote { body, mtime }) if hidden(to) => return Ok(Some((body, mtime))),
            Err(Item::Remote { .. }) if hidden(from) => return Err(Error::Io(io::ErrorKind::PermissionDenied.into())),
            Err(Item::Remote { .. }) => {
                // A copy being edited there is what was replaced.
                if self.local(to)?.is_some() {
                    fs::remove_file(self.work(to))?;
                }
                self.core.overwriting(to);
                self.core.rename(from, to);
                self.core.unstage(to);
            }
            Ok((path, target)) => {
                let base = self.core.seen(to).1;
                fs::rename(&path, target)?;
                self.core.overwriting(to);
                if !hidden(from) {
                    self.core.delete(from);
                }
                if !hidden(to) {
                    self.core.staged_new(to, base);
                }
                self.core.prune_work(&path);
            }
            Err(_) => unreachable!("only for files"),
        }
        self.core.deleted(counted);
        Ok(None)
    }

    fn move_folder(&self, from: &str, to: &str) -> Result<()> {
        if !hidden(from) && hidden(to) {
            // Everything in it would have to be fetched. Programs then copy instead.
            return Err(Error::CrossDevice);
        }
        if hidden(from) && !hidden(to) && has_links(&self.work(from))? {
            return Err(Error::CrossDevice);
        }
        // A file whose new path is longer than a pool can hold would be deleted under its
        // old name and never appear under the new one.
        if !self.fits(from, to)? {
            return Err(Error::Io(io::ErrorKind::InvalidFilename.into()));
        }
        // Let rename replace an empty directory atomically. A disk failure must
        // leave the shared tree and the previous destination intact.
        let local = self.local(from)?;
        if let Some((src, _)) = &local {
            fs::rename(src, self.make_way(to, Some(from), true)?)?;
            self.core.prune_work(src);
        }
        if !hidden(from) {
            self.core.rename(from, to);
            if local.is_some() {
                self.core.restage(from, to);
            }
        } else if !hidden(to) {
            self.core.adopt(to).map_err(|e| Error::Io(io::Error::other(e)))?;
        }
        Ok(())
    }

    /// Whether everything in a folder still has a path once the folder is named `to`: one
    /// that a pool can hold, and for what is in the work folder one that its disk takes.
    /// The disk counts the work folder's own path too. A file beyond that could be neither
    /// shared nor opened any more.
    fn fits(&self, from: &str, to: &str) -> Result<bool> {
        if to.len() <= from.len() {
            return Ok(true);
        }
        let renamed = |path: &str| format!("{to}{}", &path[from.len()..]);
        if !self.core.with_tree(|tree| tree.under(from).iter().all(|node| path_ok(&renamed(&node.path)))) {
            return Ok(false);
        }
        let work = &self.core.set.work;
        // The longer of its two names counts: the disk looks at both on the way.
        let prefix = work.canonicalize().map_or(0, |real| real.as_os_str().len()).max(work.as_os_str().len());
        let mut todo: Vec<String> = self.local(from)?.iter().map(|_| from.to_string()).collect();
        while let Some(dir) = todo.pop() {
            for entry in fs::read_dir(self.work(&dir))? {
                let entry = entry?;
                let Ok(name) = entry.file_name().into_string() else { continue };
                let path = format!("{dir}/{name}");
                let new = renamed(&path);
                if !path_ok(&new) || prefix + 1 + new.len() > DISK_PATH_MAX {
                    return Ok(false);
                }
                if entry.file_type()?.is_dir() {
                    todo.push(path);
                }
            }
        }
        Ok(true)
    }

    /// Change names under the mount gate. The old file may have to be fetched before
    /// it can be moved to a private name.
    pub(crate) fn move_item(&self, from: &str, to: &str) -> Result<Option<(FileBody, u64)>> {
        let item = self.look(from)?.ok_or(Error::NotFound)?;
        if from == to {
            return Ok(None);
        }
        if item.is_dir() && to.strip_prefix(from).is_some_and(|rest| rest.starts_with('/')) {
            return Err(Error::BadName);
        }
        match self.look(to)? {
            Some(Item::Dir { .. }) if !item.is_dir() => return Err(Error::IsFolder),
            Some(Item::Dir { .. }) if !self.children(to)?.is_empty() => return Err(Error::NotEmpty),
            Some(Item::Local { .. } | Item::Remote { .. }) if item.is_dir() => return Err(Error::NotFolder),
            _ => {}
        }
        if item.is_dir() {
            self.move_folder(from, to)?;
            return Ok(None);
        }
        // Programs that save safely write a new file and rename it over the old one.
        self.may_overwrite(to)?;
        self.move_file(from, to, item)
    }
}

fn has_links(dir: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_symlink() || ty.is_dir() && has_links(&entry.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Files {
    /// List direct children in name order, starting strictly after the supplied
    /// child name. Use the empty path for the root.
    pub async fn list(&self, folder: &str, after: Option<&str>, limit: usize) -> Result<Vec<Entry>> {
        self.run(self.list_now(folder, after, limit)).await
    }

    async fn list_now(&self, folder: &str, after: Option<&str>, limit: usize) -> Result<Vec<Entry>> {
        validate(folder, true)?;
        if let Some(name) = after {
            validate(name, false)?;
            if name.contains('/') {
                return Err(Error::BadName);
            }
        }
        let _gate = self.core.mount_gate.read().await;
        self.require_readable()?;
        self.with_view(|tree| {
            let node = tree.find(folder).ok_or(Error::NotFound)?;
            let Kind::Dir(children) = &node.kind else { return Err(Error::NotFolder) };
            use std::ops::Bound::{Excluded, Unbounded};
            let lower = after.map_or(Unbounded, Excluded);
            Ok(children.range::<str, _>((lower, Unbounded))
                .filter(|(name, _)| !hidden(name))
                .filter_map(|(_, id)| tree.nodes.get(id))
                .take(limit)
                .map(|node| entry(tree, node))
                .collect())
        })
    }

    /// Report the version in the pool's index. Writes still being made through a
    /// mount become visible here when they have been imported into the index.
    pub async fn stat(&self, path: &str) -> Result<Entry> {
        self.run(self.stat_now(path)).await
    }

    async fn stat_now(&self, path: &str) -> Result<Entry> {
        validate(path, true)?;
        let _gate = self.core.mount_gate.read().await;
        self.require_readable()?;
        self.with_view(|tree| tree.find(path).map(|node| entry(tree, node)).ok_or(Error::NotFound))
    }

    /// Backup of one file, a folder, or the whole pool (""). Includes visible
    /// conflicts. Unsaved edits and offline claims never count as backed up.
    /// On error the backup state is unknown.
    pub async fn backup(&self, path: &str) -> Result<Backup> {
        self.run(async {
            validate(path, true)?;
            let _gate = self.core.mount_gate.read().await;
            self.require_readable()?;
            self.core.backup(path).await.map_err(Error::from_engine)?.ok_or(Error::NotFound)
        }).await
    }

    /// Read a range of a version resolved at the start of the call. Bounds beyond
    /// EOF are clamped. An empty or reversed range returns no bytes.
    pub async fn read(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>> {
        self.run(self.read_now(path, range)).await
    }

    async fn read_now(&self, path: &str, range: Range<u64>) -> Result<Vec<u8>> {
        let body = self.file_body(path).await?;
        self.read_body(&body, range).await
    }

    /// Export the selected version to a new host file. Progress receives bytes
    /// written and total bytes. The destination appears only after the copy is done.
    pub async fn export(&self, path: &str, destination: &Path, progress: impl FnMut(u64, u64)) -> Result<()> {
        self.run(self.export_now(path, destination, progress)).await
    }

    async fn export_now(&self, path: &str, destination: &Path, mut progress: impl FnMut(u64, u64)) -> Result<()> {
        let body = self.file_body(path).await?;
        if destination.symlink_metadata().is_ok() {
            return Err(Error::Exists);
        }
        let dir = destination.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let tmp = dir.join(format!(".puddle-export-{:032x}", rand::random::<u128>()));
        let (tmp, mut file) = Temp::create(tmp)?;
        if body.exec {
            file.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        let len = body.len();
        progress(0, len);
        let mut offset = 0;
        while offset < len {
            let end = (offset + (1 << 20)).min(len);
            file.write_all(&self.read_body(&body, offset..end).await?)?;
            offset = end;
            progress(offset, len);
            tokio::task::yield_now().await;
        }
        file.sync_all()?;
        fs::hard_link(&tmp.0, destination)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Copy a host file into the pool. A base only replaces that version. A busy
    /// work file is left in place and the import takes a conflict name. Returns
    /// the imported hash after the index commit. If publication is delayed past
    /// the wait, `Unavailable` leaves the accepted copy queued for publication.
    pub async fn import(&self, source: &Path, path: &str, base: Option<Version>) -> Result<Version> {
        self.import_observed(source, path, base, |_, _| true, |_| {}).await
    }

    /// Progress counts bytes copied from the source. Return false to stop copying.
    /// Acceptance is synchronous with admission under the mount gate. Dropping the
    /// future after that point cannot withdraw the edit, even before publication.
    pub async fn import_observed(
        &self, source: &Path, path: &str, base: Option<Version>,
        progress: impl FnMut(u64, u64) -> bool + Send + 'static, accepted: impl FnOnce(Version),
    ) -> Result<Version> {
        self.run(self.import_now(source, path, base, progress, accepted)).await
    }

    async fn import_now(
        &self, source: &Path, path: &str, base: Option<Version>,
        progress: impl FnMut(u64, u64) -> bool + Send + 'static, accepted: impl FnOnce(Version),
    ) -> Result<Version> {
        validate(path, false)?;
        {
            let _gate = self.core.mount_gate.read().await;
            self.check_import(path)?;
        }
        let turn = self.core.imports.acquire().await.map_err(|_| Error::Unavailable)?;
        let source = source.to_owned();
        let tmp = self.core.temp("file-import");
        let files = self.clone();
        let (tmp, source_id) = self.core.tasks.blocking(move || files.copy_source(&source, tmp, progress, || {}))
            .await.map_err(|e| Error::Io(io::Error::other(e)))??;
        let (body, _tag) = self.core.seal(&tmp.0).await.map_err(Error::from_engine)?;
        let version = body.plain;
        let generation = 'admit: {
            let _gate = self.core.mount_gate.write().await;
            self.check_import(path)?;
            self.check_work_parents(path)?;
            if let Some(waiting) = self.core.waiting_import(path, version) {
                break 'admit waiting;
            }
            let target = self.work(path);
            let (path, base) = match target.symlink_metadata() {
                Ok(_) if self.local(path)?.is_none() => return Err(Error::Exists),
                Ok(meta) if (meta.dev(), meta.ino()) == source_id || self.core.drop_staged(path).is_err() => {
                    (self.free_conflict_name(path, &version)?, None)
                }
                Ok(_) => (path.to_string(), base),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (path.to_string(), base),
                Err(e) => return Err(e.into()),
            };
            self.check_work_parents(&path)?;
            self.make_way(&path, None, false)?;
            self.core.admit_import(&path, &tmp.0, base, body).map_err(Error::from_engine)?
        };
        accepted(version);
        drop(turn);
        if !self.core.wait_for_import(generation).await {
            return Err(Error::Unavailable);
        }
        Ok(version)
    }

    /// Create a shared directory under an existing directory.
    pub async fn make_dir(&self, path: &str) -> Result<()> {
        self.run(self.make_dir_now(path)).await
    }

    async fn make_dir_now(&self, path: &str) -> Result<()> {
        validate(path, false)?;
        let _gate = self.core.mount_gate.write().await;
        self.require_writable()?;
        self.require_parent(path)?;
        self.add(path, true, false)
    }

    /// Rename an item, with the mount's replacement rules for an existing target.
    /// An in-progress edit at either file path must finish first.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.run(self.rename_now(from, to)).await
    }

    /// Rename an item, or fail with `Exists` rather than replace anything.
    pub async fn rename_new(&self, from: &str, to: &str) -> Result<()> {
        self.run(self.rename_with(from, to, false)).await
    }

    async fn rename_now(&self, from: &str, to: &str) -> Result<()> {
        self.rename_with(from, to, true).await
    }

    async fn rename_with(&self, from: &str, to: &str, replace: bool) -> Result<()> {
        validate(from, false)?;
        validate(to, false)?;
        let _gate = self.core.mount_gate.write().await;
        self.require_writable()?;
        self.require_parent(to)?;
        self.indexed(from).ok_or(Error::NotFound)?;
        if from == to {
            return Ok(());
        }
        if !replace && (self.look(to)?.is_some()) {
            return Err(Error::Exists);
        }
        self.check_work_parents(from)?;
        self.check_work_parents(to)?;
        let target = self.work(to);
        if target.symlink_metadata().is_ok() && self.local(to)?.is_none()
            && target.canonicalize()? != self.work(from)
        {
            return Err(Error::Exists);
        }
        for path in [from, to] {
            if let Some((_, meta)) = self.local(path)? && meta.is_file() {
                self.core.drop_staged(path).map_err(|_| Error::Unavailable)?;
            }
        }
        self.move_item(from, to)?;
        Ok(())
    }

    /// Delete a file version or an empty directory. A stale file version that is
    /// already gone is a no-op. A newer edit stays, including one in the work tree.
    pub async fn delete(&self, path: &str, base: Option<Version>) -> Result<()> {
        self.run(self.delete_now(path, base)).await
    }

    async fn delete_now(&self, path: &str, base: Option<Version>) -> Result<()> {
        validate(path, false)?;
        let _gate = self.core.mount_gate.write().await;
        self.require_writable()?;
        let item = self.indexed(path).ok_or(Error::NotFound)?;
        self.check_work_parents(path)?;
        if item.is_dir() {
            // A stale file request must not remove a folder that took its place.
            if base.is_some() {
                return Ok(());
            }
            if self.work(path).symlink_metadata().is_ok() && self.local(path)?.is_none() {
                return Err(Error::Exists);
            }
            if self.look(path)?.is_some_and(|item| !item.is_dir()) {
                return Err(Error::NotFolder);
            }
            return self.delete_current(path);
        }
        let Some(base) = base else { return Err(Error::NotFound) };
        let (record, _) = self.core.shown(path);
        if !self.core.has_version(&record, base) {
            return Ok(());
        }
        let counted = self.admit_delete(record.clone(), Some(base))?;
        if self.core.seen(path).1 == Some(base) && self.local(path)?.is_some() {
            // Leave dirty, open or unpublished work alone. The scan will preserve
            // the newer local edit when it publishes it.
            let _ = self.core.drop_staged(path);
        }
        self.core.delete_version(&record, base);
        self.core.deleted(counted);
        Ok(())
    }

    /// A stop waits for changes that have begun, and refuses everything after it. Without
    /// this, a change made then would be accepted and never saved.
    async fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        self.core.tasks.until_stop(work).await.unwrap_or(Err(Error::Unavailable))
    }

    fn require_readable(&self) -> Result<()> {
        if self.core.readable() { Ok(()) } else { Err(Error::Unavailable) }
    }

    fn require_writable(&self) -> Result<()> {
        if !self.writable() {
            return Err(Error::ReadOnly);
        }
        self.require_readable()
    }

    fn require_parent(&self, path: &str) -> Result<()> {
        let parent = path.rsplit_once('/').map_or("", |(dir, _)| dir);
        match self.look(parent)? {
            Some(Item::Dir { .. }) => Ok(()),
            Some(_) => Err(Error::NotFolder),
            None => Err(Error::NotFound),
        }
    }

    fn check_import(&self, path: &str) -> Result<()> {
        self.require_writable()?;
        self.require_parent(path)?;
        if self.indexed(path).is_some_and(|item| item.is_dir())
            || self.local(path)?.is_some_and(|(_, meta)| meta.is_dir())
        {
            return Err(Error::IsFolder);
        }
        Ok(())
    }

    // Do not admit a file below a symlink or a differently spelled local folder.
    // The scanner skips links and would associate a spelling alias with another path.
    fn check_work_parents(&self, path: &str) -> Result<()> {
        for (i, _) in path.match_indices('/') {
            let parent = &path[..i];
            let full = self.work(parent);
            match full.symlink_metadata() {
                Ok(meta) if meta.is_dir() && self.local(parent)?.is_some() => {}
                Ok(_) => return Err(Error::NotFolder),
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn free_conflict_name(&self, path: &str, version: &Version) -> Result<String> {
        for attempt in 0..1024 {
            let name = conflict_name(path, version, attempt);
            if self.look(&name)?.is_none() && !self.work(&name).try_exists()? {
                return Ok(name);
            }
        }
        Err(Error::Exists)
    }

    fn copy_source(&self, source: &Path, target: PathBuf, mut progress: impl FnMut(u64, u64) -> bool, after_copy: impl FnOnce()) -> Result<(Temp, (u64, u64))> {
        let mut source_file = fs::File::options().read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32).open(source)?;
        let before = source_file.metadata()?;
        if !before.is_file() {
            return Err(if before.is_dir() { Error::IsFolder } else { Error::Io(io::ErrorKind::InvalidInput.into()) });
        }
        let size = before.len();
        // The readable copy, the sealed temporary file and the store's copy may all
        // exist at once. On Apple's file system the last two share their space.
        // Filesystem writes can still fail if free space changes.
        let sealed = if cfg!(target_vendor = "apple") { 1 } else { 2 };
        let needed = size.saturating_add(crypto::sealed_size(size).saturating_mul(sealed));
        if needed > self.core.disk_available() {
            return Err(Error::NoSpace);
        }
        let (tmp, mut file) = Temp::create(target)?;
        let mut input = io::Read::by_ref(&mut source_file).take(size.saturating_add(1));
        let mut buffer = vec![0; 256 * 1024];
        let mut copied = 0;
        loop {
            if self.core.tasks.stopping() || !progress(copied, size) {
                return Err(Error::Unavailable);
            }
            let count = input.read(&mut buffer)?;
            if count == 0 { break }
            file.write_all(&buffer[..count])?;
            copied += count as u64;
        }
        after_copy();
        if copied != size || !same_source(&before, &source_file.metadata()?)
            || !source.metadata().is_ok_and(|now| same_source(&before, &now))
        {
            return Err(Error::Io(io::Error::other("source changed during import")));
        }
        if before.permissions().mode() & 0o100 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        file.set_modified(before.modified()?)?;
        file.sync_all()?;
        Ok((tmp, (before.dev(), before.ino())))
    }

    pub(crate) async fn file_body(&self, path: &str) -> Result<FileBody> {
        validate(path, true)?;
        let _gate = self.core.mount_gate.read().await;
        self.require_readable()?;
        match self.indexed(path) {
            Some(Item::Remote { body, .. }) => Ok(body),
            Some(Item::Dir { .. }) => Err(Error::IsFolder),
            None => Err(Error::NotFound),
            Some(Item::Local { .. }) => unreachable!("indexed files have a body"),
        }
    }

    async fn read_body(&self, body: &FileBody, range: Range<u64>) -> Result<Vec<u8>> {
        let end = range.end.min(body.len());
        if range.start >= end {
            return Ok(Vec::new());
        }
        // Each round replaces a damaged copy. A part can lie in several.
        for _ in 0..8 {
            match self.core.read(body, range.start..end).await {
                Ok(data) => return Ok(data),
                Err(_) if self.core.mended(body).await => {}
                Err(_) => break,
            }
        }
        Err(Error::Unavailable)
    }
}

/// Whether something can have this path in a pool.
pub fn check_path(path: &str) -> Result<()> { validate(path, false) }

fn validate(path: &str, root: bool) -> Result<()> {
    if (root && path.is_empty()) || (path_ok(path) && !hidden(path)) {
        Ok(())
    } else {
        Err(Error::BadName)
    }
}

fn entry(tree: &Tree, node: &crate::index::Node) -> Entry {
    let (is_dir, size, version) = match &node.kind {
        Kind::Dir(_) => (true, 0, None),
        Kind::File(body) => (false, body.len(), Some(body.plain)),
    };
    // An import beside a busy work file uses the standard conflict spelling as
    // its record name. Index conflicts also have an explicit mapping in the tree.
    let is_conflict = !is_dir && (tree.conflicts.contains_key(&node.path)
        || node.name().rsplit_once(" (conflict ").is_some_and(|(_, suffix)| {
            suffix.split_once(')').is_some_and(|(hex, tail)| hex.len() == 8
                && hex.bytes().all(|b| b.is_ascii_hexdigit()) && (tail.is_empty() || tail.starts_with('.')))
        }));
    Entry { path: node.path.clone(), is_dir, size, modified_ms: node.mtime, version, is_conflict }
}

fn same_source(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    (a.dev(), a.ino(), a.len(), a.mtime(), a.mtime_nsec(), a.ctime(), a.ctime_nsec())
        == (b.dev(), b.ino(), b.len(), b.mtime(), b.mtime_nsec(), b.ctime(), b.ctime_nsec())
}

pub(crate) struct Temp(pub PathBuf);

impl Temp {
    pub(crate) fn create(path: PathBuf) -> io::Result<(Self, fs::File)> {
        let file = fs::File::options().write(true).create_new(true).mode(0o600).open(&path)?;
        Ok((Self(path), file))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use iroh::{RelayMode, SecretKey};
    use crate::{Discovery, Role, Saved, config::Config, layout, members::{Log, Ring, key_id}, node};

    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            let home = std::env::temp_dir().join(format!("puddle-files-{:016x}", rand::random::<u64>()));
            fs::create_dir(&home).unwrap();
            Self(home.canonicalize().unwrap())
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn init(home: &Path, role: Role) {
        let root = SecretKey::generate();
        let admin = Config::new(root.public(), "test".into(), "admin".into());
        let now = node::now_ms();
        let (mut log, key) = Log::create(&root, admin.as_device(), now).unwrap();
        if role == Role::Admin {
            admin.init(home, &log).unwrap();
            return;
        }
        let member = Config::new(root.public(), "test".into(), "member".into());
        log.add(&root, member.as_device(), role, now).unwrap();
        if role.trusted() {
            log.grant(&root, member.as_device().id, &Ring::from([(key_id(&key), key)]), now).unwrap();
        }
        member.init(home, &log).unwrap();
    }

    async fn open(home: &Path) -> Files {
        let work = layout::work(home).unwrap();
        let set = node::Settings::new(home.to_owned(), work, RelayMode::Disabled, Discovery::default(), Saved::default());
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        Files::new(node::start(Config::load_with(home, None).unwrap(), set, &mut stop).await.unwrap().unwrap())
    }

    async fn pool(home: &Home, role: Role) -> Files {
        let path = home.0.join("pool");
        init(&path, role);
        open(&path).await
    }

    async fn import_bytes(files: &Files, home: &Home, path: &str, bytes: &[u8], base: Option<Version>) -> Version {
        let source = home.0.join("source");
        fs::write(&source, bytes).unwrap();
        let version = files.import(&source, path, base).await.unwrap();
        assert_eq!(fs::read(source).unwrap(), bytes);
        version
    }

    #[tokio::test]
    async fn start_pool_exposes_files_without_a_mount() {
        let home = Home::new();
        let path = home.0.join("pool");
        init(&path, Role::Admin);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let (ready, mut started) = tokio::sync::mpsc::unbounded_channel();
        let options = crate::StartOptions {
            transient: false, control: false, mount: None, relay: RelayMode::Disabled, discovery: Discovery::default(), settings: Saved::default(),
        };
        let running = crate::start_pool(&path, options, stopped, |event| {
            if let crate::Event::FilesReady(files) = event {
                let _ = ready.send(files);
            }
        }, None);
        let using_files = async {
            let files = tokio::time::timeout(Duration::from_secs(10), started.recv()).await.unwrap().unwrap();
            files.make_dir("folder").await.unwrap();
            assert!(files.stat("folder").await.unwrap().is_dir);
            stop.send(true).unwrap();
            files
        };
        let (result, files) = tokio::join!(running, using_files);
        result.unwrap();
        // Nothing would save a change made now.
        assert!(matches!(files.make_dir("late").await, Err(Error::Unavailable)));
        assert!(matches!(files.rename("folder", "late").await, Err(Error::Unavailable)));
        assert!(matches!(files.stat("folder").await, Err(Error::Unavailable)));
    }

    #[tokio::test]
    async fn imports_ranges_exports_and_paginates() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        files.make_dir("folder").await.unwrap();
        for (i, size) in [0, 1, 65_535, 65_536, 65_537, 3_300_001].into_iter().enumerate().rev() {
            let path = format!("folder/{i}");
            let bytes: Vec<_> = (0..size).map(|i| ((i * 31) % 251) as u8).collect();
            let version = import_bytes(&files, &home, &path, &bytes, None).await;
            let stat = files.stat(&path).await.unwrap();
            assert_eq!(stat.version, Some(version));
            assert_eq!(stat.size, size as u64);
            assert_eq!(files.read(&path, 0..u64::MAX).await.unwrap(), bytes);
            let start = size.min(65_533);
            let end = size.min(66_022);
            assert_eq!(files.read(&path, start as u64..end as u64).await.unwrap(), bytes[start..end]);
        }
        let first = files.list("folder", None, 2).await.unwrap();
        assert_eq!(first.iter().map(|item| item.path.as_str()).collect::<Vec<_>>(), ["folder/0", "folder/1"]);
        let rest = files.list("folder", Some("1"), 6).await.unwrap();
        assert_eq!(rest.iter().map(|item| item.path.as_str()).collect::<Vec<_>>(), ["folder/2", "folder/3", "folder/4", "folder/5"]);
        assert!(files.list("folder", Some("5"), 2).await.unwrap().is_empty());
        let dest = home.0.join("export");
        let mut progress = Vec::new();
        files.export("folder/5", &dest, |n, total| progress.push((n, total))).await.unwrap();
        assert_eq!(progress[0], (0, 3_300_001));
        assert_eq!(progress.last(), Some(&(3_300_001, 3_300_001)));
        assert_eq!(fs::read(&dest).unwrap(), files.read("folder/5", 0..u64::MAX).await.unwrap());
        let race = home.0.join("race");
        let result = files.export("folder/1", &race, |n, _| {
            if n == 0 { fs::write(&race, b"other").unwrap(); }
        }).await;
        assert!(matches!(result, Err(Error::Exists)));
        assert_eq!(fs::read(race).unwrap(), b"other");
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn import_keeps_newer_version_when_base_changed() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        let base = import_bytes(&files, &home, "draft", b"base", None).await;
        let newer = import_bytes(&files, &home, "draft", b"newer", Some(base)).await;
        let incoming = import_bytes(&files, &home, "draft", b"offline edit", Some(base)).await;
        let items = files.list("", None, 10).await.unwrap();
        assert_eq!(items.len(), 2, "a stale import must leave both versions visible");
        assert_eq!(items.iter().filter(|item| item.is_conflict).count(), 1);
        for (version, bytes) in [(newer, &b"newer"[..]), (incoming, &b"offline edit"[..])] {
            let item = items.iter().find(|item| item.version == Some(version)).unwrap();
            assert_eq!(files.read(&item.path, 0..100).await.unwrap(), bytes);
        }
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn asking_again_before_publication_adds_no_second_copy() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        let base = import_bytes(&files, &home, "draft", b"base", None).await;
        let source = home.0.join("source");
        fs::write(&source, b"edit").unwrap();
        let dated = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        fs::File::options().write(true).open(&source).unwrap().set_modified(dated).unwrap();
        // Publication fails while something else has the index's name.
        let (index, good) = (files.core.set.home.join("index.json"), files.core.set.home.join("good"));
        fs::rename(&index, &good).unwrap();
        fs::create_dir(&index).unwrap();
        for _ in 0..2 {
            let import = files.import(&source, "draft", Some(base));
            assert!(tokio::time::timeout(Duration::from_secs(1), import).await.is_err());
        }
        fs::remove_dir(&index).unwrap();
        fs::rename(&good, &index).unwrap();
        let version = files.import(&source, "draft", Some(base)).await.unwrap();
        let items = files.list("", None, 10).await.unwrap();
        assert_eq!(items.len(), 1, "the same edit was added twice");
        assert_eq!((items[0].version, items[0].modified_ms), (Some(version), 1_000_000_000_000));
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn delete_keeps_newer_version_when_base_changed() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        let base = import_bytes(&files, &home, "draft", b"base", None).await;
        let newer = import_bytes(&files, &home, "draft", b"newer", Some(base)).await;
        files.delete("draft", Some(base)).await.unwrap();
        assert_eq!(files.read("draft", 0..100).await.unwrap(), b"newer", "a stale delete must keep the newer version");
        files.delete("draft", Some(newer)).await.unwrap();
        assert!(matches!(files.stat("draft").await, Err(Error::NotFound)));
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn leaves_a_work_file_in_place_and_renames_over_a_published_file() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        let base = import_bytes(&files, &home, "draft", b"base", None).await;
        let work = files.work("draft");
        fs::write(&work, b"in-progress edit").unwrap();
        let incoming = import_bytes(&files, &home, "draft", b"incoming", Some(base)).await;
        assert_eq!(fs::read(&work).unwrap(), b"in-progress edit");
        let conflict = files.list("", None, 10).await.unwrap().into_iter().find(|item| item.is_conflict).unwrap();
        assert_eq!(conflict.version, Some(incoming));
        import_bytes(&files, &home, "target", b"old target", None).await;
        assert!(matches!(files.rename_new(&conflict.path, "target").await, Err(Error::Exists)));
        assert_eq!(files.read("target", 0..100).await.unwrap(), b"old target");
        files.rename(&conflict.path, "target").await.unwrap();
        assert_eq!(files.read("target", 0..100).await.unwrap(), b"incoming");
        assert!(matches!(files.stat(&conflict.path).await, Err(Error::NotFound)));
        let clean = import_bytes(&files, &home, "source-in-work", b"kept in work", None).await;
        let work_source = files.work("source-in-work");
        let source_inode = fs::metadata(&work_source).unwrap().ino();
        assert_eq!(files.import(&work_source, "source-in-work", Some(clean)).await.unwrap(), clean);
        assert_eq!(fs::metadata(&work_source).unwrap().ino(), source_inode);
        assert_eq!(fs::read(&work_source).unwrap(), b"kept in work");
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn reports_path_space_and_io_errors() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        files.make_dir("dir").await.unwrap();
        files.make_dir("dir/child").await.unwrap();
        assert!(matches!(files.make_dir("dir").await, Err(Error::Exists)));
        assert!(matches!(files.delete("dir", None).await, Err(Error::NotEmpty)));
        assert!(matches!(files.read("dir", 0..1).await, Err(Error::IsFolder)));
        assert!(matches!(files.stat("missing").await, Err(Error::NotFound)));
        for name in ["../escape", "dir/.DS_Store", "dir//child", "/"] {
            assert!(matches!(files.make_dir(name).await, Err(Error::BadName)));
        }
        {
            let _gate = files.core.mount_gate.write().await;
            assert!(matches!(files.move_item("dir", ".Trash"), Err(Error::CrossDevice)));
        }
        import_bytes(&files, &home, "file", b"test", None).await;
        assert!(matches!(files.list("file", None, 1).await, Err(Error::NotFolder)));
        assert!(matches!(files.rename("dir", "file").await, Err(Error::NotFolder)));
        assert!(matches!(files.rename("file", "dir").await, Err(Error::IsFolder)));
        let source = home.0.join("source");
        let tmp = home.0.join("tmp-copy");
        let result = files.copy_source(&source, tmp.clone(), |_, _| true, || fs::write(&source, b"EDIT").unwrap());
        assert!(matches!(result, Err(Error::Io(e)) if e.to_string() == "source changed during import"));
        assert!(!tmp.exists());
        assert_eq!(fs::read(&source).unwrap(), b"EDIT");
        fs::OpenOptions::new().write(true).open(&source).unwrap().set_len(files.core.disk_available()).unwrap();
        assert!(matches!(files.import(&source, "large", None).await, Err(Error::NoSpace)));
        assert!(matches!(files.stat("large").await, Err(Error::NotFound)));
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn names_follow_the_work_filesystem_without_overwriting_aliases() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        for (first, other) in [("Case", "case"), ("café", "cafe\u{301}")] {
            let version = import_bytes(&files, &home, first, b"first", None).await;
            let source = home.0.join("source");
            fs::write(&source, b"other").unwrap();
            if files.work(other).symlink_metadata().is_ok() {
                assert!(matches!(files.import(&source, other, None).await, Err(Error::Exists)));
            } else {
                assert_ne!(files.import(&source, other, None).await.unwrap(), version);
            }
            assert_eq!(files.read(first, 0..100).await.unwrap(), b"first");
        }
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn reader_cannot_change_the_pool_and_storage_cannot_read_it() {
        let reader = Home::new();
        let files = pool(&reader, Role::Reader).await;
        assert!(files.stat("").await.unwrap().is_dir);
        assert!(matches!(files.make_dir("folder").await, Err(Error::ReadOnly)));
        assert!(matches!(files.import(&reader.0, "folder", None).await, Err(Error::ReadOnly)));
        assert!(matches!(files.rename("a", "b").await, Err(Error::ReadOnly)));
        assert!(matches!(files.delete("a", Some([0; 32])).await, Err(Error::ReadOnly)));
        files.core.stop(std::time::Instant::now()).await;
        let storage = Home::new();
        let files = pool(&storage, Role::Storage).await;
        assert!(matches!(files.stat("").await, Err(Error::Unavailable)));
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn deleting_many_files_pauses_the_library_too() {
        let home = Home::new();
        let files = pool(&home, Role::Admin).await;
        let source = home.0.join("source");
        fs::write(&source, b"test").unwrap();
        let mut imports = tokio::task::JoinSet::new();
        for i in 0..101 {
            let (files, source) = (files.clone(), source.clone());
            imports.spawn(async move { files.import(&source, &format!("file-{i}"), None).await.unwrap() });
        }
        while let Some(result) = imports.join_next().await {
            result.unwrap();
        }
        let version = files.stat("file-0").await.unwrap().version;
        for i in 0..100 {
            files.delete(&format!("file-{i}"), version).await.unwrap();
        }
        assert!(matches!(files.delete("file-100", version).await, Err(Error::DeletesPaused)));
        assert_eq!(files.read("file-100", 0..4).await.unwrap(), b"test");
        files.core.stop(std::time::Instant::now()).await;
    }

    #[tokio::test]
    async fn restart_before_import_publication_replays_against_the_original_base() {
        const CRASH: &str = "PUDDLE_TEST_IMPORT_CRASH";
        if let Some(home) = std::env::var_os(CRASH) {
            let home = PathBuf::from(home);
            let files = open(&home).await;
            let source = home.join("source");
            fs::write(&source, b"before").unwrap();
            let version = files.import(&source, "draft", None).await.unwrap();
            fs::write(&source, b"after").unwrap();
            fs::write(home.join("crash-before-index"), b"").unwrap();
            files.import(&source, "draft", Some(version)).await.unwrap();
            panic!("publication did not hit the crash point");
        }
        let home = Home::new();
        let path = home.0.join("pool");
        init(&path, Role::Admin);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "files::tests::restart_before_import_publication_replays_against_the_original_base"])
            .env(CRASH, &path).env("HOME", &home.0).status().unwrap();
        assert_eq!(status.code(), Some(79));
        let before = fs::read(path.join("index.json")).unwrap();
        let files = open(&path).await;
        assert_eq!(files.read("draft", 0..10).await.unwrap(), b"before");
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if files.read("draft", 0..10).await.unwrap() == b"after"
                    && fs::read(path.join("index.json")).unwrap() != before
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await.unwrap();
        assert_eq!(files.list("", None, 10).await.unwrap().len(), 1);
        files.core.stop(std::time::Instant::now()).await;
    }
}
