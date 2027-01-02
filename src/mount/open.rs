// SPDX-License-Identifier: MPL-2.0
//! Open files, for the kernels that say which files are open: FUSE on Linux and FSKit on
//! macOS. They keep working after they are renamed, replaced or deleted, and readers keep
//! seeing the version they opened.
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use tokio::sync::RwLockReadGuard;
use nfs3_server::{
    nfs3_types::nfs3::{fattr3, nfsstat3, nfstime3, sattr3, set_mode3, set_mtime, set_size3},
    vfs::{FileHandleU64, NfsFileSystem, NfsReadFileSystem},
};
use nfsstat3::*;

use super::{Item, Puddle, Res, Type, error, read_at};
use crate::index::FileBody;

/// How many closed files keep the version they were opened at. A kernel that never says
/// what it forgot must not make them more.
const KEPT: usize = 256;

struct Open {
    what: Opened,
    /// None once it is closed and only kept: see `Files::kept`.
    count: usize,
    /// What it held has been noted, so further writes need not ask.
    noted: bool,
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
    pub fs: Puddle,
    /// Open files by inode.
    open: Mutex<HashMap<u64, Open>>,
    /// Files that were closed after the pool came to show another version under their name,
    /// oldest first. A kernel can still read and write one for a program that mapped it, and
    /// that must go on meaning the version that was opened. They stay in `open` until the
    /// kernel forgets them. Taken after `open`.
    kept: Mutex<VecDeque<u64>>,
}

pub(super) fn id(ino: u64) -> FileHandleU64 {
    FileHandleU64::new(ino)
}

impl Files {
    pub fn new(fs: Puddle) -> Self {
        Self { fs, open: Default::default(), kept: Default::default() }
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

    fn open_local(&self, path: &Path) -> Res<Arc<File>> {
        let file = File::options().read(true).write(true).open(path).map_err(error)?;
        self.pin(&file, true);
        Ok(Arc::new(file))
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
            Item::Local { path, .. } => Opened::Local(self.open_local(&path)?),
            Item::Remote { body, mtime } => {
                self.fs.freeze(ino, body.plain);
                Opened::Remote(body, mtime)
            }
        };
        open.insert(ino, Open { what, count: 1, noted: false });
        Ok(())
    }

    pub fn release(&self, ino: u64) {
        let mut open = self.open.lock().unwrap();
        let Some(o) = open.get_mut(&ino).filter(|o| o.count > 0) else { return };
        o.count -= 1;
        if o.count > 0 {
            return;
        }
        if matches!(o.what, Opened::Remote(..)) && self.fs.parted(ino) {
            let mut kept = self.kept.lock().unwrap();
            kept.retain(|k| *k != ino);
            kept.push_back(ino);
            while kept.len() > KEPT {
                let old = kept.pop_front().unwrap_or(ino);
                if open.get(&old).is_some_and(|o| o.count == 0) {
                    open.remove(&old);
                    self.fs.thaw(old);
                }
            }
            return;
        }
        match open.remove(&ino) {
            Some(Open { what: Opened::Local(file), .. }) => self.pin(&file, false),
            _ => self.fs.thaw(ino),
        }
    }

    /// Whether the file is open, and not only kept after it was closed.
    #[cfg(any(test, target_os = "macos"))]
    pub fn is_open(&self, ino: u64) -> bool {
        self.open.lock().unwrap().get(&ino).is_some_and(|o| o.count > 0)
    }

    /// The kernel has let go of a file, and will not ask for it by this id again.
    pub fn forget(&self, ino: u64) {
        let mut open = self.open.lock().unwrap();
        if open.get(&ino).is_some_and(|o| o.count == 0) {
            open.remove(&ino);
            self.fs.thaw(ino);
            self.kept.lock().unwrap().retain(|k| *k != ino);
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

    /// The file to change, fetched into the work folder on the first change. The guard
    /// keeps it there, and keeps sharing from getting in before the change.
    async fn editable(&self, ino: u64, empty: bool) -> Res<(Arc<File>, RwLockReadGuard<'_, ()>)> {
        loop {
            let staged = match self.opened(ino) {
                Some(Opened::Local(file)) => return Ok((file, self.fs.mutation().await?)),
                // What it writes is a change to the version it opened.
                Some(Opened::Remote(body, mtime)) => self.fs.edit_opened(ino, &body, mtime, empty).await,
                None => self.fs.edit(ino, empty).await,
            };
            let (path, guard) = match staged {
                Err(NFS3ERR_JUKEBOX) => continue,
                r => r?,
            };
            let mut open = self.open.lock().unwrap();
            // Closed already, and written for a program that had mapped it. From here on it is
            // a file in the work folder like any other.
            if open.get(&ino).is_some_and(|o| o.count == 0) {
                open.remove(&ino);
                self.fs.thaw(ino);
            }
            match open.get_mut(&ino) {
                Some(Open { what: Opened::Local(file), .. }) => return Ok((file.clone(), guard)),
                Some(o) => {
                    let file = self.open_local(&path)?;
                    o.what = Opened::Local(file.clone());
                    self.fs.thaw(ino);
                    return Ok((file, guard));
                }
                None => return Ok((File::options().write(true).open(path).map(Arc::new).map_err(error)?, guard)),
            }
        }
    }

    /// Ask to change what a file holds, unless that was done since it was opened. This comes
    /// before `editable`, which can already empty the file.
    fn ask(&self, ino: u64) -> Res<bool> {
        if self.open.lock().unwrap().get(&ino).is_some_and(|o| o.noted) {
            return Ok(false);
        }
        // One that was deleted while open is nobody else's any more.
        if let Ok((path, _)) = self.fs.node(ino) {
            self.fs.files.may_overwrite(&path)?;
        }
        Ok(true)
    }

    /// The caller holds the mount gate, so sharing cannot get in before the change.
    fn note(&self, ino: u64, asked: bool) {
        if !asked {
            return;
        }
        if let Ok((path, _)) = self.fs.node(ino) {
            self.fs.core.overwriting(&path);
        }
        if let Some(o) = self.open.lock().unwrap().get_mut(&ino) {
            o.noted = true;
        }
    }

    pub async fn write(&self, ino: u64, offset: u64, data: &[u8]) -> Res<()> {
        let asked = self.ask(ino)?;
        let (file, _guard) = self.editable(ino, false).await?;
        self.note(ino, asked);
        file.write_all_at(data, offset).map_err(error)
    }

    pub async fn resize(&self, ino: u64, size: u64) -> Res<()> {
        let asked = self.ask(ino)?;
        let (file, _guard) = self.editable(ino, size == 0).await?;
        self.note(ino, asked);
        file.set_len(size).map_err(error)
    }

    pub async fn setattr(&self, ino: u64, set: Changes) -> Res<fattr3> {
        if let Some(size) = set.size {
            self.resize(ino, size).await?;
        }
        let mtime = set.mtime;
        if let Some(Opened::Remote(body, _)) = self.opened(ino)
            && set.mode.is_some_and(|mode| (mode & 0o100 != 0) != body.exec)
        {
            // The only part of a mode that is shared. It is changed on the version that is open.
            drop(self.editable(ino, false).await?);
        }
        let frozen = matches!(self.opened(ino), Some(Opened::Remote(..)));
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
                // A time alone is not worth a version, also where the name shows another by now.
                if frozen && matches!(e, NFS3ERR_STALE) {
                    break;
                }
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use nfs3_server::nfs3_types::nfs3::filename3;

    use super::*;
    use crate::{Discovery, config::Config, members::Log, node::{self, Settings, overwrites::Undone}};

    const POOL: usize = 130;

    async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !done().await {
            assert!(Instant::now() < end, "gave up waiting until {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn name(name: &str) -> filename3<'static> {
        filename3::from(name.as_bytes().to_vec())
    }

    async fn find(files: &Files, path: &str) -> Res<u64> {
        let mut found = files.fs.root_dir();
        for part in path.split('/') {
            found = files.fs.lookup(&found, &name(part)).await?;
        }
        Ok(found.as_u64())
    }

    async fn create(files: &Files, path: &str) -> Res<u64> {
        let (dir, new) = match path.rsplit_once('/') {
            Some((dir, new)) => (id(find(files, dir).await?), new),
            None => (files.fs.root_dir(), path),
        };
        Ok(files.fs.create(&dir, &name(new), sattr3::default()).await?.0.as_u64())
    }

    /// As a program does that opens a file, empties it and writes.
    async fn save(files: &Files, name: &str, text: &str) -> Res<()> {
        let ino = match find(files, name).await {
            Ok(ino) => ino,
            Err(_) => create(files, name).await?,
        };
        files.open(ino).await?;
        let result = async {
            files.resize(ino, 0).await?;
            files.write(ino, 0, text.as_bytes()).await
        }.await;
        files.release(ino);
        result
    }

    async fn rename(files: &Files, from: &str, to: &str) -> Res<()> {
        let (from, to) = (filename3::from(from.as_bytes().to_vec()), filename3::from(to.as_bytes().to_vec()));
        let root = files.fs.root_dir();
        files.fs.rename(&root, &from, &root, &to).await
    }

    async fn text(files: &Files, name: &str) -> Option<String> {
        let ino = find(files, name).await.ok()?;
        Some(String::from_utf8(files.read(ino, 0, 100).await.ok()?.to_vec()).unwrap())
    }

    /// A pool of the files that are in `home/work`.
    async fn pool(home: &Path) -> (Arc<crate::node::Core>, Files, impl Sized + use<>) {
        let root = iroh::SecretKey::generate();
        let cfg = Config::new(root.public(), "test".into(), "mac".into());
        let (log, _) = Log::create(&root, cfg.as_device(), node::now_ms()).unwrap();
        cfg.init(&home.join("home"), &log).unwrap();
        std::fs::create_dir(home.join("home/tmp")).unwrap();
        let set = Settings::new(home.join("home"), home.join("work"), iroh::RelayMode::Disabled,
            Discovery::default(), crate::settings::Saved::default());
        let (tx, mut stop) = tokio::sync::watch::channel(false);
        let core = node::start(cfg, set, &mut stop).await.unwrap().unwrap();
        (core.clone(), Files::new(Puddle::new(core, 501, 20)), (tx, stop))
    }

    /// A pool in which these files are shared, and no longer in the work folder.
    async fn shared(name: &str, texts: &[(&str, &str)]) -> (std::path::PathBuf, Arc<crate::node::Core>, Files, impl Sized + use<>) {
        let home = std::env::temp_dir().join(format!("puddle-{name}-{}", rand::random::<u64>()));
        std::fs::create_dir_all(home.join("work")).unwrap();
        for (name, text) in texts {
            std::fs::write(home.join("work").join(name), text).unwrap();
        }
        let (core, files, stop) = pool(&home).await;
        eventually("all files are shared", async || {
            core.with_tree(|t| t.file_count()) == texts.len() && core.unshared().await.unwrap() == 0 && core.saved().await
        }).await;
        for (name, _) in texts {
            core.drop_staged(name).unwrap();
        }
        (home, core, files, stop)
    }

    /// What each name in the pool's folder holds.
    async fn all(files: &Files) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for name in files.fs.children("").unwrap().into_keys() {
            let text = text(files, &name).await.unwrap();
            out.push((name, text));
        }
        out
    }

    /// The same, once all of `want` are among it. A copy that was shared as the losing side of
    /// a conflict hides the other side at its name until the next scan clears it away.
    async fn all_with(files: &Files, want: &[&str]) -> Vec<(String, String)> {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let found = all(files).await;
            if want.iter().all(|want| found.iter().any(|(_, text)| text == want)) || Instant::now() > end {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_that_was_open_when_another_version_arrived_is_edited_apart() {
        let texts = [("part", "one two"), ("whole", "one two"), ("log", "one\n"), ("both", "one two"), ("gone", "one two")];
        let (home, core, files, _stop) = shared("apart", &texts).await;
        let mut old = Vec::new();
        for (name, text) in texts {
            let ino = find(&files, name).await.unwrap();
            files.open(ino).await.unwrap();
            assert_eq!(files.read(ino, 0, 100).await.unwrap(), text);
            old.push(ino);
        }
        for (name, _) in &texts[..4] {
            core.arrive(name, core.shown(name).1, format!("theirs in {name}").as_bytes()).await;
        }
        core.delete("gone");

        // Who opens it from now on gets what the pool shows, under an id of its own.
        for ((name, was), ino) in texts[..4].iter().zip(&old) {
            let new = find(&files, name).await.unwrap();
            assert_ne!(new, *ino, "{name}");
            files.open(new).await.unwrap();
            assert_eq!(files.read(new, 0, 100).await.unwrap(), format!("theirs in {name}"));
            files.release(new);
            assert_eq!(files.read(*ino, 0, 100).await.unwrap(), *was, "{name} as it was opened");
            assert_eq!(files.getattr(*ino).unwrap().size, was.len() as u64);
        }
        assert!(find(&files, "gone").await.is_err());

        // A part of it, all of it, and an addition to its end.
        files.write(old[0], 4, b"2").await.unwrap();
        files.resize(old[1], 0).await.unwrap();
        files.write(old[1], 0, b"mine").await.unwrap();
        files.write(old[2], 4, b"two\n").await.unwrap();
        // Here somebody else is already changing what arrived.
        let new = find(&files, "both").await.unwrap();
        files.open(new).await.unwrap();
        files.write(new, 0, b"T").await.unwrap();
        files.write(old[3], 0, b"O").await.unwrap();
        files.release(new);
        // The other device deleted it. The change brings it back.
        files.write(old[4], 0, b"ONE").await.unwrap();
        for ino in old {
            files.release(ino);
        }

        let want = |name: &str, mine: &str| [format!("theirs in {name}"), mine.to_string()];
        let check = |found: &[(String, String)], name: &str, mine: &str| {
            let mut texts: Vec<_> = found.iter().filter(|(n, _)| n.starts_with(name)).map(|(_, t)| t.clone()).collect();
            texts.sort();
            let mut want = want(name, mine).to_vec();
            want.sort();
            assert_eq!(texts, want, "{name} in {found:?}");
        };
        // Until it is shared, a file being changed hides what arrived at its name.
        eventually("the changes are shared", async || core.unshared().await.unwrap() == 0 && core.saved().await).await;
        let found = all_with(&files, &["theirs in part", "theirs in whole", "theirs in log", "Theirs in both"]).await;
        check(&found, "part", "one 2wo");
        check(&found, "whole", "mine");
        check(&found, "log", "one\ntwo\n");
        assert!(found.contains(&("gone".into(), "ONE two".into())), "{found:?}");
        let mut both: Vec<_> = found.iter().filter(|(n, _)| n.starts_with("both")).map(|(_, t)| t.as_str()).collect();
        both.sort();
        assert_eq!(both, ["One two", "Theirs in both"]);
        assert_eq!(found.len(), 9, "{found:?}");
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_file_keeps_its_version_until_the_kernel_forgets_it() {
        let texts = [("read", "one two"), ("mapped", "one two"), ("unseen", "one two"), ("same", "one two")];
        let (home, core, files, _stop) = shared("kept", &texts).await;
        let mut old = Vec::new();
        for (name, _) in texts {
            let ino = find(&files, name).await.unwrap();
            files.open(ino).await.unwrap();
            old.push(ino);
        }
        for (name, _) in &texts[..3] {
            core.arrive(name, core.shown(name).1, format!("theirs in {name}").as_bytes()).await;
        }
        // Nobody looks at the third name before its file is closed.
        for ((name, _), ino) in texts[..2].iter().zip(&old) {
            assert_ne!(find(&files, name).await.unwrap(), *ino);
        }
        for ino in &old {
            files.release(*ino);
        }
        // A kernel still reads and writes pages for a program that mapped the file.
        for ino in &old[..3] {
            assert_eq!(files.read(*ino, 0, 100).await.unwrap(), "one two");
            assert_eq!(files.getattr(*ino).unwrap().size, 7);
            assert!(!files.is_open(*ino));
        }
        assert_ne!(find(&files, "unseen").await.unwrap(), old[2]);
        files.write(old[1], 4, b"2").await.unwrap();
        files.write(old[2], 4, b"2").await.unwrap();
        files.forget(old[0]);
        assert!(matches!(files.read(old[0], 0, 100).await, Err(NFS3ERR_STALE)));
        // Nothing is held for one that was closed as its name shows it, or written since.
        assert!(old.iter().all(|ino| files.opened(*ino).is_none()));
        assert!(files.fs.frozen.lock().unwrap().open.is_empty());

        eventually("the changes are shared", async || core.unshared().await.unwrap() == 0 && core.saved().await).await;
        let found = all_with(&files, &["theirs in read", "theirs in mapped", "theirs in unseen"]).await;
        let of = |name: &str| {
            let mut texts: Vec<_> = found.iter().filter(|(n, _)| n.starts_with(name)).map(|(_, t)| t.as_str()).collect();
            texts.sort();
            texts
        };
        assert_eq!(of("read"), ["theirs in read"]);
        assert_eq!(of("mapped"), ["one 2wo", "theirs in mapped"]);
        assert_eq!(of("unseen"), ["one 2wo", "theirs in unseen"]);
        assert_eq!(of("same"), ["one two"]);
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    /// A pool as Linux can make it, on a disk that takes the names of each pair for one.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread")]
    async fn names_that_the_disk_takes_for_one_stay_apart() {
        let (nfc, nfd) = ("caf\u{e9}", "cafe\u{301}");
        let (home, core, files, _stop) = shared("spelling", &[("README.md", "upper"), (nfc, "composed")]).await;
        let quiet = async || core.unshared().await.unwrap() == 0 && core.saved().await;
        // Written in the other way, a name means the file that is there.
        let composed = find(&files, nfc).await.unwrap();
        assert_eq!(find(&files, nfd).await, Ok(composed));
        assert!(matches!(create(&files, nfd).await, Err(NFS3ERR_EXIST)));
        core.arrive("Readme.md", None, b"lower").await;
        core.arrive(nfd, None, b"decomposed").await;
        core.arrive("Docs/f", None, b"in Docs").await;
        // Left in the work folder by a folder of another spelling.
        std::fs::create_dir(home.join("work/docs")).unwrap();
        std::fs::write(home.join("work/docs/.DS_Store"), "").unwrap();
        // A file cannot take the folder's place, and must not respell it on the way.
        assert!(matches!(create(&files, "DOCS").await, Err(NFS3ERR_EXIST)));
        let spelled = |name: &str| std::fs::read_dir(home.join("work")).unwrap().flatten().any(|e| e.file_name() == name);
        assert!(spelled("docs"), "the folder was renamed for a file that was then refused");
        let read = async |want: &[(&str, &str)]| {
            for (name, want) in want {
                assert_eq!(text(&files, name).await.as_deref(), Some(*want), "{name}");
            }
        };
        read(&[("README.md", "upper"), ("Readme.md", "lower"), (nfc, "composed"), (nfd, "decomposed"), ("Docs/f", "in Docs")]).await;
        assert_ne!(find(&files, nfd).await, Ok(composed));

        // One is being changed. Saving the other must not go through its file.
        let upper = find(&files, "README.md").await.unwrap();
        files.open(upper).await.unwrap();
        files.write(upper, 0, b"UPPER").await.unwrap();
        save(&files, "new", "LOWER").await.unwrap();
        {
            let _gate = core.mount_gate.write().await;
            assert!(matches!(files.fs.files.move_item("new", "Readme.md"), Err(crate::files::Error::Unavailable)));
            assert!(matches!(files.fs.files.add("readme.md", false, false), Err(crate::files::Error::Unavailable)));
        }
        read(&[("README.md", "UPPER"), ("Readme.md", "lower"), ("new", "LOWER")]).await;
        files.release(upper);
        eventually("the change is shared", quiet).await;
        rename(&files, "new", "Readme.md").await.unwrap();
        read(&[("README.md", "UPPER"), ("Readme.md", "LOWER")]).await;
        // And one that is changed in place.
        eventually("the change is shared", quiet).await;
        save(&files, "README.md", "upper again").await.unwrap();
        eventually("the change is shared", quiet).await;
        save(&files, nfd, "decomposed again").await.unwrap();
        eventually("the change is shared", quiet).await;
        save(&files, nfc, "composed again").await.unwrap();
        // In a folder whose other spelling is in the work folder.
        save(&files, "Docs/f", "in Docs again").await.unwrap();
        save(&files, "Docs/new", "new in Docs").await.unwrap();
        for _ in 0..2 {
            read(&[
                ("README.md", "upper again"), ("Readme.md", "LOWER"), (nfc, "composed again"), (nfd, "decomposed again"),
                ("Docs/f", "in Docs again"), ("Docs/new", "new in Docs"),
            ]).await;
            assert!(find(&files, "docs/f").await.is_err() && find(&files, "docs/new").await.is_err());
            eventually("the changes are shared", quiet).await;
        }
        // A folder of which all is shared gives way to a file, once nothing else is in it.
        assert!(spelled("Docs"));
        assert!(matches!(create(&files, "docs").await, Err(NFS3ERR_EXIST)));
        std::fs::remove_file(home.join("work/Docs/.DS_Store")).unwrap();
        save(&files, "docs", "a file").await.unwrap();
        assert!(spelled("docs"));
        read(&[("docs", "a file"), ("Docs/f", "in Docs again"), ("Docs/new", "new in Docs")]).await;
        eventually("the change is shared", quiet).await;
        assert_eq!(core.with_tree(|t| t.file_count()), 7);

        // With the file where the disk would have the folder, what is in the folder is in
        // the pool alone, and is deleted and cleared away there.
        core.arrive("Docs/sub/y", None, b"y").await;
        let dir = async |path: &str| id(find(&files, path).await.unwrap());
        files.fs.remove(&dir("Docs/sub").await, &name("y")).await.unwrap();
        files.fs.remove(&dir("Docs").await, &name("sub")).await.unwrap();
        {
            let _gate = core.mount_gate.write().await;
            core.drop_staged("Docs/f").unwrap();
        }
        // The file cannot go into the folder, which on this disk is the file itself.
        let root = files.fs.root_dir();
        assert!(matches!(files.fs.rename(&root, &name("docs"), &dir("Docs").await, &name("x")).await, Err(NFS3ERR_NOTDIR)));
        read(&[("docs", "a file"), ("Docs/f", "in Docs again")]).await;

        // A file takes the name of its own folder, whose copy of it is in the way.
        core.arrive("Pics/other", None, b"other").await;
        save(&files, "Pics/x", "x").await.unwrap();
        eventually("the change is shared", quiet).await;
        assert!(home.join("work/Pics/x").exists());
        files.fs.rename(&dir("Pics").await, &name("x"), &root, &name("pics")).await.unwrap();
        read(&[("pics", "x"), ("Pics/other", "other")]).await;
        assert!(find(&files, "Pics/x").await.is_err());
        assert_eq!(core.with_tree(|t| t.file_count()), 9);
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_folder_is_not_renamed_to_where_its_files_have_no_path() {
        let (home, core, files, _stop) = shared("long", &[("other", "other")]).await;
        // 19 bytes short of the longest path that a pool holds.
        let rest = format!("/{0}/{0}/{0}/{0}", "n".repeat(250));
        core.arrive(&format!("a{rest}"), None, b"deep").await;
        core.arrive("a/near", None, b"near").await;
        save(&files, "a/new", "new").await.unwrap();
        assert!(matches!(rename(&files, "a", &"b".repeat(21)).await, Err(NFS3ERR_NAMETOOLONG)));
        assert_eq!(text(&files, &format!("a{rest}")).await.as_deref(), Some("deep"));
        assert_eq!(text(&files, "a/new").await.as_deref(), Some("new"));
        let fits = "b".repeat(20);
        rename(&files, "a", &fits).await.unwrap();
        for (name, want) in [(rest.as_str(), "deep"), ("/near", "near"), ("/new", "new")] {
            assert_eq!(text(&files, &format!("{fits}{name}")).await.as_deref(), Some(want));
        }
        assert_eq!(core.with_tree(|t| t.file_count()), 3);

        // A Mac's disk counts the work folder's own path too. The pool could hold this one.
        if cfg!(target_os = "macos") {
            let deep = format!("/{0}/{0}/{0}", "n".repeat(250));
            core.arrive(&format!("c{deep}/near"), None, b"near").await;
            save(&files, &format!("c{deep}/new"), "new").await.unwrap();
            let long = "d".repeat(200);
            assert!(crate::index::path_ok(&format!("{long}{deep}/new")));
            assert!(matches!(rename(&files, "c", &long).await, Err(NFS3ERR_NAMETOOLONG)));
            assert_eq!(text(&files, &format!("c{deep}/new")).await.as_deref(), Some("new"));
            eventually("the new file is shared", async || core.unshared().await.is_ok_and(|n| n == 0) && core.saved().await).await;
            assert_eq!(core.with_tree(|t| t.file_count()), 6);
        }
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_written_without_opening_it_stays_until_the_write_is_made() {
        let texts = [("a", "old"), ("b", "old"), ("c", "old")];
        let (home, core, files, _stop) = shared("unopened", &texts).await;
        let files = Arc::new(files);
        for (name, _) in texts {
            let ino = find(&files, name).await.unwrap();
            // Holds up the copy on its way into the work folder until the other is in line.
            let held = core.mount_gate.read().await;
            let writer = tokio::spawn({
                let files = files.clone();
                async move { files.write(ino, 0, b"new").await }
            });
            eventually("the copy waits", async || core.mount_gate.try_read().is_err()).await;
            // As when the copy is cleared away: once before the write looks, once right after.
            let clearer = tokio::spawn({
                let core = core.clone();
                async move {
                    let gate = core.mount_gate.write().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    drop(gate);
                    let _gate = core.mount_gate.write().await;
                    core.drop_staged(name).is_ok()
                }
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(held);
            writer.await.unwrap().unwrap();
            assert!(!clearer.await.unwrap(), "{name} was cleared away under its writer");
            assert_eq!(text(&files, name).await.as_deref(), Some("new"));
        }
        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_from_another_device_never_leads_out() {
        use crate::{index::{Body, Head, Record, Vv}, node::testing::{Solo, stranger}};
        let solo = Solo::new("link").await;
        let files = Files::new(Puddle::new(solo.core.clone(), 501, 20));
        let tmp = solo.home.join("tmp/target");
        for (target, names, allowed) in [
            ("/etc/hosts", ["plain", ".directory", "._report.pdf"], false),
            ("inside", ["good", ".nfs1", ".Trash"], true),
        ] {
            std::fs::write(&tmp, target).unwrap();
            let (body, _keep) = solo.core.seal_link(&tmp).await.unwrap();
            for name in names {
                let head = Head { vv: Vv::from([(7, 1)]), mtime: 1, time: 1, author: stranger(), body: Body::File(body.clone()) };
                solo.receive(name, Record { heads: vec![head], past: vec![] });
                solo.core.rebuild();
                let shown = files.readlink(find(&files, name).await.unwrap()).await;
                assert_eq!(shown.is_ok(), allowed, "{name} to {target}");
            }
        }
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn changing_much_of_the_pool_pauses_and_can_be_undone() {
        let home = std::env::temp_dir().join(format!("puddle-overwrites-{}", rand::random::<u64>()));
        std::fs::create_dir_all(home.join("work")).unwrap();
        let names: Vec<String> = (0..POOL).map(|i| format!("{i:03}")).collect();
        for name in &names {
            std::fs::write(home.join("work").join(name), name).unwrap();
        }
        let (core, files, _stop) = pool(&home).await;
        let shared = async || core.unshared().await.unwrap() == 0 && core.saved().await;
        eventually("all files are shared", async || core.with_tree(|t| t.file_count()) == POOL && shared().await).await;
        // Half of them are only in the pool by now, and half still in the work folder.
        for name in names.iter().step_by(2) {
            core.drop_staged(name).unwrap();
        }

        for (i, name) in names[..100].iter().enumerate() {
            match i % 3 {
                0 => save(&files, name, "scrambled").await.unwrap(),
                1 => {
                    save(&files, "new", "scrambled").await.unwrap();
                    rename(&files, "new", name).await.unwrap();
                }
                _ => {
                    save(&files, name, "scrambled").await.unwrap();
                    rename(&files, name, &format!("{name}.locked")).await.unwrap();
                }
            }
        }
        for name in &names[100..] {
            assert!(matches!(save(&files, name, "scrambled").await, Err(NFS3ERR_PERM)), "{name}");
            assert_eq!(text(&files, name).await.as_ref(), Some(name), "a refused change must not empty the file");
        }
        assert_eq!(core.status().overwrites_paused, Some(100));
        save(&files, "added", "a new file").await.unwrap();
        assert!(matches!(rename(&files, "added", &names[129]).await, Err(NFS3ERR_PERM)));
        rename(&files, &names[129], "renamed").await.unwrap();
        save(&files, &names[0], "scrambled again").await.unwrap();

        // An edit that is open or not shared yet is not thrown away, and can be undone later.
        let ino = find(&files, &names[3]).await.unwrap();
        files.open(ino).await.unwrap();
        eventually("the changes are shared", async || shared().await).await;
        assert_eq!(core.undo_overwrites().await.unwrap(), Undone { restored: 99, left: 0, busy: 1 });
        assert_eq!(core.status().overwrites_paused, Some(1));
        files.release(ino);
        assert_eq!(core.undo_overwrites().await.unwrap(), Undone { restored: 1, left: 0, busy: 0 });
        assert_eq!(core.status().overwrites_paused, None);
        for name in &names[..129] {
            assert_eq!(text(&files, name).await.as_ref(), Some(name));
        }
        assert_eq!(text(&files, "renamed").await.as_ref(), Some(&names[129]));
        assert_eq!(text(&files, "added").await.as_deref(), Some("a new file"));

        core.stop(Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }
}
