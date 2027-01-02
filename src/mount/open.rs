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

use super::{Item, Puddle, Res, Type, error, read_at};
use crate::index::FileBody;

struct Open {
    what: Opened,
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
}

pub(super) fn id(ino: u64) -> FileHandleU64 {
    FileHandleU64::new(ino)
}

impl Files {
    pub fn new(fs: Puddle) -> Self {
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
        open.insert(ino, Open { what, count: 1, noted: false });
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
        let file = self.editable(ino, false).await?;
        let _guard = self.fs.mutation().await?;
        self.note(ino, asked);
        file.write_all_at(data, offset).map_err(error)
    }

    pub async fn resize(&self, ino: u64, size: u64) -> Res<()> {
        let asked = self.ask(ino)?;
        let file = self.editable(ino, size == 0).await?;
        let _guard = self.fs.mutation().await?;
        self.note(ino, asked);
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

    async fn find(files: &Files, name: &str) -> Res<u64> {
        let name = filename3::from(name.as_bytes().to_vec());
        Ok(files.fs.lookup(&files.fs.root_dir(), &name).await?.as_u64())
    }

    /// As a program does that opens a file, empties it and writes.
    async fn save(files: &Files, name: &str, text: &str) -> Res<()> {
        let ino = match find(files, name).await {
            Ok(ino) => ino,
            Err(_) => {
                let new = filename3::from(name.as_bytes().to_vec());
                files.fs.create(&files.fs.root_dir(), &new, sattr3::default()).await?.0.as_u64()
            }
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
        let root = iroh::SecretKey::generate();
        let cfg = Config::new(root.public(), "test".into(), "mac".into());
        let (log, _) = Log::create(&root, cfg.as_device(), node::now_ms()).unwrap();
        cfg.init(&home.join("home"), &log).unwrap();
        std::fs::create_dir(home.join("home/tmp")).unwrap();
        let set = Settings::new(home.join("home"), home.join("work"), iroh::RelayMode::Disabled,
            Discovery::default(), crate::settings::Saved::default());
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let core = node::start(cfg, set, &mut stop).await.unwrap().unwrap();
        let files = Files::new(Puddle::new(core.clone(), 501, 20));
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
