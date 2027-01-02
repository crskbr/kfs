// SPDX-License-Identifier: MPL-2.0
//! The list of files in the work folder, which says for each what it started from. All of
//! it is in `work.json`. Writing that for each file costs more the longer the list is, so a
//! change to one file is added to `work.log` beside it. The log starts with the hash of the
//! `work.json` that it continues, and does not count for any other.
//!
//! A version of Puddle that does not know the log reads the list as it was last written in
//! full. That is what a crash left behind before there was a log.
use std::{collections::HashMap, fs::File, io::Write, path::Path, time::Duration};

use anyhow::Result;

use super::{Core, storage::Staged};
use crate::{config::{write_durable, write_private}, crypto::Key};

/// When the log is longer than this, the list is written in full again.
const LOG_MAX: u64 = 1 << 20;

/// How long files that a restored list does not know wait for the lists of other devices.
const LOST_WAIT: Duration = Duration::from_secs(120);

fn header(list: &[u8]) -> String {
    format!("{}\n", blake3::hash(list).to_hex())
}

/// Add a line to the log, which is `len` long. A line that is there in part would hide the
/// ones after it, so what a failed write left is cut off again. Only if that fails too
/// does the log go, with what it said.
fn append(log: &Path, file: &File, len: u64, write: impl FnOnce(&File) -> std::io::Result<()>) -> std::io::Result<()> {
    write(file).inspect_err(|_| {
        if file.set_len(len).is_err() {
            std::fs::remove_file(log).ok();
        }
    })
}

impl Core {
    /// Read the list as it was last saved, without the files that are no longer there.
    pub(super) fn load_staged(&self) -> HashMap<String, Staged> {
        let (list, log) = (self.set.home.join("work.json"), self.set.home.join("work.log"));
        let bytes = std::fs::read(list).unwrap_or_default();
        let mut staged: HashMap<String, Staged> = serde_json::from_slice(&bytes)
            .inspect_err(|e| if !bytes.is_empty() {
                tracing::warn!("work.json is damaged; checking the files in the work folder again: {e}")
            })
            .unwrap_or_default();
        let changes = std::fs::read_to_string(&log).unwrap_or_default();
        let mut whole = changes.starts_with(&header(&bytes));
        if whole {
            for line in changes.split_inclusive('\n').skip(1) {
                // A crash can cut the last line short.
                let Some(change) = line.strip_suffix('\n').and_then(|l| serde_json::from_str::<(String, Option<Staged>)>(l).ok()) else {
                    whole = false;
                    break;
                };
                match change {
                    (path, Some(file)) => staged.insert(path, file),
                    (path, None) => staged.remove(&path),
                };
            }
        }
        if !whole {
            // Nothing can be added to it. The next change writes the list in full.
            std::fs::remove_file(&log).ok();
        }
        // An entry without a file would stand for a version that nobody sees here, and be taken
        // for what a later file of that name started from.
        if self.set.work.is_dir() {
            staged.retain(|path, _| {
                !matches!(std::fs::symlink_metadata(self.set.work.join(path)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            });
        }
        staged
    }

    /// After the file list came from its copy, it may lack what this device shared last, and
    /// the store that had those versions may be gone too. A file in the work folder whose
    /// version the list does not know under its name is then all there is of it. It counts
    /// as changed from here on: it is shared again, and is not a copy that may go. That is
    /// on the disk before anything else happens, for a start after this one.
    ///
    /// Any other list can lack a version too, if a crash undid its last change. Then a version
    /// counts that is there under another name, as after the renaming of a folder.
    ///
    /// What the list has now is marked as known, also for later starts. Changes from others can
    /// take it out. What a list from its copy lacks was never known to it, whatever the mark says.
    pub(super) fn recover_staged(&self) {
        let restored = super::list_copy::unfinished(&self.set.home);
        let clean: Vec<(String, Key)> = {
            let st = self.state.read().unwrap();
            st.staged.iter().filter(|(_, s)| s.is_clean()).filter_map(|(path, s)| Some((path.clone(), s.base?))).collect()
        };
        let mut elsewhere = None;
        let (known, unknown): (Vec<_>, Vec<_>) = clean.into_iter().partition(|(path, base)| {
            if restored { self.list_has(path, *base) } else { self.copy_kept(path, &mut elsewhere).is_some() }
        });
        let mut marked = false;
        {
            let mut st = self.state.write().unwrap();
            for (path, _) in &known {
                if let Some(file) = st.staged.get_mut(path) {
                    marked |= !std::mem::replace(&mut file.known, true);
                }
            }
        }
        if unknown.is_empty() {
            if marked {
                self.save_staged();
            }
            return;
        }
        tracing::warn!(files = unknown.len(), "the file list does not know some files in the work folder; sharing them again");
        {
            let mut st = self.state.write().unwrap();
            for (path, _) in &unknown {
                if let Some(file) = st.staged.get_mut(path) {
                    file.forget_clean();
                }
            }
        }
        self.unindexed.fetch_add(unknown.len(), std::sync::atomic::Ordering::Relaxed);
        if let Err(e) = self.persist_staged(true) {
            tracing::warn!("saving the list of files being edited: {e:#}");
        }
    }

    /// Whether the file list has a version under the name of the file at `path`.
    fn list_has(&self, path: &str, plain: Key) -> bool {
        let record = self.shown(path).0;
        let st = self.state.read().unwrap();
        st.index.records.get(&record).is_some_and(|r| {
            r.files().chain(st.replaced(&record, r).into_iter().map(|p| &p.body)).any(|f| f.plain == plain)
        })
    }

    /// Look again at the files whose versions the list did not have at the start. The list of
    /// another device can have them, or say that they were deleted. So for a while they wait
    /// for the lists of the others; after that they are shared.
    pub(super) fn review_lost(&self) {
        let lost: Vec<(String, Key)> = {
            let st = self.state.read().unwrap();
            st.staged.iter().filter(|(_, s)| s.lost.is_some()).filter_map(|(path, s)| Some((path.clone(), s.base?))).collect()
        };
        if lost.is_empty() {
            return;
        }
        // A device on its own has nobody to wait for.
        let others = self.members.read().unwrap().view.members.keys().any(|id| *id != self.ep.id() && *id != self.pool);
        let wait = others && self.copied.recovering() && self.started.elapsed() < LOST_WAIT;
        for (path, base) in lost {
            let found = self.list_has(&path, base);
            // It may have been replaced by now.
            if let Some(file) = self.state.write().unwrap().staged.get_mut(&path).filter(|s| s.lost.is_some() && s.base == Some(base)) {
                if found { file.found() } else if !wait { file.lost = None }
            }
        }
    }

    /// Write the whole list, and start the log again.
    pub(super) fn persist_staged(&self, durable: bool) -> Result<()> {
        self.write_staged(durable, true)
    }

    fn write_staged(&self, durable: bool, log: bool) -> Result<()> {
        let _one = self.worklog.lock().unwrap();
        let bytes = serde_json::to_vec(&self.state.read().unwrap().staged)?;
        let (list, changes) = (self.set.home.join("work.json"), self.set.home.join("work.log"));
        // If this fails, the old list and its log still say what they did.
        if durable { write_durable(&list, &bytes) } else { write_private(&list, &bytes) }?;
        if !log {
            std::fs::remove_file(&changes).ok();
            return Ok(());
        }
        // Until this is done the old log is there, which does not count for the new list.
        write_private(&changes, header(&bytes).as_bytes()).inspect_err(|_| {
            std::fs::remove_file(&changes).ok();
        })
    }

    pub(super) fn save_staged(&self) {
        if let Err(e) = self.persist_staged(false) {
            tracing::warn!("saving the list of files being edited: {e:#}");
        }
    }

    /// Write the list in full and leave no log, for a version that does not know it: that
    /// one would neither read the log nor delete it when the device leaves the pool. If
    /// the list cannot be written, the log stays: it is all that says what changed.
    pub(super) fn close_staged(&self) {
        if let Err(e) = self.write_staged(false, false) {
            tracing::warn!("saving the list of files being edited: {e:#}");
        }
    }

    /// Save what the list says about one file now. It is not forced to the disk: after a
    /// power cut the file may count as new, and is then kept beside what it replaced.
    pub(super) fn persist_one(&self, path: &str) -> Result<()> {
        let one = self.worklog.lock().unwrap();
        let mut line = serde_json::to_string(&(path, self.state.read().unwrap().staged.get(path)))?;
        line.push('\n');
        let log = self.set.home.join("work.log");
        match std::fs::File::options().append(true).open(&log) {
            Ok(file) => {
                let len = file.metadata()?.len();
                if len < LOG_MAX {
                    return Ok(append(&log, &file, len, |mut file| file.write_all(line.as_bytes()))?);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        drop(one);
        self.persist_staged(false)
    }

    pub(super) fn save_one(&self, path: &str) {
        if let Err(e) = self.persist_one(path) {
            tracing::warn!("saving the list of files being edited: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{path::PathBuf, sync::Arc, time::Duration};

    use super::*;
    use crate::{Discovery, config::Config, files::Files, index::Kind, layout, node::{Settings, start}, settings::Saved};

    /// A pool in which these files are shared. They are still in the work folder.
    async fn pool(texts: &[(&str, &str)]) -> (PathBuf, PathBuf, Arc<Core>, impl Sized + use<>) {
        let home = std::env::temp_dir().join(format!("puddle-worklist-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("one".into()), None).unwrap();
        let work = layout::work(&home).unwrap();
        for (name, text) in texts {
            std::fs::create_dir_all(work.join(name).parent().unwrap()).unwrap();
            std::fs::write(work.join(name), text).unwrap();
        }
        let (core, stop) = open(&home, &work).await;
        shared(&core, texts.len()).await;
        (home, work, core, stop)
    }

    /// Start the pool that is in `home`.
    async fn open(home: &std::path::Path, work: &std::path::Path) -> (Arc<Core>, impl Sized + use<>) {
        let set = Settings::new(home.to_path_buf(), work.to_path_buf(), iroh::RelayMode::Disabled, Discovery::default(), Saved::default());
        let (tx, mut stop) = tokio::sync::watch::channel(false);
        let core = start(Config::load_with(home, None).unwrap(), set, &mut stop).await.unwrap().unwrap();
        (core, (tx, stop))
    }

    /// Wait until all that is in the work folder is shared, as so many files or more.
    async fn shared(core: &Arc<Core>, files: usize) {
        let end = std::time::Instant::now() + Duration::from_secs(60);
        while core.with_tree(|t| t.file_count()) < files || core.unshared().await.unwrap() > 0 || !core.saved().await {
            assert!(std::time::Instant::now() < end, "gave up waiting for {files} shared files");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Stop as a crash does, which leaves the files in the work folder where they are.
    async fn crash(core: Arc<Core>, work: &std::path::Path) {
        use std::os::unix::fs::MetadataExt;
        for entry in std::fs::read_dir(work).unwrap().flatten() {
            core.pins.lock().unwrap().insert(entry.metadata().unwrap().ino(), 1);
        }
        core.stop(std::time::Instant::now()).await;
    }

    async fn end(home: PathBuf, core: Arc<Core>) {
        core.stop(std::time::Instant::now()).await;
        std::fs::remove_dir_all(home).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_crash_keeps_what_a_saved_file_started_from() {
        let (home, work, core, _stop) = pool(&[("f", "one"), ("g", "one more")]).await;
        let files = Files::new(core.clone());
        let base = core.shown("f").1;
        {
            // As a program that saves by writing a new file and renaming it over the old one,
            // which is only in the pool by then.
            let _gate = core.mount_gate.write().await;
            core.drop_staged("f").unwrap();
            core.save_staged();
            files.add("new", false, false).unwrap();
            std::fs::write(work.join("new"), "two").unwrap();
            assert!(files.move_item("new", "f").unwrap().is_none());
            // What a start after a crash reads.
            let saved = core.load_staged();
            assert_eq!(saved.get("f").map(|s| s.base), Some(base), "the save would become a conflict copy");
            assert!(!saved.contains_key("new"));
            files.delete_current("g").unwrap();
            assert!(!core.load_staged().contains_key("g"));
        }
        end(home, core).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn opening_a_file_for_editing_does_not_write_the_whole_list() {
        let (home, work, core, _stop) = pool(&[("f", "one"), ("g", "one more")]).await;
        let (body, mtime) = core.with_tree(|t| {
            let node = t.find("f").unwrap();
            let Kind::File(body) = &node.kind else { panic!("not a file") };
            (body.clone(), node.mtime)
        });
        let list = {
            let _gate = core.mount_gate.write().await;
            core.drop_staged("f").unwrap();
            core.save_staged();
            std::fs::read(home.join("work.json")).unwrap()
        };
        core.stage("f", body.clone(), mtime, false, false).await.unwrap();
        assert_eq!(std::fs::read_to_string(work.join("f")).unwrap(), "one");
        assert_eq!(std::fs::read(home.join("work.json")).unwrap(), list);
        let saved = core.load_staged();
        assert_eq!(saved["f"].base, Some(body.plain));
        assert!(!serde_json::to_value(&saved["f"]).unwrap()["clean"].is_null(), "it would be shared again as it is");
        // An older version reads the list alone, in which the file is not being edited.
        let old: HashMap<String, Staged> = serde_json::from_slice(&list).unwrap();
        assert!(old.contains_key("g") && !old.contains_key("f"));
        end(home, core).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_does_not_count_is_not_loaded() {
        let (home, work, core, _stop) = pool(&[("f", "one"), ("g", "one more")]).await;
        let _gate = core.mount_gate.write().await;
        // Its file went just before a crash.
        {
            let mut st = core.state.write().unwrap();
            let gone = st.staged["f"].clone();
            st.staged.insert("gone".into(), gone);
        }
        core.save_staged();
        let names = |staged: HashMap<String, Staged>| {
            let mut names: Vec<_> = staged.into_keys().collect();
            names.sort();
            names
        };
        assert_eq!(names(core.load_staged()), ["f", "g"]);
        // A log that continues another list.
        let (list, log) = (std::fs::read(home.join("work.json")).unwrap(), home.join("work.log"));
        std::fs::write(&log, format!("{}[\"f\",null]\n", header(b"another"))).unwrap();
        assert_eq!(names(core.load_staged()), ["f", "g"]);
        assert!(!log.exists(), "later changes would be added to it and never read");
        // One whose last line a crash cut short.
        std::fs::write(&log, format!("{}[\"f\",null]\n[\"g\",nu", header(&list))).unwrap();
        assert_eq!(names(core.load_staged()), ["g"]);
        assert!(!log.exists());
        // The next change then writes the list in full.
        std::fs::remove_file(work.join("g")).unwrap();
        core.unstage("g");
        assert_eq!(names(serde_json::from_slice(&std::fs::read(home.join("work.json")).unwrap()).unwrap()), ["f", "gone"]);
        assert_eq!(names(core.load_staged()), ["f"]);
        drop(_gate);
        end(home, core).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_log_is_kept_when_nothing_better_could_be_written() {
        let (home, work, core, _stop) = pool(&[("f", "one"), ("g", "one more")]).await;
        let _gate = core.mount_gate.write().await;
        core.save_staged();
        let (list, log) = (home.join("work.json"), home.join("work.log"));
        // Only the log knows of this one.
        std::fs::write(work.join("h"), "one").unwrap();
        {
            let mut st = core.state.write().unwrap();
            let same = st.staged["f"].clone();
            st.staged.insert("h".into(), same);
        }
        core.save_one("h");
        let names = |staged: HashMap<String, Staged>| {
            let mut names: Vec<_> = staged.into_keys().collect();
            names.sort();
            names
        };
        // The disk is full in the middle of a line.
        let (file, len) = (File::options().append(true).open(&log).unwrap(), log.metadata().unwrap().len());
        let cut = |mut file: &File| file.write_all(b"[\"f\",nu").and(Err(std::io::ErrorKind::StorageFull.into()));
        assert!(append(&log, &file, len, cut).is_err());
        assert_eq!(names(core.load_staged()), ["f", "g", "h"], "what the log said before is lost with the line");
        core.save_one("g");
        assert_eq!(names(core.load_staged()), ["f", "g", "h"]);
        // The list cannot be written when the device stops.
        let old = std::fs::read(&list).unwrap();
        std::fs::remove_file(&list).unwrap();
        std::fs::create_dir(&list).unwrap();
        std::fs::write(list.join("in the way"), "").unwrap();
        core.close_staged();
        assert!(log.exists(), "it is all that says that h is being edited");
        std::fs::remove_dir_all(&list).unwrap();
        std::fs::write(&list, old).unwrap();
        assert_eq!(names(core.load_staged()), ["f", "g", "h"]);
        core.close_staged();
        assert!(!log.exists());
        assert_eq!(names(serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap()), ["f", "g", "h"]);
        drop(_gate);
        end(home, core).await;
    }

    /// What the pool shows as `name`, of each version that can still be read.
    async fn versions(core: &Arc<Core>, name: &str) -> (usize, Vec<String>) {
        let heads: Vec<_> = {
            let st = core.state.read().unwrap();
            let heads = st.index.records.get(name).map_or(&[][..], |r| &r.heads);
            heads.iter().filter_map(|h| match &h.body {
                crate::index::Body::File(f) => Some(f.clone()),
                _ => None,
            }).collect()
        };
        let mut texts = Vec::new();
        for f in &heads {
            texts.extend(core.read(f, 0..f.len()).await.ok().map(|bytes| String::from_utf8(bytes).unwrap()));
        }
        (heads.len(), texts)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_of_a_version_that_the_list_does_not_know_is_shared_again() {
        let (home, work, core, _stop) = pool(&[("f", "one"), ("same", "same")]).await;
        let old = core.state.read().unwrap().index.records["f"].clone();
        std::fs::write(work.join("g"), "new").unwrap();
        std::fs::write(work.join("f"), "two").unwrap();
        shared(&core, 3).await;
        // The list lost what was shared last, and nothing says so.
        {
            let mut st = core.state.write().unwrap();
            st.index.records.remove("g");
            st.index.records.insert("f".into(), old);
            for file in st.staged.values_mut() {
                file.known = false;
            }
        }
        core.rebuild();
        assert!(core.drop_staged("g").is_err() && core.drop_staged("f").is_err(), "the only copies");
        // They look like copies of versions that were replaced, which give way at once.
        shared(&core, 4).await;
        assert_eq!(versions(&core, "g").await, (1, vec!["new".to_string()]));
        let (heads, mut texts) = versions(&core, "f").await;
        texts.sort();
        assert_eq!((heads, texts), (2, vec!["one".to_string(), "two".to_string()]), "kept beside what the list had");
        end(home, core).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restored_list_does_not_cost_the_files_it_does_not_know() {
        let (home, work, core, stop) = pool(&[("f", "one"), ("same", "same")]).await;
        core.copy_list(true).await.unwrap();
        let copy = std::fs::read(home.join("filelist.bin")).unwrap();
        // Since the copy was made: a new file, and a change to one that it has. Both are
        // shared and still in the work folder.
        std::fs::write(work.join("g"), "new").unwrap();
        std::fs::write(work.join("f"), "two").unwrap();
        shared(&core, 3).await;
        crash(core, &work).await;
        drop(stop);
        // The crash took the store and the list with it.
        std::fs::remove_dir_all(home.join("blobs")).unwrap();
        std::fs::remove_file(home.join("index.json")).unwrap();
        std::fs::write(home.join("filelist.bin"), &copy).unwrap();
        let clean = |name: &str| {
            let list = std::fs::read(home.join("work.json")).unwrap();
            !serde_json::from_slice::<serde_json::Value>(&list).unwrap()[name]["clean"].is_null()
        };
        assert!(clean("f") && clean("g"));

        let (core, stop) = open(&home, &work).await;
        assert!(core.with_tree(|t| t.find("g").is_none() && t.file_count() == 2), "the copy of the list knew them");
        // Before anything else is done, and for a start after this one.
        assert!(!clean("f") && !clean("g") && clean("same"));
        assert_eq!(core.status().unindexed, 3, "they pass for shared");
        // It does not get to share them before it is killed again.
        crash(core, &work).await;
        drop(stop);
        assert!(!clean("f") && !clean("g") && clean("same"));

        let (core, _stop) = open(&home, &work).await;
        shared(&core, 4).await;
        assert_eq!(versions(&core, "g").await, (1, vec!["new".to_string()]));
        // The version that the list had was in the store.
        assert_eq!(versions(&core, "f").await, (2, vec!["two".to_string()]), "kept beside what the list had");
        assert_eq!(std::fs::read_to_string(work.join("same")).unwrap(), "same", "its encrypted copy is gone");
        assert_eq!(versions(&core, "same").await, (1, vec!["same".to_string()]), "nobody else can open it");
        end(home, core).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_under_a_name_that_was_never_shared_gives_way() {
        let (home, work, core, _stop) = pool(&[("dir/f", "one"), ("dir/g", "one more")]).await;
        {
            // As after a crash right after the folder was renamed: the list and the work
            // folder have the new name, and the pool has the old one.
            let _gate = core.mount_gate.write().await;
            std::fs::rename(work.join("dir"), work.join("moved")).unwrap();
            let mut st = core.state.write().unwrap();
            for name in ["f", "g"] {
                let file = st.staged.remove(&format!("dir/{name}")).unwrap();
                st.staged.insert(format!("moved/{name}"), file);
            }
        }
        std::fs::write(work.join("moved/g"), "changed").unwrap();
        core.settle_on_stop().await;
        assert!(!home.join("work.log").exists(), "a version that does not know it would leave it behind");
        assert!(!work.join("moved/f").exists(), "it would show on this device only, for good");
        assert_eq!(std::fs::read_to_string(work.join("moved/g")).unwrap(), "changed");
        assert!(core.with_tree(|t| t.find("dir/f").is_some()));
        end(home, core).await;
    }

    /// Contents that the store keeps in a file, and which its name decides.
    fn big(name: &str) -> Vec<u8> {
        blake3::hash(name.as_bytes()).as_bytes().repeat(2000)
    }

    /// Replace the record of `f` by one that says nothing of the version it had.
    fn forget(core: &Core, body: crate::index::Body) {
        let mut st = core.state.write().unwrap();
        let record = st.index.records.get_mut("f").unwrap();
        record.heads[0].body = body;
        record.past.clear();
        st.generation += 1;
        drop(st);
        core.rebuild();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_that_the_pool_replaced_does_not_come_back() {
        use crate::index::Body;
        // Others changed the file more often than the list says at first, or so long ago that
        // the history has ended. All before the copy here went, and also with a crash before the
        // change came, or after it.
        for (crashed, deleted) in [("no", false), ("no", true), ("before", false), ("before", true), ("after", false), ("after", true)] {
            let (home, work, mut core, stop) = pool(&[("f", "old"), ("other", "newer")]).await;
            let mut again = None;
            for now in ["before", "after"] {
                if crashed == now {
                    crash(core, &work).await;
                    core = {
                        let (core, stop) = open(&home, &work).await;
                        again = Some(stop);
                        core
                    };
                }
                if now == "before" {
                    assert!(work.join("f").exists());
                    let other = core.state.read().unwrap().index.records["other"].heads[0].body.clone();
                    forget(&core, if deleted { Body::Deleted } else { other });
                    assert!(core.saved().await);
                }
            }
            core.import_now().await;
            core.settle_on_stop().await;
            assert!(!work.join("f").exists(), "crashed {crashed}, deleted {deleted}");
            core.import_now().await;
            {
                let st = core.state.read().unwrap();
                assert_eq!(st.index.records["f"].heads.len(), 1);
                assert_eq!(st.index.records["f"].heads[0].body == Body::Deleted, deleted);
            }
            end(home, core).await;
            drop((stop, again));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn earlier_contents_saved_again_before_a_crash_stay() {
        for deleted in [false, true] {
            let (home, work, core, stop) = pool(&[("f", "old")]).await;
            if deleted {
                let _gate = core.mount_gate.write().await;
                std::fs::remove_file(work.join("f")).unwrap();
                core.unstage("f");
                core.delete("f");
            } else {
                std::fs::write(work.join("f"), "newer").unwrap();
                shared(&core, 1).await;
            }
            assert!(core.saved().await);
            let index = std::fs::read(home.join("index.json")).unwrap();
            std::fs::write(work.join("f"), "old").unwrap();
            shared(&core, 1).await;
            // As when it dies right after the import: work.json is ahead of the list.
            let list = {
                let mut st = core.state.write().unwrap();
                st.staged.get_mut("f").unwrap().unpublish((!deleted).then(|| *blake3::hash(b"newer").as_bytes()));
                serde_json::to_vec(&st.staged).unwrap()
            };
            crash(core, &work).await;
            drop(stop);
            std::fs::write(home.join("index.json"), index).unwrap();
            std::fs::write(home.join("work.json"), list).unwrap();
            std::fs::remove_file(home.join("work.log")).ok();

            let (core, _stop) = open(&home, &work).await;
            shared(&core, 1).await;
            core.settle_on_stop().await;
            assert_eq!(versions(&core, "f").await, (1, vec!["old".to_string()]), "deleted {deleted}");
            end(home, core).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_dropped_by_others_and_kept_here_lets_its_copy_go() {
        use crate::{index::Body, node::testing::{Solo, stranger}};
        let solo = Solo::new("spared-staged").await;
        let core = &solo.core;
        let old = solo.share("f", b"old").await;
        let other = solo.share("other", b"newer").await;
        solo.cover("f", stranger(), Body::File(other));
        core.state.write().unwrap().staged.get_mut("f").unwrap().known = false;
        {
            let st = core.state.read().unwrap();
            assert!(st.index.records["f"].past.iter().all(|p| p.body.plain != old.plain), "the list has it, so this tests nothing");
        }
        assert_eq!(core.copy_kept("f", &mut None), Some(true));
        solo.published().await;
        core.settle_on_stop().await;
        assert!(!core.set.work.join("f").exists());
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_without_its_encrypted_copy_is_encrypted_again() {
        use crate::node::{testing::Solo, verify::{Check, check}};
        for (name, older_key) in [("small", false), ("big", false), ("big", true)] {
            let solo = Solo::new("encrypt-again").await;
            let core = &solo.core;
            let mut f = solo.share("f", &if name == "big" { big("f") } else { b"small".to_vec() }).await;
            if older_key {
                // As when a member was removed since, which gives the pool a new key.
                let key = [9; 32];
                core.members.write().unwrap().ring.insert(rand::random(), key);
                f = core.seal_with(&core.set.work.join("f"), super::super::storage::SealKind::File, &key).await.unwrap().0;
                core.state.write().unwrap().index.records.get_mut("f").unwrap().heads[0].body = crate::index::Body::File(f.clone());
                core.rebuild();
            }
            std::fs::remove_file(solo.home.join("blobs/data").join(format!("{}.data", f.hash.to_hex()))).ok();
            core.suspect(f.hash);
            core.state.write().unwrap().damaged.insert(f.hash);
            assert_eq!(core.unshared().await.unwrap(), 1, "this device could leave with the only copy");
            let end = std::time::Instant::now() + Duration::from_secs(30);
            while core.unshared().await.unwrap() > 0 {
                assert!(std::time::Instant::now() < end, "{name}, older key {older_key}: not encrypted again");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(check(&core.store, f.hash).await.unwrap(), Check::Verified);
            assert_eq!(solo.file("f"), f);
            solo.end().await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_touched_copy_does_not_bring_back_what_others_replaced() {
        use crate::{index::Body, node::testing::{Solo, stranger}};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        for (deleted, edited) in [(false, false), (true, false), (false, true), (true, true)] {
            let solo = Solo::new("touched").await;
            let core = &solo.core;
            let other = solo.share("other", b"newer").await;
            let path = core.set.work.join("f");
            std::fs::write(&path, "old").unwrap();
            // It does not give way before the test is through.
            core.pins.lock().unwrap().insert(path.metadata().unwrap().ino(), 1);
            core.import_now().await;
            solo.published().await;
            solo.cover("f", stranger(), if deleted { Body::Deleted } else { Body::File(other) });
            if edited {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            } else {
                std::fs::File::options().append(true).open(&path).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(9)).unwrap();
            }
            core.import_now().await;
            {
                let st = core.state.read().unwrap();
                let heads = &st.index.records["f"].heads;
                let back = heads.iter().any(|h| matches!(&h.body, Body::File(f) if f.plain == *blake3::hash(b"old").as_bytes()));
                assert_eq!(back, edited, "deleted {deleted}, edited {edited}");
                assert!(st.staged["f"].is_clean());
            }
            solo.end().await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_readable_copy_stays_when_the_file_of_the_encrypted_one_is_gone() {
        use crate::{index::Body, node::testing::{Solo, stranger}};
        for old in [false, true] {
            let solo = Solo::new("blob-gone").await;
            let core = &solo.core;
            let other = solo.share("other", b"newer").await;
            let f = solo.share("f", &big("f")).await;
            std::fs::remove_file(solo.home.join("blobs/data").join(format!("{}.data", f.hash.to_hex()))).unwrap();
            if old {
                solo.cover("f", stranger(), Body::File(other));
                solo.published().await;
                core.settle_on_stop().await;
            }
            assert!(core.drop_staged("f").is_err(), "old version {old}");
            assert_eq!(std::fs::read(core.set.work.join("f")).unwrap(), big("f"));
            solo.end().await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn files_that_a_restored_list_lacks_wait_for_the_lists_of_others() {
        use crate::node::testing::Solo;
        let solo = Solo::new("lost-wait").await;
        let core = &solo.core;
        solo.share("f", b"one").await;
        solo.share("g", b"two").await;
        let (f, g) = {
            let mut st = core.state.write().unwrap();
            for name in ["f", "g"] {
                st.staged.get_mut(name).unwrap().forget_clean();
            }
            (st.index.records.remove("f").unwrap(), st.index.records.remove("g").unwrap())
        };
        core.rebuild();
        core.copied.recover();
        {
            let mut m = core.members.write().unwrap();
            let me = m.view.members[&core.ep.id()].clone();
            m.view.members.insert(crate::node::testing::stranger(), me);
        }
        core.import_now().await;
        core.save_staged();
        assert!(core.load_staged()["f"].lost.is_some(), "after another start it would not wait");
        assert!(core.state.read().unwrap().index.records.get("f").is_none(), "shared before the others were asked");
        // Another device has the list with f, and deleted it since.
        let mut gone = f;
        let crate::index::Body::File(body) = gone.heads[0].body.clone() else { panic!() };
        gone.past.push(crate::index::Past { body, mtime: 1, author: gone.heads[0].author, replaced: crate::node::now_ms(), by: gone.heads[0].author });
        gone.heads[0].body = crate::index::Body::Deleted;
        core.state.write().unwrap().index.records.insert("f".into(), gone);
        core.rebuild();
        core.copied.recovered();
        core.import_now().await;
        let st = core.state.read().unwrap();
        assert!(matches!(st.index.records["f"].heads[..], [crate::index::Head { body: crate::index::Body::Deleted, .. }]), "the deletion is undone");
        assert!(st.index.records["g"].heads[0].body == g.heads[0].body, "nobody has it, so it is shared again");
        drop(st);
        solo.end().await;
    }
}
