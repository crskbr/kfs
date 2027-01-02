// SPDX-License-Identifier: MPL-2.0
//! The list of files in the work folder, which says for each what it started from. All of
//! it is in `work.json`. Writing that for each file costs more the longer the list is, so a
//! change to one file is added to `work.log` beside it. The log starts with the hash of the
//! `work.json` that it continues, and does not count for any other.
//!
//! A version of Puddle that does not know the log reads the list as it was last written in
//! full. That is what a crash left behind before there was a log.
use std::{collections::HashMap, fs::File, io::Write, path::Path};

use anyhow::Result;

use super::{Core, storage::Staged};
use crate::config::{write_durable, write_private};

/// When the log is longer than this, the list is written in full again.
const LOG_MAX: u64 = 1 << 20;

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
        let mut staged: HashMap<String, Staged> = serde_json::from_slice(&bytes).unwrap_or_default();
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
        let set = Settings::new(home.clone(), work.clone(), iroh::RelayMode::Disabled, Discovery::default(), Saved::default());
        let (tx, mut stop) = tokio::sync::watch::channel(false);
        let core = start(Config::load_with(&home, None).unwrap(), set, &mut stop).await.unwrap().unwrap();
        while core.with_tree(|t| t.file_count()) < texts.len() || core.unshared().await.unwrap() > 0 || !core.saved().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (home, work, core, (tx, stop))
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
}
