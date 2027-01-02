//! Stops a program that replaces the contents of a large part of the pool, such as a script
//! gone wrong or one that encrypts files for ransom. Files changed through this device's mount
//! are counted, each once. Past a limit no others can be changed until the user allows it or
//! takes the changes back. New files, renames and files already counted go on.
use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{deletes::{WINDOW, limit}, storage::hidden, *};

/// What a file held before the first change that counts.
struct Before {
    at: Instant,
    /// The record it is in, which has another name for a conflict copy.
    record: String,
    plain: Key,
}

#[derive(Default)]
pub struct Overwrites {
    files: BTreeMap<String, Before>,
    paused: bool,
    allowed: Option<Instant>,
}

impl Overwrites {
    /// Whether this file may be changed. `files` counts those in the pool now.
    fn admit(&mut self, path: &str, files: impl FnOnce() -> usize, now: Instant) -> bool {
        if self.allowed.is_some_and(|until| now < until) {
            return true;
        }
        self.forget(now);
        if self.files.contains_key(path) {
            // Its old contents are noted. Stopping here would leave it half written.
            return true;
        }
        let done = self.files.len();
        self.paused = self.paused || done >= limit(0) && done >= limit(files());
        !self.paused
    }

    fn record(&mut self, path: &str, record: String, plain: Key, now: Instant) {
        // What was allowed is not up for being taken back.
        if self.allowed.is_none_or(|until| now >= until) {
            self.files.entry(path.to_string()).or_insert(Before { at: now, record, plain });
        }
    }

    /// While paused everything stays, however long the answer takes.
    fn forget(&mut self, now: Instant) {
        if !self.paused {
            self.files.retain(|_, b| now.duration_since(b.at) <= WINDOW);
        }
    }

    fn allow(&mut self, now: Instant) {
        *self = Self { allowed: Some(now + WINDOW), ..Self::default() };
    }

    /// How many files were changed before the pause, if there is one.
    pub fn paused(&self) -> Option<usize> {
        self.paused.then_some(self.files.len())
    }
}

/// What taking changes back came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Undone {
    pub restored: usize,
    /// Changed on another device since, or without an old version.
    pub left: usize,
    /// Open or not shared yet. These are still noted, so that asking again gets them.
    pub busy: usize,
}

impl Core {
    /// The version that a change at this path replaces, if there is one that counts.
    fn replaces(&self, path: &str) -> Option<(String, Key)> {
        // Phones change one file at a time, and have no mount for other programs.
        if self.set.transient || hidden(path) {
            return None;
        }
        let (record, plain) = self.seen(path);
        Some((record, plain?))
    }

    /// Ask to replace what a file holds. Nothing may have been changed yet.
    pub(crate) fn may_overwrite(&self, path: &str) -> Result<()> {
        if self.replaces(path).is_none() {
            return Ok(());
        }
        let mut overwrites = self.overwrites.lock().unwrap();
        let before = overwrites.paused;
        let ok = overwrites.admit(path, || self.tree.read().unwrap().file_count(), Instant::now());
        if !ok && !before {
            tracing::warn!(
                "{:?}: {} files were changed here in a short time. No others can be until you run `puddle overwrites undo` or `puddle overwrites allow`",
                self.name,
                overwrites.files.len()
            );
        }
        ensure!(ok, "changing files is paused");
        Ok(())
    }

    /// Note what a file holds before it is replaced. The caller holds the mount gate.
    pub(crate) fn overwriting(&self, path: &str) {
        if let Some((record, plain)) = self.replaces(path) {
            self.overwrites.lock().unwrap().record(path, record, plain, Instant::now());
        }
    }

    pub(super) fn show_overwrites(&self) -> Value {
        let mut overwrites = self.overwrites.lock().unwrap();
        overwrites.forget(Instant::now());
        json!(match (overwrites.paused, overwrites.files.len()) {
            (true, n) => format!("Changing files is paused: {n} files were changed here in a short time. `puddle overwrites undo` puts back what they held, `puddle overwrites allow` lets you change more"),
            (false, 0) => "No files were changed on this device in the last 10 minutes".into(),
            (false, 1) => "1 file was changed on this device in the last 10 minutes. `puddle overwrites undo` puts back what it held".into(),
            (false, n) => format!("{n} files were changed on this device in the last 10 minutes. `puddle overwrites undo` puts back what they held"),
        })
    }

    pub(super) fn allow_overwrites(&self) -> Result<()> {
        self.must_edit()?;
        self.overwrites.lock().unwrap().allow(Instant::now());
        Ok(())
    }

    /// Puts back what files held before they were changed here lately, also those that were
    /// deleted or renamed after that. What they hold now goes into the history.
    pub(crate) async fn undo_overwrites(&self) -> Result<Undone> {
        self.must_edit()?;
        let (keep, now) = (self.keep_history(), self.history_time());
        // Changes are noted under the same gate, so none can be missed.
        let _gate = self.mount_gate.write().await;
        let files: Vec<(String, String, Key)> = {
            let mut overwrites = self.overwrites.lock().unwrap();
            overwrites.forget(Instant::now());
            overwrites.files.iter().map(|(p, b)| (p.clone(), b.record.clone(), b.plain)).collect()
        };
        ensure!(!files.is_empty(), "no files were changed on this device in the last 10 minutes; see `puddle history`");
        let (mut done, mut busy, mut chosen) = (Undone::default(), Vec::new(), Vec::new());
        for (path, record, plain) in files {
            // Before the index: it does not have an edit that waits to be shared.
            if self.drop_staged(&path).is_err() {
                busy.push(path);
                continue;
            }
            let st = self.state.read().unwrap();
            let Some(r) = st.index.records.get(&path).filter(|_| record == path) else {
                done.left += 1;
                continue;
            };
            if r.heads.iter().any(|h| matches!(&h.body, Body::File(f) if f.plain == plain)) {
                continue;
            }
            let ours = r.heads.iter().all(|h| h.author == self.ep.id() && !matches!(h.body, Body::Dir));
            match r.past.iter().find(|p| ours && p.body.plain == plain && p.kept(keep, now)) {
                Some(p) => chosen.push((path, p.body.clone(), p.mtime)),
                None => done.left += 1,
            }
        }
        self.bring_back(&chosen)?;
        (done.restored, done.busy) = (chosen.len(), busy.len());
        let mut overwrites = self.overwrites.lock().unwrap();
        overwrites.files.retain(|p, _| busy.contains(p));
        overwrites.paused &= !busy.is_empty();
        Ok(done)
    }

    pub(super) async fn undo_overwrites_text(&self) -> Result<Value> {
        let Undone { restored, left, busy } = self.undo_overwrites().await?;
        let mut text = match restored {
            1 => "Put back 1 file".to_string(),
            n => format!("Put back {n} files"),
        };
        if left > 0 {
            text += &format!(". {left} were left, because another device changed them or there is no old version; see `puddle history`");
        }
        if busy > 0 {
            text += &format!(". {busy} are open or still being shared; close them and run `puddle overwrites undo` again in a moment");
        }
        Ok(json!(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(o: &mut Overwrites, path: &str, files: usize, now: Instant) -> bool {
        let ok = o.admit(path, || files, now);
        if ok {
            o.record(path, path.into(), [0; 32], now);
        }
        ok
    }

    #[test]
    fn a_large_part_of_the_pool_cannot_change_at_once() {
        let now = Instant::now();
        for (files, most) in [(80, 80), (150, 100), (1000, 250), (10_000, 1000)] {
            let mut o = Overwrites::default();
            let changed = (0..files).take_while(|i| change(&mut o, &i.to_string(), files, now)).count();
            assert_eq!(changed, most, "of {files}");
            assert_eq!(o.paused(), (most < files).then_some(most));
        }
    }

    #[test]
    fn a_file_counts_once_and_keeps_its_first_version() {
        let (mut o, now) = (Overwrites::default(), Instant::now());
        for n in 0..200 {
            assert!(o.admit("log", || 1000, now));
            o.record("log", "log".into(), [n; 32], now);
        }
        assert_eq!((o.files.len(), o.files["log"].plain), (1, [0; 32]));
    }

    #[test]
    fn a_pause_lasts_until_it_is_answered() {
        let (mut o, start) = (Overwrites::default(), Instant::now());
        assert_eq!((0..200).take_while(|i| change(&mut o, &i.to_string(), 200, start)).count(), 100);
        let later = start + WINDOW * 10;
        assert!(!change(&mut o, "another", 200, later));
        assert!(change(&mut o, "5", 200, later), "one that is counted can be finished");
        assert_eq!(o.paused(), Some(100), "all of them can still be put back");
        o.allow(later);
        assert!((0..200).all(|i| change(&mut o, &i.to_string(), 200, later)));
        assert_eq!(o.paused(), None);
        // The answer does not hold for ever.
        let next = later + WINDOW;
        assert_eq!((0..200).take_while(|i| change(&mut o, &i.to_string(), 200, next)).count(), 100);
    }

    #[test]
    fn changes_far_apart_never_pause() {
        let (mut o, start) = (Overwrites::default(), Instant::now());
        assert!((0..900).all(|i| change(&mut o, &i.to_string(), 1000, start + Duration::from_secs(10) * i)));
    }
}
