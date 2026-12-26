//! Stops a script, or a slip in Finder, that deletes a large part of the pool. Deletions
//! made through this device's mount are counted. Past a limit no more are accepted until
//! the user allows them or takes them back. Other devices see each deletion at once, as
//! ever, so this limits the damage rather than hiding it.
use std::collections::VecDeque;

use serde_json::{Value, json};

use super::*;

/// Deletions this far apart do not belong together. Also how long an answer to go on holds.
const WINDOW: Duration = Duration::from_secs(600);

/// A quarter of the pool. In a small pool that is soon reached by tidying up, and in a
/// large one it is too much to lose.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn limit(files: usize) -> usize {
    (files / 4).clamp(100, 1000)
}

/// A file deleted here: its record, and the version that was shown.
pub type Deleted = (String, Key);

#[derive(Default)]
pub struct Deletes {
    recent: VecDeque<(Instant, Deleted)>,
    paused: bool,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux", test)), allow(dead_code))]
    allowed: Option<Instant>,
}

impl Deletes {
    /// Whether one more file may be deleted. `files` counts those in the pool now.
    #[cfg(any(target_os = "macos", target_os = "linux", test))]
    fn admit(&mut self, files: impl FnOnce() -> usize, now: Instant) -> bool {
        if self.allowed.is_some_and(|until| now < until) {
            return true;
        }
        self.forget(now);
        let done = self.recent.len();
        self.paused = self.paused || done >= limit(0) && done >= limit(files() + done);
        !self.paused
    }

    #[cfg(any(target_os = "macos", target_os = "linux", test))]
    fn record(&mut self, file: Deleted, now: Instant) {
        // What was allowed is not up for being taken back.
        if self.allowed.is_none_or(|until| now >= until) {
            self.recent.push_back((now, file));
        }
    }

    /// While paused everything stays, however long the answer takes.
    fn forget(&mut self, now: Instant) {
        while !self.paused && self.recent.front().is_some_and(|(at, _)| now.duration_since(*at) > WINDOW) {
            self.recent.pop_front();
        }
    }

    fn allow(&mut self, now: Instant) {
        *self = Self { allowed: Some(now + WINDOW), ..Self::default() };
    }

    /// How many files were deleted before the pause, if there is one.
    pub fn paused(&self) -> Option<usize> {
        self.paused.then_some(self.recent.len())
    }
}

impl Core {
    /// Asks to delete the file shown at `path`. If it is in the pool, the result goes to
    /// `deleted` once it is gone. The caller holds the mount gate.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn may_delete(&self, path: &str) -> Result<Option<Deleted>> {
        let (record, plain) = self.seen(path);
        let Some(plain) = plain else { return Ok(None) };
        let mut deletes = self.deletes.lock().unwrap();
        let before = deletes.paused;
        let ok = deletes.admit(|| self.tree.read().unwrap().file_count(), Instant::now());
        if !ok && !before {
            tracing::warn!(
                "{:?}: {} files were deleted here in a short time. No more can be until you run `kfs deletes undo` or `kfs deletes allow`",
                self.name,
                deletes.recent.len()
            );
        }
        ensure!(ok, "deleting is paused");
        Ok(Some((record, plain)))
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn deleted(&self, file: Option<Deleted>) {
        if let Some(file) = file {
            self.deletes.lock().unwrap().record(file, Instant::now());
        }
    }

    pub(super) fn show_deletes(&self) -> Value {
        let mut deletes = self.deletes.lock().unwrap();
        deletes.forget(Instant::now());
        json!(match (deletes.paused, deletes.recent.len()) {
            (true, n) => format!("Deleting is paused: {n} files were deleted here in a short time. `kfs deletes undo` brings them back, `kfs deletes allow` lets you delete more"),
            (false, 0) => "No files were deleted on this device in the last 10 minutes".into(),
            (false, 1) => "1 file was deleted on this device in the last 10 minutes. `kfs deletes undo` brings it back".into(),
            (false, n) => format!("{n} files were deleted on this device in the last 10 minutes. `kfs deletes undo` brings them back"),
        })
    }

    pub(super) fn allow_deletes(&self) -> Result<Value> {
        self.must_edit()?;
        self.deletes.lock().unwrap().allow(Instant::now());
        Ok(json!("You can delete any number of files on this device for the next 10 minutes"))
    }

    /// Brings back what was deleted here lately, except where there is a file again.
    pub(super) async fn undo_deletes(&self) -> Result<Value> {
        self.must_edit()?;
        let (keep, now) = (self.keep_history(), now_ms());
        let _gate = self.mount_gate.write().await;
        let files: BTreeMap<String, Key> = {
            let mut deletes = self.deletes.lock().unwrap();
            deletes.forget(Instant::now());
            // The latest deletion of a file that was deleted twice.
            deletes.recent.iter().map(|(_, file)| file.clone()).collect()
        };
        ensure!(!files.is_empty(), "no files were deleted on this device in the last 10 minutes; see `kfs history`");
        let chosen: Vec<_> = {
            let st = self.state.read().unwrap();
            files
                .iter()
                .filter_map(|(path, plain)| {
                    let r = st.index.records.get(path)?;
                    let gone = r.heads.iter().all(|h| matches!(h.body, Body::Deleted));
                    let p = r.past.iter().find(|p| gone && p.body.plain == *plain && p.kept(keep, now))?;
                    Some((path.clone(), p.body.clone(), p.mtime))
                })
                .collect()
        };
        self.bring_back(&chosen)?;
        *self.deletes.lock().unwrap() = Deletes::default();
        let mut text = match chosen.len() {
            1 => "Brought back 1 file".to_string(),
            n => format!("Brought back {n} files"),
        };
        if chosen.len() < files.len() {
            text += &format!(". {} were left, because there is a file with that name or no old version; see `kfs history`", files.len() - chosen.len());
        }
        Ok(json!(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delete(d: &mut Deletes, left: &mut usize, now: Instant) -> bool {
        let ok = d.admit(|| *left, now);
        if ok {
            *left -= 1;
            d.record((left.to_string(), [0; 32]), now);
        }
        ok
    }

    #[test]
    fn a_large_part_of_the_pool_cannot_go_at_once() {
        let now = Instant::now();
        for (files, most) in [(80, 80), (150, 100), (1000, 250), (100_000, 1000)] {
            let (mut d, mut left) = (Deletes::default(), files);
            let gone = (0..files).take_while(|_| delete(&mut d, &mut left, now)).count();
            assert_eq!(gone, most, "of {files}");
            assert_eq!(d.paused(), (most < files).then_some(most));
        }
    }

    #[test]
    fn a_pause_lasts_until_it_is_answered() {
        let (mut d, mut left, start) = (Deletes::default(), 1000, Instant::now());
        while delete(&mut d, &mut left, start) {}
        let later = start + WINDOW * 10;
        assert!(!delete(&mut d, &mut left, later));
        assert_eq!(d.paused(), Some(250), "all of them can still be brought back");
        d.allow(later);
        assert!((0..500).all(|_| delete(&mut d, &mut left, later)));
        assert_eq!(d.paused(), None);
        // The answer does not hold for ever.
        let next = later + WINDOW;
        assert_eq!((0..250).take_while(|_| delete(&mut d, &mut left, next)).count(), 100);
    }

    #[test]
    fn deletions_far_apart_never_pause() {
        let (mut d, mut left, start) = (Deletes::default(), 1000, Instant::now());
        assert!((0..900).all(|i| delete(&mut d, &mut left, start + Duration::from_secs(10) * i)));
    }
}
