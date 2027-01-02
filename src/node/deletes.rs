//! Stops a script, or a slip in Finder, that deletes a large part of the pool. Deletions
//! made through this device's mount are counted. Past a limit no more are accepted until
//! the user allows them or takes them back. Other devices see each deletion at once, as
//! ever, so this limits the damage rather than hiding it.
use std::{collections::VecDeque, path::Path};

use serde_json::{Value, json};

use super::*;

/// Deletions this far apart do not belong together. Also how long an answer to go on holds.
pub(super) const WINDOW: Duration = Duration::from_secs(600);

/// A quarter of the pool. In a small pool that is soon reached by tidying up, and in a
/// large one it is too much to lose.
pub(super) fn limit(files: usize) -> usize {
    (files / 4).clamp(100, 1000)
}

/// A file deleted here: its record, and the version that was shown.
pub type Deleted = (String, Key);

#[derive(Default)]
pub struct Deletes {
    recent: VecDeque<(Instant, Deleted)>,
    paused: bool,
    allowed: Option<Instant>,
}

impl Deletes {
    // Persist ages against the wall clock only between runs. A clock rollback
    // cannot age out an entry, and the permission to delete never survives stop.
    fn save(&self, home: &Path) -> Result<()> {
        let now = now_ms();
        let recent: Vec<_> = self.recent.iter().map(|(at, file)| {
            (now.saturating_sub(at.elapsed().as_millis() as u64), file)
        }).collect();
        let mut bytes = postcard::to_stdvec(&(self.paused, recent))?;
        bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
        write_durable(&home.join("deletes.bin"), &bytes)
    }

    pub(super) fn load(home: &Path) -> Self {
        let read = || -> Result<Self> {
            use std::io::Read;
            let file = match std::fs::File::open(home.join("deletes.bin")) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
                Err(e) => return Err(e.into()),
            };
            // At most 1000 paths of 1024 bytes, times and version hashes.
            let mut bytes = Vec::new();
            file.take(2 << 20).read_to_end(&mut bytes)?;
            ensure!(bytes.len() >= 32 && bytes.len() < 2 << 20, "bad deletion list size");
            let (body, digest) = bytes.split_at(bytes.len() - 32);
            ensure!(blake3::hash(body).as_bytes() == digest, "damaged deletion list");
            let ((paused, files), rest): ((bool, Vec<(u64, Deleted)>), _) = postcard::take_from_bytes(body)?;
            ensure!(rest.is_empty() && files.len() <= limit(usize::MAX), "bad deletion list");
            let (now, wall) = (Instant::now(), now_ms());
            let mut d = Self { paused, ..Self::default() };
            for (time, file) in files {
                ensure!(crate::index::path_ok(&file.0), "bad deleted path");
                let age = Duration::from_millis(wall.saturating_sub(time));
                if paused || age <= WINDOW {
                    d.recent.push_back((now.checked_sub(age).unwrap_or(now), file));
                }
            }
            Ok(d)
        };
        read().unwrap_or_else(|e| {
            tracing::warn!("cannot restore recent deletions, pausing deletes: {e:#}");
            Self { paused: true, ..Self::default() }
        })
    }

    /// Whether one more file may be deleted. `files` counts those in the pool now.
    fn admit(&mut self, files: impl FnOnce() -> usize, now: Instant) -> bool {
        if self.allowed.is_some_and(|until| now < until) {
            return true;
        }
        self.forget(now);
        let done = self.recent.len();
        self.paused = self.paused || done >= limit(0) && done >= limit(files() + done);
        !self.paused
    }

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
    /// Ask to delete this version. The caller holds the mount gate.
    pub(crate) fn may_delete(&self, record: String, plain: Option<Key>) -> Result<Option<Deleted>> {
        let Some(plain) = plain else { return Ok(None) };
        let mut deletes = self.deletes.lock().unwrap();
        let before = deletes.paused;
        let ok = deletes.admit(|| self.tree.read().unwrap().file_count(), Instant::now());
        if !ok && !before {
            tracing::warn!(
                "{:?}: {} files were deleted here in a short time. No more can be until you run `puddle deletes undo` or `puddle deletes allow`",
                self.name,
                deletes.recent.len()
            );
        }
        if self.set.transient {
            // Persist before the index can change. A failed filesystem operation
            // may overcount, but a crash cannot erase a successful deletion.
            if ok {
                deletes.record((record, plain), Instant::now());
            }
            if !before && let Err(e) = deletes.save(&self.set.home) {
                deletes.paused = true;
                return Err(e);
            }
            ensure!(ok, "deleting is paused");
            return Ok(None);
        }
        ensure!(ok, "deleting is paused");
        Ok(Some((record, plain)))
    }

    pub fn deleted(&self, file: Option<Deleted>) {
        if let Some(file) = file {
            self.deletes.lock().unwrap().record(file, Instant::now());
        }
    }

    pub(crate) fn deletion_state(&self) -> (bool, usize) {
        let mut deletes = self.deletes.lock().unwrap();
        deletes.forget(Instant::now());
        (deletes.paused, deletes.recent.len())
    }

    pub(super) fn show_deletes(&self) -> Value {
        json!(match self.deletion_state() {
            (true, 0) => "Deleting is paused because the deletion list is damaged. Check history and run `puddle deletes allow` to continue".into(),
            (true, n) => format!("Deleting is paused: {n} files were deleted here in a short time. `puddle deletes undo` brings them back, `puddle deletes allow` lets you delete more"),
            (false, 0) => "No files were deleted on this device in the last 10 minutes".into(),
            (false, 1) => "1 file was deleted on this device in the last 10 minutes. `puddle deletes undo` brings it back".into(),
            (false, n) => format!("{n} files were deleted on this device in the last 10 minutes. `puddle deletes undo` brings them back"),
        })
    }

    fn reset_deletes(&self, next: Deletes) -> Result<()> {
        let mut current = self.deletes.lock().unwrap();
        if self.set.transient {
            next.save(&self.set.home)?;
        }
        *current = next;
        Ok(())
    }

    pub(crate) fn allow_deletes(&self) -> Result<()> {
        self.must_edit()?;
        let mut next = Deletes::default();
        next.allow(Instant::now());
        self.reset_deletes(next)
    }

    /// Brings back what was deleted here lately, except where there is a file again.
    pub(crate) async fn undo_recent(&self) -> Result<(usize, usize)> {
        self.must_edit()?;
        let (keep, now) = (self.keep_history(), self.history_time());
        let _gate = self.mount_gate.write().await;
        let files: BTreeMap<String, Key> = {
            let mut deletes = self.deletes.lock().unwrap();
            deletes.forget(Instant::now());
            // The latest deletion of a file that was deleted twice.
            deletes.recent.iter().map(|(_, file)| file.clone()).collect()
        };
        ensure!(!files.is_empty(), "no files were deleted on this device in the last 10 minutes; see `puddle history`");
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
        self.reset_deletes(Deletes::default())?;
        Ok((chosen.len(), files.len() - chosen.len()))
    }

    pub(super) async fn undo_deletes(&self) -> Result<Value> {
        let (restored, skipped) = self.undo_recent().await?;
        let mut text = match restored {
            1 => "Brought back 1 file".to_string(),
            n => format!("Brought back {n} files"),
        };
        if skipped > 0 {
            text += &format!(". {} were left, because there is a file with that name or no old version; see `puddle history`", skipped);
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
    fn transient_pause_and_recent_deletes_survive_restart() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("puddle-deletes-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir)?;
        let (mut d, mut left) = (Deletes::load(&dir), 130);
        for _ in 0..100 {
            assert!(delete(&mut d, &mut left, Instant::now()));
        }
        d.save(&dir)?;
        let mut d = Deletes::load(&dir);
        assert!(!delete(&mut d, &mut left, Instant::now()));
        d.save(&dir)?;
        let mut paused = Deletes::load(&dir);
        assert_eq!(paused.paused(), Some(100));
        assert_eq!(paused.recent.back().unwrap().1, ("30".to_string(), [0; 32]));
        assert!(!delete(&mut paused, &mut left, Instant::now() + WINDOW * 2));
        paused.allow(Instant::now());
        paused.save(&dir)?;
        assert_eq!(Deletes::load(&dir).paused(), None);
        assert!(Deletes::load(&dir).allowed.is_none());
        assert_eq!(std::fs::metadata(dir.join("deletes.bin"))?.permissions().mode() & 0o077, 0);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn transient_restart_cannot_bypass_a_pause() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-pause-{}", rand::random::<u64>()));
        crate::create_pool(&home, None, "test", Some("phone".into()), None)?;
        let open = || async {
            let mut set = Settings::new(home.clone(), crate::layout::work(&home)?, RelayMode::Disabled,
                Discovery::default(), settings::Saved::default());
            set.transient = true;
            let (_tx, mut rx) = watch::channel(false);
            start(Config::load_with(&home, None)?, set, &mut rx).await?.context("stopped")
        };
        let phone = open().await?;
        for i in 0..100 {
            phone.deleted(phone.may_delete(i.to_string(), Some([1; 32]))?);
        }
        phone.stop(Instant::now()).await;
        let phone = open().await?;
        assert!(phone.may_delete("one more".into(), Some([2; 32])).is_err());
        phone.stop(Instant::now()).await;
        let phone = open().await?;
        assert_eq!(phone.status().deletes_paused, Some(100));
        phone.allow_deletes()?;
        phone.stop(Instant::now()).await;
        assert!(Deletes::load(&home).recent.is_empty());
        assert_eq!(Deletes::load(&home).paused(), None);
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    #[test]
    fn transient_damaged_pause_and_future_dates() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-deletes-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir)?;
        let path = dir.join("deletes.bin");
        let file: Deleted = ("file".to_string(), [3; 32]);
        let mut bytes = postcard::to_stdvec(&(true, vec![(u64::MAX, file)]))?;
        bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
        std::fs::write(&path, &bytes)?;
        assert_eq!(Deletes::load(&dir).paused(), Some(1));
        bytes[0] = 0;
        for damaged in [&bytes[..], &bytes[..10], &[]] {
            std::fs::write(&path, damaged)?;
            assert!(!Deletes::load(&dir).admit(|| 1, Instant::now()));
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn deletions_far_apart_never_pause() {
        let (mut d, mut left, start) = (Deletes::default(), 1000, Instant::now());
        assert!((0..900).all(|i| delete(&mut d, &mut left, start + Duration::from_secs(10) * i)));
    }
}
