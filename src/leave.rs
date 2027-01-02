// SPDX-License-Identifier: MPL-2.0
//! `puddle leave`: stop a pool, save the files stored here in a normal folder, and delete
//! the pool's data from this device.
//! Other members keep their copies, and learn that this device holds none any more.
use std::{
    fs::{File, TryLockError},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
#[cfg(feature = "cli")]
use std::time::{Duration, Instant};
use crate::{config::{self, Config, KeyStore}, node::{Exported, Status}};
#[cfg(feature = "cli")]
use crate::layout;

/// Present while a pool is being left. A running pool stops when it sees this file,
/// and no puddle starts a pool that has it.
pub const MARKER: &str = "leaving";
#[cfg(feature = "cli")]
const WAIT: Duration = Duration::from_secs(30);
/// What other members hold is only known once their listings are loaded.
#[cfg(feature = "cli")]
const SETTLED: u64 = 12;

/// Names puddle creates inside a pool home: the only things `leave` deletes, besides the
/// mount folder. `config.json` comes first on purpose.
pub const OWN_FILES: &[&str] = &[
    "config.json",
    "pending-enrollment.json",
    "enrollments.bin",
    "enrollments-v2.bin",
    "approvals.bin",
    "forwarded.bin",
    "settings.json",
    "keep.json",
    "deletes.bin",
    "members.bin",
    "index.json",
    "history.json",
    "spared.bin",
    "filelist.bin",
    "filelist-restored.json",
    "filelist-recovering",
    "wanted.json",
    "departed.bin",
    "work.json",
    "work.log",
    "peers.bin",
    "checked.json",
    "checkout.json",
    "shares.json",
    "status.json",
    "last-error",
    "control.sock",
    "nfs.sock",
    "life.json",
    "life.tmp",
    "restored.json",
    "recovery.key",
    "backup.json",
    "orders-passkeys.json",
    "orders-used.bin",
    "pool.lock",
    // Leftovers of write_private, which writes `<file>.tmp` before renaming it into place.
    "config.tmp",
    "settings.tmp",
    "members.tmp",
    "index.tmp",
    "history.tmp",
    "filelist.tmp",
    "filelist-restored.tmp",
    "work.tmp",
    "peers.tmp",
    "checked.tmp",
    "checkout.tmp",
    "status.tmp",
];
/// By now `work` has been moved out, or was empty.
pub const OWN_DIRS: &[&str] = &["blobs", "tmp"];

pub fn marker(home: &Path) -> PathBuf {
    home.join(MARKER)
}

pub fn is_leaving(home: &Path) -> bool {
    marker(home).exists()
}

fn lock_path(home: &Path) -> PathBuf {
    home.join("pool.lock")
}

/// The lock a running pool holds for its whole life. None if another puddle holds it.
pub fn try_lock(home: &Path) -> Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = lock_path(home);
    let file = File::options().create(true).truncate(false).write(true).mode(0o600).open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Leave the pool in `home`. `base` is the puddle home, which may itself be this pool;
/// `user` is the user's home folder, where the files go unless `files_to` says otherwise.
/// With `lose_unsaved`, files whose copy here is damaged are deleted with the rest.
/// Returns the one line to print. Call from a multithreaded Tokio runtime.
#[cfg(feature = "cli")]
pub fn leave(base: &Path, home: &Path, user: &Path, force: bool, lose_unsaved: bool, files_to: Option<&Path>, store: Option<std::sync::Arc<dyn KeyStore>>) -> Result<String> {
    if store.is_none() && let Some(dest) = unfinished(home)? {
        return clean_up(base, home, user, dest);
    }
    let name = if store.is_none() {
        Config::load(home)?.name
    } else {
        config::leaving_metadata(home, store.as_deref())?.name
    };
    // Nothing changes until the checks pass.
    if !force && home.join("recovery.key").exists() {
        bail!("Not leaving {name:?}: its recovery code is only on this device. Run `puddle --pool {name:?} recovery-code` and write it down first, or add --force to lose it");
    }
    let mut running = crate::read_status(home).ok();
    while !force && running.as_ref().is_some_and(|s| s.uptime < SETTLED) {
        std::thread::sleep(Duration::from_secs(1));
        running = crate::read_status(home).ok();
    }
    if !force && let Some(prev) = &running {
        let mount = prev.mount.clone();
        let req = crate::node::control::request(home, &crate::node::control::Request::Status);
        match tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(req)) {
            Ok(value) => {
                let mut fresh: Status = serde_json::from_value(value).context("reading status from running pool")?;
                fresh.mount = mount;
                running = Some(fresh);
            }
            // An older running daemon does not know Request::Status, and recomputes status.json each second.
            Err(e) if format!("{e:#}").contains("unknown variant") => {}
            Err(e) => return Err(e),
        }
    }
    // A device that was never let in, or was removed, has nothing the pool relies on.
    let outside = running.as_ref().is_some_and(|s| s.role.is_none());
    if !force && !outside {
        match &running {
            None => bail!("start puddle first so it can check that your files are safe, or use --force"),
            Some(s) => {
                if let Some(risk) = risks(s) {
                    let editor = s.peers.iter().any(|p| p.role == "admin" || p.role == "editor");
                    let risks = risk.describe(s.role.as_deref() == Some("storage"), editor);
                    bail!(
                        "Not leaving {name:?}: {}. Wait for the other members to copy them and for indexing to finish, or add --force to leave anyway",
                        risks.join("; ")
                    );
                }
            }
        }
    }
    let mount = running.and_then(|s| s.mount);
    let (dest, resumed) = prepare(home, &name, files_to.unwrap_or(user))?;
    // A running pool sees the marker within a second and stops, releasing the lock.
    let lock = match acquire(home) {
        Ok(lock) => lock,
        Err(e) => {
            if !resumed {
                unmark(home);
                let _ = std::fs::remove_dir(&dest);
            }
            return Err(e);
        }
    };
    // Also if it was stopped right after joining. Otherwise the same approval could bring it back.
    #[cfg(feature = "service")]
    if store.is_none() { crate::service::settle_join_key(base)?; }
    // From here on the marker stays until everything is gone, so the pool cannot start
    // again: other members already count this device as gone. Trying again continues
    // with the folder it names.
    let (dest, saved) = finish(home, &name, dest, store, false, lose_unsaved)?;
    let mount = mount.unwrap_or_else(|| layout::mount_root(user).join(&name));
    // Empty once unmounted. Anything else in it makes this fail, which is fine.
    let _ = std::fs::remove_dir(&mount);
    if home != base {
        let _ = std::fs::remove_dir(home);
    }
    drop(lock);
    let lost = if saved.damaged.is_empty() { String::new() } else { format!(". Deleted without saving: {}", Unsaved(saved.damaged)) };
    Ok(match dest {
        Some(dest) => {
            let note = match saved.renamed {
                0 => String::new(),
                1 => ". This disk cannot tell the name of 1 file from another's, so it has \"(conflict …)\" in its name".into(),
                n => format!(". This disk cannot tell the names of {n} files from others', so they have \"(conflict …)\" in their names"),
            };
            format!("Left {name:?}. The files stored on this device are in {}{note}{lost}", dest.display())
        }
        None if lost.is_empty() => format!("Left {name:?}. No files were stored on this device"),
        None => format!("Left {name:?}{lost}"),
    })
}

/// Where the files went, if a leave was cut off after it deleted `config.json`. That happens
/// only once they are all saved there, so what is left needs no keys.
pub(crate) fn unfinished(home: &Path) -> Result<Option<PathBuf>> {
    if home.join("config.json").try_exists()? || config::retired_path(home).try_exists()? {
        return Ok(None);
    }
    previous(home)
}

/// The name of the pool that such a leave was for, from the folder it saved the files in.
pub(crate) fn unfinished_name(home: &Path) -> Option<String> {
    let dest = unfinished(home).ok()??;
    let folder = dest.file_name()?.to_str()?;
    Some(folder.rsplit_once(" (left puddle)")?.0.to_owned())
}

/// Delete the rest of a pool whose files are saved.
#[cfg(feature = "cli")]
fn clean_up(base: &Path, home: &Path, user: &Path, dest: PathBuf) -> Result<String> {
    let lock = acquire(home)?;
    let name = unfinished_name(home);
    delete_own(home)?;
    std::fs::remove_file(marker(home)).context("removing the leaving marker")?;
    if let Some(name) = &name {
        let _ = std::fs::remove_dir(layout::mount_root(user).join(name));
    }
    if home != base {
        let _ = std::fs::remove_dir(home);
    }
    drop(lock);
    let name = name.map_or_else(|| "the pool".into(), |n| format!("{n:?}"));
    Ok(match dest.try_exists()? {
        true => format!("Left {name}. The files stored on this device are in {}", dest.display()),
        false => format!("Left {name}. No files were stored on this device"),
    })
}

// A marker from an interrupted leave may already name where the files went.
pub(crate) fn previous(home: &Path) -> Result<Option<PathBuf>> {
    match std::fs::read(marker(home)) {
        Ok(b) => Ok((!b.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(&b)))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn prepare(home: &Path, name: &str, parent: &Path) -> Result<(PathBuf, bool)> {
    let previous = previous(home)?;
    let resumed = previous.is_some();
    // Before the pool is stopped, so that a folder that cannot be used changes nothing.
    let dest = match previous {
        Some(dest) => dest,
        None => {
            let dest = create_destination(parent, name)?;
            let ready = same_disk(home, &dest).and_then(|()| {
                config::write_durable(&marker(home), dest.as_os_str().as_bytes()).context("marking the pool as leaving")
            });
            if let Err(e) = ready {
                unmark(home);
                let _ = std::fs::remove_dir(&dest);
                return Err(e);
            }
            dest
        }
    };
    Ok((dest, resumed))
}

/// Caller owns pool.lock and the engine has stopped. Retiring config.json
/// commits the export. From there on, retries need no keys. With `give_up`, a pool whose
/// keys are gone is removed too: what it stores can never be decrypted again, so only the
/// files still being edited are saved. Fails and deletes nothing if a file cannot be saved. Only
/// if the copies here are all that is wrong it fails with `Unsaved`, and the user may choose to
/// lose those files.
pub(crate) fn finish(
    home: &Path, name: &str, dest: PathBuf, store: Option<std::sync::Arc<dyn KeyStore>>, give_up: bool, lose_unsaved: bool,
) -> Result<(Option<PathBuf>, Exported)> {
    let retired = config::retired_path(home);
    let saved = if store.is_some() && retired.try_exists()? {
        Exported::default() // The files were already saved before the config was retired.
    } else {
        // A leave that was cut off may have removed it already, as it was empty.
        std::fs::create_dir_all(&dest).with_context(|| format!("creating {}", dest.display()))?;
        match Config::load_with(home, store.clone()) {
            Err(e) if give_up && e.is::<config::MissingKeys>() => {
                move_files(&home.join("work"), &dest)?;
                Exported::default()
            }
            cfg => save_files(home, &dest, &cfg?).with_context(|| {
                format!("nothing was deleted; run `puddle --pool {name:?} leave --force` to try again")
            })?,
        }
    };
    let mut saved = saved;
    if !saved.failed.is_empty() {
        let list = Unsaved(saved.failed.iter().map(|(path, e)| (path.clone(), format!("{e:#}"))).collect());
        return Err(saved.failed.remove(0).1.context(format!(
            "nothing was deleted, but not all files could be saved in {}: {list}. Run `puddle --pool {name:?} leave --force` to try again",
            dest.display()
        )));
    }
    if !lose_unsaved && !saved.damaged.is_empty() {
        return Err(anyhow::Error::new(Unsaved(saved.damaged)).context(format!(
            "nothing was deleted. The copies here of some files are damaged, and all other files are in {}. Run `puddle --pool {name:?} leave --force` to try again, or add --lose-unsaved to delete these as well",
            dest.display()
        )));
    }
    config::delete_external_config(home, store.as_deref())?;
    // Fails unless it is empty.
    let dest = std::fs::remove_dir(&dest).is_err().then_some(dest);
    delete_own(home)?;
    if store.is_some() {
        std::fs::remove_file(retired)?;
    }
    std::fs::remove_file(marker(home)).context("removing the leaving marker")?;
    Ok((dest, saved))
}

/// Files that cannot be saved because the copies here are damaged, and why.
#[derive(Debug)]
pub(crate) struct Unsaved(pub Vec<(String, String)>);

impl std::fmt::Display for Unsaved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const SHOWN: usize = 20;
        let list: Vec<_> = self.0.iter().take(SHOWN).map(|(path, why)| format!("{path:?} ({why})")).collect();
        f.write_str(&list.join(", "))?;
        if self.0.len() > SHOWN { write!(f, " and {} more", self.0.len() - SHOWN)? }
        Ok(())
    }
}

impl std::error::Error for Unsaved {}

pub(crate) struct Risks {
    pub only_here: usize,
    pub last_copies: usize,
    pub unindexed: usize,
    pub unsure: usize,
    pub unmerged: usize,
}

pub(crate) fn risks(s: &Status) -> Option<Risks> {
    (s.only_here > 0 || s.last_copies > 0 || s.unindexed > 0 || s.unsure > 0 || s.unmerged > 0).then_some(Risks {
        only_here: s.only_here, last_copies: s.last_copies, unindexed: s.unindexed, unsure: s.unsure, unmerged: s.unmerged,
    })
}

#[cfg(feature = "cli")]
impl Risks {
    /// `editor`: whether another device of the pool can edit it.
    fn describe(&self, storage: bool, editor: bool) -> Vec<String> {
        let mut out = Vec::new();
        if self.last_copies > 0 {
            let (what, fate) = if storage { ("blob", "LOST") } else { ("file", "gone from the pool") };
            out.push(format!("{} from other members would be {fate}: this is their last copy", plural(self.last_copies, what)));
        }
        if self.only_here > 0 {
            let verb = if self.only_here == 1 { "exists" } else { "exist" };
            out.push(format!(
                "{} {verb} only on this device and would no longer be available to the pool",
                plural(self.only_here, "file")
            ));
        }
        if self.unindexed > 0 {
            out.push(format!("{} still being indexed", plural(self.unindexed, "file")));
        }
        if self.unmerged > 0 {
            let files = plural(self.unmerged, "file");
            out.push(if editor {
                format!("the latest changes to {files} have not reached another device that can edit the pool")
            } else {
                format!("the latest changes to {files} would be lost to the pool: no other device in it can edit, so none can pass them on")
            });
        }
        if self.unsure > 0 {
            out.push(format!(
                "it is not known yet what the pool still needs, and {} here {} on no other device seen (keep puddle running and the other devices online)",
                plural(self.unsure, "blob"), if self.unsure == 1 { "is" } else { "are" }
            ));
        }
        out
    }
}

#[cfg(feature = "cli")]
fn plural(n: usize, word: &str) -> String {
    if n == 1 { format!("1 {word}") } else { format!("{n} {word}s") }
}

/// Wait for the pool's lock, which a running pool holds until it has fully stopped.
#[cfg(feature = "cli")]
fn acquire(home: &Path) -> Result<File> {
    let file = File::options().create(true).truncate(false).write(true).open(lock_path(home)).context("opening pool.lock")?;
    let end = Instant::now() + WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < end => std::thread::sleep(Duration::from_millis(100)),
            Err(TryLockError::WouldBlock) => bail!("the pool is still running; try again in a moment"),
            Err(TryLockError::Error(e)) => return Err(e).context("locking the pool"),
        }
    }
}

fn unmark(home: &Path) {
    let _ = std::fs::remove_file(marker(home));
}

/// Move the files being edited to `dest`, then decrypt everything stored here next to
/// them. Can be repeated: files already there are left alone.
fn save_files(home: &Path, dest: &Path, cfg: &Config) -> Result<Exported> {
    let work = home.join("work");
    move_files(&work, dest)?;
    let export = crate::node::export(home, dest, cfg);
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(export))
}

/// Files being edited are moved, not copied, so that none can be lost halfway.
fn same_disk(home: &Path, dest: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let empty = std::fs::read_dir(home.join("work")).map_or(true, |mut d| d.next().is_none());
    if !empty && std::fs::metadata(home)?.dev() != std::fs::metadata(dest)?.dev() {
        bail!("{} is on another disk; choose a folder on the disk that holds {}", dest.display(), home.display());
    }
    Ok(())
}

/// Move everything in `files` into `dest`, which is ours and has nothing in the way.
fn move_files(files: &Path, dest: &Path) -> Result<()> {
    let list = match std::fs::read_dir(files) {
        Ok(list) => list,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).context("reading your files"),
    };
    for entry in list {
        let entry = entry?;
        let to = dest.join(entry.file_name());
        if to.symlink_metadata().is_ok() {
            bail!("{} already exists", to.display());
        }
        std::fs::rename(entry.path(), &to).with_context(|| format!("moving your files to {}", dest.display()))?;
    }
    std::fs::remove_dir(files).context("removing the empty work folder")
}

/// Create a new empty folder `<name> (left puddle)`, or the same with " 2", " 3"... after it.
/// An existing entry is never reused.
fn create_destination(parent: &Path, name: &str) -> Result<PathBuf> {
    let base = format!("{name} (left puddle)");
    for n in 1..10_000 {
        let dir = parent.join(if n == 1 { base.clone() } else { format!("{base} {n}") });
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
        }
    }
    bail!("no free folder name starting with {base:?} in {}", parent.display())
}

/// Delete what puddle created in the pool home, `config.json` first. Never the home itself.
fn delete_own(home: &Path) -> Result<()> {
    for name in OWN_FILES {
        let path = home.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
        }
    }
    // One for each order that other devices still had to be told of, and lists that could not
    // be read.
    for entry in std::fs::read_dir(home)?.flatten() {
        let ours = |n: &str| n.starts_with("welcome-") && n.len() == 72 || crate::node::is_aside(n);
        if entry.file_name().to_str().is_some_and(ours) {
            std::fs::remove_file(entry.path())?;
        }
    }
    for name in OWN_DIRS {
        let path = home.join(name);
        match std::fs::remove_dir_all(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("puddle-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn deletes_only_puddle_names() {
        assert_eq!(OWN_FILES[0], "config.json");
        for name in OWN_FILES.iter().chain(OWN_DIRS) {
            assert!(!name.contains('/'), "{name}");
            assert!(!matches!(*name, "pools" | "start.lock" | "work" | "puddle"), "{name}");
        }
        let mut sorted = OWN_FILES.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), OWN_FILES.len(), "duplicate names");
    }

    #[cfg(feature = "cli")]
    #[test]
    fn a_leave_cut_off_while_deleting_can_be_finished() {
        let parent = scratch("leave-resume");
        let (base, dest) = (parent.join("home"), parent.join("family (left puddle) 2"));
        std::fs::create_dir_all(base.join("blobs")).unwrap();
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(dest.join("note.txt"), b"saved").unwrap();
        // config.json went first. The rest is still here.
        std::fs::write(base.join("blobs/data"), b"sealed").unwrap();
        std::fs::write(base.join("members.bin"), b"log").unwrap();
        std::fs::write(marker(&base), dest.as_os_str().as_bytes()).unwrap();
        assert_eq!(layout::private_home(&base, "family").unwrap(), base);
        assert_eq!(layout::private_home(&base, "other").unwrap(), base.join("pools/other"));
        // A file among the pools is not one, and does not get in the way.
        std::fs::create_dir(base.join("pools")).unwrap();
        std::fs::write(base.join("pools/.DS_Store"), b"").unwrap();
        assert_eq!(crate::cli::pool_to_leave(&base), Some(base.clone()));
        std::fs::remove_file(marker(&base)).unwrap();
        assert_eq!(crate::cli::pool_to_leave(&base), None);
        std::fs::write(marker(&base), dest.as_os_str().as_bytes()).unwrap();
        let said = leave(&base, &base, &parent, false, false, None, None).unwrap();
        assert!(said.starts_with("Left \"family\".") && said.contains(dest.to_str().unwrap()), "{said}");
        assert!(!base.join("blobs").exists() && !base.join("members.bin").exists() && !is_leaving(&base));
        assert_eq!(std::fs::read(dest.join("note.txt")).unwrap(), b"saved");
        std::fs::remove_dir_all(&parent).ok();
    }

    #[cfg(feature = "cli")]
    #[test]
    fn the_message_says_whether_another_editor_exists() {
        let risk = Risks { only_here: 0, last_copies: 0, unindexed: 0, unsure: 0, unmerged: 1 };
        assert!(risk.describe(false, true)[0].contains("have not reached another device that can edit"));
        assert!(risk.describe(false, false)[0].contains("no other device in it can edit"));
    }

    #[test]
    fn destinations_never_reuse_an_entry() {
        let parent = scratch("leave-dest");
        let first = create_destination(&parent, "family").unwrap();
        assert_eq!(first, parent.join("family (left puddle)"));
        let second = create_destination(&parent, "family").unwrap();
        assert_eq!(second, parent.join("family (left puddle) 2"));
        std::fs::write(parent.join("family (left puddle) 3"), b"someone's file").unwrap();
        let fourth = create_destination(&parent, "family").unwrap();
        assert_eq!(fourth, parent.join("family (left puddle) 4"));
        assert_eq!(std::fs::read(parent.join("family (left puddle) 3")).unwrap(), b"someone's file");
        std::fs::remove_dir_all(&parent).ok();
    }

    #[test]
    fn moves_everything_including_dotfiles_and_nested_folders() {
        let parent = scratch("leave-move");
        let (files, dest) = (parent.join("work"), parent.join("dest"));
        std::fs::create_dir_all(files.join("docs/deep")).unwrap();
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(files.join(".hidden"), b"dot").unwrap();
        std::fs::write(files.join("docs/deep/note.txt"), b"nested").unwrap();
        move_files(&files, &dest).unwrap();
        assert!(!files.exists());
        assert_eq!(std::fs::read(dest.join(".hidden")).unwrap(), b"dot");
        assert_eq!(std::fs::read(dest.join("docs/deep/note.txt")).unwrap(), b"nested");
        move_files(&files, &dest).unwrap();
        std::fs::remove_dir_all(&parent).ok();
    }
}
