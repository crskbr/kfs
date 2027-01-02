// SPDX-License-Identifier: MPL-2.0
//! Changes made in the Files app, until the engine has them. The Files extension writes them
//! and may be killed at any time, so each is on the disk before it is reported as saved.
//! Unlike the catalog this cannot be made again: nothing here is dropped without a trace.
use super::*;
use catalog::{Id, Placed, ROOT, folder, random, Writer};
use puddle::embedded::{open_bytes, open_file, seal_bytes, seal_file};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior::Immediate, params};
use std::{collections::HashSet, fs};

type Key = [u8; 32];

/// Where a crash is tried.
#[cfg(test)]
fn step() -> Result<()> { tests::step() }
#[cfg(not(test))]
fn step() -> Result<()> { Ok(()) }

/// Where a full disk is tried.
#[cfg(test)]
fn link(from: &Path, to: &Path) -> std::io::Result<()> { tests::link(from, to) }
#[cfg(not(test))]
fn link(from: &Path, to: &Path) -> std::io::Result<()> { fs::hard_link(from, to) }

/// Gone is good.
fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) { Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(disk(e)), _ => Ok(()) }
}

/// A database has files next to it, with these at the end of their names.
fn with(path: &Path, end: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(end);
    name.into()
}

const VERSION: i64 = 1;
/// Takes no more changes, as it is about to be erased.
const CLOSED: i64 = 2;
/// The extension reads all of them on each call, with little memory.
const MOST: i64 = 5000;
/// Changes made between two updates of the catalog.
const BATCH: usize = 200;
/// Left free, since iOS and other apps need room as well.
const SPARE: u64 = 64 << 20;

/// Contents in a file of their own, encrypted under a key that comes from them.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Debug)]
pub(crate) struct Contents { file: Id, key: Key, pub plain: Key, pub size: u64 }

#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Debug)]
pub(crate) enum Change {
    /// A folder has no contents.
    Create { parent: Id, name: String, mtime: u64, contents: Option<Contents> },
    /// The place is for when the file is gone from the pool. The edit is then a new file.
    Write { base: Option<Key>, parent: Id, name: String, mtime: u64, contents: Contents },
    Move { parent: Id, name: String },
    /// A folder has no base.
    Delete { base: Option<Key> },
}

impl Change {
    pub(crate) fn parent(&self) -> Option<&Id> {
        match self {
            Self::Create { parent, .. } | Self::Write { parent, .. } | Self::Move { parent, .. } => Some(parent),
            Self::Delete { .. } => None,
        }
    }
    pub(crate) fn contents(&self) -> Option<&Contents> {
        match self {
            Self::Create { contents, .. } => contents.as_ref(),
            Self::Write { contents, .. } => Some(contents),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Waiting,
    /// The engine may have made it. The extension must not alter it any more.
    Begun,
    /// In the pool, which has saved it, and not yet in the catalog.
    Done,
    /// The user gave it up.
    Dropped,
}

struct Op { seq: i64, id: Id, state: State, change: Change, before: Before }

/// Where an item was in the list. `version` is for a file.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Debug)]
pub(crate) struct Spot { pub id: Id, pub parent: Id, pub name: String, pub version: Option<Key> }

/// Where the items of a change were, with the folders around them. A list that is made again
/// gives them other IDs. Follows the change in its row, where v0.4.1 and older neither write
/// nor look.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Debug, Default)]
pub(crate) struct Before { pub list: Id, pub spots: Vec<Spot> }

/// A change as it is added.
pub(crate) type New = (Id, Change, Before);

/// An item as the changes leave it. What is None is as in the catalog.
#[derive(Clone, Default, Debug)]
pub(crate) struct Over {
    pub new: bool,
    pub folder: bool,
    pub gone: bool,
    pub place: Option<(Id, String)>,
    pub contents: Option<Contents>,
    pub mtime: Option<u64>,
    /// Where an edited file was, in case the pool no longer has it.
    pub last: Option<(Id, String)>,
    pub seq: i64,
}
pub(crate) type Overlay = HashMap<Id, Over>;

#[derive(Clone)]
pub(crate) struct Journal { dir: PathBuf, key: Key }

fn key_id(pool: &str) -> String { format!("journal-{pool}") }
fn sql(e: rusqlite::Error) -> EngineError {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase, Unknown};
    // Unknown: a table that should be there is not.
    if matches!(e.sqlite_error_code(), Some(DatabaseCorrupt | NotADatabase | Unknown)) { return EngineError::ChangeDamaged }
    EngineError::other("Changes from the Files app are not available")
}
fn disk(e: std::io::Error) -> EngineError {
    if e.kind() == std::io::ErrorKind::StorageFull { EngineError::NoSpace } else { EngineError::other("Cannot save changes from the Files app") }
}
fn context(seq: i64, id: &Id) -> Vec<u8> { [b"journal".as_slice(), &seq.to_le_bytes(), id].concat() }

/// Changes that wait for the engine, and why, if something is in the way. `only_damaged`: to give up
/// drops what was damaged and set aside, and later changes still go into the pool.
#[derive(uniffi::Record, Debug, PartialEq, Default)]
pub struct FilesWaiting { pub changes: u64, pub problem: Option<EngineError>, pub only_damaged: bool }

/// Copies made of files that wait, and how many could not be made, with one reason.
#[derive(uniffi::Record, Debug, PartialEq, Default)]
pub struct FilesSaved { pub saved: u64, pub failed: u64, pub problem: Option<EngineError> }

/// A pool that was removed without its keys. `folder` has files that were saved, and `lost` counts
/// changes from the Files app that could not be.
#[derive(uniffi::Record, Debug, PartialEq, Default)]
pub struct Forgotten { pub folder: Option<String>, pub lost: u64 }

/// What can be read of journals that were set aside.
struct Aside { ops: Vec<Vec<Op>>, lost: u64 }

/// One replacement at a time. Only the app does this.
static RENEW: Mutex<()> = Mutex::new(());

/// Whether trying again cannot help.
fn lost(e: &EngineError) -> bool { matches!(e, EngineError::Damaged | EngineError::ChangeDamaged) }

impl FilesSaved {
    /// A reason that may pass is the one to hear about.
    fn fail(&mut self, e: EngineError) {
        self.failed += 1;
        if self.problem.as_ref().is_none_or(|p| lost(p) && !lost(&e)) { self.problem = Some(e) }
    }
}

impl Journal {
    fn at(base: &Path, pool: &str) -> PathBuf { folder(base, pool).join("journal.sqlite") }

    /// Without the key nothing can be read, or added in a way that can be read later.
    pub fn open(base: &Path, pool: &str, keys: &dyn KeyStore) -> Result<Option<Self>> {
        let Some(key) = keys.load(key_id(pool))? else {
            return if Self::at(base, pool).try_exists().map_err(disk)? { Err(EngineError::KeysMissing) } else { Ok(None) };
        };
        Ok(Some(Self { dir: folder(base, pool), key: key.try_into().map_err(|_| EngineError::KeysMissing)? }))
    }

    /// For the app, before the extension can add anything. Opens one that was closed.
    pub fn create(base: &Path, pool: &str, keys: &Keys) -> Result<Self> {
        let journal = match Self::open(base, pool, &*keys.0)? {
            Some(journal) => journal,
            None => {
                keys.0.save(key_id(pool), random::<32>().to_vec())?;
                Self::open(base, pool, &*keys.0)?.ok_or(EngineError::KeysMissing)?
            }
        };
        journal.renew()?;
        Ok(journal)
    }

    /// Make sure that changes can be added. A journal that is damaged as a whole is set aside, as one
    /// that cannot be read would hold up everything after it.
    pub fn renew(&self) -> Result<()> {
        let _turn = RENEW.lock().unwrap_or_else(|e| e.into_inner());
        self.tidy()?;
        if self.broken() { self.set_aside()? }
        match self.prepare() {
            Err(EngineError::ChangeDamaged) => { self.set_aside()?; self.prepare()? }
            result => result?,
        }
        // It can wait, and is tried again at the next start.
        let _ = self.take_back();
        Ok(())
    }

    /// Not when single rows are damaged.
    fn broken(&self) -> bool {
        let read = || self.kept()?.map_or(Ok(()), |db| self.rows(&db).map(drop));
        matches!(read(), Err(EngineError::ChangeDamaged))
    }

    /// Until the links are there and on the disk, the journal stays as it is and where it is. Only then is
    /// it closed: a closed one that was not set aside would pass for one that holds nothing.
    fn set_aside(&self) -> Result<()> {
        let old = self.dir.join("journal.sqlite");
        // Held until the end, so that nobody starts another log for it. If it cannot be opened,
        // the extension cannot add to it either.
        let db = db::open(&old, false).ok().filter(|db| Self::version(db).is_ok());
        let taken = Self::asides(&self.dir);
        let new = (1..).map(|n| self.dir.join(format!("damaged-{n}.sqlite"))).find(|p| !taken.contains(p)).unwrap();
        let sync = || fs::File::open(&self.dir).and_then(|d| d.sync_all()).map_err(disk);
        // The one that `damaged` goes by is the last.
        let links = || {
            for end in ["-shm", "-wal", ""] {
                step()?;
                match link(&with(&old, end), &with(&new, end)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(disk(e)),
                    _ => {}
                }
            }
            step()?;
            sync()
        };
        if let Err(e) = links() {
            step()?;
            let _ = Self::erase_one(&new);
            return Err(e);
        }
        // The extension may have it open, and sees this through either name.
        if let Some(db) = &db && matches!(Self::version(db), Ok(VERSION)) { let _ = db.pragma_update(None, "user_version", CLOSED); }
        for end in ["", "-wal", "-shm"] {
            step()?;
            remove(&with(&old, end))?;
        }
        step()?;
        sync()
    }

    /// Undo what a kill left of setting a journal aside. While the journal is there under its own
    /// name as well, that one counts.
    fn tidy(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let file = |path: &Path| match fs::symlink_metadata(path) {
            Ok(m) => Ok(Some((m.dev(), m.ino()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(disk(e)),
        };
        let now = file(&self.dir.join("journal.sqlite"))?;
        for path in Self::asides(&self.dir) {
            let there = file(&path)?;
            if there.is_none() || there == now { Self::erase_one(&path)? }
        }
        Ok(())
    }

    /// A journal that turns out to be whole goes on, if nothing was ever added to the new one:
    /// its changes have to come before any that were made later.
    fn take_back(&self) -> Result<()> {
        let Some(mut db) = self.connect()? else { return Ok(()) };
        // Set together with the changes. A kill may have come before the file was erased.
        let done = |db: &Connection| -> Result<()> {
            let n: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0)).map_err(sql)?;
            if n == 0 { return Ok(()) }
            Self::erase_one(&self.dir.join(format!("damaged-{n}.sqlite")))?;
            db.pragma_update(None, "application_id", 0).map_err(sql)
        };
        done(&db)?;
        let all = Self::damaged(&self.dir);
        let [path] = &all[..] else { return Ok(()) };
        let Some(n) = path.file_stem().and_then(|n| n.to_str()?.strip_prefix("damaged-")?.parse::<i32>().ok()) else { return Ok(()) };
        let used = |db: &Connection| db.query_row("SELECT count(*) FROM sqlite_sequence", [], |r| r.get::<_, i64>(0)).map(|n| n > 0).map_err(sql);
        if used(&db)? { return Ok(()) }
        {
            let old = Self::look(path)?;
            if !matches!(Self::version(&old)?, VERSION | CLOSED) { return Ok(()) }
            let check: String = old.query_row("PRAGMA quick_check(1)", [], |r| r.get(0)).map_err(sql)?;
            if check != "ok" { return Ok(()) }
        }
        let aside = self.aside()?;
        // Contents without a change may be a sign that one is missing.
        if aside.lost > 0 || self.loose(&aside)? > 0 { return Ok(()) }
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        if used(&tx)? { return Ok(()) }
        for op in aside.ops.iter().flatten() {
            self.insert(&tx, &op.id, &op.change, &op.before)?;
            tx.execute("UPDATE ops SET state=? WHERE seq=?", params![op.state as i64, tx.last_insert_rowid()]).map_err(sql)?;
        }
        tx.pragma_update(None, "application_id", n).map_err(sql)?;
        tx.commit().map_err(sql)?;
        step()?;
        done(&db)
    }

    /// Journals that were set aside, also those of which only a part is there.
    fn asides(dir: &Path) -> std::collections::BTreeSet<PathBuf> {
        fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let name = name.strip_suffix("-wal").or(name.strip_suffix("-shm")).unwrap_or(&name);
            (name.starts_with("damaged-") && name.ends_with(".sqlite")).then(|| dir.join(name))
        }).collect()
    }

    fn damaged(dir: &Path) -> Vec<PathBuf> { Self::asides(dir).into_iter().filter(|p| p.exists()).collect() }

    pub fn has_damaged(&self) -> bool { !Self::damaged(&self.dir).is_empty() }

    /// The user has given up on them. What they refer to goes with the next `sweep`.
    pub fn drop_damaged(&self) -> Result<()> { Self::erase_damaged(&self.dir) }

    fn erase_damaged(dir: &Path) -> Result<()> { Self::asides(dir).iter().try_for_each(|path| Self::erase_one(path)) }

    /// The one that `damaged` goes by is the last.
    fn erase_one(path: &Path) -> Result<()> { ["-shm", "-wal", ""].iter().try_for_each(|end| remove(&with(path, end))) }

    /// Opens a journal that was set aside. Alters nothing.
    fn look(path: &Path) -> Result<Connection> {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(sql)
    }

    /// Reads from both ends, as a damaged part hides what comes after it. Alters nothing.
    fn aside(&self) -> Result<Aside> {
        let (mut out, mut bad, mut whole) = (Aside { ops: vec![], lost: 0 }, 0, true);
        for path in Self::damaged(&self.dir) {
            let mut ops = std::collections::BTreeMap::new();
            match Self::look(&path) {
                Ok(db) => for order in ["ASC", "DESC"] {
                    let problem = self.rows_until(&db, order, &mut |seq, op| { ops.insert(seq, op); });
                    match problem { Ok(()) => break, Err(e) if lost(&e) => whole = false, Err(e) => return Err(e) }
                },
                Err(e) if lost(&e) => whole = false,
                Err(e) => return Err(e),
            }
            let all = ops.len();
            let ops: Vec<Op> = ops.into_values().flatten().collect();
            bad += (all - ops.len()) as u64;
            out.ops.push(ops);
        }
        if !whole || bad > 0 {
            // There may have been others, without contents.
            out.lost = bad.max(self.loose(&out)?).max(1);
        }
        Ok(out)
    }

    /// Contents that no change is known for.
    fn loose(&self, aside: &Aside) -> Result<u64> {
        let now = self.kept()?.map_or(Ok(vec![]), |db| self.rows(&db))?;
        let used: HashSet<String> = now.iter().filter_map(|(_, op)| op.as_ref().ok()).chain(aside.ops.iter().flatten())
            .filter_map(|op| op.change.contents()).map(|c| catalog::hex(&c.file)).collect();
        Ok(Self::contents(&self.dir).iter().filter(|f| !used.contains(*f)).count() as u64)
    }

    /// Names of the files with encrypted contents.
    fn contents(dir: &Path) -> Vec<String> {
        fs::read_dir(dir.join("changes")).into_iter().flatten().flatten().filter(|e| e.path().extension().is_none())
            .map(|e| e.file_name().to_string_lossy().into_owned()).collect()
    }

    /// How many changes there are, as far as can be seen without the key.
    pub fn count_sealed(base: &Path, pool: &str) -> u64 {
        let dir = folder(base, pool);
        let count = |path: &Path| db::open(path, false).ok()?.query_row("SELECT count(*) FROM ops WHERE state<>3", [], |r| r.get::<_, i64>(0)).ok();
        let path = Self::at(base, pool);
        let known = if path.exists() { count(&path) } else { Some(0) };
        let files = Self::contents(&dir).len() as u64;
        match known {
            Some(n) if Self::damaged(&dir).is_empty() => n as u64,
            _ => files.max(1),
        }
    }

    /// Whether the extension can add changes now.
    pub fn is_open(&self) -> Result<bool> {
        match self.connect() {
            Err(EngineError::KeysMissing) => Ok(false),
            // A new one takes its place as soon as the app uses it.
            Err(EngineError::ChangeDamaged) => Ok(true),
            db => Ok(db?.is_some()),
        }
    }

    /// After all. Does nothing if it was erased.
    pub fn reopen(&self) -> Result<()> {
        if self.dir.join("journal.sqlite").exists() { self.prepare() } else { Ok(()) }
    }

    fn prepare(&self) -> Result<()> {
        fs::create_dir_all(self.dir.join("changes")).map_err(disk)?;
        let path = self.dir.join("journal.sqlite");
        if !path.try_exists().map_err(disk)? {
            // Under its own name it is there as a whole or not at all. An empty one means damage.
            let new = self.dir.join("new.sqlite");
            for end in ["", "-wal", "-shm"] { remove(&with(&new, end))?; }
            self.fill(&new, true)?;
            // iOS keeps the log after closing. It has to be empty, as it does not get the new name.
            if fs::metadata(with(&new, "-wal")).is_ok_and(|m| m.len() > 0) { return Err(EngineError::other("Cannot make a journal")) }
            // The log of another one would be taken for its own.
            for end in ["-wal", "-shm"] { remove(&with(&path, end))?; }
            fs::rename(&new, &path).map_err(disk)?;
            for end in ["-wal", "-shm"] { remove(&with(&new, end))?; }
        }
        self.fill(&path, false)?;
        for dir in [&self.dir.join("changes"), &self.dir] {
            fs::File::open(dir).and_then(|d| d.sync_all()).map_err(disk)?;
        }
        Ok(())
    }

    fn fill(&self, path: &Path, new: bool) -> Result<()> {
        let mut db = db::open(path, new).map_err(sql)?;
        Self::durable(&db)?;
        if new { step()? }
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        // AUTOINCREMENT never uses a number again, so a sealed row fits one place only.
        tx.execute_batch("CREATE TABLE IF NOT EXISTS ops(seq INTEGER PRIMARY KEY AUTOINCREMENT, id BLOB NOT NULL,
            state INTEGER NOT NULL, sealed BLOB NOT NULL); CREATE TABLE IF NOT EXISTS head(sealed BLOB NOT NULL);").map_err(sql)?;
        if !self.fits(&tx)? {
            let rows = self.rows(&tx)?;
            if !rows.is_empty() && rows.iter().all(|(_, op)| op.is_err()) { return Err(EngineError::ChangeDamaged) }
            tx.execute("DELETE FROM head", []).map_err(sql)?;
            tx.execute("INSERT INTO head(sealed) VALUES(?)", [seal_bytes(&self.key, b"head", b"")]).map_err(sql)?;
        }
        tx.pragma_update(None, "user_version", VERSION).map_err(sql)?;
        tx.commit().map_err(sql)?;
        if new { db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).map_err(sql)? }
        Ok(())
    }

    /// Whether it was made with this key. Changes under another could never be read.
    fn fits(&self, db: &Connection) -> Result<bool> {
        let sealed: Option<Vec<u8>> = db.query_row("SELECT sealed FROM head", [], |r| r.get(0)).optional().map_err(sql)?;
        Ok(sealed.is_some_and(|b| open_bytes(&self.key, b"head", &b).is_ok()))
    }

    fn version(db: &Connection) -> Result<i64> { db.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(sql) }

    /// Take no more changes. False, and nothing happens, if some wait.
    pub fn close(&self) -> Result<bool> {
        if self.has_damaged() { return Ok(false) }
        let Some(mut db) = self.kept()? else { return Ok(true) };
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        if tx.query_row("SELECT count(*) FROM ops WHERE state<>3", [], |r| r.get::<_, i64>(0)).map_err(sql)? > 0 { return Ok(false) }
        tx.pragma_update(None, "user_version", CLOSED).map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(true)
    }

    /// Everything, including what is waiting.
    pub fn erase(base: &Path, pool: &str, keys: &Keys) -> Result<()> {
        let dir = folder(base, pool);
        // The extension may have it open, and would go on in the erased file.
        if dir.join("journal.sqlite").exists() && let Ok(db) = db::open(&dir.join("journal.sqlite"), false) {
            let _ = db.pragma_update(None, "user_version", CLOSED);
        }
        for name in ["journal.sqlite", "new.sqlite"] {
            for end in ["", "-wal", "-shm"] { remove(&with(&dir.join(name), end))?; }
        }
        Self::erase_damaged(&dir)?;
        match fs::remove_dir_all(dir.join("changes")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(disk(e)),
            _ => {}
        }
        let _ = fs::remove_dir(&dir);
        keys.0.delete(key_id(pool))
    }

    fn file(&self, id: &Id) -> PathBuf { self.dir.join("changes").join(catalog::hex(id)) }

    /// To add or alter changes. None if it is closed.
    fn connect(&self) -> Result<Option<Connection>> {
        Ok(self.kept()?.map(|db| Self::version(&db).map(|v| (v != CLOSED).then_some(db))).transpose()?.flatten())
    }

    /// Also one that is closed, which may still hold something: the app can be killed before it
    /// erases it, or sets it aside.
    fn kept(&self) -> Result<Option<Connection>> {
        let path = self.dir.join("journal.sqlite");
        if !path.try_exists().map_err(disk)? { return Ok(None) }
        let db = db::open(&path, false).map_err(sql)?;
        Self::durable(&db)?;
        match Self::version(&db)? {
            VERSION | CLOSED => if self.fits(&db)? { Ok(Some(db)) } else { Err(EngineError::KeysMissing) },
            // Cut short: nothing is kept before there is a journal.
            0 if !Self::contents(&self.dir).is_empty() && !self.has_damaged() => Err(EngineError::ChangeDamaged),
            // Killed while making it, in v0.4.1 and older. It holds nothing.
            0 => Ok(None),
            _ => Err(EngineError::ChangeDamaged),
        }
    }

    fn durable(db: &Connection) -> Result<()> {
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON;").map_err(sql)
    }

    /// Only the app makes one. Otherwise a change could end up in one that was just erased.
    fn connected(&self) -> Result<Connection> { self.connect()?.ok_or(EngineError::Unavailable) }

    fn unseal(&self, seq: i64, id: &Id, sealed: &[u8]) -> Result<(Change, Before)> {
        let bytes = open_bytes(&self.key, &context(seq, id), sealed).map_err(|_| EngineError::ChangeDamaged)?;
        let (change, rest) = postcard::take_from_bytes(&bytes).map_err(|_| EngineError::ChangeDamaged)?;
        Ok((change, postcard::from_bytes(rest).unwrap_or_default()))
    }

    /// Every row with its number, also those that cannot be read.
    fn rows(&self, db: &Connection) -> Result<Vec<(i64, Result<Op>)>> {
        let mut out = Vec::new();
        self.rows_until(db, "ASC", &mut |seq, op| out.push((seq, op)))?;
        Ok(out)
    }

    fn rows_until(&self, db: &Connection, order: &str, visit: &mut dyn FnMut(i64, Result<Op>)) -> Result<()> {
        let mut query = db.prepare(&format!("SELECT seq, id, state, sealed FROM ops ORDER BY seq {order}")).map_err(sql)?;
        let rows = query.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Id>(1), r.get::<_, i64>(2), r.get::<_, Vec<u8>>(3)))
        }).map_err(sql)?;
        for r in rows {
            let (seq, id, state, sealed) = r.map_err(sql)?;
            visit(seq, (|| {
                let (Ok(id), Ok(state), Ok(sealed)) = (id, state, sealed) else { return Err(EngineError::ChangeDamaged) };
                let state = match state { 0 => State::Waiting, 1 => State::Begun, 2 => State::Done, 3 => State::Dropped,
                    _ => return Err(EngineError::ChangeDamaged) };
                self.unseal(seq, &id, &sealed).map(|(change, before)| Op { seq, id, state, change, before })
            })());
        }
        Ok(())
    }

    fn read(&self, db: &Connection) -> Result<Vec<Op>> { self.rows(db)?.into_iter().map(|(_, op)| op).collect() }

    fn ops(&self) -> Result<Vec<Op>> {
        self.kept()?.map_or(Ok(vec![]), |db| self.read(&db))
    }

    /// With those in journals that were set aside.
    pub fn count(&self) -> Result<u64> {
        let now = self.kept()?.map_or(Ok(0), |db| {
            db.query_row("SELECT count(*) FROM ops WHERE state<>3", [], |r| r.get::<_, i64>(0)).map(|n| n as u64).map_err(sql)
        })?;
        if !self.has_damaged() { return Ok(now) }
        // What is in the way for a moment must not hide that there is something.
        let aside = self.aside().map_or(1, |a| a.lost + a.ops.iter().flatten().filter(|op| op.state != State::Dropped).count() as u64);
        Ok(now + aside.max(1))
    }

    #[cfg(test)]
    pub fn describe(&self) -> Vec<String> {
        self.ops().unwrap().iter().map(|op| format!("{} {} {:?} {:?}", op.seq, catalog::hex(&op.id), op.state, op.change)).collect()
    }

    pub fn overlay(&self) -> Result<Overlay> { Ok(fold(&self.ops()?)) }

    fn insert(&self, tx: &Connection, id: &Id, change: &Change, before: &Before) -> Result<()> {
        tx.execute("INSERT INTO ops(id, state, sealed) VALUES(?, 0, x'')", [id]).map_err(sql)?;
        self.put(tx, tx.last_insert_rowid(), id, change, before)
    }

    fn put(&self, tx: &Connection, seq: i64, id: &Id, change: &Change, before: &Before) -> Result<()> {
        let sealed = seal_bytes(&self.key, &context(seq, id), &postcard::to_stdvec(&(change, before)).expect("serializes"));
        tx.execute("UPDATE ops SET sealed=? WHERE seq=?", params![sealed, seq]).map(drop).map_err(sql)
    }

    /// Add a change, or alter the one it follows on. On the disk when this returns.
    pub fn add_all(&self, changes: Vec<New>) -> Result<()> {
        let mut db = self.connected()?;
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        // It may have been closed since it was opened.
        if Self::version(&tx)? != VERSION { return Err(EngineError::Unavailable) }
        let count: i64 = tx.query_row("SELECT count(*) FROM ops", [], |r| r.get(0)).map_err(sql)?;
        // The app has to take some first.
        if count + changes.len() as i64 > MOST { return Err(EngineError::Unavailable) }
        let (mut unused, mut dropped) = (Vec::new(), HashSet::new());
        let ops = self.read(&tx)?;
        for (id, change, before) in changes {
            let own = || ops.iter().filter(|op| op.id == id);
            match &change {
                // Saving a file again and again is one change.
                Change::Write { base, mtime, contents, .. } => {
                    let last = own().rfind(|op| op.change.contents().is_some());
                    if let Some(op) = last.filter(|op| op.state == State::Waiting && op.change.contents().map(|c| c.plain) == *base) {
                        let mut new = op.change.clone();
                        match &mut new {
                            Change::Create { mtime: m, contents: c, .. } => (*m, *c) = (*mtime, Some(contents.clone())),
                            Change::Write { mtime: m, contents: c, .. } => (*m, *c) = (*mtime, contents.clone()),
                            _ => unreachable!("has contents"),
                        }
                        unused.extend(op.change.contents().map(|c| c.file));
                        // A new list may not have the item, and then the older place is the better one.
                        let known = before.spots.iter().any(|s| s.id == id);
                        self.put(&tx, op.seq, &id, &new, if known { &before } else { &op.before })?;
                        continue;
                    }
                }
                // Other devices need not hear of what was never in the pool. A folder that
                // something else was moved into, or out of, has to be there for that.
                Change::Delete { .. } if own().all(|op| op.state == State::Waiting)
                    && own().any(|op| matches!(op.change, Change::Create { .. }))
                    && !ops.iter().any(|op| op.change.parent() == Some(&id) && !dropped.contains(&op.id)) =>
                {
                    unused.extend(own().filter_map(|op| op.change.contents()).map(|c| c.file));
                    tx.execute("DELETE FROM ops WHERE id=?", [id]).map_err(sql)?;
                    dropped.insert(id);
                    continue;
                }
                _ => {}
            }
            self.insert(&tx, &id, &change, &before)?;
        }
        tx.commit().map_err(sql)?;
        for file in unused { let _ = fs::remove_file(self.file(&file)); }
        Ok(())
    }

    /// Encrypt a file into the journal. Nothing refers to it until it is added.
    pub fn keep(&self, source: &Path) -> Result<Contents> {
        drop(self.connected()?);
        let size = fs::metadata(source).map_err(disk)?.len();
        if size > self.room()? { return Err(EngineError::NoSpace) }
        let file = random();
        let path = self.file(&file);
        let sealed = seal_file(source, &path, &self.key, || false)?;
        let sync = || { fs::File::open(&path)?.sync_all()?; fs::File::open(self.dir.join("changes"))?.sync_all() };
        if let Err(e) = sync() {
            let _ = fs::remove_file(&path);
            return Err(disk(e));
        }
        Ok(Contents { file, key: sealed.key, plain: sealed.plain, size: sealed.size })
    }

    pub fn drop_contents(&self, contents: &Contents) { let _ = fs::remove_file(self.file(&contents.file)); }

    fn room(&self) -> Result<u64> { Ok(puddle::embedded::free_space(&self.dir)?.saturating_sub(SPARE)) }

    /// `destination` must not exist.
    pub fn export(&self, contents: &Contents, destination: &Path, stop: impl Fn() -> bool) -> Result<()> {
        if contents.size > self.room()? { return Err(EngineError::NoSpace) }
        open_file(&contents.key, contents.size, &self.file(&contents.file), destination, stop)?;
        fs::File::open(destination).and_then(|f| f.sync_all()).map_err(disk)
    }

    fn set(&self, op: &Op, state: State) -> Result<()> {
        step()?;
        let mut db = self.connected()?;
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        self.put(&tx, op.seq, &op.id, &op.change, &op.before)?;
        tx.execute("UPDATE ops SET state=? WHERE seq=?", params![state as i64, op.seq]).map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// The pool has saved these.
    fn done(&self, ops: &[Op]) -> Result<()> {
        step()?;
        let mut db = self.connected()?;
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        for op in ops { tx.execute("UPDATE ops SET state=2 WHERE seq=?", [op.seq]).map_err(sql)?; }
        tx.commit().map_err(sql)
    }

    /// Take a change that waits. The extension may just have altered or dropped it.
    fn begin(&self, seq: i64) -> Result<Option<Op>> {
        let mut db = self.connected()?;
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        let known: Option<(Id, i64, Vec<u8>)> = tx.query_row("SELECT id, state, sealed FROM ops WHERE seq=?", [seq],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().map_err(sql)?;
        let Some((id, state, sealed)) = known else { return Ok(None) };
        let (change, before) = self.unseal(seq, &id, &sealed)?;
        tx.execute("UPDATE ops SET state=1 WHERE seq=?", [seq]).map_err(sql)?;
        tx.commit().map_err(sql)?;
        step()?;
        Ok(Some(Op { seq, id, state: if state == 0 { State::Waiting } else { State::Begun }, change, before }))
    }

    /// What is in the list now. The places kept with later changes follow in the same step: they
    /// have to be right on their own once these are gone.
    fn remove(&self, ops: &[Op], place: impl Fn(&Op) -> Before) -> Result<()> {
        let Some(mut db) = self.connect()? else { return Ok(()) };
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        for op in ops { tx.execute("DELETE FROM ops WHERE seq=?", [op.seq]).map_err(sql)?; }
        for op in self.read(&tx)?.iter().filter(|op| matches!(op.state, State::Waiting | State::Begun)) {
            let now = place(op);
            if now != op.before { self.put(&tx, op.seq, &op.id, &op.change, &now)?; }
        }
        tx.commit().map_err(sql)?;
        for op in ops { if let Some(c) = op.change.contents() { self.drop_contents(c) } }
        Ok(())
    }

    /// Give up on what is not in the pool yet. The records go once iOS has heard that the
    /// items are as they were.
    pub fn give_up(&self) -> Result<()> {
        let Some(mut db) = self.kept()? else { return Ok(()) };
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        for (seq, op) in self.rows(&tx)? {
            if op.is_ok() { continue }
            // One that cannot be read would hold up all later ones. iOS hears of its item as well.
            match tx.query_row("SELECT id FROM ops WHERE seq=?", [seq], |r| r.get::<_, Id>(0)) {
                Ok(id) => {
                    self.put(&tx, seq, &id, &Change::Delete { base: None }, &Before::default())?;
                    tx.execute("UPDATE ops SET state=3 WHERE seq=?", [seq]).map_err(sql)?;
                }
                Err(_) => { tx.execute("DELETE FROM ops WHERE seq=?", [seq]).map_err(sql)?; }
            }
        }
        tx.execute("UPDATE ops SET state=3 WHERE state<>2", []).map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Left by a process that was killed. The extension may be about to add a recent one.
    pub fn sweep(&self) {
        let Ok(ops) = self.ops() else { return };
        let used: HashSet<String> = ops.iter().filter_map(|op| op.change.contents()).map(|c| catalog::hex(&c.file)).collect();
        for entry in fs::read_dir(self.dir.join("changes")).into_iter().flatten().flatten() {
            let old = entry.metadata().and_then(|m| m.modified()).ok()
                .and_then(|t| t.elapsed().ok()).is_some_and(|age| age > Duration::from_secs(24 * 3600));
            let plain = entry.path().extension().is_some();
            // A damaged journal may not say what belongs to it.
            if plain || (old && !self.has_damaged() && !used.contains(&*entry.file_name().to_string_lossy())) { let _ = fs::remove_file(entry.path()); }
        }
    }

    /// Readable copies of new contents, for when they cannot go into the pool. Goes on after
    /// one that cannot be read.
    pub fn save(&self, destination: &Path) -> Result<FilesSaved> {
        if self.broken() { self.renew()? }
        let mut out = self.kept()?.map_or(Ok(FilesSaved::default()), |db| self.save_from(&db, destination))?;
        self.save_aside(destination, &mut out);
        Ok(out)
    }

    fn save_aside(&self, destination: &Path, out: &mut FilesSaved) {
        if !self.has_damaged() { return }
        match self.aside() {
            Ok(aside) => {
                for ops in aside.ops { self.save_ops(ops, destination, out) }
                for _ in 0..aside.lost { out.fail(EngineError::ChangeDamaged) }
            }
            Err(e) => out.fail(e),
        }
    }

    /// The same, and then takes no more changes. Nothing can be added in between. Fails, and
    /// stays open, if something was not saved that may be saved later.
    pub fn save_and_close(&self, destination: &Path) -> Result<FilesSaved> {
        if self.broken() { self.renew()? }
        let mut out = FilesSaved::default();
        self.save_aside(destination, &mut out);
        let waits = |out: &FilesSaved| out.problem.clone().filter(|e| !lost(e)).map_or(Ok(()), Err);
        waits(&out)?;
        let Some(mut db) = self.kept()? else { return Ok(out) };
        let tx = db.transaction_with_behavior(Immediate).map_err(sql)?;
        let now = self.save_from(&tx, destination)?;
        waits(&now)?;
        (out.saved, out.failed, out.problem) = (out.saved + now.saved, out.failed + now.failed, out.problem.or(now.problem));
        tx.pragma_update(None, "user_version", CLOSED).map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(out)
    }

    fn save_from(&self, db: &Connection, destination: &Path) -> Result<FilesSaved> {
        let (mut out, mut ops) = (FilesSaved::default(), Vec::new());
        for (_, op) in self.rows(db)? { match op { Ok(op) => ops.push(op), Err(e) => out.fail(e) } }
        self.save_ops(ops, destination, &mut out);
        Ok(out)
    }

    fn save_ops(&self, ops: Vec<Op>, destination: &Path, out: &mut FilesSaved) {
        let overlay = fold(&ops);
        for op in ops.into_iter().filter(|op| op.state != State::Dropped) {
            let Some(contents) = op.change.contents() else { continue };
            let name = match &op.change {
                Change::Create { name, .. } | Change::Write { name, .. } => overlay[&op.id].place.as_ref().map_or(name, |p| &p.1),
                _ => continue,
            };
            let free = (1..).map(|n| destination.join(numbered(name, n))).find(|p| p.symlink_metadata().is_err()).unwrap();
            match self.export(contents, &free, || false) {
                Ok(()) => out.saved += 1,
                Err(_) if matches!(self.file(&contents.file).try_exists(), Ok(false)) => out.fail(EngineError::Damaged),
                Err(e) => out.fail(e),
            }
        }
    }
}

/// `photo.jpg`, `photo 2.jpg` and so on.
pub(crate) fn numbered(name: &str, n: usize) -> String {
    if n == 1 { return name.into() }
    let (stem, end) = match name.rfind('.') { Some(at) if at > 0 => name.split_at(at), _ => (name, "") };
    let end = if end.len() > 32 { "" } else { end };
    let number = format!(" {n}");
    let mut most = stem.len().min(255 - end.len() - number.len());
    while !stem.is_char_boundary(most) { most -= 1 }
    format!("{}{number}{end}", &stem[..most])
}

fn fold(ops: &[Op]) -> Overlay {
    let mut out = Overlay::new();
    for op in ops.iter().filter(|op| op.state != State::Dropped) {
        let over = out.entry(op.id).or_default();
        over.seq = op.seq;
        match &op.change {
            Change::Create { parent, name, mtime, contents } => {
                *over = Over { new: true, folder: contents.is_none(), gone: false, place: Some((*parent, name.clone())),
                    contents: contents.clone(), mtime: Some(*mtime), last: None, seq: op.seq };
            }
            Change::Write { parent, name, mtime, contents, .. } => {
                (over.contents, over.mtime, over.gone) = (Some(contents.clone()), Some(*mtime), false);
                over.last = Some((*parent, name.clone()));
            }
            Change::Move { parent, name } => over.place = Some((*parent, name.clone())),
            Change::Delete { .. } => over.gone = true,
        }
    }
    out
}

// ---- the engine's side ----

/// What stopped a change from being made. It is tried again.
type Attempt = std::result::Result<(), EngineError>;

pub(crate) struct Applier { journal: Journal, problem: Arc<Mutex<Option<EngineError>>> }

/// The pool, as far as this needs it. Paths are relative to its top folder.
struct Target<'a> {
    pool: &'a Pool, session: &'a Session, journal: &'a Journal, writer: &'a Writer, moved: Placed,
    /// Items that only an earlier list knew, which was lost.
    old: HashMap<Id, Spot>,
}

impl Applier {
    pub fn new(journal: Journal, problem: Arc<Mutex<Option<EngineError>>>) -> Self {
        journal.sweep();
        Self { journal, problem }
    }

    pub fn idle(&self) -> bool { self.journal.ops().is_ok_and(|ops| ops.is_empty()) }

    /// Bring the pool in line with the changes, and the catalog in line with the pool. True
    /// if the catalog changed. The second value is true if there is more to do right away.
    pub fn run(&self, pool: &Pool, session: &Session, writer: &mut Writer, stop: &dyn Fn() -> bool) -> Result<(bool, bool)> {
        let result = self.work(pool, session, writer, stop);
        if let Err(e) = &result && !stop() && !matches!(e, EngineError::NotRunning | EngineError::Cancelled) {
            let mut problem = Some(e.clone());
            if *e == EngineError::ChangeDamaged {
                if self.journal.broken() && let Err(e) = self.journal.renew() { problem = Some(e) }
                // The next round goes on with a new one. Nothing in that is stuck.
                if self.journal.ops().is_ok() { problem = None }
            }
            *self.problem.lock().unwrap() = problem;
        }
        result
    }

    fn work(&self, pool: &Pool, session: &Session, writer: &mut Writer, stop: &dyn Fn() -> bool) -> Result<(bool, bool)> {
        writer.load()?;
        self.recover(pool, session, writer)?;
        let mut changed = self.settle(session, writer, stop)?;
        let made = self.apply(pool, session, writer, stop)?;
        if made > 0 { changed |= self.settle(session, writer, stop)?; }
        Ok((changed, made >= BATCH))
    }

    /// A change that has begun may have been made just before a crash. Find out before the
    /// catalog is brought up to date, which would take the result for something new.
    fn recover(&self, pool: &Pool, session: &Session, writer: &Writer) -> Result<()> {
        let ops = self.journal.ops()?;
        if !ops.iter().any(|op| op.state == State::Begun) { return Ok(()) }
        saved(pool, session)?;
        let mut target = Target { pool, session, journal: &self.journal, writer, moved: HashMap::new(), old: old(&ops, writer) };
        let mut contents: HashMap<Id, Key> = HashMap::new();
        for op in ops.iter().filter(|op| matches!(op.state, State::Begun | State::Done)) {
            let place = match &op.change {
                Change::Create { parent, name, .. } | Change::Move { parent, name } => (*parent, name.clone()),
                Change::Write { parent, name, .. } if target.path(&op.id).is_none() => (*parent, name.clone()),
                _ => continue,
            };
            let to = target.at(&place.0, &place.1);
            let there = match &to { Some(to) if op.state == State::Begun => target.stat(to)?, _ => None };
            let made = op.state == State::Done || there.is_some_and(|there| match &op.change {
                Change::Move { .. } => {
                    let known = contents.get(&op.id).copied().or_else(|| writer.contents_of(&op.id))
                        .or_else(|| target.old.get(&op.id)?.version);
                    let from = target.path(&op.id);
                    from != to && from.is_some_and(|f| matches!(target.stat(&f), Ok(None))) && there.version == known
                }
                change => match change.contents() {
                    Some(c) => there.version == Some(c.plain),
                    None => there.is_dir && to.is_some_and(|to| target.is_empty(&to)),
                },
            });
            if !made { continue }
            if op.state == State::Begun { self.journal.set(op, State::Done)? }
            if let Some(c) = op.change.contents() { contents.insert(op.id, c.plain); }
            target.moved.insert(op.id, place);
        }
        Ok(())
    }

    /// The last list, once the pool has stopped. A change that has begun may be in the pool
    /// without being known here, so then the next start finds out.
    pub fn finish(&self, session: &Session, writer: &mut Writer, stop: &dyn Fn() -> bool) -> Result<bool> {
        if self.journal.ops()?.iter().any(|op| op.state == State::Begun) { return Ok(false) }
        self.settle(session, writer, stop)
    }

    /// Everything that is done is in the pool. Once the catalog has it as well, the
    /// journal no longer needs it. iOS is told again about each item, whatever it became.
    pub fn settle(&self, session: &Session, writer: &mut Writer, stop: &dyn Fn() -> bool) -> Result<bool> {
        let (done, later): (Vec<Op>, Vec<Op>) = self.journal.ops()?.into_iter().partition(|op| matches!(op.state, State::Done | State::Dropped));
        let made = fold(&done);
        let placed = made.clone().into_iter().filter(|(_, o)| !o.gone).filter_map(|(id, o)| {
            // An edit has a place of its own only if the file was gone.
            Some((id, o.place.or(o.last.filter(|_| writer.place_of(&id, &Placed::new(), &HashMap::new()).is_none()))?))
        }).collect();
        let touched: Vec<_> = done.iter().map(|op| (op.id, matches!(op.change, Change::Delete { .. }))).collect();
        let changed = writer.update_with(session, &placed, &touched, stop)?;
        if stop() { return Ok(changed) }
        step()?;
        if !done.is_empty() || !later.is_empty() { self.journal.remove(&done, |op| follow(op, writer, &made))? }
        step()?;
        Ok(changed)
    }

    fn apply(&self, pool: &Pool, session: &Session, writer: &Writer, stop: &dyn Fn() -> bool) -> Result<usize> {
        let ops = self.journal.ops()?;
        let mut target = Target { pool, session, journal: &self.journal, writer, moved: HashMap::new(), old: old(&ops, writer) };
        let mut made = 0;
        // Later changes to an item, or below it, have to wait for a change that cannot be made.
        let (mut held, mut problem) = (HashSet::new(), None);
        let mut open = Open::default();
        let mut held_paths: Vec<String> = Vec::new();
        for op in ops {
            if stop() || made >= BATCH { break }
            if matches!(op.state, State::Done | State::Dropped) { continue }
            let above = op.change.parent().copied();
            // Where a file still is that should have been deleted, and folders around it.
            let path = target.path(&op.id);
            let new = target.place(&op.change);
            let in_the_way = held_paths.iter().any(|h| new.as_ref() == Some(h)
                || path.as_ref().is_some_and(|p| h == p || h.starts_with(&format!("{p}/"))));
            if held.contains(&op.id) || above.is_some_and(|p| held.contains(&p)) || in_the_way {
                held.insert(op.id);
                continue;
            }
            // What a crash leaves must show which changes were made. So save before a change
            // that hides an earlier one, or that may have to take another name.
            let unsure = match &op.change {
                Change::Delete { .. } => false,
                Change::Write { .. } => path.is_none(),
                _ => match &new { Some(new) => target.stat(new)?.is_some(), None => true },
            };
            if unsure || path.iter().chain(&new).any(|p| open.touches(p)) { open.save(self, pool, session)? }
            let Some(mut op) = self.journal.begin(op.seq)? else { continue };
            match target.make(&mut op) {
                Ok(()) => {
                    open.paths.extend(path);
                    open.paths.extend(target.place(&op.change));
                    match &op.change {
                        Change::Create { parent, name, .. } | Change::Move { parent, name } => {
                            target.moved.insert(op.id, (*parent, name.clone()));
                        }
                        // An edit of a file that was gone made a new one.
                        Change::Write { parent, name, .. } if target.path(&op.id).is_none() => {
                            target.moved.insert(op.id, (*parent, name.clone()));
                        }
                        _ => {}
                    }
                    // An import has waited for the pool to save it already.
                    let import = op.change.contents().is_some();
                    open.ops.push(op);
                    if import { open.save(self, pool, session)? }
                    made += 1;
                }
                Err(EngineError::NotRunning | EngineError::Cancelled) => break,
                Err(EngineError::Failed) => return Err(EngineError::Failed),
                Err(e) => {
                    held.insert(op.id);
                    held_paths.extend(path);
                    problem.get_or_insert(e);
                }
            }
        }
        open.save(self, pool, session)?;
        if !stop() { *self.problem.lock().unwrap() = problem }
        Ok(made)
    }
}

/// Where the items of changes were in a list that is gone. What the present list lacks has
/// left the pool, and is not looked for.
fn old(ops: &[Op], writer: &Writer) -> HashMap<Id, Spot> {
    ops.iter().filter(|op| writer.generation() != Some(op.before.list))
        .flat_map(|op| &op.before.spots).map(|s| (s.id, s.clone())).collect()
}

/// Where the items of a change are once the changes in `made` are in the list.
fn follow(op: &Op, writer: &Writer, made: &Overlay) -> Before {
    let now = writer.generation().unwrap_or_default();
    let (mut spots, mut all): (Vec<Spot>, bool) = (Vec::new(), true);
    for mut at in [Some(op.id), op.change.parent().copied()].into_iter().flatten() {
        while at != ROOT && !spots.iter().any(|s| s.id == at) {
            let spot = writer.spot(&at).or_else(|| {
                // The present list knows best what has gone.
                let was = op.before.spots.iter().find(|s| s.id == at).filter(|_| op.before.list != now)?;
                all = false;
                let place = made.get(&at).and_then(|o| o.place.clone());
                Some(match place { Some((parent, name)) => Spot { parent, name, ..was.clone() }, None => was.clone() })
            });
            let Some(spot) = spot else { break };
            at = spot.parent;
            spots.push(spot);
        }
    }
    Before { list: if all { now } else { op.before.list }, spots }
}

/// Changes that were made, and that the pool may not have saved yet.
#[derive(Default)]
struct Open { ops: Vec<Op>, paths: Vec<String> }

impl Open {
    /// Whether a path is one of theirs, or above or below it.
    fn touches(&self, path: &str) -> bool {
        self.paths.iter().any(|p| through(p, path) || through(path, p))
    }

    fn save(&mut self, applier: &Applier, pool: &Pool, session: &Session) -> Result<()> {
        if self.ops.is_empty() { return Ok(()) }
        saved(pool, session)?;
        applier.journal.done(&self.ops)?;
        *self = Self::default();
        Ok(())
    }
}

/// Whether `path` is `above` or in it.
fn through(path: &str, above: &str) -> bool {
    path.strip_prefix(above).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// A rename or a deletion returns before it is on the disk.
fn saved(pool: &Pool, session: &Session) -> Result<()> {
    if pool.wait(session.saved())? { Ok(()) } else { Err(EngineError::Unavailable) }
}

impl Target<'_> {
    /// Where an item is now. None if it is gone.
    fn path(&self, id: &Id) -> Option<String> { self.writer.path_of(id, &self.moved, &self.old) }

    fn at(&self, parent: &Id, name: &str) -> Option<String> {
        let above = self.path(parent)?;
        Some(if above.is_empty() { name.into() } else { format!("{above}/{name}") })
    }

    fn place(&self, change: &Change) -> Option<String> {
        match change {
            Change::Create { parent, name, .. } | Change::Move { parent, name } => self.at(parent, name),
            _ => None,
        }
    }

    fn stat(&self, path: &str) -> Result<Option<puddle::files::Entry>> {
        match self.pool.wait(self.session.files().stat(path))? {
            Ok(entry) => Ok(Some(entry)),
            Err(puddle::files::Error::NotFound) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn is_empty(&self, path: &str) -> bool {
        matches!(self.pool.wait(self.session.files().list(path, None, 1)), Ok(Ok(items)) if items.is_empty())
    }

    fn is_folder(&self, path: &str) -> Result<bool> { Ok(path.is_empty() || self.stat(path)?.is_some_and(|e| e.is_dir)) }

    /// Make one change. It may have been made already, just before a crash.
    fn make(&self, op: &mut Op) -> Attempt {
        let again = op.state == State::Begun;
        match op.change.clone() {
            Change::Create { parent, name, mtime, contents } => self.create(op, parent, &name, mtime, contents, again),
            Change::Write { base, parent, name, mtime, contents } => {
                if let Some(path) = self.path(&op.id) && let Some(now) = self.stat(&path)? && !now.is_dir {
                    // Keep the place true, so that the item is found again under its ID.
                    if now.version == Some(contents.plain) { return Ok(()) }
                    return self.import(&contents, &path, base, mtime);
                }
                self.create(op, parent, &name, mtime, Some(contents), again)
            }
            Change::Move { parent, name } => {
                // Deleted by another device. The deletion stands, as nothing in it changed here.
                let Some(from) = self.path(&op.id) else { return Ok(()) };
                // Something else has the name now. The list would have given that another ID.
                if let Some(was) = self.old.get(&op.id).filter(|_| !self.moved.contains_key(&op.id))
                    && self.stat(&from)?.is_some_and(|now| now.is_dir != was.version.is_none()) { return Ok(()) }
                for n in 1.. {
                    let name = numbered(&name, n);
                    // The folder it should go to is gone. Then it stays where it is.
                    let Some(to) = self.at(&parent, &name) else { return self.stay(op) };
                    if from == to { return self.moved_to(op, parent, name) }
                    if n > 1000 { return Err(EngineError::Exists) }
                    self.moved_to(op, parent, name)?;
                    match self.pool.wait(self.session.files().rename_new(&from, &to))?.map_err(EngineError::from) {
                        Err(EngineError::Exists) if again && self.stat(&from)?.is_none() => return Ok(()),
                        Err(EngineError::Exists) => continue,
                        Err(EngineError::NotFound | EngineError::NotFolder) => return self.stay(op),
                        // A folder into itself, after another device moved one of them.
                        Err(EngineError::BadName) => return self.stay(op),
                        other => return other,
                    }
                }
                unreachable!()
            }
            Change::Delete { base } => {
                let Some(path) = self.path(&op.id) else { return Ok(()) };
                match self.pool.wait(self.session.files().delete(&path, base))?.map_err(EngineError::from) {
                    // Something new is in the folder, or in the place of the item. That stays.
                    Ok(()) | Err(EngineError::NotFound | EngineError::NotEmpty | EngineError::NotFolder) => Ok(()),
                    other => other,
                }
            }
        }
    }

    /// On the disk before it is tried, so that trying again looks in the same place.
    fn moved_to(&self, op: &mut Op, to: Id, called: String) -> Attempt {
        let (Change::Create { parent, name, .. } | Change::Write { parent, name, .. } | Change::Move { parent, name }) = &mut op.change
            else { return Ok(()) };
        if *parent == to && *name == called { return Ok(()) }
        (*parent, *name) = (to, called);
        self.journal.set(op, State::Begun)
    }

    fn stay(&self, op: &mut Op) -> Attempt {
        match self.writer.place_of(&op.id, &self.moved, &self.old) {
            Some((parent, name)) => self.moved_to(op, parent, name),
            None => Ok(()),
        }
    }

    /// A new item never takes the place of another one. It gets a number instead.
    fn create(&self, op: &mut Op, parent: Id, name: &str, mtime: u64, contents: Option<Contents>, again: bool) -> Attempt {
        // Its folder was deleted meanwhile. The item must survive, so it goes to the top.
        let parent = match self.path(&parent) { Some(p) if self.is_folder(&p)? => parent, _ => ROOT };
        for n in 1..=1000 {
            let name = numbered(name, n);
            let path = self.at(&parent, &name).ok_or(EngineError::NotFound)?;
            self.moved_to(op, parent, name)?;
            let there = self.stat(&path)?;
            match &contents {
                Some(contents) => match there {
                    None => return self.import(contents, &path, None, mtime),
                    Some(e) if e.version == Some(contents.plain) => return Ok(()),
                    Some(_) => {}
                },
                None => match there {
                    None => return Ok(self.pool.wait(self.session.files().make_dir(&path))??),
                    Some(e) if again && e.is_dir && self.is_empty(&path) => return Ok(()),
                    Some(_) => {}
                },
            }
        }
        Err(EngineError::Exists)
    }

    fn import(&self, contents: &Contents, path: &str, base: Option<Key>, mtime: u64) -> Attempt {
        struct Gone(PathBuf);
        impl Drop for Gone { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }
        // `sweep` knows readable files by their extension.
        let plain = Gone(self.journal.dir.join("changes").join(format!("{}.plain", catalog::hex(&random::<16>()))));
        let stop = self.pool.stop.subscribe();
        if let Err(e) = self.journal.export(contents, &plain.0, || *stop.borrow()) {
            return Err(if *stop.borrow() { EngineError::NotRunning } else { e });
        }
        let file = fs::File::options().write(true).open(&plain.0).map_err(disk)?;
        file.set_modified(std::time::UNIX_EPOCH + Duration::from_millis(mtime)).map_err(disk)?;
        if self.pool.wait(self.session.body(path))?.is_ok_and(|b| b.exec) {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o700)).map_err(disk)?;
        }
        drop(file);
        self.pool.wait(self.session.files().import(&plain.0, path, base))?.map(drop).map_err(Into::into)
    }
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
