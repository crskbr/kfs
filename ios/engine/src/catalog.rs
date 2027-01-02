// SPDX-License-Identifier: MPL-2.0
//! The list of files the Files extension shows, which has too little memory for the
//! engine's own. The engine writes it, and it can always be made again from the index.
//! Names, sizes and keys are sealed; only random IDs and counters are readable.
use super::*;
use puddle::embedded::{FileBody, Place, open_bytes, seal_bytes};
use journal::{Before, Change, Journal, New, Over, Overlay, Spot};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::{collections::hash_map::Entry as Slot, fs};

pub(crate) type Id = [u8; 16];
type Key = [u8; 32];
/// The pool's top folder, which has no row.
pub(crate) const ROOT: Id = [0; 16];
const VERSION: i64 = 1;
/// Folders inside each other: more than a path of 1024 bytes can hold.
const DEEP: usize = 520;
/// Markers kept of deleted items, for readers to catch up from.
const MARKERS: i64 = 10_000;
/// How long a rename may take to show in the pool's own list.
const RENAME: Duration = Duration::from_secs(30);

#[derive(Debug)]
enum Fault {
    Sql(rusqlite::Error),
    /// Not what this version writes. The engine makes a new catalog.
    Damaged,
    Stopped,
    Io,
}
type Try<T> = std::result::Result<T, Fault>;
impl From<rusqlite::Error> for Fault { fn from(e: rusqlite::Error) -> Self { Self::Sql(e) } }
impl From<std::io::Error> for Fault { fn from(_: std::io::Error) -> Self { Self::Io } }
impl From<Fault> for EngineError {
    fn from(_: Fault) -> Self { Self::other("The list of files is not available") }
}

pub(crate) fn random<const N: usize>() -> [u8; N] { rand::random() }
pub(crate) fn hex(bytes: &[u8]) -> String { data_encoding::HEXLOWER.encode(bytes) }
fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    data_encoding::HEXLOWER.decode(text.as_bytes()).ok()?.try_into().ok()
}
fn id_text(id: &Id) -> String { if *id == ROOT { "root".into() } else { hex(id) } }
fn id_from(text: &str) -> Result<Id> {
    if text == "root" { return Ok(ROOT) }
    unhex(text).filter(|id| *id != ROOT).ok_or(EngineError::NotFound)
}

// ---- where it is ----

pub(crate) fn folder(base: &Path, pool: &str) -> PathBuf { base.join("files").join(pool) }
fn key_id(pool: &str) -> String { format!("files-{pool}") }

/// A pool that is shown in the Files app.
#[derive(uniffi::Record, Debug, PartialEq, Clone)]
pub struct FilesPool { pub id: String, pub name: String }

/// The pools turned on for the Files app. Starts nothing. Fails if there is one that cannot be
/// read: iOS may hold edits for it, and drops them with a place that is removed.
#[uniffi::export]
pub fn files_pools(base: String) -> Result<Vec<FilesPool>> {
    guarded(|| {
        let (pools, all) = known(Path::new(&base))?;
        if all { Ok(pools) } else { Err(EngineError::other("A pool in the Files app cannot be read")) }
    })
}

/// The same without those that cannot be read, which must not get in the way of the others.
#[uniffi::export]
pub fn readable_files_pools(base: String) -> Result<Vec<FilesPool>> {
    guarded(|| Ok(known(Path::new(&base))?.0))
}

/// The second value is false if a pool that is turned on is missing.
fn known(base: &Path) -> Result<(Vec<FilesPool>, bool)> {
    let io = |_| EngineError::other("The list of pools is not available");
    let mut on = std::collections::HashSet::new();
    match fs::read_dir(base.join("files")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        dirs => for dir in dirs.map_err(io)? {
            let dir = dir.map_err(io)?;
            if dir.path().join("on").try_exists().map_err(io)? { on.insert(dir.file_name().to_string_lossy().into_owned()); }
        }
    }
    let (mut out, mut unread) = (Vec::new(), false);
    for (name, leaving) in embedded::pools(base)? {
        match embedded::pool_id(base, &name) {
            Ok(id) => if on.remove(&id) && !leaving { out.push(FilesPool { id, name }) },
            Err(_) => unread |= !leaving,
        }
    }
    // Which pool a place was for is known only from the pool itself.
    Ok((out, !unread || on.is_empty()))
}

pub(crate) fn enabled(base: &Path, pool: &str) -> bool { folder(base, pool).join("on").exists() }

pub(crate) fn enable(base: &Path, pool: &str) -> Result<()> {
    let dir = folder(base, pool);
    let make = || { fs::create_dir_all(&dir)?; fs::File::create(dir.join("on"))?.sync_all() };
    make().map_err(|_| EngineError::other("Cannot turn on the Files app"))
}

/// Whether the extension has what it needs to open the list.
pub(crate) fn has_key(pool: &str, keys: &Keys) -> Result<bool> { Ok(keys.0.load(key_id(pool))?.is_some_and(|k| k.len() == 32)) }

/// The app makes it again. iOS then lists everything anew.
pub(crate) fn drop_list(base: &Path, pool: &str) -> Result<()> {
    for end in ["", "-wal", "-shm"] {
        match fs::remove_file(folder(base, pool).join(format!("catalog.sqlite{end}"))) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(EngineError::other("Cannot make the list again")),
            _ => {}
        }
    }
    Ok(())
}

/// Drops changes that still wait. The caller has made sure of them.
pub(crate) fn disable(base: &Path, pool: &str, keys: &Keys) -> Result<()> {
    let dir = folder(base, pool);
    for name in ["on", "catalog.sqlite", "catalog.sqlite-wal", "catalog.sqlite-shm"] {
        match fs::remove_file(dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(EngineError::other("Cannot turn off the Files app")),
            _ => {}
        }
    }
    journal::Journal::erase(base, pool, keys)?;
    keys.0.delete(key_id(pool))
}

// ---- rows ----

#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq)]
struct Detail {
    name: String,
    mtime: u64,
    file: Option<FileBody>,
    /// Added here, and no lasting device has been seen with a full copy.
    only_here: bool,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Clone)]
pub(crate) struct About { name: String, can_edit: bool }

struct Row { id: Id, parent: Id, seq: i64, deleted: bool, detail: Option<Detail> }

/// Binds a row to its place, so that no part of it can be swapped with another row's.
fn context(generation: &Id, id: &Id, parent: &Id, seq: i64) -> Vec<u8> {
    [b"catalog".as_slice(), generation, id, parent, &seq.to_le_bytes()].concat()
}

const ROW: &str = "id, parent, seq, deleted, sealed";

fn read_row(key: &Key, generation: &Id, r: &rusqlite::Row) -> rusqlite::Result<Option<Row>> {
    let (id, parent, seq, deleted): (Id, Id, i64, bool) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
    if deleted { return Ok(Some(Row { id, parent, seq, deleted, detail: None })) }
    let sealed = r.get_ref(4)?.as_blob()?;
    let detail = open_bytes(key, &context(generation, &id, &parent, seq), sealed).ok()
        .and_then(|b| postcard::from_bytes::<Detail>(&b).ok())
        .filter(|d| d.name.len() <= 255 && !d.name.contains('/'));
    Ok(detail.map(|d| Row { id, parent, seq, deleted, detail: Some(d) }))
}

struct Head { generation: Id, seq: i64, pruned: i64 }

fn head(db: &Connection) -> Try<Head> {
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version != VERSION { return Err(Fault::Damaged) }
    db.query_row("SELECT generation, seq, pruned FROM head", [], |r| {
        Ok(Head { generation: r.get(0)?, seq: r.get(1)?, pruned: r.get(2)? })
    }).map_err(Into::into)
}

// ---- writing ----

/// The pool as it is now.
pub(crate) trait Source {
    /// Calls `look` once. The pool does not change until it returns.
    fn view(&self, look: &mut dyn FnMut(&dyn View));
    fn about(&self) -> About;
}

pub(crate) trait View {
    fn walk(&self, visit: &mut dyn FnMut(Place));
    fn shows(&self, path: &str) -> bool;
}

impl View for embedded::View<'_> {
    fn walk(&self, visit: &mut dyn FnMut(Place)) { embedded::View::walk(self, visit) }
    fn shows(&self, path: &str) -> bool { embedded::View::shows(self, path) }
}

impl Source for Session {
    fn view(&self, look: &mut dyn FnMut(&dyn View)) { Session::view(self, |v| look(v)) }
    fn about(&self) -> About {
        About { name: self.status().pool, can_edit: self.role().is_some_and(puddle::Role::edits) }
    }
}

struct Node { parent: Id, detail: Detail, seen: u64 }

/// What the catalog holds, to compare the pool with. Only the app has the memory for it.
struct Mirror {
    generation: Id,
    seq: i64,
    nodes: HashMap<Id, Node>,
    names: HashMap<(Id, String), Id>,
    about: Option<About>,
}

/// Where items were put, by ID.
pub(crate) type Placed = HashMap<Id, (Id, String)>;

struct Rename {
    from: String,
    to: String,
    since: Instant,
    /// Taken into account or given up, and dropped once the catalog is written.
    over: bool,
}

pub(crate) struct Writer {
    dir: PathBuf,
    key_id: String,
    keys: Arc<Keys>,
    mirror: Option<Mirror>,
    pass: u64,
    renames: Arc<Mutex<Vec<Rename>>>,
}

/// A rename in progress. Without one, a renamed item is a new item.
#[derive(Clone, Default)]
pub(crate) struct Renames(Arc<Mutex<Vec<Rename>>>);

impl Renames {
    /// Call before the rename, or an update in between would see a deletion.
    pub fn add(&self, from: &str, to: &str) {
        self.0.lock().unwrap().push(Rename { from: embedded::nfc(from), to: embedded::nfc(to), since: Instant::now(), over: false });
    }
}

impl Mirror {
    fn find(&self, path: &str) -> Option<Id> {
        path.split('/').try_fold(ROOT, |at, name| self.names.get(&(at, name.to_owned())).copied())
    }
}

impl Writer {
    pub fn new(base: &Path, pool: &str, keys: Arc<Keys>, renames: &Renames) -> Self {
        Self { dir: folder(base, pool), key_id: key_id(pool), keys, mirror: None, pass: 0, renames: renames.0.clone() }
    }

    /// Whether files are only on this device, as far as the catalog says.
    pub fn waiting(&self) -> bool {
        self.mirror.as_ref().is_none_or(|m| m.nodes.values().any(|n| n.detail.only_here))
    }

    fn path(&self) -> PathBuf { self.dir.join("catalog.sqlite") }

    /// Of the list as it is now.
    pub fn generation(&self) -> Option<Id> { self.mirror.as_ref().map(|m| m.generation) }

    /// Where an item was at the last update, or was moved to since. `old` has what an earlier
    /// list knew.
    pub fn path_of(&self, id: &Id, moved: &Placed, old: &HashMap<Id, Spot>) -> Option<String> {
        let (mut names, mut at) = (Vec::new(), *id);
        while at != ROOT {
            if names.len() > DEEP { return None }
            let (parent, name) = self.place_of(&at, moved, old)?;
            names.push(name);
            at = parent;
        }
        names.reverse();
        Some(names.join("/"))
    }

    pub fn place_of(&self, id: &Id, moved: &Placed, old: &HashMap<Id, Spot>) -> Option<(Id, String)> {
        moved.get(id).cloned().or_else(|| self.mirror.as_ref()?.nodes.get(id).map(|n| (n.parent, n.detail.name.clone())))
            .or_else(|| old.get(id).map(|s| (s.parent, s.name.clone())))
    }

    pub fn spot(&self, id: &Id) -> Option<Spot> {
        let node = self.mirror.as_ref()?.nodes.get(id)?;
        Some(Spot { id: *id, parent: node.parent, name: node.detail.name.clone(), version: self.contents_of(id) })
    }

    pub fn contents_of(&self, id: &Id) -> Option<Key> {
        self.mirror.as_ref()?.nodes.get(id)?.detail.file.as_ref().map(|f| f.plain)
    }

    /// The catalog as it was left, before it is brought up to date.
    pub fn load(&mut self) -> Result<()> {
        if self.mirror.is_some() || !self.path().exists() { return Ok(()) }
        let Some(key) = self.keys.0.load(self.key_id.clone())?.and_then(|k| k.try_into().ok()) else { return Ok(()) };
        let read = || -> Try<Mirror> {
            let db = db::open(&self.path(), false)?;
            load(&db, &key, &head(&db)?)
        };
        // A damaged one is made again by the update.
        self.mirror = read().ok();
        Ok(())
    }

    /// Bring the catalog in line with the pool, all at once or not at all. True if
    /// anything changed. A catalog that cannot be read is made again.
    #[cfg(test)]
    pub fn update(&mut self, pool: &dyn Source, stop: &dyn Fn() -> bool) -> Result<bool> {
        self.update_with(pool, &Placed::new(), &[], stop)
    }

    /// `placed` says where new and moved items are. `touched` items are reported as changed whether
    /// they are or not, and as deleted if they are not there. True: with all that is in them.
    pub fn update_with(&mut self, pool: &dyn Source, placed: &Placed, touched: &[(Id, bool)], stop: &dyn Fn() -> bool) -> Result<bool> {
        let key = match self.keys.0.load(self.key_id.clone())?.map(<Key>::try_from) {
            Some(Ok(key)) => key,
            _ => {
                let key = random();
                self.keys.0.save(self.key_id.clone(), key.to_vec())?;
                self.mirror = None;
                key
            }
        };
        let mut result = self.attempt(&key, pool, placed, touched, stop);
        if matches!(&result, Err(Fault::Damaged | Fault::Sql(_))) && !busy(&result) {
            self.mirror = None;
            for end in ["", "-wal", "-shm"] {
                let _ = fs::remove_file(self.dir.join(format!("catalog.sqlite{end}")));
            }
            result = self.attempt(&key, pool, placed, touched, stop);
        }
        // The copy in memory may be ahead of what was written.
        if result.is_err() { self.mirror = None }
        match result {
            Err(Fault::Stopped) => Ok(false),
            r => Ok(r?),
        }
    }

    fn attempt(&mut self, key: &Key, pool: &dyn Source, placed: &Placed, touched: &[(Id, bool)], stop: &dyn Fn() -> bool) -> Try<bool> {
        let mut db = match self.path().try_exists()? {
            true => db::open(&self.path(), false)?,
            false => { self.mirror = None; create(&self.path())? }
        };
        let now = head(&db)?;
        if self.mirror.as_ref().is_none_or(|m| m.generation != now.generation || m.seq != now.seq) {
            self.mirror = Some(load(&db, key, &now)?);
        }
        let mirror = self.mirror.as_mut().unwrap();
        self.pass += 1;
        let (mut changed, mut gone) = {
            // Held until the pool has been seen, so that no rename is made unnoticed before that.
            let mut renames = self.renames.lock().unwrap();
            let mut result = Default::default();
            pool.view(&mut |view| result = compare(mirror, view, self.pass, &mut renames, placed));
            result
        };
        let about = pool.about();
        // iOS keeps what may be done with each item, and only asks about those that changed.
        if mirror.about.as_ref().is_some_and(|a| a.can_edit != about.can_edit) { changed.extend(mirror.nodes.keys()) }
        touch(mirror, touched, &mut changed, &mut gone);
        if changed.is_empty() && gone.is_empty() && mirror.about.as_ref() == Some(&about) {
            self.renames.lock().unwrap().retain(|r| !r.over);
            return Ok(false)
        }

        let tx = db.transaction()?;
        write(&tx, key, mirror, &changed, &gone, &about, stop)?;
        tx.commit()?;
        // Not before: an update that was stopped is made again, and needs them again.
        self.renames.lock().unwrap().retain(|r| !r.over);
        mirror.about = Some(about);
        Ok(true)
    }
}

fn busy(result: &Try<bool>) -> bool {
    use rusqlite::ErrorCode::*;
    matches!(result, Err(Fault::Sql(e)) if matches!(e.sqlite_error_code(),
        Some(DatabaseBusy | DatabaseLocked | DiskFull | OutOfMemory | SystemIoFailure | ReadOnly | PermissionDenied | CannotOpen)))
}

/// Create it complete, so that a crash cannot leave a database without tables.
fn create(path: &Path) -> Try<Connection> {
    if let Some(dir) = path.parent() { fs::create_dir_all(dir)? }
    let mut db = db::open(path, true)?;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE head(generation BLOB NOT NULL, seq INTEGER NOT NULL, pruned INTEGER NOT NULL, about BLOB);
        CREATE TABLE items(id BLOB PRIMARY KEY, parent BLOB NOT NULL, seq INTEGER NOT NULL,
            deleted INTEGER NOT NULL, sealed BLOB NOT NULL) WITHOUT ROWID;
        CREATE INDEX children ON items(parent, id) WHERE deleted=0;
        CREATE UNIQUE INDEX changes ON items(seq);")?;
    tx.execute("INSERT INTO head VALUES(?, 0, 0, NULL)", [random::<16>()])?;
    tx.pragma_update(None, "user_version", VERSION)?;
    tx.commit()?;
    Ok(db)
}

fn load(db: &Connection, key: &Key, now: &Head) -> Try<Mirror> {
    let about = db.query_row("SELECT about FROM head", [], |r| r.get::<_, Option<Vec<u8>>>(0))?;
    let mut m = Mirror { generation: now.generation, seq: now.seq, nodes: HashMap::new(), names: HashMap::new(),
        about: about.and_then(|b| open_about(key, &now.generation, &b)) };
    let mut rows = db.prepare(&format!("SELECT {ROW} FROM items WHERE deleted=0"))?;
    let mut rows = rows.query([])?;
    while let Some(r) = rows.next()? {
        let row = read_row(key, &now.generation, r)?.ok_or(Fault::Damaged)?;
        let detail = row.detail.ok_or(Fault::Damaged)?;
        if m.names.insert((row.parent, detail.name.clone()), row.id).is_some() { return Err(Fault::Damaged) }
        m.nodes.insert(row.id, Node { parent: row.parent, detail, seen: 0 });
    }
    Ok(m)
}

/// Rows to write, parents first, and rows to mark as deleted.
fn compare(m: &mut Mirror, pool: &dyn View, pass: u64, renames: &mut [Rename], placed: &Placed) -> (Vec<Id>, Vec<Id>) {
    let mut changed = Vec::new();
    // All leave their places before any takes its new one, as two may have swapped.
    for id in placed.keys() {
        let Some(node) = m.nodes.get(id) else { continue };
        let name = (node.parent, node.detail.name.clone());
        if m.names.get(&name) == Some(id) { m.names.remove(&name); }
    }
    let mut born: HashMap<&(Id, String), Id> = HashMap::new();
    for (id, place) in placed {
        // What was there has gone, and must not pass its ID on to this one.
        let taken = m.names.get(place).is_some_and(|other| placed.contains_key(other));
        if !taken { m.names.remove(place); }
        let Some(node) = m.nodes.get_mut(id) else { born.insert(place, *id); continue };
        if !taken {
            m.names.insert(place.clone(), *id);
            (node.parent, node.detail.name) = place.clone();
            changed.push(*id);
        }
    }
    // Where renamed items are now, and which they are.
    let mut moves: HashMap<String, Id> = HashMap::new();
    let ends: Vec<_> = (0..renames.len()).map(|n| {
        let (before, rest) = renames.split_at(n);
        let from = before.iter().rev().fold(rest[0].from.clone(), |at, r| through(&at, &r.to, &r.from).unwrap_or(at));
        let to = rest[1..].iter().fold(rest[0].to.clone(), |at, r| through(&at, &r.from, &r.to).unwrap_or(at));
        (from, to)
    }).collect();
    for (r, (from, to)) in renames.iter_mut().zip(ends) {
        let done = !pool.shows(&from) && pool.shows(&to);
        if done && let Some(id) = m.find(&from) { moves.insert(to, id); }
        r.over = done || r.since.elapsed() >= RENAME;
    }
    let mut path: Vec<String> = Vec::new();
    let mut above: Vec<Id> = vec![ROOT];
    pool.walk(&mut |p: Place| {
        above.truncate(p.depth + 1);
        if !moves.is_empty() {
            path.truncate(p.depth);
            path.push(p.name.to_owned());
        }
        let parent = above[p.depth];
        let id = match m.names.entry((parent, p.name.to_owned())) {
            Slot::Occupied(mut at) => {
                let id = *at.get();
                let node = m.nodes.get_mut(&id).unwrap();
                let old = &mut node.detail;
                // Something else that took the name over. The old row counts as deleted.
                if old.file.is_some() != p.file.is_some() {
                    let id = random();
                    at.insert(id);
                    m.nodes.insert(id, node_for(parent, &p, pass));
                    changed.push(id);
                    id
                } else {
                    node.seen = pass;
                    let same = old.file.as_ref() == p.file;
                    // Seen elsewhere once is enough: devices come and go all the time.
                    let only_here = p.only_here && (!same || old.only_here);
                    if !same || old.mtime != p.mtime || old.only_here != only_here {
                        (old.file, old.mtime, old.only_here) = (p.file.cloned(), p.mtime, only_here);
                        changed.push(id);
                    }
                    id
                }
            }
            Slot::Vacant(at) => {
                let own = (!moves.is_empty()).then(|| moves.get(&path.join("/")).copied()).flatten().filter(|id| m.nodes.get(id)
                    .is_some_and(|n| n.seen != pass && n.detail.file.is_some() == p.file.is_some()));
                let id = own.or_else(|| born.get(&(parent, p.name.to_owned())).copied().filter(|id| !m.nodes.contains_key(id)))
                    .unwrap_or_else(random);
                at.insert(id);
                let old = m.nodes.insert(id, node_for(parent, &p, pass));
                if let Some(old) = old {
                    if old.detail.file.as_ref() == p.file && !old.detail.only_here {
                        m.nodes.get_mut(&id).unwrap().detail.only_here = false;
                    }
                    let name = (old.parent, old.detail.name);
                    if m.names.get(&name) == Some(&id) { m.names.remove(&name); }
                }
                changed.push(id);
                id
            }
        };
        above.push(id);
    });
    let gone: Vec<Id> = m.nodes.iter().filter(|(_, n)| n.seen != pass).map(|(id, _)| *id).collect();
    for id in &gone {
        let node = m.nodes.remove(id).unwrap();
        let name = (node.parent, node.detail.name);
        if m.names.get(&name) == Some(id) { m.names.remove(&name); }
    }
    (changed, gone)
}

fn touch(m: &Mirror, touched: &[(Id, bool)], changed: &mut Vec<Id>, gone: &mut Vec<Id>) {
    let mut known = std::collections::HashSet::new();
    changed.retain(|id| m.nodes.contains_key(id) && known.insert(*id));
    if touched.is_empty() { return }
    known.extend(gone.iter().copied());
    let mut below: HashMap<Id, Vec<Id>> = HashMap::new();
    if touched.iter().any(|(id, deep)| *deep && m.nodes.get(id).is_some_and(|n| n.detail.file.is_none())) {
        for (id, node) in &m.nodes { below.entry(node.parent).or_default().push(*id) }
    }
    for (id, deep) in touched {
        let mut todo = vec![*id];
        while let Some(id) = todo.pop() {
            if known.insert(id) { if m.nodes.contains_key(&id) { changed.push(id) } else { gone.push(id) } }
            if *deep { todo.extend(below.get(&id).into_iter().flatten()) }
        }
    }
}

/// Where a path is after `from` became `to`, if that moved it.
fn through(path: &str, from: &str, to: &str) -> Option<String> {
    let rest = path.strip_prefix(from)?;
    (rest.is_empty() || rest.starts_with('/')).then(|| format!("{to}{rest}"))
}

fn node_for(parent: Id, p: &Place, seen: u64) -> Node {
    Node { parent, seen, detail: Detail { name: p.name.into(), mtime: p.mtime, file: p.file.cloned(), only_here: p.only_here } }
}

fn write(tx: &Transaction, key: &Key, m: &mut Mirror, changed: &[Id], gone: &[Id], about: &About, stop: &dyn Fn() -> bool) -> Try<()> {
    let mut put = tx.prepare("INSERT OR REPLACE INTO items(id, parent, seq, deleted, sealed) VALUES(?, ?, ?, ?, ?)")?;
    for (n, id) in changed.iter().chain(gone).enumerate() {
        if n > 0 && n % 256 == 0 && stop() { return Err(Fault::Stopped) }
        m.seq += 1;
        match m.nodes.get(id) {
            Some(node) => {
                let data = postcard::to_stdvec(&node.detail).expect("serializes");
                let sealed = seal_bytes(key, &context(&m.generation, id, &node.parent, m.seq), &data);
                put.execute(params![id, node.parent, m.seq, false, sealed])?;
            }
            None => { put.execute(params![id, ROOT, m.seq, true, b"".as_slice()])?; }
        }
    }
    let pruned: Option<i64> = tx.query_row(
        "SELECT seq FROM items WHERE deleted=1 ORDER BY seq DESC LIMIT 1 OFFSET ?", [MARKERS], |r| r.get(0)).optional()?;
    if let Some(seq) = pruned {
        tx.execute("DELETE FROM items WHERE deleted=1 AND seq<=?", [seq])?;
        tx.execute("UPDATE head SET pruned=?", [seq])?;
    }
    let sealed = seal_bytes(key, &[b"about".as_slice(), &m.generation].concat(), &postcard::to_stdvec(about).expect("serializes"));
    tx.execute("UPDATE head SET seq=?, about=?", params![m.seq, sealed])?;
    Ok(())
}

fn open_about(key: &Key, generation: &Id, sealed: &[u8]) -> Option<About> {
    postcard::from_bytes(&open_bytes(key, &[b"about".as_slice(), generation].concat(), sealed).ok()?).ok()
}

// ---- reading ----

/// One file or folder as the Files app shows it. `id` stays the same through edits and
/// through renames made on this device.
#[derive(uniffi::Record, Debug, PartialEq, Clone)]
pub struct FilesItem {
    pub id: String,
    pub parent: String,
    pub name: String,
    pub folder: bool,
    pub size: u64,
    pub modified_ms: u64,
    /// Changes with the contents only.
    pub content: Vec<u8>,
    /// Changes with anything.
    pub metadata: Vec<u8>,
    /// Added on this device, and no lasting device has been seen with a full copy.
    pub only_here: bool,
}

#[derive(uniffi::Record, Debug, PartialEq)]
pub struct FilesChanges { pub updated: Vec<FilesItem>, pub deleted: Vec<String>, pub anchor: Vec<u8>, pub more: bool }

#[derive(uniffi::Record, Debug, PartialEq)]
pub struct FilesAbout { pub name: String, pub can_edit: bool }

/// Reads the list without the engine, the pool lock or the network.
#[derive(uniffi::Object)]
pub struct Catalog {
    path: PathBuf,
    key: Key,
    base: PathBuf,
    pool: String,
    keys: Box<dyn KeyStore>,
    /// None until the app has made it.
    journal: Mutex<Option<Journal>>,
}

/// Part of a folder. `next` is where the rest starts.
#[derive(uniffi::Record, Debug, PartialEq)]
pub struct FilesPage { pub items: Vec<FilesItem>, pub next: Option<String> }


impl Row {
    fn item(self) -> Option<FilesItem> {
        let d = self.detail?;
        Some(FilesItem {
            id: id_text(&self.id), parent: id_text(&self.parent), folder: d.file.is_none(),
            size: d.file.as_ref().map_or(0, |f| f.len()), modified_ms: d.mtime,
            content: d.file.as_ref().map_or(vec![0], |f| f.plain.to_vec()),
            metadata: self.seq.to_be_bytes().to_vec(), only_here: d.only_here, name: d.name,
        })
    }
}

fn merge(id: Id, row: Option<Row>, over: Option<&Over>) -> Option<FilesItem> {
    let item = row.and_then(Row::item);
    let Some(over) = over else { return item };
    if over.gone { return None }
    // An edit of a file that has left the pool is shown where the file was.
    let place = over.place.as_ref().or(if item.is_none() { over.last.as_ref() } else { None });
    let mut item = match (item, place) {
        (Some(item), _) => item,
        (None, Some(_)) if over.new || over.contents.is_some() => FilesItem { id: id_text(&id), parent: String::new(), name: String::new(),
            folder: over.folder, size: 0, modified_ms: 0, content: vec![0], metadata: vec![], only_here: true },
        _ => return None,
    };
    if let Some((parent, name)) = place { (item.parent, item.name) = (id_text(parent), name.clone()) }
    if let Some(c) = &over.contents {
        (item.size, item.content) = (c.size, c.plain.to_vec());
        item.only_here = true;
    }
    item.modified_ms = over.mtime.unwrap_or(item.modified_ms);
    item.metadata.extend_from_slice(&over.seq.to_be_bytes());
    // Also after a rename, which other devices have not heard of.
    item.only_here = true;
    Some(item)
}

fn anchor(generation: &Id, seq: i64) -> Vec<u8> { [generation.as_slice(), &seq.to_be_bytes()].concat() }

impl Catalog {
    fn read<T>(&self, work: impl FnOnce(&Transaction, &Head) -> Try<T>) -> Result<T> {
        guarded(|| {
            if !self.path.exists() { return Err(EngineError::Unavailable) }
            let run = || -> Try<T> {
                let mut db = db::open(&self.path, false)?;
                // One view of the head and the rows.
                let tx = db.transaction()?;
                let now = head(&tx)?;
                work(&tx, &now)
            };
            Ok(run()?)
        })
    }

    fn row(&self, tx: &Transaction, now: &Head, id: &Id) -> Try<Option<Row>> {
        let found = tx.query_row(&format!("SELECT {ROW} FROM items WHERE id=? AND deleted=0"), [id],
            |r| read_row(&self.key, &now.generation, r)).optional()?;
        found.map(|r| r.ok_or(Fault::Damaged)).transpose()
    }

    fn rows(&self, tx: &Transaction, now: &Head, rest: &str, args: impl rusqlite::Params) -> Try<Vec<Row>> {
        let mut query = tx.prepare(&format!("SELECT {ROW} FROM items WHERE {rest}"))?;
        let rows = query.query_map(args, |r| read_row(&self.key, &now.generation, r))?;
        rows.map(|r| r?.ok_or(Fault::Damaged)).collect()
    }

    fn journal(&self) -> Result<Option<Journal>> {
        let mut journal = self.journal.lock().unwrap();
        if journal.is_none() { *journal = Journal::open(&self.base, &self.pool, &*self.keys)? }
        Ok(journal.clone())
    }

    /// Read this before the catalog. The engine drops a change only once the catalog has
    /// it, so that a change is never in neither.
    fn overlay(&self) -> Result<Overlay> { self.journal()?.map_or(Ok(Overlay::new()), |j| j.overlay()) }

    /// An item as it is with the changes that wait.
    fn now(&self, tx: &Transaction, now: &Head, overlay: &Overlay, id: &Id) -> Try<Option<FilesItem>> {
        let row = self.row(tx, now, id)?;
        Ok(merge(*id, row, overlay.get(id)))
    }

    fn page(&self, overlay: &Overlay, parent: Id, after: Id, limit: usize) -> Result<Option<FilesPage>> {
        self.read(|tx, now| {
            if parent != ROOT && self.now(tx, now, overlay, &parent)?.is_none() { return Ok(None) }
            let rows = self.rows(tx, now, "parent=? AND id>? AND deleted=0 ORDER BY id LIMIT ?", params![parent, after, limit as i64])?;
            let end = (rows.len() == limit).then(|| rows[limit - 1].id);
            let mut items: Vec<(Id, FilesItem)> = Vec::new();
            for row in rows {
                if !overlay.contains_key(&row.id) { items.push((row.id, row.item().ok_or(Fault::Damaged)?)) }
            }
            for id in overlay.keys().filter(|id| **id > after && end.is_none_or(|end| **id <= end)) {
                if let Some(item) = self.now(tx, now, overlay, id)? && item.parent == id_text(&parent) { items.push((*id, item)) }
            }
            items.sort_by_key(|(id, _)| *id);
            let mut next = end;
            if items.len() > limit {
                items.truncate(limit);
                next = Some(items[limit - 1].0);
            }
            Ok(Some(FilesPage { items: items.into_iter().map(|(_, i)| i).collect(), next: next.map(|id| id_text(&id)) }))
        })
    }

    fn each(&self, overlay: &Overlay, parent: Id, visit: &mut dyn FnMut(FilesItem) -> Result<()>) -> Result<()> {
        let mut after = Some(ROOT);
        while let Some(at) = after {
            let page = self.page(overlay, parent, at, 200)?.ok_or(EngineError::NotFound)?;
            for item in page.items { visit(item)? }
            after = page.next.map(|id| id_from(&id)).transpose()?;
        }
        Ok(())
    }

    fn named(&self, overlay: &Overlay, parent: Id, name: &str) -> Result<Option<FilesItem>> {
        let mut found = None;
        self.each(overlay, parent, &mut |item| { if item.name == name { found = Some(item) } Ok(()) })?;
        Ok(found)
    }

    /// Add changes to one item. Returns it as it is then.
    fn add(&self, journal: &Journal, id: Id, changes: Vec<Change>) -> Result<FilesItem> {
        let contents: Vec<_> = changes.iter().filter_map(|c| c.contents().cloned()).collect();
        if let Err(e) = journal.add_all(self.before(changes.into_iter().map(|c| (id, c)).collect())) {
            for c in contents { journal.drop_contents(&c) }
            return Err(e);
        }
        self.item(id_text(&id))
    }

    /// With where the items are in the list, in case it is lost before the changes are made.
    fn before(&self, changes: Vec<(Id, Change)>) -> Vec<New> {
        let spots = |tx: &Transaction, now: &Head, id: &Id, change: &Change| -> Try<Before> {
            let mut out = Before { list: now.generation, spots: vec![] };
            for mut at in [Some(*id), change.parent().copied()].into_iter().flatten() {
                while at != ROOT && out.spots.len() <= 2 * DEEP && !out.spots.iter().any(|s| s.id == at) {
                    let Some(row) = self.row(tx, now, &at)? else { break };
                    let d = row.detail.ok_or(Fault::Damaged)?;
                    out.spots.push(Spot { id: at, parent: row.parent, name: d.name, version: d.file.map(|f| f.plain) });
                    at = row.parent;
                }
            }
            Ok(out)
        };
        let found = self.read(|tx, now| changes.iter().map(|(id, change)| spots(tx, now, id, change)).collect::<Try<Vec<_>>>());
        // The change matters more than this.
        let mut found = found.unwrap_or_default().into_iter();
        changes.into_iter().map(|(id, change)| (id, change, found.next().unwrap_or_default())).collect()
    }

    /// The journal, if this device may edit.
    fn editing(&self) -> Result<Journal> {
        let journal = self.journal()?.ok_or(EngineError::Unavailable)?;
        if !self.about()?.can_edit { return Err(EngineError::ReadOnly) }
        Ok(journal)
    }

    /// Whether an item can be there: a folder that exists, not inside the item itself, and
    /// a name that every device takes.
    fn check_place(&self, overlay: &Overlay, id: Option<&Id>, parent: Id, name: &str) -> Result<()> {
        if name.contains('/') { return Err(EngineError::BadName) }
        let path = self.read(|tx, now| {
            let (mut names, mut at) = (vec![name.to_owned()], parent);
            while at != ROOT {
                if Some(&at) == id || names.len() > DEEP { return Ok(Err(EngineError::BadName)) }
                let Some(item) = self.now(tx, now, overlay, &at)? else { return Ok(Err(EngineError::NotFound)) };
                if !item.folder { return Ok(Err(EngineError::NotFolder)) }
                names.push(item.name);
                at = id_from(&item.parent).map_err(|_| Fault::Damaged)?;
            }
            names.reverse();
            Ok(Ok(names.join("/")))
        })??;
        Ok(puddle::files::check_path(&path)?)
    }

    /// For the light client. Never leaves Rust, since it holds the file's key.
    pub(crate) fn body(&self, id: &str) -> Result<FileBody> {
        let id = id_from(id)?;
        let row = self.read(|tx, now| self.row(tx, now, &id))?.ok_or(EngineError::NotFound)?;
        row.detail.and_then(|d| d.file).ok_or(EngineError::IsFolder)
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> Journal { self.journal().unwrap().unwrap() }

    #[cfg(test)]
    pub(crate) fn stuck(&self) -> Vec<String> { self.journal().unwrap().unwrap().describe() }

    /// Where an item is in the pool. None if it is gone.
    #[cfg(test)]
    pub(crate) fn path(&self, id: &str) -> Result<Option<String>> {
        let mut at = id_from(id)?;
        self.read(|tx, now| {
            let mut names = Vec::new();
            while at != ROOT {
                if names.len() > DEEP { return Err(Fault::Damaged) }
                let Some(row) = self.row(tx, now, &at)? else { return Ok(None) };
                names.push(row.detail.ok_or(Fault::Damaged)?.name);
                at = row.parent;
            }
            names.reverse();
            Ok(Some(names.join("/")))
        })
    }
}

#[uniffi::export]
impl Catalog {
    /// `pool` is the ID from `files_pools`. `Unavailable` until the engine has written it.
    #[uniffi::constructor]
    pub fn open(base: String, pool: String, keys: Box<dyn KeyStore>) -> Result<Self> {
        guarded(|| {
            unhex::<32>(&pool).ok_or(EngineError::NotFound)?;
            let key = keys.load(key_id(&pool))?.ok_or(EngineError::Unavailable)?;
            let key = key.try_into().map_err(|_| EngineError::KeysMissing)?;
            let base = PathBuf::from(base);
            Ok(Self { path: folder(&base, &pool).join("catalog.sqlite"), key, base, pool, keys, journal: Mutex::default() })
        })
    }

    pub fn about(&self) -> Result<FilesAbout> {
        self.read(|tx, now| {
            let sealed: Option<Vec<u8>> = tx.query_row("SELECT about FROM head", [], |r| r.get(0))?;
            let about = sealed.and_then(|b| open_about(&self.key, &now.generation, &b)).ok_or(Fault::Damaged)?;
            Ok(FilesAbout { name: about.name, can_edit: about.can_edit })
        }).and_then(|about| Ok(FilesAbout { can_edit: about.can_edit && self.journal()?.is_some(), ..about }))
    }

    pub fn item(&self, id: String) -> Result<FilesItem> {
        let (id, overlay) = (id_from(&id)?, self.overlay()?);
        self.read(|tx, now| self.now(tx, now, &overlay, &id))?.ok_or(EngineError::NotFound)
    }

    /// Items in a folder, ordered by ID, after the ID given. The engine may write between
    /// pages: take `anchor` before the first page, and ask for the changes since.
    pub fn children(&self, parent: String, after: Option<String>, limit: u32) -> Result<FilesPage> {
        let (parent, after) = (id_from(&parent)?, after.map_or(Ok(ROOT), |a| id_from(&a))?);
        self.page(&self.overlay()?, parent, after, limit.clamp(1, 500) as usize)?.ok_or(EngineError::NotFound)
    }

    pub fn find(&self, parent: String, name: String) -> Result<Option<FilesItem>> {
        self.named(&self.overlay()?, id_from(&parent)?, &embedded::nfc(&name))
    }

    /// Add a folder, or a file with the contents of `source`. `Exists` if the name is taken,
    /// unless by a folder or a file with the same contents. Then the result is that one: iOS
    /// asks again after this process was killed, and does not say so.
    /// This and the other changes are on the disk when they return. The engine makes them
    /// in the pool when it runs.
    pub fn create(&self, parent: String, name: String, modified_ms: u64, source: Option<String>) -> Result<FilesItem> {
        guarded(|| {
            let (journal, overlay) = (self.editing()?, self.overlay()?);
            let (parent, name, id) = (id_from(&parent)?, embedded::nfc(&name), random());
            self.check_place(&overlay, None, parent, &name)?;
            let there = self.named(&overlay, parent, &name)?;
            if there.as_ref().is_some_and(|i| i.folder != source.is_none()) { return Err(EngineError::Exists) }
            let contents = source.map(|s| journal.keep(Path::new(&s))).transpose()?;
            if let Some(there) = there {
                let Some(c) = contents else { return Ok(there) };
                journal.drop_contents(&c);
                return if there.content == c.plain { Ok(there) } else { Err(EngineError::Exists) };
            }
            self.add(&journal, id, vec![Change::Create { parent, name, mtime: modified_ms, contents }])
        })
    }

    /// Rename, move, or replace the contents, all with `None` for what stays. `base` is the
    /// content that was edited: if the file has changed since, both versions are kept.
    pub fn change(&self, id: String, base: Vec<u8>, parent: Option<String>, name: Option<String>,
        modified_ms: u64, source: Option<String>) -> Result<FilesItem>
    {
        guarded(|| {
            let (journal, overlay, key) = (self.editing()?, self.overlay()?, id_from(&id)?);
            let now = self.item(id.clone())?;
            if source.is_some() && now.folder { return Err(EngineError::IsFolder) }
            let place = (parent.map_or_else(|| id_from(&now.parent), |p| id_from(&p))?, name.map_or(now.name.clone(), |n| embedded::nfc(&n)));
            let mut changes = Vec::new();
            if place != (id_from(&now.parent)?, now.name.clone()) {
                self.check_place(&overlay, Some(&key), place.0, &place.1)?;
                if self.named(&overlay, place.0, &place.1)?.is_some_and(|other| other.id != id) { return Err(EngineError::Exists) }
                changes.push(Change::Move { parent: place.0, name: place.1.clone() });
            }
            if let Some(source) = source {
                let contents = journal.keep(Path::new(&source))?;
                if contents.plain[..] == now.content[..] { journal.drop_contents(&contents) }
                else { changes.push(Change::Write { base: base.try_into().ok(), parent: place.0, name: place.1, mtime: modified_ms, contents }) }
            }
            if changes.is_empty() { self.item(id) } else { self.add(&journal, key, changes) }
        })
    }

    /// For contents that `change` answered with `NotFound`: another device deleted, renamed or
    /// moved the file, or the folder it should go to. iOS deletes its copy when it hears that, so
    /// the edit is kept first. If the file is gone it becomes a new one, in the place iOS has
    /// for it, or in the top folder if that is gone as well. If iOS asks again after the list was
    /// made again, the result is the file that the edit has become.
    pub fn save_edit(&self, id: String, base: Vec<u8>, parent: String, name: String, modified_ms: u64, source: String) -> Result<FilesItem> {
        let held = match self.item(id.clone()) {
            Err(EngineError::NotFound) => false,
            Err(e) => return Err(e),
            Ok(_) => {
                let save = |name| self.change(id.clone(), base.clone(), None, name, modified_ms, Some(source.clone()));
                match match save(Some(name.clone())) { Err(EngineError::Exists | EngineError::BadName) => save(None), r => r } {
                    // A change that waits has put it in a folder that is gone.
                    Err(EngineError::NotFound) => true,
                    r => return r,
                }
            }
        };
        guarded(|| {
            let (journal, overlay, key, name) = (self.editing()?, self.overlay()?, id_from(&id)?, embedded::nfc(&name));
            if key == ROOT { return Err(EngineError::IsFolder) }
            let parent = id_from(&parent).ok().filter(|p| self.check_place(&overlay, Some(&key), *p, &name).is_ok()).unwrap_or(ROOT);
            self.check_place(&overlay, Some(&key), parent, &name)?;
            let contents = journal.keep(Path::new(&source))?;
            let (mut free, mut n) = (name.clone(), 1);
            let same = loop {
                match self.named(&overlay, parent, &free) {
                    Ok(None) => break Ok(None),
                    Ok(Some(there)) if !there.folder && there.content == contents.plain => break Ok(Some(there)),
                    Ok(Some(_)) => {}
                    Err(e) => break Err(e),
                }
                n += 1;
                free = journal::numbered(&name, n);
            };
            if !matches!(same, Ok(None)) { journal.drop_contents(&contents) }
            if let Some(there) = same? { return Ok(there) }
            let mut changes = Vec::new();
            if held { changes.push(Change::Move { parent, name: free.clone() }) }
            changes.push(Change::Write { base: base.try_into().ok(), parent, name: free, mtime: modified_ms, contents });
            self.add(&journal, key, changes)
        })
    }

    /// `base` as in `change`: `Unavailable` if a file has changed since, and it stays.
    pub fn remove(&self, id: String, base: Vec<u8>, recursive: bool) -> Result<()> {
        guarded(|| {
            let (journal, overlay) = (self.editing()?, self.overlay()?);
            let item = match self.item(id) { Err(EngineError::NotFound) => return Ok(()), r => r? };
            if !item.folder && item.content != base { return Err(EngineError::Unavailable) }
            let (mut all, mut at) = (vec![item], 0);
            while at < all.len() {
                if all[at].folder {
                    let parent = id_from(&all[at].id)?;
                    self.each(&overlay, parent, &mut |child| {
                        if !recursive { return Err(EngineError::NotEmpty) }
                        // More than the journal takes. The app can delete it.
                        if all.len() >= 5000 { return Err(EngineError::Unavailable) }
                        all.push(child);
                        Ok(())
                    })?;
                }
                at += 1;
            }
            // What is in a folder goes before it.
            journal.add_all(self.before(all.into_iter().rev().map(|i| {
                Ok((id_from(&i.id)?, Change::Delete { base: if i.folder { None } else { i.content.try_into().ok() } }))
            }).collect::<Result<_>>()?))
        })
    }

    /// Contents that wait for the engine. False if there are none, and the pool has the file.
    pub fn waiting_contents(&self, id: String, destination: String) -> Result<bool> {
        guarded(|| {
            let Some(journal) = self.journal()? else { return Ok(false) };
            let Some(contents) = journal.overlay()?.remove(&id_from(&id)?).filter(|o| !o.gone).and_then(|o| o.contents) else { return Ok(false) };
            journal.export(&contents, Path::new(&destination), || false)?;
            Ok(true)
        })
    }

    pub fn anchor(&self) -> Result<Vec<u8>> { self.read(|_, now| Ok(anchor(&now.generation, now.seq))) }

    /// Everything that changed after `since`. None if that is too long ago or from an
    /// earlier catalog: list again from the start.
    pub fn changes(&self, since: Vec<u8>, limit: u32) -> Result<Option<FilesChanges>> {
        let Ok(since) = <[u8; 24]>::try_from(since) else { return Ok(None) };
        let (generation, seq) = since.split_at(16);
        let seq = i64::from_be_bytes(seq.try_into().unwrap());
        let limit = limit.clamp(1, 500) as usize;
        let overlay = self.overlay()?;
        self.read(|tx, now| {
            if generation != now.generation || seq < now.pruned || seq > now.seq { return Ok(None) }
            let rows = self.rows(tx, now, "seq>? ORDER BY seq LIMIT ?", params![seq, limit as i64])?;
            let more = rows.len() == limit;
            let last = if more { rows.last().map_or(now.seq, |r| r.seq) } else { now.seq };
            let mut out = FilesChanges { updated: vec![], deleted: vec![], anchor: anchor(&now.generation, last), more };
            for row in rows {
                let id = row.id;
                match merge(id, (!row.deleted).then_some(row), overlay.get(&id)) {
                    Some(item) => out.updated.push(item),
                    None => out.deleted.push(id_text(&id)),
                }
            }
            Ok(Some(out))
        })
    }
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
