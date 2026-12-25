//! Blobs and files on this device. File contents are stored encrypted. A file being
//! written or edited lives in the `work` folder in readable form until it has settled
//! and its encrypted copy has been published.
use std::{ops::Range, path::Path};

use iroh_blobs::api::blobs::{AddPathOptions, ImportMode};
use tokio::task::JoinSet;

use super::*;
use crate::{
    index::FileBody,
    swarm::PIECE,
};

/// Larger sizes in a listing can only be nonsense.
const MAX_FILE: u64 = 1 << 50;
/// Blobs used this recently are never evicted.
const RECENT: Duration = Duration::from_secs(60);
/// How long an unchanged file stays in the work folder, to spare editors that save
/// often from encrypting and decrypting each time.
const SETTLE: Duration = Duration::from_secs(60);
/// Copies in flight share this many units, one unit per piece (see `units`).
const BUDGET: u64 = 32;
/// Candidates looked up in one pass over the wanted list.
const BATCH: usize = 64;

#[derive(Clone)]
pub struct Item {
    pub bytes: u64,
    pub complete: bool,
    pub used: Instant,
}

type Meta = (u64, u128);

/// A readable file in the work folder.
#[derive(Clone, Serialize, Deserialize)]
pub struct Staged {
    /// The version it started from: changes replace that one and no other.
    pub base: Option<Key>,
    /// Size and time at which it was equal to `base`.
    clean: Option<Meta>,
    #[serde(skip, default = "Instant::now")]
    since: Instant,
    /// The index generation that includes it.
    #[serde(skip)]
    generation: u64,
}

fn blob_tag(h: &Hash) -> String {
    format!("blob/{}", h.to_hex())
}

/// What a copy of `size` bytes takes from `BUDGET`: one unit per piece, at least
/// two so small files can run in parallel, at most all of it.
fn units(size: u64) -> u64 {
    size.div_ceil(PIECE).clamp(2, BUDGET)
}

/// Names starting with a dot stay on this device.
pub fn hidden(path: &str) -> bool {
    path.split('/').any(|c| c.starts_with('.'))
}

fn stat(m: &std::fs::Metadata) -> Meta {
    let t = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    (m.len(), t.unwrap_or_default().as_nanos())
}

/// List regular files. Hidden files and symlinks are skipped, so a link inside the
/// folder can never expose something outside it.
fn scan(root: &Path) -> Result<HashMap<String, Meta>> {
    let mut out = HashMap::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        let list = match std::fs::read_dir(&dir) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir != root => continue,
            Err(e) => return Err(e).with_context(|| dir.display().to_string()),
        };
        for entry in list {
            let entry = entry?;
            if entry.file_name().as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
            if meta.is_dir() {
                todo.push(entry.path());
            } else if meta.is_file()
                && let Some(p) = entry.path().strip_prefix(root)?.to_str()
                && crate::index::path_ok(p)
            {
                out.insert(p.to_string(), stat(&meta));
            }
        }
    }
    Ok(out)
}

/// Marks a blob as being copied. The mark goes away however the copy ends,
/// including a panic or cancellation.
struct Flight(Arc<Core>, Hash);

impl Flight {
    fn new(core: Arc<Core>, hash: Hash, size: u64) -> Self {
        core.inflight.lock().unwrap().insert(hash, size);
        Self(core, hash)
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.0.inflight.lock().unwrap().remove(&self.1);
    }
}

impl Core {
    pub(super) async fn tagged(&self, prefix: &str) -> HashSet<Hash> {
        let mut out = HashSet::new();
        if let Ok(tags) = self.store.tags().list_prefix(prefix).await {
            tokio::pin!(tags);
            while let Some(Ok(t)) = tags.next().await {
                out.insert(t.hash);
            }
        }
        out
    }

    /// Restore what this device already stores.
    pub(super) async fn load_storage(&self) -> Result<()> {
        let mut blobs = HashMap::new();
        for hash in self.tagged("blob/").await {
            let b = self.store.blobs().observe(hash).await?;
            blobs.insert(hash, Item { bytes: b.total_bytes(), complete: b.is_complete(), used: Instant::now() });
        }
        let mut kept: HashMap<EndpointId, HashSet<Hash>> = HashMap::new();
        {
            let tags = self.store.tags().list_prefix("peer/").await?;
            tokio::pin!(tags);
            while let Some(t) = tags.next().await {
                let t = t?;
                let name = String::from_utf8_lossy(&t.name.0).into_owned();
                if let Some(Ok(id)) = name.split('/').nth(1).map(str::parse::<EndpointId>) {
                    kept.entry(id).or_default().insert(t.hash);
                }
            }
        }
        let ring = self.members.read().unwrap().ring.clone();
        // Without it this device would forget its own latest changes, so do not go on.
        let (index, merged) = load_index(&self.store, &self.set.home, &ring).await.context("reading the file list")?;
        let staged = std::fs::read(self.set.home.join("work.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut st = self.state.write().unwrap();
        (st.blobs, st.kept, st.index, st.merged, st.staged) = (blobs, kept, index, merged, staged);
        drop(st);
        let work = self.set.work.clone();
        let count = match tokio::task::spawn_blocking(move || scan(&work)).await? {
            Ok(found) => self.count_unindexed(&found),
            // The scan loop retries and reports it. Until then nothing is known to be safe.
            Err(_) => 1,
        };
        self.unindexed.store(count, Ordering::Relaxed);
        Ok(())
    }

    fn save_staged(&self) {
        let bytes = serde_json::to_vec(&self.state.read().unwrap().staged).expect("serializes");
        if let Err(e) = write_private(&self.set.home.join("work.json"), &bytes) {
            tracing::warn!("saving the list of files being edited: {e:#}");
        }
    }

    /// Work out which blobs the pool needs, and which of them came from here.
    pub(super) async fn refresh_wanted(&self) {
        let storage = self.role() == Some(Role::Storage);
        // Snapshots name further blobs. Read the manifests not seen yet.
        let shown = self.checkout.read().unwrap().as_ref().map(|c| c.body.clone());
        let manifests: Vec<FileBody> = {
            let st = self.state.read().unwrap();
            st.index
                .records
                .range(TAG_PREFIX.to_string()..)
                .take_while(|(p, _)| p.starts_with(TAG_PREFIX))
                .flat_map(|(_, r)| &r.heads)
                .filter_map(|h| match &h.body {
                    Body::File(f) => Some(f.clone()),
                    _ => None,
                })
                // Its files must stay even if the snapshot is deleted meanwhile.
                .chain(shown)
                .collect()
        };
        let mut known = true;
        for f in &manifests {
            if self.state.read().unwrap().snapshots.contains_key(&f.hash) {
                continue;
            }
            match tokio::time::timeout(Duration::from_secs(10), self.manifest(f)).await {
                Ok(Ok(files)) => {
                    let list = files.iter().map(|(_, b, _)| (b.hash, crypto::sealed_size(b.size))).collect();
                    self.state.write().unwrap().snapshots.insert(f.hash, list);
                }
                _ => known = false,
            }
        }
        let mut st = self.state.write().unwrap();
        let mut wanted: HashMap<Hash, u64> = HashMap::new();
        if storage {
            // Every editor lists what the pool needs. Keep what any of them asks for.
            wanted.extend(st.peers.values().flat_map(|p| p.wanted.iter().map(|(h, s)| (*h, *s))));
            known = !wanted.is_empty();
        } else {
            wanted.extend(st.index.wanted());
            let live: HashSet<Hash> = manifests.iter().map(|f| f.hash).collect();
            st.snapshots.retain(|h, _| live.contains(h));
            wanted.extend(st.snapshots.values().flatten().copied());
        }
        wanted.retain(|_, size| *size <= MAX_FILE);
        let me = self.ep.id();
        st.mine = st
            .index
            .records
            .values()
            .flat_map(|r| &r.heads)
            .filter(|h| h.author == me)
            .filter_map(|h| match &h.body {
                Body::File(f) => Some(f.hash),
                _ => None,
            })
            .collect();
        st.wanted = wanted;
        st.wanted_known = known;
    }

    // ---- reading ----

    /// Register a blob before its first byte arrives, so garbage collection leaves it
    /// alone and others learn we have parts of it.
    pub(super) async fn keep(&self, hash: Hash) -> Result<()> {
        if let Some(b) = self.state.write().unwrap().blobs.get_mut(&hash) {
            b.used = Instant::now();
            return Ok(());
        }
        let _gate = self.cache_gate.lock().await;
        self.store.tags().set(blob_tag(&hash), raw(hash)).await?;
        let item = Item { bytes: 0, complete: false, used: Instant::now() };
        self.state.write().unwrap().blobs.entry(hash).or_insert(item);
        self.publish.notify_one();
        Ok(())
    }

    /// Read and decrypt part of a file, fetching what is not here.
    pub async fn read(&self, f: &FileBody, range: Range<u64>) -> Result<Vec<u8>> {
        self.keep(f.hash).await?;
        let sealed = crypto::sealed_range(range.clone(), f.size);
        let data = self.swarm.read(f.hash, crypto::sealed_size(f.size), sealed).await?;
        crypto::open_range(&f.key, f.size, range, &data)
    }

    /// The decrypted contents of a snapshot manifest.
    pub(super) async fn manifest(&self, f: &FileBody) -> Result<Vec<(String, FileBody, u64)>> {
        ensure!(f.size <= MAX_BUCKET, "snapshot too large");
        let files: Vec<(String, FileBody, u64)> = wire::read(&self.read(f, 0..f.size).await?)?;
        ensure!(files.iter().all(|(p, b, _)| crate::index::path_ok(p) && b.size <= MAX_FILE), "invalid snapshot");
        Ok(files)
    }

    // ---- editing ----

    /// Put a readable copy of a file into the work folder so that it can be changed.
    /// With `empty`, its contents are about to be replaced and are not fetched.
    pub async fn stage(self: &Arc<Self>, path: &str, f: Option<FileBody>, mtime: u64, empty: bool) -> Result<()> {
        // In a task of its own: the caller may stop waiting and ask again later.
        let (this, path) = (self.clone(), path.to_string());
        tokio::spawn(async move { this.stage_now(&path, f, mtime, empty).await }).await?
    }

    async fn stage_now(&self, path: &str, f: Option<FileBody>, mtime: u64, empty: bool) -> Result<()> {
        let lock = self.staging.lock().unwrap().entry(path.to_string()).or_default().clone();
        let _one = lock.lock().await;
        let target = self.set.work.join(path);
        if target.exists() {
            return Ok(());
        }
        let parent = target.parent().context("no parent folder")?;
        std::fs::create_dir_all(parent)?;
        let tmp = self.temp("edit");
        let mut clean = None;
        match &f {
            Some(f) if !empty => {
                self.fetch_file(f, &tmp).await?;
                let file = std::fs::File::options().write(true).open(&tmp)?;
                if f.exec {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
                }
                file.set_modified(UNIX_EPOCH + Duration::from_millis(mtime))?;
                clean = Some(stat(&file.metadata()?));
            }
            _ => drop(std::fs::File::create_new(&tmp)?),
        }
        let staged = Staged { base: f.map(|f| f.plain), clean, since: Instant::now(), generation: 0 };
        self.state.write().unwrap().staged.insert(path.to_string(), staged);
        // Record the version before the file can be changed, or a crash would lose it.
        self.save_staged();
        // Never replace a file that appeared meanwhile.
        let linked = std::fs::hard_link(&tmp, &target);
        std::fs::remove_file(&tmp).ok();
        self.staging.lock().unwrap().remove(path);
        match linked {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// A private file name next to the blobs. Leftovers are cleared at each start.
    fn temp(&self, kind: &str) -> PathBuf {
        self.set.home.join("tmp").join(format!("{kind}-{:016x}", rand::random::<u64>()))
    }

    /// Fetch a whole file and write it out decrypted.
    async fn fetch_file(&self, f: &FileBody, dst: &Path) -> Result<()> {
        self.keep(f.hash).await?;
        self.swarm.fetch_all(f.hash, crypto::sealed_size(f.size)).await?;
        let sealed = self.temp("sealed");
        let result = async {
            self.store.blobs().export(f.hash, &sealed).finish().await?;
            let (f, sealed, dst) = (f.clone(), sealed.clone(), dst.to_owned());
            tokio::task::spawn_blocking(move || crypto::open_file(&f.key, f.size, &sealed, &dst)).await?
        }
        .await;
        std::fs::remove_file(&sealed).ok();
        result
    }

    /// Note that a new file in the work folder replaces what is shown at that path.
    pub fn staged_new(&self, path: &str, base: Option<Key>) {
        let staged = Staged { base, clean: None, since: Instant::now(), generation: 0 };
        self.state.write().unwrap().staged.insert(path.to_string(), staged);
    }

    /// Forget a file that left the work folder by deletion or renaming.
    pub fn unstage(&self, path: &str) {
        self.state.write().unwrap().staged.remove(path);
    }

    /// Files being edited moved along with their folder.
    pub fn restage(&self, from: &str, to: &str) {
        let prefix = format!("{from}/");
        let mut st = self.state.write().unwrap();
        let moved: Vec<String> = st.staged.keys().filter(|p| p.starts_with(&prefix)).cloned().collect();
        for path in moved {
            let Some(mut s) = st.staged.remove(&path) else { continue };
            let new = format!("{to}/{}", &path[prefix.len()..]);
            let heads = st.index.records.get(&new).map_or(&[][..], |r| &r.heads);
            if !heads.iter().any(|h| matches!(&h.body, Body::File(f) if Some(f.plain) == s.base)) {
                // The pool had no such version to move along, for example because another
                // device deleted it just before. So this one is new there.
                (s.base, s.clean) = (None, None);
            }
            st.staged.insert(new, s);
        }
        drop(st);
        self.save_staged();
    }

    /// A folder that was private got a name that is shared. The scan finds its files;
    /// its folders are added here.
    pub fn adopt(&self, path: &str) -> Result<()> {
        let mut todo = vec![path.to_string()];
        while let Some(dir) = todo.pop() {
            for entry in std::fs::read_dir(self.set.work.join(&dir))? {
                let entry = entry?;
                if let Ok(name) = entry.file_name().into_string()
                    && entry.file_type()?.is_dir()
                    && !hidden(&name)
                {
                    todo.push(format!("{dir}/{name}"));
                }
            }
            self.make_dir(&dir);
        }
        Ok(())
    }

    pub(super) fn put_dirs(index: &mut Index, path: &str, me: EndpointId, now: u64) {
        for (i, _) in path.match_indices('/') {
            let dir = &path[..i];
            let known = index
                .records
                .get(dir)
                .is_some_and(|r| r.heads.iter().any(|h| matches!(h.body, Body::Dir)));
            if !known {
                index.write_over(dir, None, me, Body::Dir, now, now);
            }
        }
    }

    pub fn make_dir(&self, path: &str) {
        self.edit(|index, me, now| {
            Self::put_dirs(index, path, me, now);
            index.write_over(path, None, me, Body::Dir, now, now);
        });
        self.tree.write().unwrap().put_dir(path, now_ms());
    }

    /// Delete the version the user saw at `path`. Other versions of the file stay.
    pub fn delete(&self, path: &str) {
        let (record, plain) = self.seen(path);
        self.unstage(path);
        self.edit(|index, me, now| {
            // The folder stays when its last file goes.
            Self::put_dirs(index, &record, me, now);
            index.write_over(&record, plain, me, Body::Deleted, now, now);
        });
        self.tree.write().unwrap().remove(path, now_ms());
    }

    /// The record behind a path, and the version the user sees there: for a file being
    /// edited that is the one it started from, even if a newer one has arrived since.
    pub fn seen(&self, path: &str) -> (String, Option<Key>) {
        let (record, plain) = self.shown(path);
        match self.state.read().unwrap().staged.get(path) {
            Some(s) => (record, s.base),
            None => (record, plain),
        }
    }

    /// Rename a published file or folder. No contents move.
    pub fn rename(&self, from: &str, to: &str) {
        let files: Vec<(String, FileBody, u64)> = {
            let tree = self.tree.read().unwrap();
            tree.files_under(from).into_iter().map(|(p, f, m)| (p, f.clone(), m)).collect()
        };
        let dirs = self.tree.read().unwrap().dirs_under(from);
        let sources: Vec<_> = files.iter().map(|(p, ..)| self.shown(p)).collect();
        let targets: Vec<_> = files.iter().map(|(p, ..)| self.seen(&format!("{to}{}", &p[from.len()..]))).collect();
        self.edit(|index, me, now| {
            Self::put_dirs(index, from, me, now);
            Self::put_dirs(index, to, me, now);
            for d in &dirs {
                index.write_over(&format!("{to}{}", &d[from.len()..]), None, me, Body::Dir, now, now);
                index.write_over(d, None, me, Body::Deleted, now, now);
            }
            for (record, plain) in &sources {
                index.write_over(record, *plain, me, Body::Deleted, now, now);
            }
            for ((p, f, mtime), (record, over)) in files.iter().zip(&targets) {
                let to = format!("{to}{}", &p[from.len()..]);
                // Renaming over a conflict copy leaves the other versions alone.
                let over = if *record == to { *over } else { None };
                index.write_over(&to, over, me, Body::File(f.clone()), *mtime, now);
            }
        });
        self.rebuild();
    }

    /// The record behind a shown path, and which version of it is shown.
    pub fn shown(&self, path: &str) -> (String, Option<Key>) {
        let tree = self.tree.read().unwrap();
        if let Some((record, plain)) = tree.conflicts.get(path) {
            return (record.clone(), Some(*plain));
        }
        let plain = tree.find(path).and_then(|n| match &n.kind {
            crate::index::Kind::File(f) => Some(f.plain),
            _ => None,
        });
        (path.to_string(), plain)
    }

    /// Take a file out of the work folder so that another version can be shown. The
    /// caller holds the mount gate.
    pub(super) fn drop_staged(&self, path: &str) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let full = self.set.work.join(path);
        let Ok(meta) = std::fs::symlink_metadata(&full) else { return Ok(()) };
        let shared = self.state.read().unwrap().staged.get(path).is_some_and(|s| s.clean == Some(stat(&meta)));
        ensure!(shared && !self.pins.lock().unwrap().contains_key(&meta.ino()), "{path:?} is being edited; try again in a moment");
        std::fs::remove_file(&full)?;
        self.unstage(path);
        self.prune_work(&full);
        Ok(())
    }

    /// Remove folders in the work folder that became empty. The index remembers them.
    pub fn prune_work(&self, file: &Path) {
        let mut dir = file.parent();
        while let Some(d) = dir.filter(|d| {
            *d != self.set.work
                && d.strip_prefix(&self.set.work).ok().and_then(Path::to_str).is_some_and(|p| !hidden(p))
                && std::fs::remove_dir(d).is_ok()
        }) {
            dir = d.parent();
        }
    }

    fn count_unindexed(&self, found: &HashMap<String, Meta>) -> usize {
        let st = self.state.read().unwrap();
        found.iter().filter(|(p, meta)| st.staged.get(*p).is_none_or(|s| s.clean != Some(**meta))).count()
    }

    /// Files on disk whose latest contents are not what the pool shows, with their sizes.
    pub(super) async fn unsaved(&self) -> Result<HashMap<String, u64>> {
        let work = self.set.work.clone();
        let found = tokio::task::spawn_blocking(move || scan(&work)).await??;
        let tree = self.tree.read().unwrap();
        let st = self.state.read().unwrap();
        let saved = |p: &str, meta: &Meta| {
            // Just after a save the tree may still show the version before it.
            let shown = tree.find(p).and_then(|n| match &n.kind {
                crate::index::Kind::File(f) => Some(f.plain),
                _ => None,
            });
            st.staged.get(p).is_some_and(|s| s.clean == Some(*meta) && s.base == shown)
        };
        Ok(found.iter().filter(|(p, meta)| !saved(p, meta)).map(|(p, meta)| (p.clone(), meta.0)).collect())
    }

    /// Files on disk that are not shared yet, as of right now.
    pub(super) async fn unshared(&self) -> Result<usize> {
        let work = self.set.work.clone();
        let found = tokio::task::spawn_blocking(move || scan(&work)).await??;
        Ok(self.count_unindexed(&found))
    }

    pub(super) async fn scan_loop(self: Arc<Self>) {
        let mut previous = HashMap::new();
        loop {
            // Only editors publish. A storage member has no key, and a reader's files
            // would be ignored by everyone.
            if self.edits() && self.pool_key().is_some() {
                let work = self.set.work.clone();
                match tokio::task::spawn_blocking(move || scan(&work)).await {
                    Ok(Ok(found)) => {
                        self.import(&found, &previous).await;
                        self.unindexed.store(self.count_unindexed(&found), Ordering::Relaxed);
                        self.settle(&found).await;
                        previous = found;
                    }
                    Ok(Err(e)) => tracing::warn!("cannot read the work folder: {e:#}"),
                    Err(e) => tracing::warn!("scan: {e}"),
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn import(self: &Arc<Self>, found: &HashMap<String, Meta>, previous: &HashMap<String, Meta>) {
        let ready: Vec<(String, Meta)> = {
            let st = self.state.read().unwrap();
            found
                .iter()
                .filter(|(p, meta)| st.staged.get(*p).is_none_or(|s| s.clean != Some(**meta)))
                // Wait until a file is unchanged for one full scan: it may still be in
                // the middle of being copied.
                .filter(|(p, meta)| previous.get(*p) == Some(meta))
                .map(|(p, m)| (p.clone(), *m))
                .collect()
        };
        if ready.is_empty() {
            return;
        }
        let mut running = JoinSet::new();
        for (path, meta) in ready {
            while running.len() >= 8 {
                running.join_next().await;
            }
            let this = self.clone();
            running.spawn(async move {
                if let Err(e) = this.import_one(&path, meta).await {
                    tracing::warn!(path, "cannot share file: {e:#}");
                }
            });
        }
        while running.join_next().await.is_some() {}
        self.save_staged();
    }

    /// Encrypt a file and make it part of the pool.
    async fn import_one(&self, path: &str, meta: Meta) -> Result<()> {
        let full = self.set.work.join(path);
        let (f, _guard) = self.seal(&full).await?;
        let now = std::fs::symlink_metadata(&full)?;
        if stat(&now) != meta || f.size != meta.0 {
            return Ok(()); // changed while importing; the next scan retries
        }
        // A change made through the mount must not slip in between the check and the record.
        let _gate = self.mount_gate.write().await;
        let Ok(now) = std::fs::symlink_metadata(&full) else { return Ok(()) };
        if stat(&now) != meta {
            return Ok(());
        }
        use std::os::unix::fs::PermissionsExt;
        let f = FileBody { exec: now.permissions().mode() & 0o100 != 0, ..f };
        let mtime = (meta.1 / 1_000_000) as u64;
        let (record, _) = self.shown(path);
        let base = self.state.read().unwrap().staged.get(path).and_then(|s| s.base);
        self.edit(|index, me, now| {
            Self::put_dirs(index, path, me, now);
            if record == path {
                index.write_over(path, base, me, Body::File(f.clone()), mtime, now);
            } else {
                // An edited conflict copy becomes a file of its own.
                index.write_over(&record, base, me, Body::Deleted, now, now);
                index.write_over(path, None, me, Body::File(f.clone()), mtime, now);
            }
        });
        let mut st = self.state.write().unwrap();
        let generation = st.generation;
        st.mine.insert(f.hash);
        let staged = Staged { base: Some(f.plain), clean: Some(meta), since: Instant::now(), generation };
        st.staged.insert(path.to_string(), staged);
        drop(st);
        self.tree.write().unwrap().put_file(path, f, mtime, now_ms());
        Ok(())
    }

    /// Encrypt a file into the blob store.
    pub(super) async fn seal(&self, src: &Path) -> Result<(FileBody, iroh_blobs::api::TempTag)> {
        let (_, key) = self.pool_key().context("this device does not have the pool's key")?;
        let secret = crypto::derive(&key, "files");
        let tmp = self.temp("import");
        let result = async {
            let (src, dst) = (src.to_owned(), tmp.clone());
            let sealed = tokio::task::spawn_blocking(move || crypto::seal_file(&src, &dst, &secret)).await??;
            let opts = AddPathOptions { path: tmp.clone(), format: BlobFormat::Raw, mode: ImportMode::Copy };
            let tag = self.store.blobs().add_path_with_opts(opts).temp_tag().await?;
            let hash = tag.hash();
            self.store.tags().set(blob_tag(&hash), raw(hash)).await?;
            let bytes = crypto::sealed_size(sealed.size);
            let item = Item { bytes, complete: true, used: Instant::now() };
            self.state.write().unwrap().blobs.insert(hash, item);
            anyhow::Ok((FileBody { hash, size: sealed.size, key: sealed.key, plain: sealed.plain, exec: false }, tag))
        }
        .await;
        std::fs::remove_file(&tmp).ok();
        result
    }

    /// Remove readable copies that are published and no longer in use.
    async fn settle(&self, found: &HashMap<String, Meta>) {
        // Files where another version is shown to everybody else: one from another device,
        // or the other side of a conflict. Those give way at once.
        let shown: Vec<Option<Key>> = found.keys().map(|p| self.shown(p).1).collect();
        let done: Vec<(String, Meta)> = {
            let st = self.state.read().unwrap();
            found
                .iter()
                .zip(shown)
                .filter(|((p, meta), shown)| {
                    st.staged.get(*p).is_some_and(|s| {
                        s.clean == Some(**meta)
                            && s.generation <= st.published
                            && (s.since.elapsed() > SETTLE || *shown != s.base)
                    })
                })
                .map(|((p, m), _)| (p.clone(), *m))
                .collect()
        };
        if done.is_empty() {
            return;
        }
        // No change can be made through the mount while this is held.
        let _gate = self.mount_gate.write().await;
        for (path, meta) in done {
            use std::os::unix::fs::MetadataExt;
            let full = self.set.work.join(&path);
            let Ok(now) = std::fs::symlink_metadata(&full) else { continue };
            if stat(&now) != meta || self.pins.lock().unwrap().contains_key(&now.ino()) {
                continue;
            }
            // The encrypted copy must be complete before the readable one goes.
            let base = self.state.read().unwrap().staged.get(&path).and_then(|s| s.base);
            let stored = {
                let st = self.state.read().unwrap();
                st.index.records.get(&path).is_some_and(|r| {
                    r.heads.iter().map(|h| &h.body).any(|b| {
                        matches!(b, Body::File(f) if Some(f.plain) == base
                            && st.blobs.get(&f.hash).is_some_and(|b| b.complete))
                    }) || !r.heads.iter().any(|h| matches!(&h.body, Body::File(f) if Some(f.plain) == base))
                })
            };
            if !stored {
                continue;
            }
            if std::fs::remove_file(&full).is_ok() {
                self.state.write().unwrap().staged.remove(&path);
                self.prune_work(&full);
            }
        }
        drop(_gate);
        self.save_staged();
    }

    // ---- space ----

    /// Refresh how much of each incomplete blob has arrived.
    pub(super) async fn refresh_blobs(&self) -> Result<()> {
        let open: Vec<Hash> = {
            let st = self.state.read().unwrap();
            st.blobs.iter().filter(|(_, c)| !c.complete).map(|(h, _)| *h).collect()
        };
        for h in open {
            let b = self.store.blobs().observe(h).await?;
            if let Some(c) = self.state.write().unwrap().blobs.get_mut(&h) {
                c.bytes = b.total_bytes();
                c.complete = b.is_complete();
                if c.complete {
                    self.dirty.notify_one();
                }
            }
        }
        Ok(())
    }

    /// Bytes held for other members. Files added here do not count against the limit.
    pub(super) fn cache_used(&self, st: &State) -> u64 {
        st.blobs.iter().filter(|(h, _)| !st.mine.contains(*h)).map(|(_, b)| b.bytes).sum()
    }

    pub(super) fn free(&self) -> u64 {
        if self.set.replicas() == 0 || self.leaving.load(Ordering::Relaxed) {
            return 0;
        }
        self.set.cache_limit().saturating_sub(self.cache_used(&self.state.read().unwrap()))
    }

    /// Keep up to `BUDGET` units of copies running. A finished copy frees its units
    /// at once; the wait only happens when nothing is wanted.
    pub(super) async fn storage_loop(self: Arc<Self>) {
        let mut running = JoinSet::new();
        let mut queue: std::collections::VecDeque<(Hash, u64)> = Default::default();
        loop {
            if queue.is_empty() {
                queue = self.next_replicas().into();
            }
            while let Some(&(hash, size)) = queue.front() {
                let in_use: u64 = self.inflight.lock().unwrap().values().map(|&s| units(s)).sum();
                if in_use + units(size) > BUDGET {
                    break;
                }
                queue.pop_front();
                let flight = Flight::new(self.clone(), hash, size);
                let this = self.clone();
                running.spawn(async move {
                    let _flight = flight;
                    this.copy(hash, size).await;
                });
            }
            tokio::select! {
                _ = running.join_next(), if !running.is_empty() => {}
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }

    /// Copy one wanted blob and announce it.
    async fn copy(self: &Arc<Self>, hash: Hash, size: u64) {
        let res = async {
            self.keep(hash).await?;
            self.swarm.fetch_all(hash, size).await
        };
        match res.await {
            Ok(()) => tracing::info!(hash = %hash.fmt_short(), size, "replicated"),
            Err(e) => {
                let mut skip = self.skip.lock().unwrap();
                // Copies tend to fail together, so only the first is worth a warning.
                if skip.is_empty() {
                    tracing::warn!(hash = %hash.fmt_short(), "could not copy a file, will try again: {e:#}");
                } else {
                    tracing::debug!(hash = %hash.fmt_short(), "replication: {e:#}");
                }
                skip.insert(hash, Instant::now());
            }
        }
        // Record the bytes now, so the next batch does not count this space as free.
        self.refresh_blobs().await.ok();
        self.publish.notify_one();
    }

    pub(super) async fn evict_loop(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if let Err(e) = self.evict().await {
                tracing::warn!("evicting: {e:#}");
            }
        }
    }

    /// Drop blobs the pool no longer needs, then the least recently used ones while over
    /// the limit. Never the last known copy, a file added here, or one being copied.
    async fn evict(&self) -> Result<()> {
        self.refresh_blobs().await?;
        let _gate = self.cache_gate.lock().await;
        let limit = self.set.cache_limit();
        let me = self.ep.id();
        let drop: Vec<Hash> = {
            let st = self.state.read().unwrap();
            let flight = self.inflight.lock().unwrap();
            let mut used = self.cache_used(&st);
            let mut idle: Vec<_> = st
                .blobs
                .iter()
                .filter(|(h, b)| !st.mine.contains(*h) && !flight.contains_key(*h) && b.used.elapsed() > RECENT)
                .collect();
            idle.sort_by_key(|(_, b)| b.used);
            // Two devices holding the last two copies must not both drop theirs, so with
            // one other holder only the one with the smaller id may.
            let spare = |h: &Hash| {
                let mut holders = st.peers.iter().filter(|(_, p)| p.online() && p.complete.contains(h));
                match (holders.next(), holders.next()) {
                    (Some(_), Some(_)) => true,
                    (Some((id, _)), None) => me < *id,
                    _ => false,
                }
            };
            idle.into_iter()
                .filter(|(h, b)| {
                    let unwanted = st.wanted_known && !st.wanted.contains_key(*h);
                    let go = unwanted || used > limit && (!b.complete || spare(h));
                    if go {
                        used = used.saturating_sub(b.bytes);
                    }
                    go
                })
                .map(|(h, _)| *h)
                .collect()
        };
        for h in drop {
            {
                // A copy may have started since the list was made.
                let mut st = self.state.write().unwrap();
                if self.inflight.lock().unwrap().contains_key(&h) {
                    continue;
                }
                st.blobs.remove(&h);
            }
            self.store.tags().delete(blob_tag(&h)).await?;
            self.publish.notify_one();
            self.dirty.notify_one();
        }
        Ok(())
    }

    /// Pick blobs with too few copies that this device should hold, up to `BATCH`.
    /// Rendezvous hashing makes peers agree on who takes which one without talking.
    /// The space each pick needs is reserved, so the batch as a whole fits.
    fn next_replicas(&self) -> Vec<(Hash, u64)> {
        // Let the listings settle first, or everything looks short of copies. Read the
        // setting once: it can change while this runs.
        let replicas = self.set.replicas();
        if replicas == 0 || self.role().is_none() || self.started.elapsed() < Duration::from_secs(8) {
            return vec![];
        }
        let me = self.ep.id();
        let skip = {
            let mut skip = self.skip.lock().unwrap();
            skip.retain(|_, t| t.elapsed() < Duration::from_secs(60));
            skip.clone()
        };
        let st = self.state.read().unwrap();
        let flight = self.inflight.lock().unwrap();
        // Copies in flight still owe the bytes they have not received yet.
        let arrived = |h: &Hash| st.blobs.get(h).map_or(0, |c| c.bytes);
        let owed: u64 = flight.iter().map(|(h, size)| size.saturating_sub(arrived(h))).sum();
        let mut free = self.set.cache_limit().saturating_sub(self.cache_used(&st) + owed);
        let online: Vec<_> = st.peers.iter().filter(|(_, p)| p.online()).collect();
        let mut batch = Vec::new();
        for (hash, &size) in &st.wanted {
            if batch.len() >= BATCH {
                break;
            }
            if st.blobs.get(hash).is_some_and(|b| b.complete)
                || flight.contains_key(hash)
                || size > free
                || skip.contains_key(hash)
            {
                continue;
            }
            let holders = online.iter().filter(|(_, p)| p.complete.contains(hash)).count();
            if holders == 0 || holders >= replicas {
                continue;
            }
            let score = |id: &EndpointId| *blake3::hash(&[hash.as_bytes().as_slice(), id.as_bytes()].concat()).as_bytes();
            let my = score(&me);
            let ahead = online
                .iter()
                .filter(|(id, p)| !p.complete.contains(hash) && p.ann.free >= size && score(id) > my)
                .count();
            if ahead < replicas - holders {
                free -= size;
                batch.push((*hash, size));
            }
        }
        batch
    }
}

/// Decrypt every file stored in full on this device into `dest`, except those already
/// there. For a pool that is not running.
pub async fn export(home: &Path, dest: &Path) -> Result<()> {
    let cfg = Config::load(home)?;
    let log = Log::decode(cfg.pool, &std::fs::read(home.join("members.bin"))?)?;
    let ring = log.view().unlock(&cfg.key().public(), &cfg.seal());
    let store = open_store(home).await?;
    let result = async {
        let (index, _) = load_index(&store, home, &ring).await?;
        let records = index.records.iter().filter(|(p, _)| !p.starts_with(TAG_PREFIX));
        let tree = Tree::build(records, &HashSet::new(), &Tree::empty(), now_ms());
        for dir in tree.dirs_under("") {
            std::fs::create_dir_all(dest.join(dir))?;
        }
        std::fs::create_dir_all(home.join("tmp"))?;
        for (path, f, mtime) in tree.files_under("") {
            let target = dest.join(&path);
            if target.symlink_metadata().is_ok() || !store.blobs().has(f.hash).await? {
                continue;
            }
            std::fs::create_dir_all(target.parent().context("no parent folder")?)?;
            let sealed = home.join("tmp").join(format!("export-{:016x}", rand::random::<u64>()));
            let written = async {
                store.blobs().export(f.hash, &sealed).finish().await?;
                let (f, sealed, target) = (f.clone(), sealed.clone(), target.clone());
                tokio::task::spawn_blocking(move || crypto::open_file(&f.key, f.size, &sealed, &target)).await?
            }
            .await;
            std::fs::remove_file(&sealed).ok();
            written.with_context(|| format!("writing {}", target.display()))?;
            let file = std::fs::File::options().write(true).open(&target)?;
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(if f.exec { 0o755 } else { 0o644 }))?;
            file.set_modified(UNIX_EPOCH + Duration::from_millis(mtime))?;
        }
        anyhow::Ok(())
    }
    .await;
    store.shutdown().await.ok();
    result.context("saving your files")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_cost_pieces() {
        assert_eq!(units(0), 2);
        assert_eq!(units(2 * PIECE), 2);
        assert_eq!(units(2 * PIECE + 1), 3);
        assert_eq!(units(40 << 20), BUDGET);
        assert_eq!(units(u64::MAX), BUDGET);
    }

    #[test]
    fn dot_names_are_hidden_at_any_depth() {
        assert!(hidden(".git/config") && hidden("a/.DS_Store"));
        assert!(!hidden("a/b.txt"));
    }
}
