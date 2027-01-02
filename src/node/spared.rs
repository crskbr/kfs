// SPDX-License-Identifier: MPL-2.0
//! Versions that another member's change covers without naming them in the history. Merging
//! has to drop them, or devices would disagree, and then nothing would keep their contents.
//! Each device that had one keeps it in a list of its own, which is never sent, as an old
//! version: the pool goes on storing it, and it can be restored.
use super::*;
use crate::index::{DAY_MS, Head, covers};

/// How many are kept, besides one for each path of the pool.
const MAX: usize = 100_000;
/// A file that is being written is shared every few minutes, and each such version replaces
/// the last without a trace on purpose. Only its author spares one that lived less than this.
const BRIEF: u64 = 60 * 60 * 1000;
const FILE: &str = "spared.bin";
/// The start of the name of a list that could not be read.
pub(crate) const ASIDE: &str = "spared-";

type Items = BTreeMap<String, Vec<Past>>;

#[derive(Default)]
pub(super) struct Spared {
    items: Items,
    /// How many versions are in it.
    count: usize,
    /// Counts changes, so that only they are saved.
    revision: u64,
    /// Lists set aside because their key was missing.
    locked: Vec<(PathBuf, KeyId)>,
    /// Lists that were set aside and are in this one now. They go once it is saved.
    taken: Vec<PathBuf>,
}

/// What decides whether a version that a merge drops has to be spared.
pub(super) struct Judge {
    pub me: EndpointId,
    pub members: HashSet<EndpointId>,
    pub keep: Keep,
    pub now: u64,
}

impl Judge {
    /// Whether `rec` still has the file, as a current version or in the history. What it says
    /// must match in full: with another key or size nobody could read it. An entry older than
    /// half of what the pool keeps does not count, since it may be dated back to expire at once.
    fn has(&self, rec: &Record, f: &FileBody) -> bool {
        rec.heads.iter().any(|h| matches!(&h.body, Body::File(g) if same(g, f)))
            || rec.past.iter().any(|p| same(&p.body, f) && self.recent(p.replaced))
    }

    fn recent(&self, time: u64) -> bool {
        let age = self.now.saturating_sub(time);
        self.keep.days().is_none_or(|d| age.saturating_mul(2) <= u64::from(d) * DAY_MS)
    }

    /// The versions in `old` that are gone from `new`, and whether none of them can be missing
    /// for an honest reason. To a device that was away for long, deletions come with a history
    /// that is old or has expired. Authors leave out the versions of a file still being written.
    fn lost(&self, old: &[Head], new: &Record) -> (Vec<Past>, bool) {
        let mut wrong = true;
        let lost = old.iter().filter_map(|h| {
            let Body::File(f) = &h.body else { return None };
            if self.has(new, f) { return None }
            let by = new.heads.iter().find(|n| covers(&n.vv, &h.vv)).map_or(h.author, |n| n.author);
            let brief = self.now.saturating_sub(h.time) < BRIEF;
            if brief && by == h.author && by != self.me && self.members.contains(&by) { return None }
            wrong &= by != h.author && self.recent(h.time) && !new.past.iter().any(|p| same(&p.body, f));
            Some(Past { body: f.clone(), mtime: h.mtime, author: h.author, replaced: self.now, by })
        }).collect();
        (lost, wrong)
    }
}

fn same(a: &FileBody, b: &FileBody) -> bool {
    (a.hash, a.key, a.plain, a.blob_size()) == (b.hash, b.key, b.plain, b.blob_size())
}

impl Spared {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// In a full list, one path cannot take the room of others, and what looks honest is never
    /// refused. `paths` is the number of paths in the pool.
    fn add(&mut self, path: &str, lost: Vec<Past>, wrong: bool, paths: usize) -> Result<()> {
        if lost.is_empty() { return Ok(()) }
        if self.count + lost.len() > MAX + paths {
            ensure!(!wrong, "too many versions were replaced without a history");
            tracing::warn!("the list of versions that were replaced without a history is full; keeping only the first of each file");
            self.items.values_mut().for_each(|list| drop(list.drain(..list.len() - 1)));
            self.count = self.items.len();
        }
        let list = self.items.entry(path.to_string()).or_default();
        self.count -= list.len();
        for p in lost {
            tracing::info!("keeping the version of {path:?} that a change by {} dropped without a history", p.by.fmt_short());
            list.retain(|q| q.body != p.body);
            list.push(p);
        }
        list.sort_by_key(|p| std::cmp::Reverse(p.replaced));
        self.count += list.len();
        self.revision += 1;
        Ok(())
    }

    /// Drops what is older than the pool keeps. Returns true if anything went.
    pub fn prune(&mut self, keep: Keep, now: u64) -> bool {
        self.retain(|_, p| p.kept(keep, now))
    }

    /// Lets go of one version. Returns true if it was here.
    pub fn forget(&mut self, path: &str, plain: &Key) -> bool {
        self.retain(|at, p| at != path || p.body.plain != *plain)
    }

    pub fn forget_all(&mut self, named: &HashSet<(String, Key)>) {
        self.retain(|at, p| !named.contains(&(at.to_string(), p.body.plain)));
    }

    fn retain(&mut self, mut keep: impl FnMut(&str, &Past) -> bool) -> bool {
        let before = self.count;
        self.items.retain(|path, list| {
            list.retain(|p| keep(path, p));
            !list.is_empty()
        });
        self.count = self.items.values().map(Vec::len).sum();
        let changed = self.count != before;
        if changed { self.revision += 1 }
        changed
    }

    /// Every version, without those of snapshots.
    pub fn files(&self) -> impl Iterator<Item = &FileBody> {
        self.items.iter().filter(|(path, _)| !path.starts_with(TAG_PREFIX)).flat_map(|(_, list)| list).map(|p| &p.body)
    }

    /// The name and contents of each snapshot.
    pub fn tags(&self) -> impl Iterator<Item = (&str, &FileBody)> {
        self.items.iter().filter_map(|(path, list)| Some((path.strip_prefix(TAG_PREFIX)?, list)))
            .flat_map(|(name, list)| list.iter().map(move |p| (name, &p.body)))
    }

    /// The entries that `index` names itself. Older versions arrive after the change that
    /// replaced them, so a long history is not complete at first.
    pub fn named(&self, index: &Index, judge: &Judge) -> Vec<(String, Key)> {
        self.items.iter().filter_map(|(path, list)| Some((path, list, index.records.get(path)?)))
            .flat_map(|(path, list, rec)| {
                list.iter().filter(|p| judge.has(rec, &p.body)).map(|p| (path.clone(), p.body.plain))
            })
            .collect()
    }

    /// The list as it is saved, or None if it is empty.
    pub fn seal(&self, id: KeyId, key: &Key) -> Option<Vec<u8>> {
        if self.items.is_empty() { return None }
        let list = postcard::to_stdvec(&self.items).expect("the list serializes");
        Some(postcard::to_stdvec(&(id, crypto::seal_bytes(key, b"spared", &list))).expect("the list serializes"))
    }

    /// Reads the list. One that cannot be read is set aside, so that nothing is saved over it.
    pub fn load(home: &std::path::Path, ring: &Ring) -> Result<Self> {
        let mut out = Self::default();
        for entry in std::fs::read_dir(home)? {
            let path = entry?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if is_aside(name) { out.open(path, ring) }
        }
        let path = home.join(FILE);
        let error = match read(&path, ring) {
            Ok(Ok(items)) => {
                out.take(items);
                return Ok(out);
            }
            Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => return Ok(out),
            Ok(Err(_)) => anyhow::anyhow!("its key is missing"),
            Err(e) => e,
        };
        let aside = home.join(format!("{ASIDE}{:016x}.bin", rand::random::<u64>()));
        std::fs::rename(&path, &aside).with_context(|| format!("setting {} aside", path.display()))?;
        tracing::warn!("the list of versions that were replaced without a history cannot be read: {error:#}; it is {} now", aside.display());
        out.open(aside, ring);
        Ok(out)
    }

    /// Takes in a list that was set aside, if it can be read now.
    fn open(&mut self, path: PathBuf, ring: &Ring) {
        match read(&path, ring) {
            Ok(Ok(items)) => {
                self.take(items);
                self.taken.push(path);
            }
            Ok(Err(id)) => self.locked.push((path, id)),
            Err(e) => tracing::debug!("{}: {e:#}", path.display()),
        }
    }

    fn take(&mut self, items: Items) {
        for (path, list) in items {
            let here = self.items.entry(path).or_default();
            here.extend(list);
            here.sort_by_key(|p| std::cmp::Reverse(p.replaced));
            let mut seen = HashSet::new();
            here.retain(|p| seen.insert(p.body.plain));
        }
        self.count = self.items.values().map(Vec::len).sum();
        self.revision += 1;
    }
}

pub(crate) fn is_aside(name: &str) -> bool {
    name.strip_prefix(ASIDE).and_then(|n| n.strip_suffix(".bin")).is_some_and(|n| n.len() == 16)
}

/// A saved list, or the ID of its key if that is missing.
fn read(path: &std::path::Path, ring: &Ring) -> Result<Result<Items, KeyId>> {
    let (id, sealed): (KeyId, Vec<u8>) = postcard::from_bytes(&std::fs::read(path)?)?;
    let Some(key) = ring.get(&id).map(listing_key) else { return Ok(Err(id)) };
    Ok(Ok(postcard::from_bytes(&crypto::open_bytes(&key, b"spared", &sealed)?)?))
}

/// Goes before the index that no longer has these versions.
pub(super) fn save(home: &std::path::Path, sealed: Option<&[u8]>) -> Result<()> {
    let path = home.join(FILE);
    if let Some(sealed) = sealed { return write_durable(&path, sealed) }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

impl State {
    /// Merges what a peer says about `path`. Returns true if anything changed.
    pub(super) fn join(&mut self, path: &str, other: &Record, judge: &Judge) -> Result<bool> {
        let Some(new) = self.index.joined(path, other)? else { return Ok(false) };
        let old = self.index.records.get(path).map_or(&[][..], |r| &r.heads);
        let (lost, wrong) = judge.lost(old, &new);
        self.spared.add(path, lost, wrong, self.index.records.len())?;
        self.index.records.insert(path.to_string(), new);
        Ok(true)
    }

    /// The replaced versions of a file, newest first, with those that only this device kept.
    pub(super) fn replaced<'a>(&'a self, path: &str, rec: &'a Record) -> Vec<&'a Past> {
        let known = |f: &FileBody| {
            rec.heads.iter().any(|h| matches!(&h.body, Body::File(g) if g == f)) || rec.past.iter().any(|p| p.body == *f)
        };
        let spared = self.spared.items.get(path).into_iter().flatten().filter(|p| !known(&p.body));
        let mut all: Vec<_> = rec.past.iter().chain(spared).collect();
        all.sort_by_key(|p| std::cmp::Reverse(p.replaced));
        all
    }
}

impl Core {
    pub(super) fn judge(&self) -> Judge {
        let members = self.members.read().unwrap().view.members.keys().copied().collect();
        Judge { me: self.ep.id(), members, keep: self.keep_history(), now: self.edit_time() }
    }

    /// Looks again at the lists that were set aside, if the key of one has arrived.
    pub(super) fn unlock_spared(&self) {
        if self.state.read().unwrap().spared.locked.is_empty() { return }
        let ring = self.members.read().unwrap().ring.clone();
        let came = |s: &Spared| s.locked.iter().any(|(_, id)| ring.contains_key(id));
        if !came(&self.state.read().unwrap().spared) { return }
        let mut st = self.state.write().unwrap();
        for (path, _) in std::mem::take(&mut st.spared.locked) {
            st.spared.open(path, &ring);
        }
        st.generation += 1;
    }

    /// The list is saved, with what was in those set aside.
    pub(super) fn spared_saved(&self) {
        for path in std::mem::take(&mut self.state.write().unwrap().spared.taken) {
            if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!("removing {}: {e}", path.display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{index::Vv, node::testing::{Solo, stranger}};

    const DAY: u64 = 24 * 60 * 60 * 1000;
    const NOW: u64 = 1000 * DAY;

    fn file(name: &str) -> FileBody {
        FileBody::new(Hash::new(name), 5, *blake3::hash(name.as_bytes()).as_bytes(), [7; 32], false)
    }

    fn head(counter: u64, author: EndpointId, time: u64, body: Body) -> Head {
        Head { vv: Vv::from([(1, counter)]), mtime: 1, time, author, body }
    }

    fn judge(me: EndpointId, members: &[EndpointId]) -> Judge {
        Judge { me, members: members.iter().copied().collect(), keep: Keep::Days(90), now: NOW }
    }

    /// What is spared when `new` arrives where `old` was.
    fn spared(old: Head, new: Record, judge: &Judge) -> Vec<FileBody> {
        let mut st = State::default();
        st.join("f", &Record { heads: vec![old], past: vec![] }, judge).unwrap();
        st.join("f", &new, judge).unwrap();
        assert_eq!(st.index.records["f"].heads, new.heads, "the merge itself is as ever");
        st.spared.files().cloned().collect()
    }

    #[test]
    fn spares_what_the_history_of_a_change_does_not_name() {
        let (me, other) = (stranger(), stranger());
        let j = judge(me, &[me, other]);
        let past = |body: FileBody, replaced| Past { body, mtime: 1, author: me, replaced, by: other };
        let change = |past| Record { heads: vec![head(2, other, NOW, Body::Deleted)], past };
        let old = || head(1, me, NOW - DAY, Body::File(file("a")));
        assert_eq!(spared(old(), change(vec![]), &j), [file("a")]);
        assert_eq!(spared(old(), change(vec![past(file("a"), NOW)]), &j), []);
        assert_eq!(spared(old(), change(vec![past(file("a"), NOW - 40 * DAY)]), &j), []);
        assert_eq!(spared(old(), change(vec![past(file("a"), NOW - 89 * DAY)]), &j), [file("a")], "about to expire");
        let wrong_key = FileBody::new(Hash::new("a"), 5, [0; 32], [7; 32], false);
        assert_eq!(spared(old(), change(vec![past(wrong_key, NOW)]), &j), [file("a")], "nobody could read it");
        let same = Record { heads: vec![head(2, other, NOW, Body::File(file("a")))], past: vec![] };
        assert_eq!(spared(old(), same, &j), []);
        assert_eq!(spared(head(1, me, 1, Body::Dir), change(vec![]), &j), []);
    }

    #[test]
    fn a_file_being_written_does_not_fill_the_list() {
        let (me, other, gone) = (stranger(), stranger(), stranger());
        let j = judge(me, &[me, other]);
        let next = |by| Record { heads: vec![head(2, by, NOW, Body::File(file("b")))], past: vec![] };
        let old = |by, age| head(1, by, NOW - age, Body::File(file("a")));
        assert_eq!(spared(old(other, BRIEF / 2), next(other), &j), []);
        assert_eq!(spared(old(other, BRIEF), next(other), &j), [file("a")], "it was there for long");
        assert_eq!(spared(old(other, 0), next(me), &j), [file("a")], "somebody else replaced it");
        assert_eq!(spared(old(me, 0), next(me), &j), [file("a")], "this device knows that it did not do this");
        assert_eq!(spared(old(gone, 0), next(gone), &j), [file("a")], "not a member");
    }

    #[test]
    fn a_full_list_refuses_the_change_instead_of_losing_the_version() {
        let (me, other) = (stranger(), stranger());
        let j = judge(me, &[me, other]);
        let mut st = State::default();
        let old = Record { heads: vec![head(1, me, NOW - DAY, Body::File(file("a")))], past: vec![] };
        st.join("f", &old, &j).unwrap();
        fill(&mut st, other);
        let change = Record { heads: vec![head(2, other, NOW, Body::Deleted)], past: vec![] };
        assert!(st.join("f", &change, &j).is_err());
        assert_eq!(st.index.records["f"], old);
        assert!(st.spared.prune(Keep::Days(90), NOW + 91 * DAY));
        assert!(st.join("f", &change, &j).unwrap());
        assert_eq!(st.spared.files().collect::<Vec<_>>(), [&file("a")]);
    }

    /// Fills the list with versions of one path.
    fn fill(st: &mut State, by: EndpointId) {
        let full = MAX + st.index.records.len();
        let past = |i: usize| Past { body: file("x"), mtime: 1, author: by, replaced: NOW - i as u64, by };
        st.spared.items.insert("x".into(), (0..full).map(past).collect());
        st.spared.count = full;
    }

    #[test]
    fn changes_heard_of_late_are_taken_over_however_many_there_are() {
        let (me, other) = (stranger(), stranger());
        let j = judge(me, &[me, other]);
        let past = |days, by| vec![Past { body: file("a"), mtime: 1, author: me, replaced: NOW - days * DAY, by }];
        // Deleted while this device was away: the history is old, or has expired. Or by its author.
        for (author, age, past) in [(me, 200, past(50, other)), (me, 200, past(95, other)), (me, 200, vec![]), (me, 60, vec![]), (other, 1, vec![])] {
            let mut st = State::default();
            st.join("f", &Record { heads: vec![head(1, author, NOW - age * DAY, Body::File(file("a")))], past: vec![] }, &j).unwrap();
            fill(&mut st, other);
            let change = Record { heads: vec![head(2, other, NOW, Body::Deleted)], past };
            assert!(st.join("f", &change, &j).unwrap(), "{age} days");
            assert_eq!(st.index.records["f"].heads, change.heads);
            assert_eq!(st.spared.files().collect::<Vec<_>>(), [&file("a"), &file("x")], "one path took all the room");
            assert_eq!(st.spared.items["x"][0].replaced, NOW - MAX as u64, "the first stays");
        }
    }

    #[test]
    fn a_pool_with_more_files_than_the_list_holds_loses_none() {
        let (me, other) = (stranger(), stranger());
        let j = judge(me, &[me, other]);
        let mut st = State::default();
        let n = MAX + 10;
        for i in 0..n {
            let old = Record { heads: vec![head(1, me, 1, Body::File(file("a")))], past: vec![] };
            st.index.records.insert(format!("{i}"), old);
        }
        let gone = Record { heads: vec![head(2, other, NOW - 100 * DAY, Body::Deleted)], past: vec![] };
        for i in 0..n { assert!(st.join(&format!("{i}"), &gone, &j).unwrap()) }
        assert_eq!((st.spared.count, st.spared.items.len()), (n, n));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_list_that_cannot_be_read_is_set_aside_until_its_key_is_there() {
        let solo = Solo::new("spared-aside").await;
        let f = solo.share("taxes", b"the only copy").await;
        solo.core.drop_staged("taxes").unwrap();
        solo.cover("taxes", stranger(), Body::Deleted);
        solo.published().await;
        let (id, key) = solo.core.pool_key().unwrap();
        let list = |core: &Core| core.state.read().unwrap().spared.files().cloned().collect::<Vec<_>>();
        let aside = |home: &PathBuf| -> Vec<PathBuf> {
            std::fs::read_dir(home).unwrap().map(|e| e.unwrap().path()).filter(|p| is_aside(p.file_name().unwrap().to_str().unwrap())).collect()
        };
        let sealed = solo.core.state.read().unwrap().spared.seal(id, &listing_key(&key)).unwrap();
        let (later, other): (KeyId, Key) = ([9; 16].into(), [9; 32]);
        let locked = solo.core.state.read().unwrap().spared.seal(later, &listing_key(&other)).unwrap();

        let home = solo.stop().await;
        let mut damaged = sealed.clone();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(home.join(FILE), &damaged).unwrap();
        let solo = Solo::open(home.clone()).await.unwrap();
        solo.share("other", b"something else").await;
        assert!(list(&solo.core).is_empty());
        let [bad] = &aside(&home)[..] else { panic!("not kept") };
        assert_eq!(std::fs::read(bad).unwrap(), damaged, "something was saved over it");
        solo.stop().await;

        std::fs::write(home.join(FILE), &locked).unwrap();
        let solo = Solo::open(home.clone()).await.unwrap();
        solo.published().await;
        assert!(list(&solo.core).is_empty() && aside(&home).len() == 2);
        solo.core.members.write().unwrap().ring.insert(later, other);
        solo.share("third", b"makes it save").await;
        assert_eq!(list(&solo.core), [f.clone()]);
        assert_eq!(aside(&home), [bad.clone()], "the other is part of the list again");
        let ring = Ring::from([(id, key)]);
        assert_eq!(Spared::load(&home, &ring).unwrap().files().collect::<Vec<_>>(), [&f], "and is saved with it");

        let (home, user) = (solo.stop().await, home.with_extension("user"));
        std::fs::create_dir(&user).unwrap();
        crate::leave(&home, &home, &user, true, false, None, None).unwrap();
        assert!(aside(&home).is_empty() && !home.join(FILE).exists());
        for dir in [home, user] { std::fs::remove_dir_all(dir).ok(); }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_history_that_arrives_after_the_change_takes_the_version_off_the_list() {
        let solo = Solo::new("spared-late").await;
        let (core, me) = (&solo.core, solo.core.ep.id());
        let f = solo.share("taxes", b"saved often").await;
        core.drop_staged("taxes").unwrap();
        let other = stranger();
        solo.cover("taxes", other, Body::Deleted);
        let spared = || core.state.read().unwrap().spared.count;
        let history = |replaced| core.merge_older(Hash::new(b"bucket"), vec![("taxes".into(), vec![Past { body: f.clone(), mtime: 1, author: me, replaced, by: other }])]);
        for (replaced, left) in [(now_ms() - 80 * DAY, 1), (now_ms(), 0)] {
            history(replaced);
            solo.published().await;
            core.copy_list(true).await.unwrap();
            assert_eq!(spared(), left, "{replaced}");
        }
        core.refresh_wanted().await;
        assert!(core.state.read().unwrap().wanted.contains_key(&f.hash));
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_list_restored_from_its_copy_keeps_what_was_spared() {
        let solo = Solo::new("spared-restored").await;
        let f = solo.share("taxes", b"the only copy").await;
        solo.core.copy_list(true).await.unwrap();
        let older = std::fs::read(solo.home.join("filelist.bin")).unwrap();
        solo.core.drop_staged("taxes").unwrap();
        solo.cover("taxes", stranger(), Body::Deleted);
        solo.published().await;
        let home = solo.stop().await;
        std::fs::write(home.join("filelist.bin"), older).unwrap();
        std::fs::remove_file(home.join("index.json")).unwrap();
        let solo = Solo::open(home).await.unwrap();
        solo.core.refresh_wanted().await;
        {
            let st = solo.core.state.read().unwrap();
            assert!(st.keep_unknown.is_some(), "the list was not restored");
            assert_eq!(st.spared.files().collect::<Vec<_>>(), [&f]);
            assert!(st.wanted.contains_key(&f.hash));
        }
        solo.end().await;
    }

    /// Deletes "taxes" from another device and lets the cache pass run. Whether the blob is left.
    async fn survives(honest: bool) -> bool {
        let solo = Solo::new("spared").await;
        let core = &solo.core;
        let f = solo.share("taxes", b"the only copy").await;
        core.drop_staged("taxes").ok();
        if honest {
            let mut theirs = Index { records: core.state.read().unwrap().index.records.clone(), slot: None };
            theirs.write("taxes", stranger(), Body::Deleted, now_ms(), now_ms());
            solo.receive("taxes", theirs.records["taxes"].clone());
        } else {
            solo.cover("taxes", stranger(), Body::Deleted);
        }
        core.refresh_wanted().await;
        solo.published().await;
        for _ in 0..3 {
            core.evict_unused(&f.hash).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let left = core.state.read().unwrap().blobs.contains_key(&f.hash) && core.tagged("blob/").await.contains(&f.hash);
        solo.end().await;
        left
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_keeps_the_contents_with_or_without_a_history() {
        let (honest, bare) = tokio::join!(survives(true), survives(false));
        assert!(honest, "deleted as usual");
        assert!(bare, "the only copy was dropped");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_spared_version_is_listed_and_restored_after_a_restart() {
        let solo = Solo::new("spared-restore").await;
        let f = solo.share("taxes", b"the only copy").await;
        solo.core.drop_staged("taxes").unwrap();
        solo.cover("taxes", stranger(), Body::Deleted);
        solo.published().await;
        let solo = solo.restart().await.unwrap();
        let core = &solo.core;
        core.refresh_wanted().await;
        {
            let st = core.state.read().unwrap();
            assert!(st.wanted.contains_key(&f.hash) && st.past.contains(&f.hash), "editors ask for it, as an old version");
        }
        let control::History::File { versions, .. } = core.history("taxes", 0, usize::MAX).unwrap() else { panic!("no versions") };
        assert_eq!(versions.len(), 1);
        assert_eq!(core.restore("", None).await.unwrap(), ["taxes"]);
        assert_eq!(solo.file("taxes"), f);
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_spared_snapshot_keeps_its_files_until_it_is_deleted_here() {
        let solo = Solo::new("spared-tag").await;
        let core = &solo.core;
        let f = solo.share("taxes", b"in the snapshot").await;
        core.tag("v1".into()).await.unwrap();
        let path = format!("{TAG_PREFIX}v1");
        let manifest = solo.file(&path);
        solo.published().await;
        solo.cover(&path, stranger(), Body::Deleted);
        core.drop_staged("taxes").unwrap();
        core.state.write().unwrap().index.records.remove("taxes");
        core.refresh_wanted().await;
        let wanted = |h: &Hash| core.state.read().unwrap().wanted.contains_key(h);
        assert!(wanted(&manifest.hash) && wanted(&f.hash));
        let names = core.tags();
        let name = names.keys().next().expect("the snapshot is listed").clone();
        assert!(names.len() == 1 && name.starts_with("v1 (kept "), "{name}");
        core.command(control::Request::Checkout { name: name.clone() }).await.unwrap();
        assert!(core.checkout().unwrap().find("taxes").is_some());
        core.command(control::Request::Checkout { name: "HEAD".into() }).await.unwrap();
        core.command(control::Request::DeleteTag { name }).await.unwrap();
        core.refresh_wanted().await;
        assert!(core.tags().is_empty() && !wanted(&manifest.hash) && !wanted(&f.hash));
        solo.end().await;
    }
}
