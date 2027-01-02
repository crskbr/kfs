// SPDX-License-Identifier: MPL-2.0
//! Versions that another member's change covers without naming them in the history. Merging
//! has to drop them, or devices would disagree, and then nothing would keep their contents.
//! Each device that had one keeps it in a list of its own, which is never sent, as an old
//! version: the pool goes on storing it, and it can be restored.
use super::*;
use crate::index::{DAY_MS, Head, covers};

/// A file that is being written is shared every few minutes, and each such version replaces
/// the last without a trace on purpose. One that lived less than this is not spared if its own
/// author announces the change.
const BRIEF: u64 = 60 * 60 * 1000;
const FILE: &str = "spared.bin";
/// The start of the name of a list that could not be read.
pub(crate) const ASIDE: &str = "spared-";

type Items = BTreeMap<String, Vec<Past>>;

#[derive(Default)]
pub(super) struct Spared {
    items: Items,
    /// Counts changes, so that only they are saved.
    revision: u64,
    /// Lists set aside because their key was missing.
    locked: Vec<(PathBuf, KeyId)>,
    /// Lists that were set aside and are in this one now. They go once it is saved.
    taken: Vec<PathBuf>,
}

/// What decides whether a version that a merge drops has to be spared.
pub(super) struct Judge {
    /// The member whose list is merged. Who made a change is only a claim in the list.
    pub from: EndpointId,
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

    /// The versions in `old` that are gone from `new`.
    fn lost(&self, old: &[Head], new: &Record) -> Vec<Past> {
        old.iter().filter_map(|h| {
            let Body::File(f) = &h.body else { return None };
            if self.has(new, f) { return None }
            if h.author == self.from && self.now.saturating_sub(h.time) < BRIEF { return None }
            let by = new.heads.iter().find(|n| covers(&n.vv, &h.vv)).map_or(h.author, |n| n.author);
            Some(Past { body: f.clone(), mtime: h.mtime, author: h.author, replaced: self.now, by })
        }).collect()
    }
}

/// All that it takes to read a file. A member may claim the contents of a file with another key or
/// blob, and that must not pass for the one that can be read.
type Same = (Hash, Key, Key, u64);

fn id(f: &FileBody) -> Same {
    (f.hash, f.key, f.plain, f.blob_size())
}

/// What tells a version from all others.
pub(super) fn digest(f: &FileBody) -> Key {
    *blake3::hash(&postcard::to_stdvec(&id(f)).expect("it serializes")).as_bytes()
}

fn same(a: &FileBody, b: &FileBody) -> bool {
    id(a) == id(b)
}

impl Spared {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn add(&mut self, path: &str, lost: Vec<Past>) {
        if lost.is_empty() { return }
        let list = self.items.entry(path.to_string()).or_default();
        for p in lost {
            tracing::info!("keeping the version of {path:?} that a change by {} dropped without a history", p.by.fmt_short());
            list.retain(|q| !same(&q.body, &p.body));
            list.push(p);
        }
        list.sort_by_key(|p| std::cmp::Reverse(p.replaced));
        self.revision += 1;
    }

    /// Drops what is older than the pool keeps. Returns true if anything went.
    pub fn prune(&mut self, keep: Keep, now: u64) -> bool {
        self.retain(|_, p| p.kept(keep, now))
    }

    /// Lets go of one version. Returns true if it was here.
    pub fn forget(&mut self, path: &str, f: &FileBody) -> bool {
        self.retain(|at, p| at != path || !same(&p.body, f))
    }

    /// Lets go of the versions that `index` names itself. Older versions arrive after the change
    /// that replaced them, so a long history is not complete at first.
    pub fn settle(&mut self, index: &Index, judge: &Judge) {
        self.retain(|path, p| !index.records.get(path).is_some_and(|rec| judge.has(rec, &p.body)));
    }

    fn retain(&mut self, mut keep: impl FnMut(&str, &Past) -> bool) -> bool {
        let mut changed = false;
        self.items.retain(|path, list| {
            let before = list.len();
            list.retain(|p| keep(path, p));
            changed |= list.len() != before;
            !list.is_empty()
        });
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
            here.retain(|p| seen.insert(id(&p.body)));
        }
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
        self.spared.add(path, judge.lost(old, &new));
        self.index.records.insert(path.to_string(), new);
        Ok(true)
    }

    /// The replaced versions of a file, newest first, with those that only this device kept.
    pub(super) fn replaced<'a>(&'a self, path: &str, rec: &'a Record) -> Vec<&'a Past> {
        let known = |f: &FileBody| {
            rec.files().any(|g| same(g, f)) || rec.past.iter().any(|p| same(&p.body, f))
        };
        let spared = self.spared.items.get(path).into_iter().flatten().filter(|p| !known(&p.body));
        let mut all: Vec<_> = rec.past.iter().chain(spared).collect();
        all.sort_by_key(|p| std::cmp::Reverse(p.replaced));
        all
    }
}

impl Core {
    pub(super) fn judge(&self, from: EndpointId) -> Judge {
        Judge { from, keep: self.keep_history(), now: self.edit_time() }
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

    /// The index of this generation is saved, and so is its copy.
    pub(super) fn settle_spared(&self, generation: u64) {
        let judge = self.judge(self.ep.id());
        let st = self.state.read().unwrap();
        if st.spared.items.is_empty() { return }
        drop(st);
        let mut st = self.state.write().unwrap();
        if (st.generation, st.published) != (generation, generation) { return }
        let State { spared, index, .. } = &mut *st;
        spared.settle(index, &judge);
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

    fn judge(from: EndpointId) -> Judge {
        Judge { from, keep: Keep::Days(90), now: NOW }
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
        let j = judge(other);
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
    fn only_the_author_can_say_that_a_version_was_of_no_use() {
        let (me, other) = (stranger(), stranger());
        let next = |by| Record { heads: vec![head(2, by, NOW, Body::File(file("b")))], past: vec![] };
        let old = |by, age| head(1, by, NOW - age, Body::File(file("a")));
        assert_eq!(spared(old(other, BRIEF / 2), next(other), &judge(other)), [], "a file being written");
        assert_eq!(spared(old(other, BRIEF), next(other), &judge(other)), [file("a")], "it was there for long");
        assert_eq!(spared(old(me, 0), next(other), &judge(other)), [file("a")], "somebody else replaced it");
        for claimed in [me, other] {
            assert_eq!(spared(old(me, 0), next(claimed), &judge(other)), [file("a")], "anybody can write a name in a list");
        }
        // Two at once, one of them by the member that announces it.
        let mut st = State::default();
        let second = Head { vv: Vv::from([(2, 1)]), ..head(1, other, NOW, Body::File(file("own"))) };
        st.join("f", &Record { heads: vec![old(me, 0), second], past: vec![] }, &judge(other)).unwrap();
        let both = Head { vv: Vv::from([(1, 2), (2, 2)]), ..head(2, other, NOW, Body::Deleted) };
        st.join("f", &Record { heads: vec![both], past: vec![] }, &judge(other)).unwrap();
        assert_eq!(st.spared.files().collect::<Vec<_>>(), [&file("a")]);
    }

    #[test]
    fn no_number_of_versions_stops_a_change_or_pushes_out_another_version() {
        let (me, other) = (stranger(), stranger());
        let j = judge(other);
        let mut st = State::default();
        let past = |body, i| Past { body, mtime: 1, author: other, replaced: NOW - i, by: other };
        st.spared.items.insert("f".into(), vec![past(file("x1"), DAY)]);
        st.join("f", &Record { heads: vec![head(1, me, NOW - DAY, Body::File(file("a")))], past: vec![] }, &j).unwrap();
        st.join("g", &Record { heads: vec![head(1, me, 1, Body::File(file("g")))], past: vec![] }, &j).unwrap();
        let gone = |past| Record { heads: vec![head(2, other, NOW, Body::Deleted)], past };
        assert!(st.join("f", &gone(vec![]), &j).unwrap());
        st.spared.items.insert("x".into(), (0..300_000).map(|i| past(file("x"), i)).collect());
        // Deleted long ago, while this device was away.
        assert!(st.join("g", &gone(vec![past(file("g"), 50 * DAY)]), &j).unwrap());
        for i in 0..1000 {
            let path = format!("{i}");
            st.join(&path, &Record { heads: vec![head(1, me, 1, Body::File(file("a")))], past: vec![] }, &j).unwrap();
            assert!(st.join(&path, &gone(vec![]), &j).unwrap());
            assert_eq!(st.index.records[&path].heads, gone(vec![]).heads);
        }
        assert!(st.spared.items["f"].iter().any(|p| p.body == file("a")));
        assert_eq!(st.spared.files().count(), 301_003);
    }

    #[test]
    fn a_version_with_the_same_contents_that_cannot_be_read_does_not_take_its_place() {
        let (me, other) = (stranger(), stranger());
        let j = judge(other);
        let real = file("a");
        let past = |body: &FileBody| Past { body: body.clone(), mtime: 1, author: me, replaced: NOW, by: other };
        let twins = [
            FileBody::new(Hash::new("junk"), 5, [0; 32], real.plain, false),
            FileBody::new(real.hash, 5, [0; 32], real.plain, false),
            FileBody::new(real.hash, 6, real.key, real.plain, false),
        ];
        for twin in &twins {
            let change = |past| Record { heads: vec![head(2, other, NOW, Body::Deleted)], past };
            let mut st = State::default();
            st.join("f", &Record { heads: vec![head(1, me, NOW - DAY, Body::File(real.clone()))], past: vec![] }, &j).unwrap();
            st.join("f", &change(vec![past(twin)]), &j).unwrap();
            let State { spared, index, .. } = &mut st;
            spared.settle(index, &j);
            assert_eq!(st.spared.files().collect::<Vec<_>>(), [&real], "the history names only the twin");
            assert_eq!(st.replaced("f", &st.index.records["f"]).len(), 2);

            st.spared.add("f", vec![past(twin)]);
            assert_eq!(st.spared.files().count(), 2);
            let mut read = Spared::default();
            for p in [twin, &real] { read.take(Items::from([("f".into(), vec![past(p)])])); }
            assert_eq!(read.files().count(), 2);
            assert!(read.forget("f", twin));
            assert_eq!(read.files().collect::<Vec<_>>(), [&real]);
        }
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
        let spared = || core.state.read().unwrap().spared.files().count();
        let history = |replaced| core.merge_older(Hash::new(b"bucket"), vec![("taxes".into(), vec![Past { body: f.clone(), mtime: 1, author: me, replaced, by: other }])]);
        for (replaced, left) in [(now_ms() - 80 * DAY, 1), (now_ms(), 0)] {
            history(replaced);
            solo.published().await;
            let saved = core.state.read().unwrap().generation;
            core.settle_spared(saved - 1);
            assert_eq!(spared(), 1, "not in the list that is saved");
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
