// SPDX-License-Identifier: MPL-2.0
//! Versions that another member's change covers without naming them in the history. Merging
//! has to drop them, or devices would disagree, and then nothing would keep their contents.
//! Each device that had one keeps it in a list of its own, which is never sent, as an old
//! version: the pool goes on storing it, and it can be restored.
use std::collections::VecDeque;

use super::*;
use crate::index::{DAY_MS, Head, covers};

/// A file that is being written is shared every few minutes, and each such version replaces
/// the last without a trace on purpose. One that came here from a member less than this ago is
/// not spared if the same member announces the change.
const BRIEF: Duration = Duration::from_secs(60 * 60);
/// How many such versions are remembered. Without room for one, it is spared.
const FRESH_MAX: usize = 50_000;
const FILE: &str = "spared.bin";
/// The start of the name of a list that could not be read.
pub(crate) const ASIDE: &str = "spared-";

type Items = BTreeMap<String, Vec<Past>>;

#[derive(Default)]
pub(super) struct Spared {
    items: Items,
    /// Counts changes, so that only they are saved.
    revision: u64,
    /// The revision that is saved.
    saved: u64,
    /// Lists set aside because their key was missing.
    locked: Vec<(PathBuf, KeyId)>,
    /// Lists that were set aside and are in this one now. They go once it is saved.
    taken: Vec<PathBuf>,
    fresh: Fresh,
}

/// Versions that were new to this device, with the member whose list brought each and when.
/// What a list says about authors and times is only a claim, so it does not count here.
#[derive(Default)]
struct Fresh {
    from: HashMap<Key, (EndpointId, Duration)>,
    /// Oldest first.
    order: VecDeque<(Duration, Key)>,
}

impl Fresh {
    fn note(&mut self, version: Key, judge: &Judge) {
        while let Some((_, old)) = self.order.pop_front_if(|(at, _)| judge.at.saturating_sub(*at) >= BRIEF) {
            self.from.remove(&old);
        }
        if self.order.len() < FRESH_MAX && !self.from.contains_key(&version) {
            self.from.insert(version, (judge.from, judge.at));
            self.order.push_back((judge.at, version));
        }
    }

    fn has(&self, version: &Key, judge: &Judge) -> bool {
        self.from.get(version).is_some_and(|(from, at)| *from == judge.from && judge.at.saturating_sub(*at) < BRIEF)
    }
}

/// Time since this device started, with the time it slept.
fn uptime() -> Duration {
    #[cfg(target_os = "linux")]
    let clock = rustix::time::ClockId::Boottime;
    #[cfg(not(target_os = "linux"))]
    let clock = rustix::time::ClockId::Monotonic;
    rustix::time::clock_gettime(clock).try_into().unwrap_or_default()
}

/// What decides whether a version that a merge drops has to be spared.
pub(super) struct Judge {
    /// The member whose list is merged. Who made a change is only a claim in the list.
    pub from: EndpointId,
    pub keep: Keep,
    pub now: u64,
    /// `uptime`, since `now` follows what others say.
    pub at: Duration,
}

impl Judge {
    /// The files that `rec` still has, as current versions or in the history. What it says must
    /// match in full: with another key or size nobody could read it. An entry older than half
    /// of what the pool keeps does not count, since it may be dated back to expire at once.
    fn has(&self, rec: &Record) -> HashSet<Same> {
        rec.files().chain(rec.past.iter().filter(|p| self.recent(p.replaced)).map(|p| &p.body)).map(id).collect()
    }

    fn recent(&self, time: u64) -> bool {
        let age = self.now.saturating_sub(time);
        self.keep.days().is_none_or(|d| age.saturating_mul(2) <= u64::from(d) * DAY_MS)
    }

    /// The versions in `old` that are gone from `new`.
    fn lost(&self, path: &str, old: &[Head], new: &Record, fresh: &Fresh) -> Vec<Past> {
        let left: HashSet<Same> = new.files().map(id).collect();
        let gone: Vec<_> = old.iter().filter_map(|h| match &h.body {
            Body::File(f) if !left.contains(&id(f)) => Some((h, f)),
            _ => None,
        }).collect();
        if gone.is_empty() { return vec![] }
        let has = self.has(new);
        gone.into_iter().filter(|(h, f)| !has.contains(&id(f)) && !fresh.has(&name(path, h, f), self)).map(|(h, f)| {
            let by = new.heads.iter().find(|n| covers(&n.vv, &h.vv)).map_or(h.author, |n| n.author);
            Past { body: f.clone(), mtime: h.mtime, author: h.author, replaced: self.now, by }
        }).collect()
    }
}

/// All that it takes to read a file. A member may claim the contents of a file with another key or
/// blob, and that must not pass for the one that can be read.
pub(super) type Same = (Hash, Key, Key, u64);

pub(super) fn id(f: &FileBody) -> Same {
    (f.hash, f.key, f.plain, f.blob_size())
}

/// What tells a version from all others.
pub(super) fn digest(f: &FileBody) -> Key {
    *blake3::hash(&postcard::to_stdvec(&id(f)).expect("it serializes")).as_bytes()
}

fn same(a: &FileBody, b: &FileBody) -> bool {
    id(a) == id(b)
}

/// What tells one write of a version from another.
fn name(path: &str, h: &Head, f: &FileBody) -> Key {
    *blake3::hash(&postcard::to_stdvec(&(path, &h.vv, id(f))).expect("it serializes")).as_bytes()
}

impl Spared {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_saved(&self) -> bool {
        self.saved == self.revision
    }

    fn add(&mut self, path: &str, lost: Vec<Past>) {
        if lost.is_empty() { return }
        for p in &lost {
            tracing::info!("keeping the version of {path:?} that a change by {} dropped without a history", p.by.fmt_short());
        }
        let list = self.items.entry(path.to_string()).or_default();
        list.splice(0..0, lost);
        tidy(list);
        self.revision += 1;
    }

    /// Notes which versions in `new` this device did not know at all in `old`. One that it did
    /// know is of use to somebody else, also if the member that announces it now deletes it soon.
    fn notice(&mut self, path: &str, old: Option<&Record>, new: &Record, judge: &Judge) {
        let had: HashSet<Key> = old.into_iter().flat_map(|r| names(path, r)).map(|(name, _)| name).collect();
        let came: Vec<_> = names(path, new).filter(|(name, _)| !had.contains(name)).collect();
        if came.is_empty() { return }
        let known: HashSet<Same> = old.into_iter().flat_map(|r| r.files().chain(r.past.iter().map(|p| &p.body)))
            .chain(self.items.get(path).into_iter().flatten().map(|p| &p.body)).map(id).collect();
        for (name, f) in came {
            if !known.contains(&id(f)) { self.fresh.note(name, judge) }
        }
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
        let mut changed = false;
        self.items.retain(|path, list| {
            let Some(rec) = index.records.get(path) else { return true };
            let (has, before) = (judge.has(rec), list.len());
            list.retain(|p| !has.contains(&id(&p.body)));
            changed |= list.len() != before;
            !list.is_empty()
        });
        if changed { self.revision += 1 }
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

    /// The list for `save`, or None if it is empty.
    pub fn encode(&self) -> Option<Vec<u8>> {
        (!self.items.is_empty()).then(|| postcard::to_stdvec(&self.items).expect("the list serializes"))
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
            tidy(here);
        }
        self.revision += 1;
    }
}

/// The versions of `rec` that are current, by `name`.
fn names<'a>(path: &'a str, rec: &'a Record) -> impl Iterator<Item = (Key, &'a FileBody)> {
    rec.heads.iter().filter_map(move |h| match &h.body {
        Body::File(f) => Some((name(path, h, f), f)),
        _ => None,
    })
}

/// Newest first, and each version once.
fn tidy(list: &mut Vec<Past>) {
    list.sort_by_key(|p| std::cmp::Reverse(p.replaced));
    let mut seen = HashSet::new();
    list.retain(|p| seen.insert(id(&p.body)));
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

fn seal(id: KeyId, key: &Key, list: &[u8]) -> Vec<u8> {
    postcard::to_stdvec(&(id, crypto::seal_bytes(key, b"spared", list))).expect("the list serializes")
}

/// Goes before the index that no longer has these versions.
pub(super) fn save(home: &std::path::Path, id: KeyId, key: &Key, list: Option<&[u8]>) -> Result<()> {
    let path = home.join(FILE);
    if let Some(list) = list { return write_durable(&path, &seal(id, key, list)) }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

impl State {
    /// Merges what a peer says about `path`. Returns true if anything changed.
    pub(super) fn join(&mut self, path: &str, other: &Record, judge: &Judge) -> Result<bool> {
        let Some(new) = self.index.joined(path, other)? else { return Ok(false) };
        let old = self.index.records.get(path);
        let lost = judge.lost(path, old.map_or(&[], |r| &r.heads), &new, &self.spared.fresh);
        self.spared.notice(path, old, &new, judge);
        self.spared.add(path, lost);
        self.index.records.insert(path.to_string(), new);
        Ok(true)
    }

    /// The replaced versions of a file, newest first, with those that only this device kept.
    pub(super) fn replaced<'a>(&'a self, path: &str, rec: &'a Record) -> Vec<&'a Past> {
        let mut all: Vec<_> = rec.past.iter().collect();
        if let Some(spared) = self.spared.items.get(path) {
            let known: HashSet<Same> = rec.files().chain(rec.past.iter().map(|p| &p.body)).map(id).collect();
            all.extend(spared.iter().filter(|p| !known.contains(&id(&p.body))));
        }
        all.sort_by_key(|p| std::cmp::Reverse(p.replaced));
        all
    }
}

impl Core {
    pub(super) fn judge(&self, from: EndpointId) -> Judge {
        Judge { from, keep: self.keep_history(), now: self.edit_time(), at: uptime() }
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
    pub(super) fn spared_saved(&self, revision: u64) {
        let taken = {
            let mut st = self.state.write().unwrap();
            st.spared.saved = revision;
            std::mem::take(&mut st.spared.taken)
        };
        for path in taken {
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
        Judge { from, keep: Keep::Days(90), now: NOW, at: 10 * BRIEF }
    }

    /// What is spared when `new` arrives where `old` was, which came from somebody else.
    fn spared(old: Head, new: Record, judge: &Judge) -> Vec<FileBody> {
        let mut st = State::default();
        st.join("f", &Record { heads: vec![old], past: vec![] }, &self::judge(stranger())).unwrap();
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
    fn only_what_just_came_from_the_same_member_is_not_spared() {
        let (me, other) = (stranger(), stranger());
        let lost = |first: &Judge, then: &Judge, claimed: EndpointId, time| {
            let mut st = State::default();
            st.join("f", &Record { heads: vec![head(1, claimed, time, Body::File(file("a")))], past: vec![] }, first).unwrap();
            st.join("f", &Record { heads: vec![head(2, claimed, NOW, Body::File(file("b")))], past: vec![] }, then).unwrap();
            st.spared.files().cloned().collect::<Vec<_>>()
        };
        let after = |from, time| Judge { at: judge(from).at + time, ..judge(from) };
        for (claimed, time) in [(other, NOW), (other, 0), (me, NOW), (me, 0), (other, u64::MAX)] {
            assert_eq!(lost(&judge(other), &after(other, BRIEF / 2), claimed, time), [], "a file being written");
            assert_eq!(lost(&judge(other), &after(other, BRIEF), claimed, time), [file("a")], "it was here for long");
            assert_eq!(lost(&judge(me), &judge(other), claimed, time), [file("a")], "somebody else replaced it");
        }
        // Two at once, one of them from the member that replaces them.
        let mut st = State::default();
        st.join("f", &Record { heads: vec![head(1, other, NOW, Body::File(file("a")))], past: vec![] }, &judge(me)).unwrap();
        let second = Head { vv: Vv::from([(2, 1)]), ..head(1, other, NOW, Body::File(file("own"))) };
        st.join("f", &Record { heads: vec![second], past: vec![] }, &judge(other)).unwrap();
        let both = Head { vv: Vv::from([(1, 2), (2, 2)]), ..head(2, other, NOW, Body::Deleted) };
        st.join("f", &Record { heads: vec![both], past: vec![] }, &judge(other)).unwrap();
        assert_eq!(st.spared.files().collect::<Vec<_>>(), [&file("a")]);
    }

    #[test]
    fn announcing_a_known_version_again_does_not_make_it_new() {
        let (me, other) = (stranger(), stranger());
        let j = judge(other);
        let only = |h| Record { heads: vec![h], past: vec![] };
        let (a, gone) = (|n, time| only(head(n, other, time, Body::File(file("a")))), |n| only(head(n, other, NOW, Body::Deleted)));
        let past = |replaced| Past { body: file("a"), mtime: 1, author: me, replaced, by: me };
        for time in [NOW, NOW + 400 * DAY] {
            let mut current = State::default();
            current.join("f", &only(head(1, me, NOW - 30 * DAY, Body::File(file("a")))), &judge(me)).unwrap();
            let mut spared = State::default();
            spared.join("f", &gone(1), &judge(me)).unwrap();
            spared.spared.add("f", vec![past(NOW - DAY)]);
            let mut old = State::default();
            old.join("f", &Record { past: vec![past(NOW - 89 * DAY)], ..gone(1) }, &judge(me)).unwrap();
            for (what, mut st) in [("current", current), ("spared", spared), ("old", old)] {
                st.join("f", &a(2, time), &j).unwrap();
                let State { spared, index, .. } = &mut st;
                spared.settle(index, &j);
                assert_eq!(st.spared.files().count(), 0, "{what}: the list names it");
                st.join("f", &gone(3), &j).unwrap();
                assert_eq!(st.spared.files().collect::<Vec<_>>(), [&file("a")], "{what}");
            }
        }
        // Brought back here, after the member that wrote it had replaced it.
        let mut st = State::default();
        st.join("f", &a(1, NOW), &j).unwrap();
        st.join("f", &only(head(2, other, NOW, Body::File(FileBody::new(Hash::new("b"), 5, [1; 32], [8; 32], false)))), &j).unwrap();
        st.index.restore("f", Some([8; 32]), me, file("a"), 1, NOW);
        assert!(st.spared.files().count() == 0 && st.index.records["f"].files().eq([&file("a")]));
        let vv = st.index.records["f"].heads[0].vv.iter().map(|(k, v)| (*k, v + 1)).collect();
        st.join("f", &only(Head { vv, ..head(1, other, NOW, Body::Deleted) }), &j).unwrap();
        assert_eq!(st.spared.files().collect::<Vec<_>>(), [&file("a")]);
    }

    #[test]
    fn without_room_to_remember_it_a_version_is_spared() {
        let (other, mut st) = (stranger(), State::default());
        let j = judge(other);
        let mut brief = |judge: &Judge, path: &str| {
            let before = st.spared.files().count();
            for (n, body) in [(1, Body::File(file("a"))), (2, Body::Deleted)] {
                st.join(path, &Record { heads: vec![head(n, other, NOW, body)], past: vec![] }, judge).unwrap();
            }
            assert!(st.spared.fresh.from.len() <= FRESH_MAX && st.spared.fresh.order.len() <= FRESH_MAX);
            st.spared.files().count() > before
        };
        assert!(!brief(&j, "f"));
        for i in 1..FRESH_MAX { brief(&j, &format!("{i}")); }
        assert!(brief(&j, "one more"));
        assert!(!brief(&Judge { at: j.at + BRIEF, ..judge(other) }, "later"), "the first ones made room");
    }

    #[test]
    fn a_long_list_for_one_file_costs_little() {
        const N: u64 = 40_000;
        let (me, other) = (stranger(), stranger());
        let j = judge(other);
        let past = |name: String, i| Past { body: file(&name), mtime: 1, author: me, replaced: NOW - i, by: other };
        let list = |name: &str| (0..N).map(|i| past(format!("{name}{i}"), i)).collect::<Vec<_>>();
        let heads = (0..1000).map(|i| Head { vv: Vv::from([(i, 1)]), ..head(1, me, 1, Body::File(file(&format!("head{i}")))) }).collect();
        let mut st = State::default();
        st.index.records.insert("f".into(), Record { heads, past: list("old") });
        st.spared.items.insert("f".into(), list("spared"));
        let begun = Instant::now();
        assert_eq!(st.replaced("f", &st.index.records["f"]).len(), 2 * N as usize);
        let State { spared, index, .. } = &mut st;
        spared.settle(index, &j);
        let over = Head { vv: (0..1000).map(|i| (i, 2)).collect(), ..head(1, other, NOW, Body::Deleted) };
        st.join("f", &Record { heads: vec![over], past: vec![] }, &j).unwrap();
        assert_eq!(st.spared.files().count(), N as usize + 1000);
        assert!(begun.elapsed() < Duration::from_secs(20), "took {:?}", begun.elapsed());
    }

    #[test]
    fn no_number_of_versions_stops_a_change_or_pushes_out_another_version() {
        let (me, other) = (stranger(), stranger());
        let (j, mine) = (judge(other), judge(me));
        let mut st = State::default();
        let past = |body, i| Past { body, mtime: 1, author: other, replaced: NOW - i, by: other };
        st.spared.items.insert("f".into(), vec![past(file("x1"), DAY)]);
        st.join("f", &Record { heads: vec![head(1, me, NOW - DAY, Body::File(file("a")))], past: vec![] }, &mine).unwrap();
        st.join("g", &Record { heads: vec![head(1, me, 1, Body::File(file("g")))], past: vec![] }, &mine).unwrap();
        let gone = |past| Record { heads: vec![head(2, other, NOW, Body::Deleted)], past };
        assert!(st.join("f", &gone(vec![]), &j).unwrap());
        st.spared.items.insert("x".into(), (0..300_000).map(|i| past(file("x"), i)).collect());
        // Deleted long ago, while this device was away.
        assert!(st.join("g", &gone(vec![past(file("g"), 50 * DAY)]), &j).unwrap());
        for i in 0..1000 {
            let path = format!("{i}");
            st.join(&path, &Record { heads: vec![head(1, me, 1, Body::File(file("a")))], past: vec![] }, &mine).unwrap();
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
            st.join("f", &Record { heads: vec![head(1, me, NOW - DAY, Body::File(real.clone()))], past: vec![] }, &judge(me)).unwrap();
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
        let plain = solo.core.state.read().unwrap().spared.encode().unwrap();
        let sealed = seal(id, &listing_key(&key), &plain);
        let (later, other): (KeyId, Key) = ([9; 16].into(), [9; 32]);
        let locked = seal(later, &listing_key(&other), &plain);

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

    #[tokio::test(flavor = "multi_thread")]
    async fn a_list_is_not_copied_before_what_it_dropped_is_saved() {
        let solo = Solo::new("spared-copy").await;
        let core = &solo.core;
        solo.share("taxes", b"the only copy").await;
        let copy = solo.home.join("filelist.bin");
        let attempt = async |now| {
            *core.copied.last.lock().unwrap() = None;
            std::fs::remove_file(&copy).ok();
            core.copy_list(now).await.unwrap();
            copy.exists()
        };
        assert!(attempt(false).await);
        // As if a change had come in since. Nobody is told, so nothing is published. On a busy
        // pool there is always one, and the copy would never be written again.
        core.state.write().unwrap().generation += 1;
        assert!(attempt(false).await);
        // Only the note that they are saved is missing. Had they changed, the device could save
        // them before the next line.
        {
            let mut st = core.state.write().unwrap();
            st.generation += 1;
            st.spared.saved = u64::MAX;
        }
        assert!(!attempt(false).await);
        assert!(attempt(true).await, "there is no later time when it stops");
        solo.end().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_id_means_the_version_that_can_be_read() {
        let solo = Solo::new("spared-twins").await;
        let core = &solo.core;
        let small = solo.share("small", b"the only copy").await;
        let large = solo.share("large", &(0..6u32 << 20).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect::<Vec<_>>()).await;
        let other = solo.share("other", b"something else").await;
        assert!(large.is_chunked() && !small.is_chunked());
        let with = |f: &FileBody, hash, size, key| FileBody::new(hash, size, key, f.plain, false);
        for (path, real) in [("small", &small), ("large", &large)] {
            core.drop_staged(path).unwrap();
            let mut bad_key = real.key;
            bad_key[0] ^= 1;
            let twins = [
                with(real, real.hash, real.blob_size(), bad_key),
                with(real, Hash::new("nowhere"), real.blob_size(), real.key),
                with(real, real.hash, real.blob_size() + 1, real.key),
                with(real, other.hash, other.blob_size(), other.key),
            ];
            let now = now_ms();
            let past = |(i, body): (usize, &FileBody)| Past { body: body.clone(), mtime: 1, author: stranger(), replaced: now - i as u64, by: stranger() };
            let past = twins.iter().chain([real]).enumerate().map(past).collect();
            let vv = solo.vv(path).iter().map(|(k, v)| (*k, v + 1)).collect();
            solo.receive(path, Record { heads: vec![Head { vv, ..head(1, stranger(), now, Body::Deleted) }], past });
            assert_eq!(core.state.read().unwrap().index.records[path].past.len(), 5);
            let control::History::File { versions, .. } = core.history(path, 0, usize::MAX).await.unwrap() else { panic!("no versions") };
            assert_eq!(versions.len(), 1, "{path}");
            assert_eq!(core.restore(path, Some(versions[0].version.clone())).await.unwrap(), [path]);
            assert_eq!(&solo.file(path), real);
            solo.published().await;
            core.drop_staged(path).ok();
            solo.cover(path, stranger(), Body::Deleted);
        }
        let control::History::Folder { files, .. } = core.history("", 0, usize::MAX).await.unwrap() else { panic!("no folder") };
        assert_eq!(files.len(), 2);
        assert_eq!(core.restore("", None).await.unwrap(), ["large", "small"]);
        assert_eq!((solo.file("large"), solo.file("small")), (large, small));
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
        let control::History::File { versions, .. } = core.history("taxes", 0, usize::MAX).await.unwrap() else { panic!("no versions") };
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
