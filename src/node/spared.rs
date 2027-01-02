// SPDX-License-Identifier: MPL-2.0
//! Versions that another member's change covers without naming them in the history. Merging
//! has to drop them, or devices would disagree, and then nothing would keep their contents.
//! Each device that had one keeps it in a list of its own, which is never sent, as an old
//! version: the pool goes on storing it, and it can be restored.
use super::*;
use crate::index::{Head, covers};

/// How many are kept. At that number, changes that drop further ones are not taken over.
const MAX: usize = 100_000;
/// A file that is being written is shared every few minutes, and each such version replaces
/// the last without a trace on purpose. Only its author spares one that lived less than this.
const BRIEF: u64 = 60 * 60 * 1000;
const FILE: &str = "spared.bin";

#[derive(Default)]
pub(super) struct Spared {
    items: BTreeMap<String, Vec<Past>>,
    /// How many versions are in it.
    count: usize,
    /// Counts changes, so that only they are saved.
    revision: u64,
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
        let same = |g: &FileBody| (g.hash, g.key, g.plain, g.blob_size()) == (f.hash, f.key, f.plain, f.blob_size());
        let recent = |p: &Past| {
            let age = self.now.saturating_sub(p.replaced);
            p.kept(self.keep, p.replaced.saturating_add(age.saturating_mul(2)))
        };
        rec.heads.iter().any(|h| matches!(&h.body, Body::File(g) if same(g)))
            || rec.past.iter().any(|p| same(&p.body) && recent(p))
    }

    /// The versions in `old` that are gone from `new`.
    fn lost(&self, old: &[Head], new: &Record) -> Vec<Past> {
        old.iter().filter_map(|h| {
            let Body::File(f) = &h.body else { return None };
            if self.has(new, f) { return None }
            let by = new.heads.iter().find(|n| covers(&n.vv, &h.vv)).map_or(h.author, |n| n.author);
            let brief = self.now.saturating_sub(h.time) < BRIEF;
            if brief && by == h.author && by != self.me && self.members.contains(&by) { return None }
            Some(Past { body: f.clone(), mtime: h.mtime, author: h.author, replaced: self.now, by })
        }).collect()
    }
}

impl Spared {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn add(&mut self, path: &str, lost: Vec<Past>) -> Result<()> {
        if lost.is_empty() { return Ok(()) }
        ensure!(self.count + lost.len() <= MAX, "too many versions were replaced without a history");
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

    /// The list as it is saved, or None if it is empty.
    pub fn seal(&self, id: KeyId, key: &Key) -> Option<Vec<u8>> {
        if self.items.is_empty() { return None }
        let list = postcard::to_stdvec(&self.items).expect("the list serializes");
        Some(postcard::to_stdvec(&(id, crypto::seal_bytes(key, b"spared", &list))).expect("the list serializes"))
    }

    pub fn load(home: &std::path::Path, ring: &Ring) -> Self {
        let read = || -> Result<Self> {
            let bytes = match std::fs::read(home.join(FILE)) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
                Err(e) => return Err(e.into()),
            };
            let (id, sealed): (KeyId, Vec<u8>) = postcard::from_bytes(&bytes)?;
            let key = listing_key(ring.get(&id).context("its key is missing")?);
            let items: BTreeMap<String, Vec<Past>> = postcard::from_bytes(&crypto::open_bytes(&key, b"spared", &sealed)?)?;
            Ok(Self { count: items.values().map(Vec::len).sum(), items, revision: 1 })
        };
        read().unwrap_or_else(|e| {
            tracing::warn!("the list of versions that were replaced without a history cannot be read: {e:#}");
            Self::default()
        })
    }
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
        self.spared.add(path, judge.lost(old, &new))?;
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
        let old = Record { heads: vec![head(1, me, 1, Body::File(file("a")))], past: vec![] };
        st.join("f", &old, &j).unwrap();
        let full = Past { body: file("x"), mtime: 1, author: me, replaced: NOW, by: other };
        st.spared.items.insert("x".into(), vec![full; MAX]);
        st.spared.count = MAX;
        let change = Record { heads: vec![head(2, other, NOW, Body::Deleted)], past: vec![] };
        assert!(st.join("f", &change, &j).is_err());
        assert_eq!(st.index.records["f"], old);
        assert!(st.spared.prune(Keep::Days(90), NOW + 91 * DAY));
        assert!(st.join("f", &change, &j).unwrap());
        assert_eq!(st.spared.files().collect::<Vec<_>>(), [&file("a")]);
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
